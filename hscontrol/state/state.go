// Package state provides core state management for Headscale,
// coordinating between subsystems like database, IP allocation,
// policy management, and DERP routing.
//
// The central type [State] owns the control plane as a dataflow graph
// (world.go): nodes, users, policy and DERP map as inputs, the compiled
// policy, peer visibility and HA primaries derived from them, all read
// through one consistent [Snapshot]. It also owns a [pingTracker] for
// [tailcfg.PingRequest] correlation. Cross-subsystem operations (node
// updates, policy evaluation, IP allocation) go through [State] rather
// than directly to the database.
package state

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/graph"
	"github.com/juanfont/headscale/hscontrol/lockorder"
	"github.com/juanfont/headscale/hscontrol/policy"
	"github.com/juanfont/headscale/hscontrol/policy/matcher"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/juanfont/headscale/hscontrol/util/zlog"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/puzpuzpuz/xsync/v4"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"golang.org/x/sync/singleflight"
	"gorm.io/gorm"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/multierr"
	"tailscale.com/util/set"
	"tailscale.com/util/truncate"
)

const (
	// registerCacheExpiration defines how long node registration entries remain in cache.
	registerCacheExpiration = time.Minute * 15

	// Cap pending requests as well as the interactive handler's per-request payload.
	defaultRegisterCacheMaxEntries = 1024

	authCacheSSHReserve = 64
)

// ErrUnsupportedPolicyMode is returned for invalid policy modes. Valid modes are "file" and "db".
var ErrUnsupportedPolicyMode = errors.New("unsupported policy mode")

// ErrNodeNotFound is returned when a node cannot be found by its ID.
var ErrNodeNotFound = errors.New("node not found")

// ErrInvalidNodeView is returned when an invalid node view is provided.
var ErrInvalidNodeView = errors.New("invalid node view provided")

// ErrNodeNotInNodeStore is returned when a node is gone from the latest
// snapshot, deleted while the caller worked on it. It keeps upstream's
// name, which callers match, from before the snapshot replaced NodeStore.
var ErrNodeNotInNodeStore = errors.New("node no longer exists")

// ErrNodeKeyChanged rejects a map request authenticated before reauthentication.
var ErrNodeKeyChanged = errors.New("node key changed since map request authentication")

var (
	ErrNodeKeyNotCurrent         = ErrNodeKeyChanged
	ErrInvalidLastControlAddress = errors.New("invalid last control address")
	ErrNodeKeyExpired            = errors.New("node key expired; rotate it to log in")
	ErrExpiryExtension           = errors.New("can't extend key expiry")
)

// ErrNodeNameNotUnique is returned when a node name is not unique.
var ErrNodeNameNotUnique = errors.New("already taken")

// ErrNodeAddressShared refuses a database where two nodes hold one address.
var ErrNodeAddressShared = errors.New("nodes share a tailnet address")

// ErrNodeAddressMissing refuses a database with a node that has neither an
// IPv4 nor an IPv6 address.
var ErrNodeAddressMissing = errors.New("node has no tailnet address")

// ErrNodeAddressOutside refuses a database with a node address outside the
// Tailscale ranges.
var ErrNodeAddressOutside = errors.New("node address is outside the Tailscale ranges")

// nodeUpdateColumns lists all Node columns that should be written
// during a struct-based GORM Updates() call.  Listing them explicitly
// forces GORM to include nil/zero-value fields (e.g. UserID=nil when
// converting a user-owned node to tagged) that struct-based Updates()
// would otherwise silently skip.
//
// Excluded columns:
//   - AuthKeyID, AuthKey: prevents GORM from persisting stale
//     PreAuthKey references after a key has been deleted (#2862).
//   - Approved: only a device approval write sets it, for every node of
//     the device at once.
//   - NodeKey, UpdatedAt: only a login writes them ([writeLoginRow]). Another
//     write, of the node as it was, would give back a key that a login took.
//   - IPv4, IPv6: a node gets them as it joins, and else only from
//     [State.BackfillNodeIPs]. Another write could put back what that replaced.
//   - User: GORM association, not a real column.
//   - IsOnline: runtime-only field (gorm:"-").
//
// Expiry is included here but may be omitted at call sites that must
// not touch it (see persistNode).
var nodeUpdateColumns = []string{
	"MachineKey",
	"DiscoKey",
	"Endpoints",
	"Hostinfo",
	"Hostname",
	"GivenName",
	"UserID",
	"RegisterMethod",
	"Tags",
	"Expiry",
	"KeyExpiryDisabled",
	"AskRefused",
	"LastSeen",
	"ApprovedRoutes",
	"AutoApprovedRoutes",
	"Ephemeral",
	"LastControlAddress",
}

// ErrRegistrationExpired is returned when a registration has expired.
var ErrRegistrationExpired = errors.New("registration expired")

// ErrAuthCacheFull is returned when pending authentication has reached capacity.
var ErrAuthCacheFull = errors.New("authentication capacity reached; retry later")

// ErrAuthCacheEntryExists prevents replacing an existing authentication binding.
var ErrAuthCacheEntryExists = errors.New("authentication request already exists")

// ErrAuthCacheClosed prevents admitting authentication after shutdown.
var ErrAuthCacheClosed = errors.New("authentication cache closed")

// ErrAuthRequestFinished prevents reusing an already resolved verdict channel.
var ErrAuthRequestFinished = errors.New("authentication request already finished")

// invalidPolicyError marks a refusal as [ErrInvalidPolicy] and keeps the
// reason's own text, which API answers show as is.
type invalidPolicyError struct{ reason error }

func (e invalidPolicyError) Error() string { return e.reason.Error() }

func (e invalidPolicyError) Unwrap() []error { return []error{ErrInvalidPolicy, e.reason} }

// ErrNodeKeyInUse is returned when a registration or re-auth claims a NodeKey
// already bound to a different machine, enforcing the 1:1 NodeKey<->MachineKey
// binding.
var ErrNodeKeyInUse = errors.New("node key already in use by another machine")

// sshCheckPair identifies a (source, destination) node pair for
// SSH check auth tracking.
type sshCheckAuthRecord struct {
	at  time.Time
	src types.NodeView
	// policy is the revision of the policy the check was approved under; the
	// approval stands only while that policy is in force.
	policy uint64
}

// SSHCheck is the check rule of an SSH login, as one policy has it.
type SSHCheck struct {
	// Period is how long an approval lets later logins in unasked.
	Period  time.Duration
	binding types.SSHCheckBinding
}

// AuthRequest returns the pending request for c: it is approved for the policy and
// the source c was read with, whatever changes until then.
func (c SSHCheck) AuthRequest() *types.AuthRequest {
	req := types.NewSSHCheckAuthRequest(c.binding.SrcNodeID, c.binding.DstNodeID)
	*req.SSHCheckBinding() = c.binding

	return req
}

type sshCheckPair struct {
	Src types.NodeID
	Dst types.NodeID
}

// State manages Headscale's core state, coordinating between database, policy management,
// IP allocation, and DERP routing. All methods are thread-safe.
//
// Reads go through a [Snapshot], in which nodes, users, the compiled policy,
// peers and primaries all belong to the same commit.
type State struct {
	policyOverride atomic.Pointer[policy.PolicyManager]

	// clientVersions is the newest stable Tailscale clients, nil until a
	// list is read; see [State.UpdateAvailable].
	clientVersions atomic.Pointer[ClientVersions]

	// clientUpdates keeps one client update in flight for a node.
	clientUpdates singleflight.Group

	// policyDoc is the policy in force; it changes only under policyMu.
	policyDoc atomic.Pointer[PolicyDocument]
	// policyFacts is what the server knows of the policy where it is kept,
	// under policyMu; the warnings below derive from it alone.
	policyFacts policyFacts
	// policySourceErr is why the policy kept now cannot be used, nil when it
	// can; see [State.PolicySourceError].
	policySourceErr atomic.Pointer[error]
	// policySourceRetry is whether the users can change that refusal.
	policySourceRetry atomic.Bool
	// storePolicy writes the policy row; a field so that a test can make it
	// fail after it wrote.
	storePolicy func(ctx context.Context, data string) (*types.Policy, error)
	// policyNotStored is set while the policy in force is not the stored
	// one; see [State.PolicyNotStored].
	policyNotStored atomic.Bool
	// policyFileRetry is signalled when the users change while the policy
	// file is refused.
	policyFileRetry chan struct{}
	// updatePolicyHook, when set, runs inside a policy write; see
	// [State.SetUpdatePolicyHookForTesting].
	updatePolicyHook func()

	// preparePolicyHook, when set by a test, runs as every policy is
	// prepared, before it is read.
	preparePolicyHook func()
	// policyCheck is the one slot of [State.prepare].
	policyCheck chan struct{}

	// deviceApproval is node.device_approval, held apart from cfg so a test
	// can change it under load; see [State.SetDeviceApprovalForTesting].
	deviceApproval atomic.Bool

	// policyTagsRead, when set, runs in [State.PolicyTagsAndIndex] between
	// its two reads; see [State.SetPolicyTagsReadHookForTesting].
	policyTagsRead func()

	// ownersMu orders every write that gives a user a node or takes one from
	// it (a registration, the delete of a node, a tag write) against the
	// delete of a user, which takes it exclusive for one transaction and one
	// graph write: what the delete reads, removes from the database and
	// then from the graph stays the user's whole while it runs, and no
	// node joins a user that is gone. Without it a tag write could commit
	// between the delete's read and its DELETE, answer success, and lose the
	// node it had just tagged. Never taken twice by one goroutine: a delete
	// queued between the two would hold the second for ever.
	//
	// Lock order, outermost first; a holder may skip any: a machine's
	// registration lock, policyMu, ownersMu,
	// userUpdateMu, usersMu, admission, rows, a NodeKey claim, the graph's
	// own lock. Leaves, under which nothing else is taken: authCacheMu,
	// sshCheckMu, durableMu, the ping tracker's, the world's writeMu and
	// outageMu.
	ownersMu lockorder.RWMutex[lockorder.Owners]
	// unsureEnds are the deletions of a user whose COMMIT got no answer: see
	// [State.leavesWithUser]. A write holds ownersMu, and replaces the slice.
	unsureEnds atomic.Pointer[[]*UserDeletion]

	// nodeInserted, when set, runs after a new node's row commits and
	// before the node enters the graph; see
	// [State.SetNodeInsertedHookForTesting].
	nodeInserted func()

	// deleteNodeStarted, when set, runs as [State.DeleteNode] starts; see
	// [State.SetDeleteNodeHookForTesting].
	deleteNodeStarted func()

	// authRequestClaimed, when set, runs in [State.HandleNodeFromAuthPath]
	// right after it claimed the request; see
	// [State.SetAuthRequestClaimedHookForTesting].
	authRequestClaimed func()

	// authEvicted, when set, runs in the auth cache's eviction callback
	// before it records the timeout; see
	// [State.SetAuthEvictionHookForTesting].
	authEvicted atomic.Pointer[func()]

	policyUsersStale atomic.Bool
	// usersUnsure is how many writes of users may be stored and are not read yet.
	// It grows under userUpdateMu. See [ErrUserUnsure].
	usersUnsure atomic.Int32

	// onNodeDeleted runs after a node deletion; see [State.OnNodeDeleted].
	onNodeDeleted atomic.Pointer[func(types.NodeID)]

	// ephemeralTimers are the timers that delete idle ephemeral nodes; see
	// [State.UseEphemeralTimers].
	ephemeralTimers atomic.Pointer[EphemeralTimers]

	// cfg holds the current Headscale configuration
	cfg *types.Config

	// world is the in-memory control plane; the database is its durable copy.
	world *world

	// subsystem keeping state
	// db provides persistent storage and database operations
	db *hsdb.HSDatabase
	// ipAlloc manages IP address allocation for nodes
	ipAlloc *hsdb.IPAllocator

	// authCache holds Web, OIDC and SSH authentication requests. A decided
	// request stays until it expires or a new request needs its slot, so a
	// follow-up that comes late still reads its verdict. Admission preserves
	// pending entries at capacity.
	// Expiry resolves the verdict with ErrRegistrationExpired so waiting
	// goroutines wake.
	authCache *expirable.LRU[types.AuthID, *types.AuthRequest]

	authCacheMaxEntries     int
	authCacheExpiration     time.Duration
	authCacheRegularEntries atomic.Int64
	authCacheMu             lockorder.Mutex[lockorder.Leaf]
	authCacheClosed         bool

	// pings tracks pending ping requests and their response channels.
	pings *pingTracker

	// sshCheckAuth tracks when source nodes last completed SSH check auth.
	//
	// For rules without explicit checkPeriod (default 12h), auth covers any
	// destination — keyed by (src, Dst=0) where 0 is a sentinel meaning "any".
	// Ref: "Once re-authenticated to a destination, the user can access the
	// device and any other device in the tailnet without re-verification
	// for the next 12 hours." — https://tailscale.com/docs/features/tailscale-ssh
	//
	// For rules with explicit checkPeriod, auth covers only that specific
	// destination — keyed by (src, dst).
	// Ref: "If a different check period is specified for the connection,
	// then the user can access specifically this device without
	// re-verification for the duration of the check period."
	//
	// Ref: https://github.com/tailscale/tailscale/issues/10480
	// Ref: https://github.com/tailscale/tailscale/issues/7125
	sshCheckAuth map[sshCheckPair]sshCheckAuthRecord
	sshCheckMu   lockorder.RWMutex[lockorder.Leaf]
	// sshCheckRecorded, for tests, runs as an approved check is recorded.
	sshCheckRecorded func()

	// rows serialises node-row persistence and deletion so the database
	// always converges on the in-memory node rather than being clobbered by a
	// stale caller snapshot or resurrected by an update racing with deletion.
	rows rowLocks[lockorder.Rows]
	// doubts are the devices of which the database may hold more than memory.
	doubts *xsync.Map[device, *deviceDoubt]
	// lostIPs are the addresses that the rows of nodes may have, as a backfill whose
	// COMMIT got no answer gave them. Who takes an entry out frees what no row has.
	lostIPs *xsync.Map[types.NodeID, []netip.Addr]
	// learning counts the learners, who ask the database for the end of a write, or
	// write again; idle, if not nil, is closed once there is none. durableMu holds both.
	learning int
	idle     chan struct{}
	// beforeLearn, for tests, holds back [State.learn].
	beforeLearn func()
	// betweenKeyReads, for tests, runs between the reads of
	// [State.nodeKeyTaken].
	betweenKeyReads func()
	// stopping ends when [State.Close] begins: a learner tries once more then.
	// closing ends when none may go on.
	stopping context.Context //nolint:containedctx // the life of the State
	stop     context.CancelFunc
	closing  context.Context //nolint:containedctx // the life of the State
	closed   context.CancelFunc
	// storeLastFor is [lastStoreTimeout]; tests shorten it.
	storeLastFor time.Duration

	// admission serialises session admission and lifetime deletes per node:
	// a Connect arriving while its row is being removed must wait or find
	// the node gone, never acquire a live epoch for it. Independent nodes
	// can still reach the same graph batch. It is never acquired under a row
	// lock — a session parked on its batched world write must not stall a
	// persist behind a delete waiting that session out — and a delete waiting behind registration
	// SQL must not block admission, so the GC decides the node's lifetime
	// first and only then takes it.
	admission rowLocks[lockorder.Admission]

	// reportSeq numbers the map reports worth persisting
	// ([types.Node.ReportGen]); durable holds, per node, the highest number
	// a successful row write covered. A request is acknowledged only once
	// its node's number is durable, whichever request wrote the row: an
	// identical retry changes nothing in memory, while the write of the
	// report it repeats may still be in flight, or may have failed.
	// behind holds the nodes whose row lacks something else that memory has:
	// the name or routes that a login got, or what a write that failed, or was not
	// tried in a doubt, was to store. The next write of the row clears it, by
	// [State.storeRows] if nobody else comes.
	reportSeq atomic.Uint64
	durableMu lockorder.Mutex[lockorder.Leaf]
	durable   map[types.NodeID]uint64
	behind    set.Set[types.NodeID]
	// storing is whether [State.storeRows] runs.
	storing bool

	// beforeAuthWrite, for tests, runs just before a re-auth writes the
	// node: where a check made ahead of the write would already be stale.
	beforeAuthWrite func()

	// beforeLogoutWrite, for tests, interposes an admin write between
	// LogoutNode's unlocked checks and its locked re-decision.
	beforeLogoutWrite func()

	// usersMu serialises listing users and handing them to the world, so a
	// slow refresh cannot replace a newer user list with an older one.
	usersMu      lockorder.Mutex[lockorder.Users]
	userUpdateMu lockorder.RWMutex[lockorder.UserUpdate]
	policyMu     lockorder.RWMutex[lockorder.Policy]
	// ambiguousWarned identifies the set of ambiguous names last warned
	// about, under usersMu; see [ambiguityID].
	ambiguousWarned string
	// beforeAmbiguityCheck, for tests, runs before each validation of the
	// policy's user names after a user change.
	beforeAmbiguityCheck func()
	// beforeUsersPublish, for tests, runs after the users query releases its
	// rows/connection and before the loaded list enters graph publication.
	beforeUsersPublish func()

	// registerLocks serialises registration per machine key so concurrent
	// registrations of the same machine resolve to a single node instead of
	// racing the find-then-create section and each creating their own.
	registerLocks *xsync.Map[key.MachinePublic, *registrationLock]

	// claimLocks serialises NodeKey claims per key across fresh
	// registrations and re-authentications, so two writers cannot both
	// insert or rotate onto the same NodeKey. Unrelated claims stay
	// concurrent: fresh joins batch into one commit instead of queueing
	// behind each other on a row lock.
	claimLocks *xsync.Map[key.NodePublic, *registrationLock]
}

type registrationLock struct {
	mu sync.Mutex
	// refs includes waiters, so releasing an owner cannot replace their lock.
	refs int
}

// lockRegistration serialises registration for a single machine key and
// returns the unlock function.
func (s *State) lockRegistration(machineKey key.MachinePublic) func() {
	return lockKeyed[lockorder.Registration](s.registerLocks, machineKey)
}

// lockNodeKey serialises writes claiming a single NodeKey — a fresh
// registration inserting it or a re-auth rotating onto it — and returns the
// unlock function.
func (s *State) lockNodeKey(nodeKey key.NodePublic) func() {
	return lockKeyed[lockorder.NodeKey](s.claimLocks, nodeKey)
}

// lockKeyed serialises access per key with a refcounted lock: entries are
// dropped once every holder and waiter is gone, so the maps never grow with
// the machines or keys a tailnet has seen.
func lockKeyed[R lockorder.Rank, K comparable](
	locks *xsync.Map[K, *registrationLock],
	lockKey K,
) func() {
	lockorder.Acquire[R]()

	lock, _ := locks.Compute(
		lockKey,
		func(lock *registrationLock, loaded bool) (*registrationLock, xsync.ComputeOp) {
			if !loaded {
				lock = &registrationLock{}
			}

			lock.refs++

			return lock, xsync.UpdateOp
		},
	)
	lock.mu.Lock()

	return func() {
		lock.mu.Unlock()
		locks.Compute(
			lockKey,
			func(lock *registrationLock, _ bool) (*registrationLock, xsync.ComputeOp) {
				lock.refs--
				if lock.refs == 0 {
					return nil, xsync.DeleteOp
				}

				return lock, xsync.CancelOp
			},
		)
		lockorder.Release[R]()
	}
}

// checkNodeAddresses refuses address states the allocator never produces.
// Policy, routes and SSH find a node by its address, so a shared address
// serves one node's grants to the other, and a node without one cannot be
// served. The policy's * covers only the Tailscale ranges, so an address
// outside them would be read one way as a source and another as a
// destination.
func checkNodeAddresses(nodes types.Nodes) error {
	var errs []error

	holder := make(map[netip.Addr]*types.Node, 2*len(nodes))

	for _, node := range nodes {
		ips := node.IPs()
		if len(ips) == 0 {
			errs = append(errs, fmt.Errorf(
				"%w: node %d %q; set its ipv4 or ipv6 column in the nodes table to an unused address from the configured prefixes",
				ErrNodeAddressMissing,
				node.ID,
				node.Hostname,
			))
		}

		var outside []string

		for _, ip := range ips {
			if other, ok := holder[ip]; ok {
				errs = append(errs, fmt.Errorf(
					"%w: %s is held by node %d %q and node %d %q; give one of them an unused address from the configured prefixes in the nodes table",
					ErrNodeAddressShared,
					ip,
					other.ID,
					other.Hostname,
					node.ID,
					node.Hostname,
				))
			} else {
				holder[ip] = node
			}

			if !tsaddr.IsTailscaleIP(ip) {
				outside = append(outside, ip.String())
			}
		}

		if len(outside) > 0 {
			errs = append(errs, fmt.Errorf(
				"%w: node %d %q holds %s; give it addresses from the configured prefixes, inside 100.64.0.0/10 (less 100.115.92.0/23) and fd7a:115c:a1e0::/48, in the nodes table",
				ErrNodeAddressOutside,
				node.ID,
				node.Hostname,
				strings.Join(outside, ", "),
			))
		}
	}

	return errors.Join(errs...)
}

// NewState creates and initializes a new [State] instance, setting up the database,
// IP allocator, DERP map, policy manager, and loading existing users and nodes.
func NewState(ctx context.Context, cfg *types.Config) (_ *State, err error) {
	cacheExpiration := cmp.Or(
		cfg.Tuning.RegisterCacheExpiration,
		registerCacheExpiration,
	)

	cacheMaxEntries := defaultRegisterCacheMaxEntries
	if cfg.Tuning.RegisterCacheMaxEntries > 0 {
		cacheMaxEntries = cfg.Tuning.RegisterCacheMaxEntries
	}

	db, err := hsdb.NewHeadscaleDatabase(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("initializing database: %w", err)
	}

	defer func() {
		if err != nil {
			_ = db.Close()
		}
	}()

	nodes, err := db.NodesAtStart(ctx)
	if err != nil {
		return nil, fmt.Errorf("loading nodes: %w", err)
	}

	ipAlloc, err := hsdb.NewIPAllocator(
		nodes,
		cfg.Prefixes.V4,
		cfg.Prefixes.V6,
		cfg.Prefixes.Allocation,
	)
	if err != nil {
		return nil, fmt.Errorf("initializing IP allocator: %w", err)
	}

	// On startup, all nodes should be marked as offline until they reconnect
	// This ensures we don't have stale online status from previous runs
	for _, node := range nodes {
		node.IsOnline = new(false)

		// PostgreSQL returns the server's zone, where the latest accepted
		// expiry is in the year 10000 and cannot be encoded. An older version
		// left nanoseconds in SQLite.
		if node.Expiry != nil {
			node.Expiry = new(types.StoredExpiry(*node.Expiry))
		}

		// Legacy reports must pass the same checks before entering the world.
		// The next persist rewrites trimmed or discarded metadata.
		if len(node.Hostname) > types.MaxHostnameLength {
			log.Warn().
				Uint64(zf.NodeID, node.ID.Uint64()).
				Msg("trimming oversized stored hostname")
			node.Hostname = strings.Clone(
				truncate.String(node.Hostname, types.MaxHostnameLength),
			)
		}

		node.Endpoints = slices.DeleteFunc(
			node.Endpoints,
			func(ep netip.AddrPort) bool {
				return ep.Addr().Zone() != ""
			},
		)
		node.Endpoints = slices.Clone(
			node.Endpoints[:min(len(node.Endpoints), types.MaxEndpoints)],
		)

		if hi := node.Hostinfo; hi != nil {
			if hi.NetInfo != nil {
				hi.NetInfo.DERPLatency = nil
			}

			if len(hi.Hostname) > types.MaxHostnameLength {
				hi.Hostname = strings.Clone(
					truncate.String(hi.Hostname, types.MaxHostnameLength),
				)
			}

			if len(hi.RoutableIPs) > types.MaxRoutableIPs {
				log.Warn().Uint64(zf.NodeID, node.ID.Uint64()).Msgf(
					"too many stored routes, keeping the first %d",
					types.MaxRoutableIPs,
				)
				hi.RoutableIPs = slices.Clone(hi.RoutableIPs[:types.MaxRoutableIPs])
			}
		}

		err := types.ValidateHostinfo(node.Hostinfo)
		if err != nil {
			log.Warn().
				Uint64(zf.NodeID, node.ID.Uint64()).
				Err(err).
				Msg("discarding stored Hostinfo until the node reports again")
			node.Hostinfo = nil
		}
	}

	err = checkNodeAddresses(nodes)
	if err != nil {
		return nil, fmt.Errorf("checking node addresses: %w", err)
	}

	users, err := db.ListUsers(nil)
	if err != nil {
		return nil, fmt.Errorf("loading users: %w", err)
	}

	pol, polUpdated, err := loadPolicy(db.DB, cfg)
	if err != nil {
		return nil, fmt.Errorf("loading policy: %w", err)
	}

	kept := pol

	pol, refused, err := policyAtStart(kept)
	if err != nil {
		return nil, fmt.Errorf("initializing policy manager: %w", err)
	}

	if pol == nil {
		polUpdated = time.Time{}
	}

	err = partSharedNodeKeys(db.DB, nodes)
	if err != nil {
		return nil, fmt.Errorf("giving each node its own node key: %w", err)
	}

	err = partSharedNames(db.DB, nodes)
	if err != nil {
		return nil, fmt.Errorf("giving each node its own name: %w", err)
	}

	w, err := newWorldMode(nodes, users, pol, cfg.DNSView(), optionsOf(cfg.Policy))
	if err != nil {
		return nil, fmt.Errorf("initializing policy manager: %w", err)
	}

	censusWorld.Store(w)

	w.batchSize, w.batchTimeout = cfg.Tuning.NodeStoreBatchSize, cfg.Tuning.NodeStoreBatchTimeout
	w.servesRoute = cfg.ServesRoute
	ambiguousWarned := warnOfStoredPolicy(w.snapshot())

	s := &State{
		cfg:                 cfg,
		authCacheMaxEntries: cacheMaxEntries,
		authCacheExpiration: cacheExpiration,

		db:      db,
		ipAlloc: ipAlloc,
		world:   w,
		pings:   newPingTracker(),

		sshCheckAuth:  make(map[sshCheckPair]sshCheckAuthRecord),
		registerLocks: xsync.NewMap[key.MachinePublic, *registrationLock](),
		claimLocks:    xsync.NewMap[key.NodePublic, *registrationLock](),
		doubts:        xsync.NewMap[device, *deviceDoubt](),
		lostIPs:       xsync.NewMap[types.NodeID, []netip.Addr](),

		beforeAuthWrite: func() {},
		storeLastFor:    lastStoreTimeout,

		ambiguousWarned: ambiguousWarned,
		policyCheck:     make(chan struct{}, 1),
	}

	// ctx is the start's alone.
	s.closing, s.closed = context.WithCancel(context.WithoutCancel(ctx))
	s.stopping, s.stop = context.WithCancel(s.closing)

	s.deviceApproval.Store(cfg.Node.DeviceApproval)
	s.storePolicy = db.SetPolicyContext
	s.policyDoc.Store(s.documentOf(pol, polUpdated))

	s.policyFacts = policyFacts{kept: kept, keptKnown: true, refused: refused}
	s.settleWarnings()

	s.policyFileRetry = make(chan struct{}, 1)

	// Last: NewLRU starts the TTL sweeper goroutine, which only Close stops.
	// The cache carries the SSH reserve; an evicted regular entry releases
	// its slot, and eviction wakes the waiter.
	s.authCache = expirable.NewLRU[types.AuthID, *types.AuthRequest](
		cacheMaxEntries+authCacheSSHReserve,
		func(_ types.AuthID, rn *types.AuthRequest) {
			if !rn.IsSSHCheck() {
				s.authCacheRegularEntries.Add(-1)
			}

			if hook := s.authEvicted.Load(); hook != nil {
				(*hook)()
			}

			rn.Expire(types.AuthVerdict{Err: ErrRegistrationExpired})
		},
		cacheExpiration,
	)

	// Surface nodes whose stored data would break map generation (e.g. an
	// invalid given name from a legacy row) so an operator can fix them. This
	// only logs; it never mutates a node's stored name at boot.
	s.logNodeHealth()

	return s, nil
}

// Close gracefully shuts down the [State] instance and releases all resources. It
// stores what only memory has, if the database takes it within [lastStoreTimeout].
func (s *State) Close() error {
	s.pings.drain()

	s.authCacheMu.Lock()
	s.authCacheClosed = true
	s.authCacheMu.Unlock()

	// Purge before Close: Close stops the sweeper, so anything still cached
	// would never expire and its WaitForAuth caller would hang.
	s.authCache.Purge()
	s.authCache.Close()
	s.storeLast()

	err := s.db.Close()

	if lost := s.unstored(); len(lost) > 0 {
		log.Error().Any(zf.NodeIDs, lost).
			Msg("the server stopped and could not store the last changes of these nodes")
	}

	if err != nil {
		return fmt.Errorf("closing database: %w", err)
	}

	return nil
}

// Snapshot returns the latest consistent view of the control plane. Take
// one per operation when several reads must agree. Each is a yield point,
// before the read and after it: what a reader sees depends on which commits it
// lands between, and what it then writes on which land since.
func (s *State) Snapshot() *Snapshot {
	util.Yield("state: snapshot")

	snap := s.world.snapshot()

	util.Yield("state: snapshot read")

	return snap
}

// Subscribe returns a subscription woken after every commit to the control
// plane; read [State.Snapshot] after each wake-up.
func (s *State) Subscribe() *graph.Subscription {
	return s.world.g.Subscribe()
}

// SetDERPMap updates the DERP relay configuration.
func (s *State) SetDERPMap(dm *tailcfg.DERPMap) {
	s.world.SetDERPMap(dm)
}

// DERPMap returns the current DERP relay configuration for peer-to-peer connectivity.
func (s *State) DERPMap() tailcfg.DERPMapView {
	return s.Snapshot().DERPMap().View()
}

// SetExtraRecords publishes the extra DNS records and wakes map streams in
// the same graph commit.
func (s *State) SetExtraRecords(records []tailcfg.DNSRecord) {
	s.world.SetExtraRecords(records)
}

// CreateUser creates a new user and refreshes the users the policy reads.
// It is for a user of an identity provider and for /api/v1; a local user of
// API v0 is [State.CreateLocalUser], which checks its texts.
func (s *State) CreateUser(user types.User) (*types.User, error) {
	unlock, err := s.lockUsers()
	if err != nil {
		return nil, err
	}
	defer unlock()

	err = s.db.Write(func(tx *gorm.DB) error { return tx.Save(&user).Error })
	s.userWriteEnded(user.ID, err)

	if err != nil {
		return nil, fmt.Errorf("creating user: %w", err)
	}

	err = s.publishWrittenUser(user)
	if err != nil {
		return &user, fmt.Errorf("updating policy manager after user creation: %w", err)
	}

	log.Info().Str(zf.UserName, user.Name).Msg("user created")

	return &user, nil
}

// ErrUserUnsure is a write of a user that was not done, as an earlier one may be
// stored: it would be checked against users that lack that one, or write back what
// that one replaced.
var ErrUserUnsure = errors.New(
	"an earlier write of a user may be stored and is not read yet; " +
		"nothing was changed, try again",
)

// lockUsers takes userUpdateMu for a write of a user, and returns the unlock.
func (s *State) lockUsers() (func(), error) {
	s.userUpdateMu.Lock()

	if s.usersUnsure.Load() > 0 {
		s.userUpdateMu.Unlock()

		return nil, ErrUserUnsure
	}

	return s.userUpdateMu.Unlock, nil
}

// userWriteEnded refuses more writes of users, and has the users read again, if err,
// the end of a write of user id, says that it may be stored. The caller holds
// userUpdateMu.
func (s *State) userWriteEnded(id uint, err error) {
	if errors.Is(err, hsdb.ErrCommitUnknown) {
		s.usersUnsure.Add(1)
		s.startLearner(func() { s.learnUserWrite(id) })
	}
}

// UpdateUser modifies an existing user using the provided update function within a transaction.
func (s *State) UpdateUser(
	userID types.UserID,
	updateFn func(*types.User) error,
) (*types.User, error) {
	return s.writeUser(
		userID,
		func(_ *gorm.DB, user *types.User) error { return updateFn(user) },
	)
}

// writeUser is [State.UpdateUser] with a check that runs inside the same
// write transaction, after the user is loaded, so it cannot race the
// write it guards.
func (s *State) writeUser(
	userID types.UserID,
	updateFn func(*gorm.DB, *types.User) error,
) (*types.User, error) {
	unlock, err := s.lockUsers()
	if err != nil {
		return nil, err
	}
	defer unlock()

	user, err := hsdb.Write(s.db.DB, func(tx *gorm.DB) (*types.User, error) {
		user, err := hsdb.GetUserByID(tx, userID)
		if err != nil {
			return nil, err
		}

		err = updateFn(tx, user)
		if err != nil {
			return nil, err
		}

		// Select every persisted column so explicit clears reach the database.
		result := tx.Select(
			"ID",
			"CreatedAt",
			"UpdatedAt",
			"DeletedAt",
			"Name",
			"DisplayName",
			"Email",
			"ProviderIdentifier",
			"Provider",
			"ProfilePicURL",
		).
			Updates(user)
		if result.Error != nil {
			return nil, fmt.Errorf("updating user: %w", result.Error)
		}

		if result.RowsAffected == 0 {
			return nil, hsdb.ErrUserNotFound
		}

		return user, nil
	})
	s.userWriteEnded(uint(userID), err)

	if err != nil {
		return nil, err
	}

	err = s.publishWrittenUser(*user)
	if err != nil {
		return user, fmt.Errorf("updating policy manager after user update: %w", err)
	}

	return user, nil
}

// DeleteUser permanently removes a user and all associated data (nodes, API keys, etc).
// This operation is irreversible.
// It also refreshes the users the policy reads so ACL policies referencing
// the deleted user are re-evaluated immediately, fixing issue #2967.
func (s *State) DeleteUser(userID types.UserID) error {
	_, err := s.DeleteUserIf(userID, false, false, "")
	return err
}

// RenameUser implements v1's local-name uniqueness rule. An identity provider owns its users' names.
func (s *State) RenameUser(userID types.UserID, newName string) (*types.User, error) {
	return s.UpdateUser(userID, func(user *types.User) error {
		err := types.ValidateUsername(newName)
		if err != nil {
			return err
		}

		if user.Provider == util.RegisterMethodOIDC {
			return hsdb.ErrCannotChangeOIDCUser
		}

		user.Name = newName

		return nil
	})
}

// GetUserByID retrieves a user by ID.
func (s *State) GetUserByID(userID types.UserID) (*types.User, error) {
	return s.db.GetUserByID(userID)
}

// GetUserByName retrieves a user by name.
func (s *State) GetUserByName(name string) (*types.User, error) {
	return s.db.GetUserByName(name)
}

// GetUserByOIDCIdentifier retrieves a user by their OIDC identifier.
func (s *State) GetUserByOIDCIdentifier(id string) (*types.User, error) {
	return s.db.GetUserByOIDCIdentifier(id)
}

// ListUsersWithFilter retrieves users matching the specified filter criteria.
func (s *State) ListUsersWithFilter(filter *types.User) ([]types.User, error) {
	return s.db.ListUsers(filter)
}

// ListAllUsers retrieves all users in the system.
func (s *State) ListAllUsers() ([]types.User, error) {
	return s.db.ListUsers(nil)
}

// refreshUsers hands the database's user list to the world, which
// recompiles the policy and refreshes the user every node carries.
func (s *State) refreshUsers() error {
	s.usersMu.Lock()
	defer s.usersMu.Unlock()

	return s.refreshUsersLocked()
}

func (s *State) refreshUsersLocked() error {
	// Before the read: a mark that comes during it is of a write that the read can
	// have missed.
	s.policyUsersStale.Store(false)

	db, cancel := s.answering(s.db.DB)
	defer cancel()

	users, err := hsdb.ListUsers(db, nil)
	if err != nil {
		s.policyUsersStale.Store(true)
		return fmt.Errorf("listing users for policy update: %w", err)
	}

	users = append(users, s.ownersNotIn(users)...)

	if s.beforeUsersPublish != nil {
		s.beforeUsersPublish()
	}

	err = s.publishUsersLocked(users)
	if err != nil {
		s.policyUsersStale.Store(true)
	}

	return err
}

// answering is db for a statement that others wait for, under a lock or for its answer:
// it ends when the State closes, does not wait for ever, and goes on for a caller that
// is gone.
//
//nolint:contextcheck // for all that call it
func (s *State) answering(db *gorm.DB) (*gorm.DB, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(s.closing, settleTimeout)

	return db.WithContext(ctx), cancel
}

// ownersNotIn is each user that owns a node in memory and is not among stored. A
// deletion is stored before memory has it, long before if its COMMIT got no answer:
// until its nodes leave too, they keep their owner.
func (s *State) ownersNotIn(stored []types.User) []types.User {
	ids := make(set.Set[uint], len(stored))
	for _, u := range stored {
		ids.Add(u.ID)
	}

	var owners []types.User

	snap := s.Snapshot()
	for _, u := range snap.Users() {
		if !ids.Contains(u.ID) && snap.ListNodesByUser(types.UserID(u.ID)).Len() > 0 {
			owners = append(owners, u)
		}
	}

	return owners
}

// publishWrittenUser hands the world the users once a write of user has
// committed. When they cannot be listed it publishes user alone, so peers
// learn of the write now and only the rest waits for
// [State.CatchUpPolicyUsers]. The caller holds userUpdateMu from before the
// commit, so no delete of user lands in between.
func (s *State) publishWrittenUser(user types.User) error {
	s.usersMu.Lock()
	defer s.usersMu.Unlock()

	err := s.refreshUsersLocked()
	if err == nil {
		return nil
	}

	return errors.Join(err, s.publishUserLocked(&user))
}

// publishDeletedUser hands the world the users once a delete of user id
// has committed. When they cannot be listed it takes id out alone, as
// [State.publishWrittenUser] puts a written user in.
func (s *State) publishDeletedUser(id uint) error {
	s.usersMu.Lock()
	defer s.usersMu.Unlock()

	err := s.refreshUsersLocked()
	if err == nil {
		return nil
	}

	users := slices.DeleteFunc(
		slices.Clone(s.world.snapshot().Users()),
		func(u types.User) bool { return u.ID == id },
	)

	return errors.Join(err, s.publishUsersLocked(users))
}

// refreshUser reads after taking usersMu so a registration's earlier user
// copy cannot overwrite a concurrent user change.
func (s *State) refreshUser(userID types.UserID) error {
	s.usersMu.Lock()
	defer s.usersMu.Unlock()

	db, cancel := s.answering(s.db.DB)
	defer cancel()

	user, err := hsdb.GetUserByID(db, userID)
	if err != nil {
		return fmt.Errorf("loading user for policy update: %w", err)
	}

	return s.publishUserLocked(user)
}

// publishUserLocked publishes user in place of its copy in the world. The
// caller holds usersMu.
func (s *State) publishUserLocked(user *types.User) error {
	if s.beforeUsersPublish != nil {
		s.beforeUsersPublish()
	}

	before := s.world.snapshot().Users()

	i := slices.IndexFunc(before, func(u types.User) bool { return u.ID == user.ID })
	if i >= 0 && before[i] == *user {
		return s.world.SetUsers(before)
	}

	users := slices.Clone(before)
	if i >= 0 {
		users[i] = *user
	} else {
		users = append(users, *user)
	}

	return s.publishUsersLocked(users)
}

// publishUsersLocked publishes the loaded users and checks changed policy
// identities. The caller holds usersMu from the query through publication.
func (s *State) publishUsersLocked(users []types.User) error {
	before := s.world.snapshot().Users()

	err := s.world.SetUsers(users)
	if err != nil {
		return err
	}

	// Every registration refreshes; only a change to what a name resolves
	// by can make one ambiguous.
	if types.SamePolicyUsers(before, users) {
		return nil
	}

	if s.PolicySourceError() != nil && s.policySourceRetry.Load() {
		select {
		case s.policyFileRetry <- struct{}{}:
		default:
		}
	}

	s.warnAmbiguousNamesLocked()

	return nil
}

// ambiguityID names a set of ambiguous tokens, sorted, for comparing sets:
// the error text also carries the users behind each token, which can change
// while the same names stay ambiguous.
func ambiguityID(tokens []string) string {
	return strings.Join(tokens, "\x00")
}

// warnAmbiguousNamesLocked warns when the policy's names several users
// answer to differ from those last warned about. The compile drops such a
// name; nothing else would tell the operator that a restrictive grant or
// attribute stopped applying. The caller holds usersMu.
func (s *State) warnAmbiguousNamesLocked() {
	t, ok := s.world.snapshot().Policy().(policyTester)
	if !ok {
		return
	}

	if s.beforeAmbiguityCheck != nil {
		s.beforeAmbiguityCheck()
	}

	tokens, refErr := t.AmbiguousUserReferences()

	id := ambiguityID(tokens)
	if id == s.ambiguousWarned {
		return
	}

	s.ambiguousWarned = id

	if refErr != nil {
		log.Warn().
			Err(refErr).
			Msg("policy names users ambiguously after a user change; those names grant nothing until the policy or users are fixed")
	}
}

// rowLocks serialises a node's database row writes with the memory writes
// they mirror, so the row converges on memory: a persist re-reads memory
// under it, and a write that must reach both together holds it across
// them. It is per node, as each of those invariants is, so a memory write
// waiting for its batch (an HA outage holds every commit for the batch
// timeout) holds back only its own node's row.
type rowLocks[R lockorder.Rank] struct {
	// all is held shared under every node's lock and exclusively by a
	// write spanning every row. A holder must not lock another row.
	all lockorder.RWMutex[R]

	mu    sync.Mutex
	nodes map[types.NodeID]*rowLock
}

type rowLock struct {
	sync.Mutex

	refs int // holders and waiters; the last drops the entry
}

// lock locks id's row and returns the unlock.
func (l *rowLocks[R]) lock(id types.NodeID) func() {
	l.all.RLock()

	l.mu.Lock()

	if l.nodes == nil {
		l.nodes = make(map[types.NodeID]*rowLock)
	}

	rl := l.nodes[id]
	if rl == nil {
		rl = &rowLock{}
		l.nodes[id] = rl
	}

	rl.refs++
	l.mu.Unlock()

	rl.Lock()

	return func() {
		rl.Unlock()

		l.mu.Lock()

		rl.refs--
		if rl.refs == 0 {
			delete(l.nodes, id)
		}
		l.mu.Unlock()

		l.all.RUnlock()
	}
}

// held reports whether somebody has or waits for the lock of id's row.
func (l *rowLocks[R]) held(id types.NodeID) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.nodes[id] != nil
}

// lockAll locks every row and returns the unlock.
func (l *rowLocks[R]) lockAll() func() {
	l.all.Lock()

	return l.all.Unlock
}

// persistNode writes the node's database row, re-reading the
// authoritative in-memory copy first.
func (s *State) persistNode(node types.NodeView, extraColumns ...string) error {
	if !node.Valid() {
		return ErrInvalidNodeView
	}

	// Memory is the source of truth and every caller updates it before
	// persisting. Re-read the authoritative node under its row lock and write
	// that, rather than the caller's `node` view which may have been captured
	// earlier (e.g. at the top of UpdateNodeFromMapRequest) and gone stale
	// behind a concurrent admin write such as SetNodeTags. Serialising the
	// read+write keeps the database row converging on memory instead of
	// reverting it to an out-of-date column set.
	//
	// The same re-read also guards against the node having been deleted (e.g.
	// ephemeral logout) between the caller's update and this persist: a missing
	// node means we must not re-insert it.
	unlock, err := s.lockRow(node.ID())
	if err != nil {
		s.rowBehind(node.ID())

		// The doubt can have ended before the mark, unseen by who stores after it.
		unlock, err = s.lockRow(node.ID())
		if err != nil {
			return ErrStoredLater
		}
	}
	defer unlock()

	_, err = s.persistNodeLocked(node, extraColumns...)

	return err
}

// ErrStoredLater is unlike [ErrDeviceUnsure] a change that is made: memory had it
// before its device came in doubt, and [State.storeRows] stores it.
var ErrStoredLater = errors.New(
	"an earlier write of the device may be stored and is not read yet; " +
		"the change is in force and is stored after that",
)

// ErrNodeLeaving is a write of a node that found no row, while memory still has the node: a
// deletion, of it or of its user, has yet to take it out.
var ErrNodeLeaving = errors.New("the node is being deleted; look again")

// Unsure is what a client is told of err, [ErrDeviceUnsure], [ErrStoredLater],
// [ErrNodeLeaving] or [ErrUserUnsure], or nil for another error. The cause of err can name the
// database, which is not for an answer.
func Unsure(err error) error {
	for _, told := range []error{
		ErrDeviceUnsure, ErrStoredLater, ErrNodeLeaving, ErrUserUnsure,
	} {
		if errors.Is(err, told) {
			return told
		}
	}

	return nil
}

// persistNodeLocked is [State.persistNode] for a caller holding the
// node's row lock.
func (s *State) persistNodeLocked(
	node types.NodeView,
	extraColumns ...string,
) (types.NodeView, error) {
	return s.writeRowLocked(s.db.DB, 0, node, extraColumns...)
}

// writeRowLocked is [State.persistNodeLocked] with db, whose context can end. If lockWait
// is not 0 it waits no longer for a row that another write has locked.
func (s *State) writeRowLocked(
	db *gorm.DB,
	lockWait time.Duration,
	node types.NodeView,
	extraColumns ...string,
) (types.NodeView, error) {
	fresh, exists := s.Snapshot().GetNode(node.ID())
	if !exists {
		s.forgetDurable(node.ID())

		log.Warn().
			EmbedObject(node).
			Bool("is_ephemeral", node.IsEphemeral()).
			Msg("Node no longer exists in memory, skipping database persist to prevent race condition")

		return types.NodeView{}, fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, node.ID())
	}

	committed := fresh.AsStruct()
	nodePtr := nodeRow(committed, committed)

	// Explicitly select all node columns so GORM includes nil/zero-value
	// fields (e.g. UserID=nil when converting a user-owned node to tagged).
	// Include the current expiry so a later successful write heals a failed expiry write.
	columns := append(slices.Clip(nodeUpdateColumns), extraColumns...)

	// The write that failed can have been the one of a new creator.
	if s.isBehind(node.ID()) {
		columns = append(columns, "CreatedByUserID")
	}

	var stored int64

	// The transaction that gorm opens for a lone statement stays open, with its
	// connection, if the statement panics.
	err := db.Transaction(func(tx *gorm.DB) error {
		if lockWait > 0 {
			err := hsdb.BoundLockWait(tx, lockWait)
			if err != nil {
				return err
			}
		}

		result := tx.Select(columns).Updates(nodePtr)
		stored = result.RowsAffected

		return result.Error
	})
	if err != nil {
		s.rowBehind(node.ID())

		return types.NodeView{}, fmt.Errorf("saving node: %w", err)
	}

	// The lifetime deletes drop the row before the world node, so a write
	// landing in that window matches zero rows. SQLite and Postgres both
	// count matched rows even when values are unchanged; report the row
	// gone instead of a no-op dressed as success, and record nothing
	// durable for a node being deleted.
	if stored == 0 {
		s.forgetDurable(node.ID())

		return types.NodeView{}, s.rowGone(node.ID())
	}

	// The row now holds what fresh holds.
	s.markDurable(fresh)
	s.world.rowStored(fresh)

	return fresh, nil
}

// rowGone is the answer to a change of node id that memory has and that found no row. Who
// is told that the node is gone must not see it any more, so this takes it out of memory,
// as its deletion does next. If the deletion of its user may have the row, the node stays:
// all nodes of a user leave in one step.
func (s *State) rowGone(id types.NodeID) error {
	// Who deletes a user holds it. Not waited for, as the caller holds the row.
	if !s.ownersMu.TryRLock() {
		return ErrNodeLeaving
	}
	defer s.ownersMu.RUnlock()

	if s.leavesWithUser(id) {
		return ErrNodeLeaving
	}

	s.removeNode(id)

	return fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, id)
}

// nodeRow is n as its database row stores it, given was, the node as
// committed. OfflineSince is runtime-only: an offline node's row keeps what
// peers render, so a restart reloads the disconnect time, not a later contact.
func nodeRow(n, was *types.Node) *types.Node {
	since, ok := was.PeerLastSeen()
	if !ok || n.Online() {
		return n
	}

	row := *n
	row.LastSeen = &since

	return &row
}

// markDurable records that the row holds node. The caller holds the node's row
// lock, so the writes it records land in order.
func (s *State) markDurable(node types.NodeView) {
	s.durableMu.Lock()
	defer s.durableMu.Unlock()

	if s.durable == nil {
		s.durable = make(map[types.NodeID]uint64)
	}

	s.durable[node.ID()] = max(s.durable[node.ID()], node.ReportGen())
	s.behind.Delete(node.ID())
}

// rowBehind records that memory has more of node id than its row. The caller
// holds the node's row lock, or no write of the row can be under way.
func (s *State) rowBehind(id types.NodeID) {
	s.durableMu.Lock()
	defer s.durableMu.Unlock()

	// A deletion takes the node out before it forgets the ID.
	if _, ok := s.world.snapshot().GetNode(id); !ok {
		return
	}

	// The log of [State.Close] is without who writes after the last try.
	if s.closing.Err() != nil && !s.behind.Contains(id) {
		log.Error().Uint64(zf.NodeID, id.Uint64()).
			Msg("the server stops: a change of the node is not stored")
	}

	s.behind.Make()
	s.behind.Add(id)

	if !s.storing {
		s.storing = true
		s.startLearnerLocked(s.storeRows)
	}
}

func (s *State) isBehind(id types.NodeID) bool {
	s.durableMu.Lock()
	defer s.durableMu.Unlock()

	return s.behind.Contains(id)
}

// isDurable reports whether a row write covered node.
func (s *State) isDurable(node types.NodeView) bool {
	s.durableMu.Lock()
	defer s.durableMu.Unlock()

	return s.durable[node.ID()] >= node.ReportGen() && !s.behind.Contains(node.ID())
}

func (s *State) forgetDurable(id types.NodeID) {
	s.durableMu.Lock()
	defer s.durableMu.Unlock()

	delete(s.durable, id)
	s.behind.Delete(id)
}

// DeleteNode permanently removes a node and cleans up associated resources.
// Of concurrent deletes of one node, one that finds the row already gone
// returns [ErrNodeNotInNodeStore], also if it is the one that takes the node out
// of memory.
func (s *State) DeleteNode(node types.NodeView) error {
	if s.deleteNodeStarted != nil {
		s.deleteNodeStarted()
	}

	s.ownersMu.RLock()
	defer s.ownersMu.RUnlock()

	return s.deleteNode(node)
}

func (s *State) deleteNode(node types.NodeView) error {
	err := s.deleteNodeRow(node)
	if err != nil && !errors.Is(err, hsdb.ErrNodeNotFound) {
		return err
	}

	// The database is the durable source of truth. Only remove the in-memory
	// node after its row is gone so a failed database write cannot make a live
	// node look deleted until the next restart. The row lock stays out of this
	// write: a persist that still finds the node updates no row and takes the
	// node out itself ([State.rowGone]), and holding it would keep
	// concurrent deletes out of one group commit. The window between the row
	// delete and this write is deliberate and short.
	util.Yield("state: row deleted")
	s.removeNode(node.ID())

	if err != nil {
		return fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, node.ID())
	}

	return nil
}

// removeNode takes node id, whose row is gone, out of the graph, and reports
// whether it was there. Whoever takes it out frees its addresses, once: the one
// who deleted the row may never have learned that it did, or have died.
func (s *State) removeNode(id types.NodeID) bool {
	node, ok := s.world.DeleteNode(id)
	if ok {
		s.finishNodeDeletion(node)
	}

	return ok
}

// deleteNodeRow drops the row of node. The lock is scoped with a deferred
// unlock, so a panic in the driver or a callback cannot leak it for the life of
// the process. A row that is already gone is [hsdb.ErrNodeNotFound].
func (s *State) deleteNodeRow(node types.NodeView) error {
	if !node.Valid() {
		return ErrNodeNotInNodeStore
	}

	unlock, err := s.lockRow(node.ID())
	if err != nil {
		return err
	}
	defer unlock()

	return s.deleteRowLocked(node)
}

// deleteRowLocked is [State.deleteNodeRow] for a caller holding the row lock and
// ownersMu.
func (s *State) deleteRowLocked(node types.NodeView) error {
	_, err := hsdb.Write(s.deviceDB(), func(tx *gorm.DB) (struct{}, error) {
		return struct{}{}, hsdb.DeleteNode(tx, node.AsStruct())
	})
	s.deviceWriteEnded(node.MachineKey(), node.ID(), nil, err)

	return err
}

// deviceDB is the database for a write of a device. If its COMMIT gets no
// answer the database is asked only shortly, as the caller holds locks: then the
// device is in doubt.
func (s *State) deviceDB() *gorm.DB { return hsdb.AskAtMost(s.db.DB, time.Second) }

// DeleteEphemeralNode removes a node only if it is still ephemeral and idle. As in
// [State.DeleteNode], it reports a deletion only if it took the row.
func (s *State) DeleteEphemeralNode(id types.NodeID) (bool, error) {
	s.ownersMu.RLock()
	defer s.ownersMu.RUnlock()
	// Phase 1 — decide under the row lock alone. A registration whose SQL this
	// GC queued behind may publish the node's new lifetime (permanent, or
	// reconnected) before the lock arrives, so the check must see what that
	// registration published; and this wait must not block session
	// admission, so the admission lock is not held here.
	node, err := s.ephemeralDeleteCandidate(id)
	if err != nil || !node.Valid() {
		return false, err
	}

	// Phase 2 — delete under session admission, excluding Connect until the
	// node is gone from memory too. Admission is never taken under
	// a row lock: a session parked on its batched world write must not have
	// every persist stall behind this delete while it is waited out.
	defer s.admission.lock(id)()

	tried, err := s.deleteEphemeralRow(node)
	if !tried || err != nil && !errors.Is(err, hsdb.ErrNodeNotFound) {
		return false, err
	}

	// Keep session admission excluded until the node is gone from memory too.
	s.removeNode(id)

	return err == nil, nil
}

// ephemeralDeleteCandidate re-checks the node's lifetime under its row lock and
// returns the node to delete, or an invalid view if it is gone, no longer
// ephemeral, or has a live session.
func (s *State) ephemeralDeleteCandidate(id types.NodeID) (types.NodeView, error) {
	unlock, err := s.lockRow(id)
	if err != nil {
		return types.NodeView{}, err
	}
	defer unlock()

	node, ok := s.GetNodeByID(id)
	if ephemeralSkip(id, node, ok) {
		return types.NodeView{}, nil
	}

	return node, nil
}

// ephemeralSkip reports whether the collector must leave node alone, and logs
// why: a delete that raced the timer, a reconnect the timer was armed before,
// or a claim that made the node permanent.
func ephemeralSkip(id types.NodeID, node types.NodeView, ok bool) bool {
	glog := log.With().Caller().Str(zf.Component, "ephemeral-gc").Logger()

	switch {
	case !ok:
		glog.Debug().Uint64(zf.NodeID, id.Uint64()).Msg("node already deleted, skipping")
	case node.ActiveSessions() > 0:
		glog.Debug().EmbedObject(node).Msg("node has a live session, skipping")
	case !node.IsEphemeral():
		glog.Debug().EmbedObject(node).Msg("node is no longer ephemeral, skipping")
	default:
		return false
	}

	return true
}

// deleteEphemeralRow re-checks the lifetime under the row lock — the node may
// have changed since the candidate was picked — and drops the row, or reports
// that it did not try.
func (s *State) deleteEphemeralRow(candidate types.NodeView) (bool, error) {
	unlock, err := s.lockRow(candidate.ID())
	if err != nil {
		return false, err
	}
	defer unlock()

	node, ok := s.GetNodeByID(candidate.ID())
	if ephemeralSkip(candidate.ID(), node, ok) {
		return false, nil
	}

	// The timer behind this delete is spent: one that runs is newer.
	if timers := s.ephemeralTimers.Load(); timers != nil && timers.Armed(node.ID()) {
		return false, nil
	}

	return true, s.deleteRowLocked(node)
}

func (s *State) finishNodeDeletion(node types.NodeView) {
	s.forgetDurable(node.ID())

	// At once: one that is in both can be another node's after the first time.
	lost, _ := s.lostIPs.LoadAndDelete(node.ID())
	s.ipAlloc.FreeIPs(slices.Concat(node.IPs(), lost))

	if fn := s.onNodeDeleted.Load(); fn != nil {
		(*fn)(node.ID())
	}
}

// EphemeralTimers are the timers that delete idle ephemeral nodes.
type EphemeralTimers struct {
	// Arm gives a node a full timeout to open its first session.
	Arm func(types.NodeID)
	// Armed reports whether a node has a timer running.
	Armed func(types.NodeID) bool
}

// UseEphemeralTimers sets the timers behind [State.DeleteEphemeralNode]. A login
// arms the node's under the lock of its row, so a delete whose own timer ran out
// before the login finds the new one and spares the node.
func (s *State) UseEphemeralTimers(timers EphemeralTimers) {
	s.ephemeralTimers.Store(&timers)
}

// OnNodeDeleted sets fn to run after each node deletion, with the deleted
// node's ID, including conditional ephemeral garbage collection.
func (s *State) OnNodeDeleted(fn func(types.NodeID)) {
	s.onNodeDeleted.Store(&fn)
}

// Connect acquires a control session and returns a session epoch
// identifying this poll session, or 0 when the node is unknown. Every
// Connect acquires one live session; the caller must release it with
// exactly one [State.Disconnect] call once the session ends (see poll.go).
// An expired key can keep polling control, but cannot make the node online.
func (s *State) Connect(
	id types.NodeID,
) uint64 {
	return s.connect(id, key.NodePublic{}, 0)
}

// ConnectForMapRequest admits a session only under the key that authorized
// its request. capVer is the version the request speaks: a stream reports
// nothing else of its node, and after a restart it is the first to say what
// peers read as [tailcfg.Node.Cap].
func (s *State) ConnectForMapRequest(
	id types.NodeID,
	nodeKey key.NodePublic,
	capVer tailcfg.CapabilityVersion,
) uint64 {
	if nodeKey.IsZero() {
		return 0
	}

	return s.connect(id, nodeKey, capVer)
}

func (s *State) connect(
	id types.NodeID,
	expectedKey key.NodePublic,
	capVer tailcfg.CapabilityVersion,
) uint64 {
	util.Yield("state: admit")

	defer s.admission.lock(id)()

	var epoch uint64

	snapshot := s.world.update(func(nodes *nodeEdit) {
		epoch = 0

		stored, ok := nodes.Get(id)
		if !ok || !expectedKey.IsZero() && stored.NodeKey != expectedKey {
			return
		}

		n := stored.Clone()
		n.SessionEpoch++

		epoch = n.SessionEpoch
		if n.ActiveSessions == 0 {
			n.SessionStart = time.Now()
		}

		n.ActiveSessions++
		n.IsOnline = new(n.ShouldBeOnline())
		n.Unhealthy = false

		if capVer != 0 {
			n.CapVer = capVer
		}

		nodes.Set(id, n)
	})

	if epoch == 0 {
		return 0
	}

	node, ok := snapshot.GetNode(id)
	if !ok {
		return 0
	}

	log.Info().EmbedObject(node).Msg("node connected")

	return epoch
}

// Disconnect releases one poll session previously acquired by
// [State.Connect] and marks the node offline when that was its
// last live session. Sessions are counted rather than compared by
// epoch: overlapping sessions for one node — a rapid reconnect, or a
// cancelled map request whose handler ran late — release in any order
// without stranding the node. An epoch-equality gate here loses when a
// dead-on-arrival session's Connect steals the latest epoch and its
// cleanup skips the release: the surviving session's Disconnect was
// then rejected as stale and the node stayed online forever.
// The count check and the IsOnline write share one
// [world.UpdateNode] closure, making them atomic against
// concurrent connects. epoch identifies the session for logging only.
func (s *State) Disconnect(id types.NodeID, epoch uint64) error {
	var wentOffline bool

	node, ok := s.world.UpdateNode(id, func(n *types.Node) {
		if n.ActiveSessions > 0 {
			n.ActiveSessions--
		}

		wentOffline = n.ActiveSessions == 0
		if !wentOffline {
			return
		}

		now := time.Now()
		n.LastSeen = &now
		n.IsOnline = new(n.ShouldBeOnline())
		// Offline nodes are not HA candidates; drop any stale
		// Unhealthy bit so it does not surface in DebugRoutes.
		n.Unhealthy = false
	})

	if !ok {
		return fmt.Errorf("%w: %d", ErrNodeNotFound, id)
	}

	if !wentOffline {
		log.Debug().
			Uint64("disconnect_epoch", epoch).
			Int("active_sessions", node.ActiveSessions()).
			Msg("session released, other control sessions remain")

		return nil
	}

	log.Info().EmbedObject(node).Msg("node disconnected")

	// Persist LastSeen best-effort: memory already reflects offline.
	err := s.persistNode(node)
	if err != nil {
		// A node whose row a lifetime delete already dropped still clears
		// its session here; the delete finishes removing the node
		// microseconds later, so this is the expected race, not a fault.
		if errors.Is(err, ErrNodeNotInNodeStore) || errors.Is(err, ErrNodeLeaving) {
			log.Debug().
				Err(err).
				EmbedObject(node).
				Msg("node vanished before last seen persist")

			return nil
		}

		log.Error().
			Err(err).
			EmbedObject(node).
			Msg("failed to update last seen in database")
	}

	return nil
}

// GetNodeByID retrieves a node by ID.
// GetNodeByID retrieves a node by its ID.
// The bool indicates if the node exists or is available (like "err not found").
// The NodeView might be invalid, so it must be checked with .Valid(), which must be used to ensure
// it isn't an invalid node (this is more of a node error or node is broken).
func (s *State) GetNodeByID(nodeID types.NodeID) (types.NodeView, bool) {
	return s.Snapshot().GetNode(nodeID)
}

// GetNodeByNodeKey retrieves a node by its Tailscale public key.
// The bool indicates if the node exists or is available (like "err not found").
// The NodeView might be invalid, so it must be checked with .Valid(), which must be used to ensure
// it isn't an invalid node (this is more of a node error or node is broken).
func (s *State) GetNodeByNodeKey(nodeKey key.NodePublic) (types.NodeView, bool) {
	return s.Snapshot().GetNodeByNodeKey(nodeKey)
}

// GetNodesByMachineKey returns every node sharing the machine key, by ID.
func (s *State) GetNodesByMachineKey(machineKey key.MachinePublic) []types.NodeView {
	return s.Snapshot().GetNodesByMachineKey(machineKey)
}

// ResolveNode looks up a node by numeric ID, IPv4/IPv6 address, given
// name, or hostname. It tries ID first, then IP, then GivenName
// (unique per tailnet), then Hostname (client-reported, may collide).
// Within the name passes, the lowest NodeID wins so repeated calls
// are deterministic across snapshot iterations.
func (s *State) ResolveNode(query string) (types.NodeView, bool) {
	snap := s.Snapshot()

	// Try numeric ID first.
	id, idErr := types.ParseNodeID(query)
	if idErr == nil {
		return snap.GetNode(id)
	}

	// keepLowest returns whichever node has the lower ID, so repeated
	// calls resolve deterministically across snapshot iterations.
	keepLowest := func(cur, cand types.NodeView) types.NodeView {
		if !cur.Valid() || cand.ID() < cur.ID() {
			return cand
		}

		return cur
	}

	// Try IP address.
	addr, addrErr := netip.ParseAddr(query)
	if addrErr == nil {
		var match types.NodeView

		for _, n := range snap.ListNodes().All() {
			if !slices.Contains(n.IPs(), addr) {
				continue
			}

			match = keepLowest(match, n)
		}

		return match, match.Valid()
	}

	// Try GivenName then Hostname, each with a stable tie-break on
	// lowest NodeID.
	var givenMatch, hostMatch types.NodeView

	for _, n := range snap.ListNodes().All() {
		if n.GivenName() == query {
			givenMatch = keepLowest(givenMatch, n)
		} else if n.Hostname() == query {
			hostMatch = keepLowest(hostMatch, n)
		}
	}

	if givenMatch.Valid() {
		return givenMatch, true
	}

	return hostMatch, hostMatch.Valid()
}

// ListNodes retrieves specific nodes by ID, or all nodes if no IDs provided.
func (s *State) ListNodes(nodeIDs ...types.NodeID) views.Slice[types.NodeView] {
	allNodes := s.Snapshot().ListNodes()
	if len(nodeIDs) == 0 {
		return allNodes
	}

	nodeIDSet := make(map[types.NodeID]struct{}, len(nodeIDs))
	for _, id := range nodeIDs {
		nodeIDSet[id] = struct{}{}
	}

	var filteredNodes []types.NodeView

	for _, node := range allNodes.All() {
		if _, exists := nodeIDSet[node.ID()]; exists {
			filteredNodes = append(filteredNodes, node)
		}
	}

	return views.SliceOf(filteredNodes)
}

// ListNodesByUser retrieves all nodes belonging to a specific user.
func (s *State) ListNodesByUser(userID types.UserID) views.Slice[types.NodeView] {
	return s.Snapshot().ListNodesByUser(userID)
}

// ListPeers retrieves nodes that can communicate with the specified node
// based on policy, optionally narrowed to peerIDs.
func (s *State) ListPeers(
	nodeID types.NodeID,
	peerIDs ...types.NodeID,
) views.Slice[types.NodeView] {
	peers := s.Snapshot().ListPeers(nodeID)
	if len(peerIDs) == 0 {
		return peers
	}

	// Resolve through the recipient's adjacency so a node the policy hides
	// from this recipient is never returned. Adjacency is built from node
	// pairs, so it never contains the recipient itself.
	nodeIDSet := make(map[types.NodeID]struct{}, len(peerIDs))
	for _, id := range peerIDs {
		nodeIDSet[id] = struct{}{}
	}

	var filteredNodes []types.NodeView

	for _, peer := range peers.All() {
		if _, exists := nodeIDSet[peer.ID()]; exists {
			filteredNodes = append(filteredNodes, peer)
		}
	}

	return views.SliceOf(filteredNodes)
}

// ListEphemeralNodes retrieves all ephemeral (temporary) nodes in the system.
func (s *State) ListEphemeralNodes() views.Slice[types.NodeView] {
	var ephemeralNodes []types.NodeView

	for _, node := range s.Snapshot().ListNodes().All() {
		// Check if node is ephemeral by checking its AuthKey
		if node.IsEphemeral() {
			ephemeralNodes = append(ephemeralNodes, node)
		}
	}

	return views.SliceOf(ephemeralNodes)
}

// keyHolderLocked returns the node of machine that has nodeKey, or [ErrNodeKeyChanged]
// if none does. A login can have given the key to another node of the machine since its
// client was found by it. The caller holds the registration lock of machine, under which
// alone its nodes change their keys.
func (s *State) keyHolderLocked(
	machine key.MachinePublic,
	nodeKey key.NodePublic,
) (types.NodeView, error) {
	// A login that memory lacks may have moved the key, also to a node that memory
	// does not have.
	if s.stillInDoubt(device{machine: machine}) {
		return types.NodeView{}, ErrDeviceUnsure
	}

	node, ok := s.GetNodeByNodeKey(nodeKey)
	if !ok || node.MachineKey() != machine {
		return types.NodeView{}, ErrNodeKeyChanged
	}

	return node, nil
}

const (
	// logoutWait bounds [State.LogoutClient]: PostgreSQL ends the transaction of a
	// broken connection after 10 seconds, by our own setting.
	logoutWait = 15 * time.Second
	// logoutInterval is how long it pauses between two tries.
	logoutInterval = time.Second
)

// LogoutClient is [State.LogoutNode] for a client that waits for the answer. A login
// whose connection broke can hold the row for longer than one try waits, so while the
// device is in doubt it tries again, with no lock in between, until ctx ends.
func (s *State) LogoutClient(
	ctx context.Context,
	node types.NodeView,
	expiry *time.Time,
) (types.NodeView, error) {
	deadline := time.Now().Add(logoutWait)

	for {
		loggedOut, err := s.LogoutNode(node, expiry)
		if !errors.Is(err, ErrDeviceUnsure) || time.Until(deadline) < logoutInterval {
			return loggedOut, err
		}

		select {
		case <-ctx.Done():
			return loggedOut, err
		case <-time.After(logoutInterval):
		}
	}
}

// LogoutNode applies a client logout to the node that has the key of node by now.
// Whether that node is ephemeral is decided unlocked; the expiry write
// re-reads the node under its row lock and re-decides (logoutExpiry), so an
// admin write landing between the two cannot be stamped over. An ephemeral node
// is deleted, and returned as it was.
func (s *State) LogoutNode(
	node types.NodeView,
	expiry *time.Time,
) (types.NodeView, error) {
	// The official client forgets its key even when the logout fails, and sends no
	// second one: a doubt that the database can end now must not refuse it.
	unlock, err := s.lockSettled(device{machine: node.MachineKey()})
	if err != nil {
		return types.NodeView{}, err
	}
	defer unlock()

	current, err := s.keyHolderLocked(node.MachineKey(), node.NodeKey())
	if err != nil {
		return types.NodeView{}, err
	}

	// An ephemeral node is deleted on logout, its key expired or not
	// (DECISIONS.md).
	if current.IsEphemeral() {
		// The delete spans row and memory; keep session admission excluded
		// across all of it, as the ephemeral GC does, and take ownersMu
		// before admission as the GC does (see ownersMu). deleteNode takes
		// the row lock itself. All are released by defers, so a panicking
		// delete cannot wedge admission or the rest of the control plane.
		s.ownersMu.RLock()
		defer s.ownersMu.RUnlock()
		defer s.admission.lock(current.ID())()

		return current, s.deleteNode(current)
	}

	// beforeLogoutWrite, for tests, interposes an admin write between the
	// unlocked checks above and the locked re-decision below.
	if fn := s.beforeLogoutWrite; fn != nil {
		fn()
	}

	return s.logoutExpiry(current, expiry)
}

// logoutExpiry stamps the logout expiry in one locked section: the node is
// re-read under the row lock and the key and expired guards re-decided
// against what the lock sees, so a re-registration landing between
// LogoutNode's read and this write is never expired by the old logout.
func (s *State) logoutExpiry(
	stale types.NodeView,
	expiry *time.Time,
) (types.NodeView, error) {
	unlock, err := s.lockRow(stale.ID())
	if err != nil {
		return types.NodeView{}, err
	}
	defer unlock()

	current, ok := s.GetNodeByID(stale.ID())
	if !ok {
		return types.NodeView{}, ErrNodeNotInNodeStore
	}

	if current.NodeKey() != stale.NodeKey() ||
		current.MachineKey() != stale.MachineKey() {
		return types.NodeView{}, ErrNodeKeyChanged
	}

	if current.IsExpired() {
		if !s.isBehind(current.ID()) {
			return current, nil
		}

		// The row can lack the expiry, and the next start would let the key in
		// again: a logout that is answered is stored.
		return s.updateNodeExpiryLocked(current.ID(), func(*types.Node) {})
	}

	if expiry == nil {
		return current, nil
	}

	return s.updateNodeExpiryLocked(current.ID(), expireAt(*expiry))
}

// SetNodeExpiry updates the expiration time for a node and leaves the key
// expiry switch as it is. A nil expiry never expires.
func (s *State) SetNodeExpiry(
	nodeID types.NodeID,
	expiry *time.Time,
) (types.NodeView, error) {
	// A client-reported expiry must round-trip the wire: refuse one that
	// cannot be encoded rather than storing what clients cannot read.
	if expiry != nil {
		utc, err := types.ValidateExpiry(*expiry)
		if err != nil {
			return types.NodeView{}, err
		}

		expiry = &utc
	}

	// A re-auth stages and persists a whole row under the row lock: an
	// expiry must not land between staging and publication and be
	// overwritten.
	unlock, err := s.lockRow(nodeID)
	if err != nil {
		return types.NodeView{}, err
	}
	defer unlock()

	return s.updateNodeExpiryLocked(nodeID, func(node *types.Node) {
		node.Expiry = expiry
	})
}

// ExpireNodeAt sets the node's expiry and turns key expiry on, so the node
// logs out at expiry whatever the switch held. `headscale nodes expire` does
// this, and a client logout through [State.LogoutNode].
func (s *State) ExpireNodeAt(
	nodeID types.NodeID,
	expiry time.Time,
) (types.NodeView, error) {
	expiry, err := types.ValidateExpiry(expiry)
	if err != nil {
		return types.NodeView{}, err
	}

	unlock, err := s.lockRow(nodeID)
	if err != nil {
		return types.NodeView{}, err
	}
	defer unlock()

	return s.updateNodeExpiryLocked(nodeID, expireAt(expiry))
}

func expireAt(expiry time.Time) func(*types.Node) {
	// A logout brings the time of the server, which nothing has cut yet.
	expiry = types.StoredExpiry(expiry)

	return func(node *types.Node) {
		node.Expiry = &expiry
		node.KeyExpiryDisabled = false
	}
}

// SetNodeKeyExpiryDisabled turns key expiry off or on and keeps the stored
// expiry, which counts again once expiry is on. Off can finish a login that waits; see
// [State.expiryOff].
func (s *State) SetNodeKeyExpiryDisabled(
	nodeID types.NodeID,
	disabled bool,
) (types.NodeView, error) {
	writeLocked := func() (types.NodeView, error) {
		return s.updateNodeExpiryLocked(nodeID, func(node *types.Node) {
			node.KeyExpiryDisabled = disabled
		})
	}

	if disabled {
		return s.expiryOff(nodeID, writeLocked)
	}

	unlock, err := s.lockRow(nodeID)
	if err != nil {
		return types.NodeView{}, err
	}
	defer unlock()

	return writeLocked()
}

// updateNodeExpiryLocked applies update, a change to the node's expiry or
// its switch, for a caller holding the node's row lock. Callers re-reading
// the node under the same lock may re-decide against what they see; this
// helper only writes.
func (s *State) updateNodeExpiryLocked(
	nodeID types.NodeID,
	update func(*types.Node),
) (types.NodeView, error) {
	// Memory first: it is what clients are served. The database update must
	// make the exact same change; if it fails, memory keeps the new expiry.
	n, ok := s.world.UpdateNode(nodeID, func(node *types.Node) {
		update(node)
		// Control stays connected in NeedsLogin so an expiry extension can
		// recover the client, but an expired key is not online.
		node.IsOnline = new(node.ShouldBeOnline())
		if node.IsExpired() {
			s.clearSSHCheckAuthForNode(nodeID)
		}
	})

	if !ok {
		return types.NodeView{}, fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, nodeID)
	}

	if n.IsExpired() {
		s.clearSSHCheckAuthForNode(nodeID)
	}

	var err error

	behind := s.isBehind(nodeID)
	if behind {
		_, err = s.persistNodeLocked(n)
	}

	// By itself, to keep this write scoped to the expiry, and as the database can refuse
	// something else of a row that lacks more.
	if !behind || err != nil && !errors.Is(err, ErrNodeNotInNodeStore) {
		err = s.db.NodeSetKeyExpiry(nodeID, n.Expiry().Clone(), n.KeyExpiryDisabled())
	}

	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) ||
			errors.Is(err, ErrNodeNotInNodeStore) {
			return types.NodeView{}, s.rowGone(nodeID)
		}

		s.rowBehind(nodeID)

		return types.NodeView{}, fmt.Errorf("setting node expiry in database: %w", err)
	}

	return n, nil
}

// SetNodeTags assigns tags to a node, making it a "tagged node".
// Once a node is tagged, it cannot be un-tagged (only tags can be changed).
// Setting tags clears UserID since tagged nodes are owned by their tags.
func (s *State) SetNodeTags(
	nodeID types.NodeID,
	tags []string,
) (types.NodeView, error) {
	n, err := s.SetNodeTagsIf(
		nodeID,
		tags,
		func(TagPolicy) (string, error) { return "", nil },
	)

	return n, err
}

// SetApprovedRoutes sets the network routes that a node is approved to advertise.
func (s *State) SetApprovedRoutes(
	nodeID types.NodeID,
	routes []netip.Prefix,
) (types.NodeView, error) {
	n, err := s.SetApprovedRoutesIf(nodeID, routes, "")
	return n, err
}

// RenameNode changes the display name of a node. The admin supplies
// the exact DNS label they want; malformed input is rejected (no
// auto-sanitisation) and collisions error out rather than silently
// bumping a user-facing label. See HOSTNAME.md for the CLI contract.
func (s *State) RenameNode(
	nodeID types.NodeID,
	newName string,
) (types.NodeView, error) {
	// DNS is case-insensitive but uniqueness and the client's certificate
	// name match are not, so "Foo" and "foo" would share one name.
	asked := newName
	newName = strings.ToLower(newName)

	// Validate the label AND that the resulting FQDN fits MaxHostnameLength:
	// a valid 63-char label can still overflow under a long base_domain, and
	// an unmappable name would break this node and its peers (issue #3346).
	err := types.ValidateGivenName(newName, s.Snapshot().DNS().BaseDomain())
	if err != nil {
		return types.NodeView{}, fmt.Errorf("%w: %w", ErrGivenNameInvalid, err)
	}

	unlock, err := s.lockRow(nodeID)
	if err != nil {
		return types.NodeView{}, err
	}
	defer unlock()

	view, err := s.world.SetGivenName(nodeID, newName)
	if err != nil {
		switch {
		case errors.Is(err, ErrGivenNameTaken):
			return types.NodeView{}, fmt.Errorf(
				"name %q is %w",
				asked,
				ErrNodeNameNotUnique,
			)
		case errors.Is(err, ErrNodeNotFound):
			return types.NodeView{}, fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, nodeID)
		default:
			return types.NodeView{}, fmt.Errorf("renaming node: %w", err)
		}
	}

	return s.persistNodeLocked(view)
}

// BackfillNodeIPs assigns IP addresses to nodes that don't have them.
func (s *State) BackfillNodeIPs() ([]string, error) {
	// The end of a user frees the addresses that its nodes have as it reads them.
	s.ownersMu.RLock()
	defer s.ownersMu.RUnlock()

	// Nodes that may be gone from the rows get no address, and are served on without.
	if len(s.userEnds()) > 0 {
		return nil, ErrDeviceUnsure
	}

	// Two backfills give one node one address, and no node is deleted before memory
	// has it, or its address would stay taken.
	defer s.rows.lockAll()()

	before := s.Snapshot()

	changes, nodes, err := s.db.BackfillNodeIPs(s.ipAlloc)
	if err == nil || errors.Is(err, hsdb.ErrCommitUnknown) {
		s.endDeletionsLocked(before, nodes)
	}

	if errors.Is(err, hsdb.ErrCommitUnknown) {
		err = s.settleBackfillLocked(nodes, err)
	} else if err == nil {
		s.adoptAddressesLocked(nodes)
	}

	if err != nil {
		return nil, err
	}

	return changes, nil
}

// endDeletionsLocked takes the nodes of before out of the graph that have no row in rows,
// read since: until their deletion does so, they alone would lack what the rows got. The
// caller holds ownersMu, with the end of every user known.
func (s *State) endDeletionsLocked(before *Snapshot, rows types.Nodes) {
	stored := make(set.Set[types.NodeID], len(rows))
	for _, row := range rows {
		stored.Add(row.ID)
	}

	for _, node := range before.ListNodes().All() {
		if !stored.Contains(node.ID()) {
			s.removeNode(node.ID())
		}
	}
}

// ExpireExpiredNodes marks nodes whose key expired since lastCheck offline.
// It returns the time to use as the next lastCheck and whether any node
// expired.
func (s *State) ExpireExpiredNodes(lastCheck time.Time) (time.Time, bool) {
	// Why capture start time: We need to ensure we don't miss nodes that expire
	// while this function is running by using a consistent timestamp for the next check
	started := time.Now()

	return started, s.world.expireNodes(lastCheck)
}

// SSHPolicy returns the SSH access policy for a node.
func (s *State) SSHPolicy(node types.NodeView) (*tailcfg.SSHPolicy, error) {
	return s.Snapshot().Policy().SSHPolicy(s.cfg.ServerURL, node)
}

// SSHCheckParams resolves the SSH check period for src logging in to dst
// as localUser from the current policy.
func (s *State) SSHCheckParams(
	srcNodeID, dstNodeID types.NodeID,
	localUser string,
) (time.Duration, bool) {
	return s.Snapshot().Policy().SSHCheckParams(srcNodeID, dstNodeID, localUser)
}

// SSHCheck is [State.SSHCheckParams] with the policy that has the rule and the
// source it is asked of, all of one snapshot.
func (s *State) SSHCheck(
	srcNodeID, dstNodeID types.NodeID,
	localUser string,
) (SSHCheck, bool) {
	snap := s.Snapshot()
	period, ok := snap.Policy().SSHCheckParams(srcNodeID, dstNodeID, localUser)

	src, _ := snap.GetNode(srcNodeID)

	return SSHCheck{
		Period: period,
		binding: types.SSHCheckBinding{
			SrcNodeID:  srcNodeID,
			DstNodeID:  dstNodeID,
			Src:        src,
			SrcExpired: src.Valid() && src.IsExpired(),
			Policy:     snap.policyRevision(),
		},
	}, ok
}

// Filter returns the current network filter rules and matches: the rules
// every node's filter is reduced from, see [Snapshot.Filter].
func (s *State) Filter() ([]tailcfg.FilterRule, []matcher.Match) {
	rules, matchers, err := s.Snapshot().Filter()
	if err != nil {
		log.Error().Err(err).Msg("expanding the policy's filter")
	}

	return rules, matchers
}

// policyTester is the part of the v2 policy manager [policy.PolicyManager]
// does not expose: the checks of setting a document, its user names and its
// own tests.
type policyTester interface {
	ValidateUserReferences() error
	AmbiguousUserReferences() ([]string, error)
	RunTestsAgainst(global func() ([]tailcfg.FilterRule, error)) error
	RunSSHTests() error
	CheckResolvedDstPorts() error
}

// SetPolicy replaces the policy document and reports whether it differs
// from the current one. A document that does not compile against the
// users and nodes it is published with, or whose own tests fail against
// them, is rejected and leaves the policy as it was. An empty document is
// ignored, and the live one is accepted unchanged even when its tests fail
// since: refusing it would keep out nothing, and would fail the reload
// that runs auto-approval.
func (s *State) SetPolicy(pol []byte) (bool, error) {
	// This memory-only operation serializes at the graph; durable writes also hold policyMu.
	return s.setPolicy(pol)
}

func (s *State) setPolicy(pol []byte) (bool, error) {
	if len(pol) == 0 {
		return false, invalidPolicyError{policy.ErrPolicyEmpty}
	}

	// An unchanged document is already live: recompiling it would only
	// wake every map stream, and its tests cannot keep out what is already
	// in. Boot only warns about them for the same reason.
	if bytes.Equal(pol, s.Snapshot().PolicySource()) {
		return false, nil
	}

	changed, err := s.publishPolicy(bytes.Clone(pol))
	if err != nil || !changed {
		return false, err
	}

	s.dropStaleSSHCheckAuth()

	return true, nil
}

// policyAttempts is how often [State.SetPolicy] tries to publish a
// document: every try but the last tests it outside the world's lock.
const policyAttempts = 3

const policyPersistTimeout = 5 * time.Second

var errPolicyInputsMoved = errors.New(
	"policy users or nodes changed while its tests ran",
)

// publishPolicy publishes pol once it compiles and its tests pass against
// the users and nodes of the commit publishing it, so a refused document
// is never served, not even briefly. Tests run outside the world's lock:
// an sshTest compiles SSH for every node it names, seconds at scale, and
// every write would wait on it. The commit refuses a document whose users
// or nodes moved meanwhile, and it is tested again; on the last try the
// commit runs the tests itself, holding every write while they run. Only a
// user added, removed or changed in name, email or provider identity, or a
// node joining, leaving or changing its addresses, owner, tags or routes,
// during each earlier try leads there. The tests check a candidate compiled
// from scratch, the commit publishes the world's incremental compile of
// the same inputs; the policy audit is what holds the two equal.
func (s *State) publishPolicy(pol []byte) (bool, error) {
	for range policyAttempts - 1 {
		snap := s.Snapshot()
		users, nodes, inputs := snap.policyInputs()

		candidate, err := policy.NewPolicyManager(pol, users, nodes)
		if err != nil {
			return false, invalidPolicyError{err}
		}

		err = policyRefusal(snap, candidate)
		if err != nil {
			return false, invalidPolicyError{err}
		}

		changed, err := s.world.SetPolicy(pol, func(next *Snapshot) error {
			if _, _, moved := next.policyInputs(); moved != inputs {
				return errPolicyInputsMoved
			}

			compileErr := next.PolicyErr()
			if compileErr != nil {
				return invalidPolicyError{compileErr}
			}

			return nil
		})
		if !errors.Is(err, errPolicyInputsMoved) {
			return changed, err
		}
	}

	return s.world.SetPolicy(pol, func(next *Snapshot) error {
		validationErr := multierr.New(
			next.PolicyErr(),
			policyRefusal(next, next.Policy()),
		)
		if validationErr != nil {
			return invalidPolicyError{validationErr}
		}

		return nil
	})
}

// policyRefusal returns why setting pm's document is refused: destinations
// resolving past the limit, a user name several users answer to, or failing
// tests or sshTests. The compile drops such a name, so only a document change
// checks it, as upstream does. pm is compiled against snap's users and nodes,
// whose membership the tests' filter is expanded from.
func policyRefusal(snap *Snapshot, pm policy.PolicyManager) error {
	if t, ok := pm.(policyTester); ok {
		// Before the tests, which expand the filter the limit keeps out.
		err := t.CheckResolvedDstPorts()
		if err != nil {
			return err
		}

		global := func() ([]tailcfg.FilterRule, error) { return snap.globalFilterFor(pm) }

		return multierr.New(
			t.ValidateUserReferences(),
			t.RunTestsAgainst(global),
			t.RunSSHTests(),
		)
	}

	return nil
}

// AutoApproveRoutesForTest approves the node's announced routes the policy
// auto-approves, and stores the result.
func (s *State) AutoApproveRoutesForTest(nv types.NodeView) error {
	var changed bool

	snap := s.world.update(func(nodes *nodeEdit) {
		changed = false

		prior, ok := nodes.Get(nv.ID())
		if !ok {
			return
		}

		n := prior.Clone()

		changed = s.judgeRoutes(types.NodeView{}, n)
		if !changed {
			return
		}

		nodes.Set(n.ID, n)
	})

	if !changed {
		return nil
	}

	fresh, ok := snap.GetNode(nv.ID())
	if !ok {
		return ErrNodeNotInNodeStore
	}

	err := s.persistNode(fresh)

	return err
}

// GetPolicy retrieves the current policy from the database.
func (s *State) GetPolicy() (*types.Policy, error) {
	return s.db.GetPolicy()
}

// SetPolicyInDB stores policy data in the database.
func (s *State) SetPolicyInDB(data string) (*types.Policy, error) {
	return s.db.SetPolicy(data)
}

// GetNodePrimaryRoutes returns the primary routes for a node.
func (s *State) GetNodePrimaryRoutes(nodeID types.NodeID) []netip.Prefix {
	return s.Snapshot().PrimaryRoutesForNode(nodeID)
}

// PrimaryRoutesString renders the current prefix→primary assignment
// for diagnostics.
func (s *State) PrimaryRoutesString() string {
	return s.Snapshot().PrimaryRoutesString()
}

// IsNodeHealthy reports the HA prober's view of id. Unknown nodes
// report healthy.
func (s *State) IsNodeHealthy(id types.NodeID) bool {
	return s.Snapshot().IsNodeHealthy(id)
}

// SetNodeHealth flips the runtime health bit for one node and reports
// whether the resulting primary-route assignment changed. true means
// healthy; false means unhealthy. An unhealthy mark is dropped when
// the node is no longer an HA candidate (offline or no approved
// routes) — between probe dispatch and result the node may have left
// candidacy, and the bit would just be stale. The check happens
// inside the writer so it serialises against the
// SetApprovedRoutes / Disconnect that removed candidacy. Single-node
// convenience wrapper around [State.BatchSetNodeHealth].
func (s *State) SetNodeHealth(id types.NodeID, healthy bool) bool {
	return s.BatchSetNodeHealth(map[types.NodeID]HealthVerdict{id: {Healthy: healthy}})
}

// HealthVerdict is what a probe found of one node.
type HealthVerdict struct {
	Healthy bool
	// Session is the SessionEpoch the probe judged; zero judges any. A
	// verdict on a session that ended says nothing of the one after it.
	Session uint64
}

// BatchSetNodeHealth applies a set of health updates atomically: the
// election runs once after every flag has been flipped, so observers
// never see an intermediate snapshot. Returns true when the
// global or via-scoped primary assignment differs from before the batch.
// Unhealthy verdicts are gated as in [State.SetNodeHealth], and any verdict
// is dropped when its node has started another session.
//
// Per-call publication would let a writer applying two flips
// back-to-back elect a node that the next snapshot demotes,
// momentarily pointing peers at the wrong primary; the batched form
// closes that window.
func (s *State) BatchSetNodeHealth(updates map[types.NodeID]HealthVerdict) bool {
	if len(updates) == 0 {
		return false
	}

	snap := s.Snapshot()
	previousElection := snap.PrimariesRev()

	// Skip writes that would not change anything so an all-unchanged
	// probe cycle publishes no snapshot. healthSetter stays authoritative
	// for the candidacy and race checks under the writer.
	fns := make(map[types.NodeID]UpdateNodeFunc, len(updates))

	for id, v := range updates {
		if nv, ok := snap.GetNode(id); ok && nv.Unhealthy() == !v.Healthy {
			haHealthUpdates.WithLabelValues("unchanged").Inc()

			continue
		}

		fns[id] = healthSetter(v)
	}

	if len(fns) == 0 {
		return false
	}

	s.world.UpdateNodes(fns)

	return previousElection != s.Snapshot().PrimariesRev()
}

// healthSetter returns an UpdateNodeFunc that flips n.Unhealthy to
// the inverse of v.Healthy, with the same gate as [State.SetNodeHealth]:
// an unhealthy mark only sticks when the node is still online and
// still advertises approved routes, so a node that left HA candidacy
// between probe dispatch and result does not carry a stale bit. The
// session is checked here, in the writer, because a Connect can land
// between the prober's own check and this write.
// Bounded labels only: every requested health update lands in exactly one
// outcome, so the series can be summed to the probe request count.
var haHealthUpdates = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Namespace: prometheusNamespace,
		Name:      "ha_health_updates_total",
		Help:      "HA health updates by outcome: unchanged and skipped, applied, or rejected because the node left candidacy or the judged session ended.",
	},
	[]string{"result"},
)

func healthSetter(v HealthVerdict) UpdateNodeFunc {
	return func(n *types.Node) {
		if v.Session != 0 && n.SessionEpoch != v.Session {
			haHealthUpdates.WithLabelValues("rejected").Inc()

			return
		}

		if !v.Healthy {
			if !n.Online() || len(n.AllApprovedRoutes()) == 0 {
				haHealthUpdates.WithLabelValues("rejected").Inc()

				return
			}
		}

		haHealthUpdates.WithLabelValues("changed").Inc()

		n.Unhealthy = !v.Healthy
	}
}

// ValidateAPIKey checks if an API key is valid and active.
func (s *State) ValidateAPIKey(keyStr string) (bool, error) {
	return s.db.ValidateAPIKey(keyStr)
}

// AuthenticateAPIKey validates an API key and returns it (with its owning
// user), so callers like the v2 API can act as the key's owner.
func (s *State) AuthenticateAPIKey(keyStr string) (*types.APIKey, error) {
	return s.db.AuthenticateAPIKey(keyStr)
}

// SetAPIKeyUser sets the owning user of an API key by its database ID.
func (s *State) SetAPIKeyUser(keyID uint64, userID types.UserID) error {
	return s.db.SetAPIKeyUser(keyID, userID)
}

// CreateAPIKey generates a new API key with optional expiration.
func (s *State) CreateAPIKey(expiration *time.Time) (string, *types.APIKey, error) {
	return s.db.CreateAPIKey(expiration)
}

// GetAPIKey retrieves an API key by its prefix.
// Accepts both display format (hskey-api-{12chars}-***) and database format ({12chars}).
func (s *State) GetAPIKey(displayPrefix string) (*types.APIKey, error) {
	// Parse the display prefix to extract the database prefix
	prefix, err := hsdb.ParseAPIKeyPrefix(displayPrefix)
	if err != nil {
		return nil, err
	}

	return s.db.GetAPIKey(prefix)
}

// GetAPIKeyByID retrieves an API key by its database ID.
func (s *State) GetAPIKeyByID(id uint64) (*types.APIKey, error) {
	return s.db.GetAPIKeyByID(id)
}

// ExpireAPIKey marks an API key as expired.
func (s *State) ExpireAPIKey(key *types.APIKey) error {
	return s.db.ExpireAPIKey(key)
}

// ListAPIKeys returns all API keys in the system.
func (s *State) ListAPIKeys() ([]types.APIKey, error) {
	return s.db.ListAPIKeys()
}

// DestroyAPIKey permanently removes an API key.
func (s *State) DestroyAPIKey(key types.APIKey) error {
	return s.db.DestroyAPIKey(key)
}

// CreatePreAuthKey generates a new pre-authentication key for a user.
// The userID parameter is now optional (can be nil) for system-created tagged keys.
func (s *State) CreatePreAuthKey(
	userID *types.UserID,
	reusable bool,
	ephemeral bool,
	expiration *time.Time,
	aclTags []string,
) (*types.PreAuthKeyNew, error) {
	return s.db.CreatePreAuthKey(userID, reusable, ephemeral, expiration, aclTags)
}

// Test helpers for the state layer

// CreateUserForTest creates a test user. This is a convenience wrapper around the database layer.
func (s *State) CreateUserForTest(name ...string) *types.User {
	return s.db.CreateUserForTest(name...)
}

// CreateNodeForTest creates a test node. This is a convenience wrapper around the database layer.
func (s *State) CreateNodeForTest(user *types.User, hostname ...string) *types.Node {
	return s.db.CreateNodeForTest(user, hostname...)
}

// PutNodeInStoreForTest writes a test node into memory so handlers backed by
// [Snapshot] lookups (e.g. [State.GetNodeByID]) can see it.
// [State.CreateNodeForTest] only saves to the database, which is fine for
// tests that exercise the DB layer directly but insufficient for handler
// tests that go through [State].
func (s *State) PutNodeInStoreForTest(node types.Node) types.NodeView {
	return s.world.PutNode(node)
}

// AllowOutOfDomainForTest lets a test that writes nodes State would refuse
// on purpose (shared addresses, no owner) commit them; call it before any
// write. The policy audit counts no failure of such a world: its oracles
// assume the domain. See [nodeDomain].
func (s *State) AllowOutOfDomainForTest() {
	s.world.domain = nil
	s.world.outOfDomain = true
}

// DeleteNodeFromStoreForTest removes a node from memory without touching the
// database. Used to force [State.UpdateNodeFromMapRequest] failures in
// poll-session tests while keeping the DB row intact for later restore.
func (s *State) DeleteNodeFromStoreForTest(id types.NodeID) {
	s.world.DeleteNode(id)
}

// SetBeforeLogoutWriteForTest runs fn between [State.LogoutNode]'s unlocked
// checks and its locked write, so handler tests can land a concurrent write in
// that window. Set it before the logout runs.
func (s *State) SetBeforeLogoutWriteForTest(fn func()) {
	if !testing.Testing() {
		panic("SetBeforeLogoutWriteForTest can only be called during tests")
	}

	s.beforeLogoutWrite = fn
}

// UpdatePolicyManagerNodesForTest is a no-op kept for tests: the policy is
// recompiled whenever a node it reads changes.
func (s *State) UpdatePolicyManagerNodesForTest() error {
	return nil
}

// WaitLearnedForTest returns when no write is in doubt any more, so a test can
// go on once the database answers again.
func (s *State) WaitLearnedForTest() { <-s.learned() }

// CrashForTest has nothing tried again from now on, and [State.Close] store nothing: what
// only memory has is lost, as by a crash. The caller's own writes go on.
func (s *State) CrashForTest() { s.endLearners() }

// SkipAddressForTest takes the next node address out of the pool, so a test
// can register its next node at an address of its choosing.
func (s *State) SkipAddressForTest() error {
	_, _, err := s.ipAlloc.Next()

	return err
}

// CreateRegisteredNodeForTest creates a test node with addresses from the
// State's own allocator, so a node registered later never takes one.
func (s *State) CreateRegisteredNodeForTest(
	user *types.User,
	hostname ...string,
) *types.Node {
	node := s.db.CreateNodeForTest(user, hostname...)

	ipv4, ipv6, err := s.ipAlloc.Next()
	if err != nil {
		panic(fmt.Sprintf("allocating test node addresses: %v", err))
	}

	var registered *types.Node

	err = s.db.Write(func(tx *gorm.DB) error {
		registered, err = hsdb.RegisterNodeForTest(tx, *node, ipv4, ipv6)

		return err
	})
	if err != nil {
		panic(fmt.Sprintf("registering test node: %v", err))
	}

	return registered
}

// CreateNodesForTest creates multiple test nodes. This is a convenience wrapper around the database layer.
func (s *State) CreateNodesForTest(
	user *types.User,
	count int,
	namePrefix ...string,
) []*types.Node {
	return s.db.CreateNodesForTest(user, count, namePrefix...)
}

// CreateUsersForTest creates multiple test users. This is a convenience wrapper around the database layer.
func (s *State) CreateUsersForTest(count int, namePrefix ...string) []*types.User {
	return s.db.CreateUsersForTest(count, namePrefix...)
}

// DB returns the underlying database for testing purposes.
func (s *State) DB() *hsdb.HSDatabase {
	return s.db
}

// GetPreAuthKey retrieves a pre-authentication key by its secret. The caller is
// responsible for checking whether the key is usable (expired or used).
func (s *State) GetPreAuthKey(keyStr string) (*types.PreAuthKey, error) {
	return s.db.GetPreAuthKey(keyStr)
}

// GetPreAuthKeyByID retrieves a pre-authentication key by its database id.
func (s *State) GetPreAuthKeyByID(id uint64) (*types.PreAuthKey, error) {
	return s.db.GetPreAuthKeyByID(id)
}

// RevokePreAuthKey soft-revokes a pre-authentication key: it is kept and stays
// retrievable (invalid) until the collector reaps it after the retention window.
func (s *State) RevokePreAuthKey(id uint64) error {
	return s.db.RevokePreAuthKey(id)
}

// ListPreAuthKeys returns all pre-authentication keys for a user.
func (s *State) ListPreAuthKeys() ([]types.PreAuthKey, error) {
	return s.db.ListPreAuthKeys()
}

// NodeAuthKeys returns the auth keys that nodes joined with, by ID, as stored:
// a node's own copy does not follow what happens to its key later.
//
// TODO(0.33): remove with /api/v1.
func (s *State) NodeAuthKeys(
	nodes views.Slice[types.NodeView],
) (map[uint64]*types.PreAuthKey, error) {
	ids := make(set.Set[uint64])

	for _, n := range nodes.All() {
		if id, ok := n.AuthKeyID().GetOk(); ok {
			ids.Add(id)
		}
	}

	return s.db.PreAuthKeysByID(ids.Slice())
}

// ExpirePreAuthKey marks a pre-authentication key as expired.
func (s *State) ExpirePreAuthKey(id uint64) error {
	return s.db.ExpirePreAuthKey(id)
}

// DeletePreAuthKey permanently deletes a pre-authentication key.
func (s *State) DeletePreAuthKey(id uint64) error {
	// A registration publishes the credential it claimed after its transaction commits.
	s.ownersMu.Lock()
	defer s.ownersMu.Unlock()

	err := s.db.DeletePreAuthKey(id)
	// A key that is not there can be one whose deletion was stored without an
	// answer: memory still has it then.
	unknown := errors.Is(err, hsdb.ErrCommitUnknown)
	if err != nil && !unknown && !errors.Is(err, hsdb.ErrPreAuthKeyNotFound) {
		return err
	}

	gone, readErr := s.authKeyGone(id)
	if gone {
		s.forgetAuthKeyLocked(id)

		if unknown {
			return nil
		}

		return err
	}

	// A key that is still there after an unknown end can go yet.
	if unknown || readErr != nil {
		s.startLearner(func() { s.learnKeyDeletion(id) })
	}

	return err
}

// authKeyGone reads whether the database has no auth key id. It stays gone: no key
// gets the ID again.
func (s *State) authKeyGone(id uint64) (bool, error) {
	db, cancel := s.answering(s.db.DB)
	defer cancel()

	var ids []uint64

	err := db.Model(&types.Credential{}).
		Where("kind = ? AND id = ?", types.CredentialPreAuthKey, id).
		Pluck("id", &ids).
		Error

	return err == nil && len(ids) == 0, err
}

// forgetAuthKeyLocked takes key id, which is deleted, from the nodes that hold it.
// The caller holds ownersMu: a login publishes the key it claimed under it.
func (s *State) forgetAuthKeyLocked(id uint64) {
	s.world.update(func(nodes *nodeEdit) {
		for _, n := range nodes.All() {
			if n.AuthKeyID != nil && *n.AuthKeyID == id {
				next := n.Clone()
				next.AuthKeyID, next.AuthKey = nil, nil
				nodes.Set(next.ID, next)
			}
		}
	})
}

// CreateOAuthClient creates a new OAuth client-credentials client, returning the
// plaintext secret (shown once) and the stored client.
func (s *State) CreateOAuthClient(
	scopes, tags []string,
	description string,
	creatorUserID *uint,
) (string, *types.OAuthClient, error) {
	return s.db.CreateOAuthClient(scopes, tags, description, creatorUserID)
}

// AuthenticateOAuthClient validates a client secret and returns the client.
func (s *State) AuthenticateOAuthClient(secret string) (*types.OAuthClient, error) {
	return s.db.AuthenticateOAuthClient(secret)
}

// GetOAuthClientByClientID returns an OAuth client by its public client id.
func (s *State) GetOAuthClientByClientID(clientID string) (*types.OAuthClient, error) {
	return s.db.GetOAuthClientByClientID(clientID)
}

// ListOAuthClients returns every OAuth client.
func (s *State) ListOAuthClients() ([]types.OAuthClient, error) {
	return s.db.ListOAuthClients()
}

// RevokeOAuthClient revokes a client and deletes the access tokens it issued.
func (s *State) RevokeOAuthClient(clientID string) error {
	return s.db.RevokeOAuthClient(clientID)
}

// MintAccessToken stores a new scoped access token for an OAuth client.
func (s *State) MintAccessToken(
	clientID string,
	scopes, tags []string,
	expiration *time.Time,
) (string, *types.OAuthAccessToken, error) {
	return s.db.MintAccessToken(clientID, scopes, tags, expiration)
}

// AuthenticateAccessToken validates a bearer access token and returns it with
// its granted scopes and tags.
func (s *State) AuthenticateAccessToken(token string) (*types.OAuthAccessToken, error) {
	return s.db.AuthenticateAccessToken(token)
}

// TagsRefused returns which of asked a holder of held may not give, nil when it may give
// them all, for an answer that stores nothing for long. A check before a write reads it
// from the [TagPolicy] its …If call hands it.
func (s *State) TagsRefused(held, asked []string) []string {
	return s.policyManager().TagsRefused(held, asked)
}

// TagExists reports whether tag is defined in the policy's tagOwners. Used to
// reject OAuth clients and auth keys carrying tags that no policy authorises,
// matching SetNodeTags.
func (s *State) TagExists(tag string) bool {
	return s.policyManager().TagExists(tag)
}

// DeleteExpiredAccessTokens hard-deletes OAuth access tokens that expired before
// cutoff, returning how many were removed.
func (s *State) DeleteExpiredAccessTokens(cutoff time.Time) (int64, error) {
	return s.db.DeleteExpiredAccessTokens(cutoff)
}

// GetAuthCacheEntry retrieves an auth request still waiting for its verdict,
// so a decided login or SSH check is never decided again.
func (s *State) GetAuthCacheEntry(id types.AuthID) (*types.AuthRequest, bool) {
	rn, ok := s.GetAuthCacheEntryForFollowup(id)
	if !ok || rn.IsFinished() {
		return nil, false
	}

	return rn, true
}

// GetAuthCacheEntryForFollowup retrieves an auth request whether or not it
// has been decided, for the follow-up that waits for its verdict.
func (s *State) GetAuthCacheEntryForFollowup(
	id types.AuthID,
) (*types.AuthRequest, bool) {
	// Preserve insertion order so admission can reclaim expired entries from
	// the oldest end without scanning every pending authentication.
	return s.authCache.Peek(id)
}

// DeleteAuthCacheEntry retires rn, the request the caller examined, and
// reports whether this call removed it. A different request admitted under id
// since is not the caller's to retire.
func (s *State) DeleteAuthCacheEntry(id types.AuthID, rn *types.AuthRequest) bool {
	s.authCacheMu.Lock()
	defer s.authCacheMu.Unlock()

	if !s.authRequestLive(id, rn) {
		return false
	}

	return s.authCache.Remove(id)
}

// SetAuthCacheEntry admits a pending authentication without displacing existing
// transactions. Re-admitting the same request does not extend its lifetime.
func (s *State) SetAuthCacheEntry(id types.AuthID, entry *types.AuthRequest) error {
	s.authCacheMu.Lock()
	defer s.authCacheMu.Unlock()

	if s.authCacheClosed {
		return ErrAuthCacheClosed
	}

	if existing, ok := s.authCache.Peek(id); ok {
		if existing == entry {
			return nil
		}

		return ErrAuthCacheEntryExists
	}

	// Remove an expired entry with this ID before Add can overwrite its waiter.
	s.authCache.Remove(id)

	if entry.IsFinished() {
		return ErrAuthRequestFinished
	}

	for {
		oldest, _, ok := s.authCache.GetOldest()
		if !ok {
			break
		}

		if _, live := s.authCache.Peek(oldest); live {
			break
		}

		s.authCache.Remove(oldest)
	}

	if s.authCacheFullFor(entry) && !s.reclaimFinishedFor(entry) {
		return ErrAuthCacheFull
	}

	err := entry.PrepareForCache()
	if err != nil {
		return err
	}

	if !entry.IsSSHCheck() {
		s.authCacheRegularEntries.Add(1)
	}

	s.authCache.Add(id, entry)

	return nil
}

// authCacheFullFor is called with authCacheMu held.
func (s *State) authCacheFullFor(entry *types.AuthRequest) bool {
	return (!entry.IsSSHCheck() && s.authCacheRegularEntries.Load() >= int64(s.authCacheMaxEntries)) ||
		s.authCache.Len() >= s.authCacheMaxEntries+authCacheSSHReserve
}

// reclaimFinishedFor removes decided requests, oldest first, until entry fits.
// A decided request only waits for a late follow-up, which must not cost a new
// login its admission. Called with authCacheMu held.
func (s *State) reclaimFinishedFor(entry *types.AuthRequest) bool {
	for _, id := range s.authCache.Keys() {
		if rn, ok := s.authCache.Peek(id); ok && rn.IsFinished() {
			s.authCache.Remove(id)

			if !s.authCacheFullFor(entry) {
				return true
			}
		}
	}

	return false
}

// DeleteAuthCacheEntryForTest drops a pending auth request from the cache,
// exposed for testing so a test can reproduce a session that was lost
// (expired, evicted, or dropped on a control-plane restart) without faking an
// auth_id.
func (s *State) DeleteAuthCacheEntryForTest(id types.AuthID) {
	s.authCache.Remove(id)
}

// AcceptSSHCheck reports whether an approved SSH check still lets its source
// node in, and if so records it for auto-approval. It is for the owner and the
// login the source had when the check was asked: with either changed, or the
// node key expired since, someone else could use what that owner approved. A
// source that was expired already is let in, but not recorded. The record
// holds for the policy the check was asked under, and does not replace one of a
// later policy.
func (s *State) AcceptSSHCheck(check *types.SSHCheckBinding) bool {
	if s.sshCheckRecorded != nil {
		s.sshCheckRecorded()
	}

	s.sshCheckMu.Lock()
	defer s.sshCheckMu.Unlock()

	node, ok := s.GetNodeByID(check.SrcNodeID)
	if !ok || !sameOwner(check.Src, node) || check.Src.NodeKey() != node.NodeKey() {
		return false
	}

	if node.IsExpired() {
		return check.SrcExpired
	}

	pair := sshCheckPair{Src: check.SrcNodeID, Dst: check.DstNodeID}
	if s.sshCheckAuth[pair].policy > check.Policy {
		return true
	}

	s.sshCheckAuth[pair] = sshCheckAuthRecord{
		at: time.Now(), src: check.Src, policy: check.Policy,
	}

	return true
}

// SetSSHCheckRecordedHookForTesting runs fn as [State.AcceptSSHCheck]
// starts; nil removes it.
func (s *State) SetSSHCheckRecordedHookForTesting(fn func()) {
	s.sshCheckRecorded = fn
}

// SetLastSSHAuthForTest records an SSH check of src for dst as approved now,
// under the policy in force.
func (s *State) SetLastSSHAuthForTest(src, dst types.NodeID) {
	s.sshCheckMu.Lock()
	defer s.sshCheckMu.Unlock()

	node, ok := s.GetNodeByID(src)
	if !ok {
		return
	}

	s.sshCheckAuth[sshCheckPair{Src: src, Dst: dst}] = sshCheckAuthRecord{
		at: time.Now(), src: node, policy: s.Snapshot().policyRevision(),
	}
}

// GetLastSSHAuth is [State.LastSSHAuth] under the policy in force.
func (s *State) GetLastSSHAuth(src, dst types.NodeID) (time.Time, bool) {
	check := types.SSHCheckBinding{Policy: s.Snapshot().policyRevision()}

	return s.LastSSHAuth(SSHCheck{binding: check}, src, dst)
}

// LastSSHAuth returns when src last authenticated for SSH check to dst,
// while the policy it was approved under is the one check is of.
func (s *State) LastSSHAuth(check SSHCheck, src, dst types.NodeID) (time.Time, bool) {
	s.sshCheckMu.RLock()
	defer s.sshCheckMu.RUnlock()

	record, ok := s.sshCheckAuth[sshCheckPair{Src: src, Dst: dst}]
	if !ok || record.policy != check.binding.Policy {
		return time.Time{}, false
	}

	node, exists := s.GetNodeByID(src)
	if !exists || node.IsExpired() || !sameOwner(record.src, node) {
		return time.Time{}, false
	}

	return record.at, true
}

// dropStaleSSHCheckAuth drops the approvals given under an earlier policy than the
// one in force. One given under that or a later one stays: a check can see a new
// policy before the write that published it tidies up.
func (s *State) dropStaleSSHCheckAuth() {
	policy := s.Snapshot().policyRevision()

	s.sshCheckMu.Lock()
	defer s.sshCheckMu.Unlock()

	for pair, record := range s.sshCheckAuth {
		if record.policy < policy {
			delete(s.sshCheckAuth, pair)
		}
	}
}

// preserveNetInfo preserves NetInfo from an existing node for faster DERP connectivity.
// If no existing node is provided, it creates new netinfo from the provided hostinfo.
func preserveNetInfo(
	existingNode types.NodeView,
	nodeID types.NodeID,
	validHostinfo *tailcfg.Hostinfo,
) *tailcfg.NetInfo {
	var existingHostinfo *tailcfg.Hostinfo
	if existingNode.Valid() {
		existingHostinfo = existingNode.Hostinfo().AsStruct()
	}

	return netInfoFromMapRequest(nodeID, existingHostinfo, validHostinfo)
}

// newNodeParams contains parameters for creating a new node.
type newNodeParams struct {
	// Approve approves the device whatever the setting says.
	Approve bool
	User    types.User
	// LoginUser is the login's copy of its user, nil without one; see
	// [State.writeLogin].
	LoginUser      *types.User
	MachineKey     key.MachinePublic
	NodeKey        key.NodePublic
	DiscoKey       key.DiscoPublic
	Hostname       string
	Hostinfo       *tailcfg.Hostinfo
	Expiry         *time.Time
	RegisterMethod string

	// Optional: Pre-auth key specific fields
	PreAuthKey *types.PreAuthKey

	// Optional: Existing node for netinfo preservation
	ExistingNodeForNetinfo types.NodeView
	RequestedTags          []string
}

// approves reports whether the login approves the device by itself.
func (p newNodeParams) approves() bool {
	return p.Approve || p.PreAuthKey != nil && p.PreAuthKey.Preapproved
}

// actor is who the login that makes the node acts for.
func (p newNodeParams) actor() loginActor {
	if p.PreAuthKey != nil {
		return keyActor(p.PreAuthKey)
	}

	return userActor(p.User.View())
}

// authNodeUpdateParams contains parameters for updating an existing node during auth.
type authNodeUpdateParams struct {
	// Approve approves the device whatever the setting says.
	Approve bool
	// Node to update; must be valid and in memory.
	ExistingNode types.NodeView
	// Cached registration payload from the originating client request.
	RegData *types.RegistrationData
	// Hostname from hostinfo, or generated from keys if client omits it.
	Hostname string
	// Auth user; may differ from ExistingNode.User() on conversion.
	User *types.User
	// What the login gives; nil is the configured default.
	Expiry *time.Time
	// Only used when the node is tagged.
	RegisterMethod string
	// MayFinish is that of [State.registerAuthRequest].
	MayFinish func() error
}

// loginExpiry is the expiry a login gives a node, as on Tailscale SaaS: the earlier
// of what the client asks for and what the login has by itself. That is given, or
// the configured default when given is nil or zero. A new tagged node has it too, for
// when an admin turns its key expiry on.
func (s *State) loginExpiry(given, asked *time.Time) *time.Time {
	if given == nil || given.IsZero() {
		given = nil
		if s.cfg.Node.Expiry > 0 {
			given = new(types.StoredExpiry(time.Now().Add(s.cfg.Node.Expiry)))
		}
	}

	switch {
	case asked == nil || asked.IsZero():
		return given
	case given == nil || asked.Before(*given):
		return new(types.StoredExpiry(*asked))
	default:
		return given
	}
}

// takeoverExpiry is [State.loginExpiry] for a node a login takes over, whatever it
// had. While the node's key expiry is off a login has none by itself, so that no
// earlier time comes back when an admin turns it on. Call it before the login turns
// the switch off: a node that had it on gets a time, for when it is on again.
func (s *State) takeoverExpiry(node *types.Node, given, asked *time.Time) *time.Time {
	switch {
	case !node.KeyExpiryDisabled:
		return s.loginExpiry(given, asked)
	case asked == nil || asked.IsZero():
		return nil
	default:
		return new(types.StoredExpiry(*asked))
	}
}

// applyAuthNodeUpdate applies common update logic for re-authenticating or converting
// an existing node. It authorises a private candidate, persists it, then
// publishes its registration fields without replacing concurrent map updates.
func (s *State) applyAuthNodeUpdate(
	params authNodeUpdateParams,
) (types.NodeView, error) {
	regData := params.RegData

	// Log the operation type
	if params.ExistingNode.IsTagged() {
		log.Info().
			EmbedObject(params.ExistingNode).
			Strs("old.tags", params.ExistingNode.Tags().AsSlice()).
			Msg("Converting tagged node to user-owned node")
	} else {
		log.Info().
			Object("existing", params.ExistingNode).
			Str("incoming.hostname", regData.Hostname).
			Str("incoming.machine_key", regData.MachineKey.ShortString()).
			Msg("Updating existing node registration via reauth")
	}

	// Process RequestTags during reauth (#2979).
	// Due to json:",omitempty", empty/nil from the cached Hostinfo
	// means "clear tags".
	var requestTags []string
	if regData.Hostinfo != nil {
		requestTags = regData.Hostinfo.RequestTags
	}

	// The login gives its tags, whatever tags the node has: the node it takes
	// over could be tagged by someone else (#3374).
	var authUser types.UserView
	if params.User != nil {
		authUser = params.User.View()
	}

	// Stage without editing the graph: a failed row write must never expose
	// a provisional identity to readers or wake map streams.
	var (
		prior, candidate *types.Node
		// refused is why the login may not have the node, as the graph
		// has it now.
		refused error
	)

	// Held through publication so a concurrent persistNode cannot overwrite
	// the durable registration with the old identity still in memory.
	unlock, err := s.lockRow(params.ExistingNode.ID())
	if err != nil {
		return types.NodeView{}, err
	}
	defer unlock()

	// Claim the rotated key across the staged write: a fresh registration
	// claiming it must finish its insert first, so the check below sees it.
	defer s.lockNodeKey(regData.NodeKey)()

	s.beforeAuthWrite()

	// Re-auth rotates the NodeKey to the client-supplied value. Enforce the
	// same 1:1 NodeKey<->MachineKey binding createAndSaveNewNode applies at
	// registration and getAndValidateNode enforces at poll time: a NodeKey
	// already bound to a different machine must not be claimed here, or a
	// re-authenticating node could rotate its key to a victim's and poison
	// the NodeKey index (denying the victim service).
	// Check under the row lock and the keyed claim, after earlier claims of this
	// key — re-authentications and fresh inserts alike — have published.
	if s.nodeKeyTaken(regData.NodeKey, regData.MachineKey) {
		return types.NodeView{}, ErrNodeKeyInUse
	}

	if params.MayFinish != nil {
		err = params.MayFinish()
		if err != nil {
			return types.NodeView{}, err
		}
	}

	s.world.update(func(nodes *nodeEdit) {
		var ok bool

		// A retried batch runs this again: set every result on each run.
		candidate, refused = nil, nil

		prior, ok = nodes.Get(params.ExistingNode.ID())
		if !ok {
			return
		}

		// The node was chosen from an older snapshot: the rule is asked again
		// here. The row lock keeps the answer until the login is published.
		owners := s.policyManager()
		if !mayTake(owners, userActor(authUser), prior.View()) ||
			!s.stillTakes(prior.MachineKey, userActor(authUser), prior.ID) {
			refused = ErrLoginNodeChanged

			return
		}

		node := prior.Clone()
		node.NodeKey = regData.NodeKey
		// A pending registration carries no disco key; the live one stays
		// until the node reports a new one.
		if !regData.DiscoKey.IsZero() {
			node.DiscoKey = regData.DiscoKey
		}

		nodes.setHostname(node, params.Hostname)

		// A re-auth keeps the node's stored operational metadata and takes
		// only the auth-relevant fields from the registration: the client
		// reports operational metadata via MapRequest, not register, and a
		// browser-facilitated relogin carries a hostinfo the node never
		// sent. The merged result must still pass the wire bounds.
		node.Hostinfo = cmp.Or(prior.Hostinfo.Clone(), &tailcfg.Hostinfo{})
		node.Hostinfo.Hostname = params.Hostname

		// The node's live endpoints stay: a register request carries none,
		// and clearing them would advertise the re-keyed node with no way
		// for peers to reach it until its next map request.

		// Preserve online state during re-registration so a live node does
		// not appear offline before the client restarts its map stream.
		node.LastSeen = new(time.Now())

		// A login of a tagged node sets the new register method: the key it
		// joined with no longer says who logged it in. On plain reauth we
		// preserve the existing node.RegisterMethod; the cached
		// RegistrationData no longer carries it because the producer never
		// populated it.
		if node.IsTagged() {
			node.RegisterMethod = params.RegisterMethod
		}

		refused = takeAskedTags(owners, node, params.User, requestTags)
		if refused != nil {
			return
		}

		node.Expiry = s.takeoverExpiry(node, params.Expiry, regData.Expiry)

		// A login that leaves the node tagged turns key expiry off, and a
		// device a user takes back from its tags keeps it off, as on Tailscale
		// SaaS. Not seen there: a browser login onto a tagged node with key
		// expiry on. It is held to what a key does.
		if node.IsTagged() {
			node.KeyExpiryDisabled = true
		}

		s.judgeRoutes(prior.View(), node)

		candidate = node
		nodes.holdLoginName(prior, candidate)
	})

	if prior == nil {
		return types.NodeView{}, fmt.Errorf(
			"%w: %d",
			ErrNodeNotInNodeStore,
			params.ExistingNode.ID(),
		)
	}

	if refused != nil {
		return types.NodeView{}, refused
	}

	defer func() {
		if !errors.Is(err, hsdb.ErrCommitUnknown) {
			s.world.loginOver(candidate)
		}
	}()

	// Persist to database.
	// Explicitly select all node columns so GORM includes nil/zero-value fields
	// (see nodeUpdateColumns comment).
	//
	// AuthKeyID is excluded from nodeUpdateColumns (#2862: never persist a
	// possibly-deleted key's stale reference on the shared update path). But
	// when a re-auth untags a node it clears AuthKeyID to nil (above), and that
	// must persist or the node reloads bound to the tagged key after a restart. Writing NULL can never cause an FK error, so include
	// the column only in that clearing case; the other transitions keep the
	// #2862-safe column set untouched.
	updateColumns := append(slices.Clone(nodeUpdateColumns), "CreatedByUserID")
	if candidate.AuthKeyID == nil {
		updateColumns = append(updateColumns, "AuthKeyID")
	}

	stored, err := s.writeLogin(
		params.User,
		candidate,
		func(tx *gorm.DB) (bool, error) {
			err := writeLoginRow(tx, updateColumns, prior, candidate)
			if err != nil || !params.Approve {
				return false, err
			}

			return true, s.admit(tx, candidate)
		},
	)
	if err != nil {
		s.deviceWriteEnded(
			prior.MachineKey,
			prior.ID,
			&lostLogin{prior: prior, candidate: candidate},
			err,
		)

		return types.NodeView{}, err
	}

	updatedNodeView, err := s.publishRegistration(prior, candidate, stored)
	if err != nil {
		return types.NodeView{}, err
	}

	// Log completion
	if len(prior.Tags) > 0 {
		log.Trace().
			EmbedObject(updatedNodeView).
			Msg("Tagged node converted to user-owned")
	} else {
		log.Trace().
			EmbedObject(updatedNodeView).
			Msg("Node re-authorized")
	}

	return updatedNodeView, nil
}

func mergeRegistrationKey(n, prior, candidate *types.Node) {
	if !sameAuthKey(candidate, prior) && sameKeyRef(n, prior) {
		n.AuthKeyID, n.AuthKey = candidate.AuthKeyID, candidate.AuthKey
	}
}

func mergeFields(cur, was, want reflect.Value, skip ...string) {
	for i := range cur.NumField() {
		if slices.Contains(skip, cur.Type().Field(i).Name) {
			continue
		}

		if !reflect.DeepEqual(was.Field(i).Interface(), want.Field(i).Interface()) &&
			reflect.DeepEqual(cur.Field(i).Interface(), was.Field(i).Interface()) {
			cur.Field(i).Set(want.Field(i))
		}
	}
}

// publishRegistration merges a durable registration into the latest node, and with
// it what the registration stored of the other profiles of the device: a device has
// one decision, and one profile has its node key.
// The caller holds the node's row lock: expiry, ownership and row deletion cannot race,
// but map updates, sessions and user refreshes remain live during the SQL write.
func (s *State) publishRegistration(
	prior, candidate *types.Node,
	stored loginStored,
) (types.NodeView, error) {
	updates := s.loginUpdates(candidate, stored)
	updates[prior.ID] = s.registered(prior, candidate)

	snap := s.world.update(func(nodes *nodeEdit) {
		for id, fn := range updates {
			nodes.update(id, fn)
		}

		nodes.rowHas(prior.ID, candidate.GivenName)
	})

	node, ok := snap.GetNode(prior.ID)
	if !ok {
		return types.NodeView{}, fmt.Errorf(
			"%w: %d",
			ErrNodeNotInNodeStore,
			prior.ID,
		)
	}

	return s.storeSettled(node, candidate)
}

// registered gives a node what the registration that replaced prior by candidate
// stored, and keeps what reports, sessions and user refreshes changed since.
func (s *State) registered(prior, candidate *types.Node) UpdateNodeFunc {
	return func(n *types.Node) {
		was := types.Node{
			NodeKey: n.NodeKey, Hostinfo: n.Hostinfo, Tags: n.Tags, UserID: n.UserID,
		}

		n.NodeKey = candidate.NodeKey
		n.RegisterMethod = candidate.RegisterMethod
		n.Tags, n.UserID = candidate.Tags, candidate.UserID
		mergeRegistrationKey(n, prior, candidate)
		n.CreatedByUserID = candidate.CreatedByUserID
		n.Ephemeral = candidate.Ephemeral
		n.Expiry, n.KeyExpiryDisabled = candidate.Expiry, candidate.KeyExpiryDisabled
		n.AskRefused = candidate.AskRefused
		// The device's decision changes only under its registration lock,
		// which the registration holds.
		n.Approved = candidate.Approved
		n.IsOnline = new(n.ShouldBeOnline())

		// An unchanged owner already includes concurrent user refreshes.
		if n.UserID == nil {
			n.User = nil
		} else if n.User == nil || n.User.ID != *n.UserID {
			n.User = candidate.User
			for _, u := range s.Snapshot().Users() {
				if u.ID == *n.UserID {
					n.User = &u

					break
				}
			}
		}

		if n.Hostinfo != nil && prior.Hostinfo != nil && candidate.Hostinfo != nil {
			hi := n.Hostinfo.Clone()
			mergeFields(
				reflect.ValueOf(hi).Elem(),
				reflect.ValueOf(prior.Hostinfo).Elem(),
				reflect.ValueOf(candidate.Hostinfo).Elem(),
			)
			n.Hostinfo = hi
		} else if n.Hostinfo.Equal(prior.Hostinfo) {
			n.Hostinfo = candidate.Hostinfo
		}

		// The name and its auto-derived label follow the winning Hostinfo report.
		if n.Hostname == prior.Hostname &&
			(n.Hostinfo == nil || candidate.Hostinfo == nil || n.Hostinfo.Hostname == candidate.Hostinfo.Hostname) {
			n.Hostname = candidate.Hostname
			// Another node can have it since: made unique again, from its start. A
			// name that is not from a new hostname was given with the login.
			if n.GivenName == prior.GivenName &&
				candidate.GivenName != prior.GivenName {
				n.GivenName = candidate.GivenName
				if candidate.Hostname != prior.Hostname {
					n.GivenName = dnsname.SanitizeHostname(candidate.Hostname)
				}
			}
		}

		if n.DiscoKey == prior.DiscoKey {
			n.DiscoKey = candidate.DiscoKey
		}

		if slices.Equal(n.Endpoints, prior.Endpoints) {
			n.Endpoints = candidate.Endpoints
		}

		if n.LastSeen == nil || n.LastSeen.Before(*candidate.LastSeen) {
			n.LastSeen = candidate.LastSeen
		}

		// The login decided on its routes with its owner. A later moment, with
		// other users, decides again only on what a report changed since.
		if samePrefixes(n.AnnouncedRoutes(), candidate.AnnouncedRoutes()) &&
			samePrefixes(n.ApprovedRoutes, prior.ApprovedRoutes) &&
			samePrefixes(n.AutoApprovedRoutes, prior.AutoApprovedRoutes) {
			n.ApprovedRoutes = candidate.ApprovedRoutes
			n.AutoApprovedRoutes = candidate.AutoApprovedRoutes

			if len(n.AllApprovedRoutes()) == 0 {
				n.Unhealthy = false
			}
		} else {
			s.judgeRoutes(was.View(), n)
		}
	}
}

// storeSettled ends a registration that the row holds as stored and the graph
// as node. The caller holds the node's row lock.
func (s *State) storeSettled(
	node types.NodeView,
	stored *types.Node,
) (types.NodeView, error) {
	if timers := s.ephemeralTimers.Load(); timers != nil && node.IsEphemeral() {
		timers.Arm(node.ID())
	}

	// The graph settles what the row could not know: a suffix for a name that
	// another node holds, and routes that a report announced since.
	if node.GivenName() != stored.GivenName ||
		!sameApprovals(node, stored) {
		settled, err := s.persistNodeLocked(node)

		switch {
		case errors.Is(err, ErrNodeNotInNodeStore):
			return types.NodeView{}, err
		case err != nil:
			// The login is stored and in force, so it did not fail. The next
			// report of the node writes what its row lacks.
			log.Error().Err(err).EmbedObject(node).
				Msg("storing the name or routes that a login got")
		default:
			node = settled
		}
	}

	return node, nil
}

// createAndSaveNewNode creates a new node, allocates IPs, saves to DB, and adds it to memory.
// It preserves netinfo from an existing node if one is provided (for faster DERP connectivity).
func (s *State) createAndSaveNewNode(params newNodeParams) (types.NodeView, error) {
	// A NodeKey claim is exclusive per key, held until the row is inserted
	// and published: a re-auth rotating onto this key (applyAuthNodeUpdate,
	// reregisterNodeWithPAK, which claim it under the row lock) must not have
	// its index poisoned by a duplicate. The row lock is deliberately absent —
	// it would serialise every join behind every other and defeat the
	// group-commit batching; a staged re-auth is invisible to the snapshot
	// below, which is exactly why the claim has to cover the whole write.
	releaseClaim := sync.OnceFunc(s.lockNodeKey(params.NodeKey))
	defer releaseClaim()

	// Preserve NetInfo from existing node if available
	if params.Hostinfo != nil {
		params.Hostinfo.NetInfo = preserveNetInfo(
			params.ExistingNodeForNetinfo,
			types.NodeID(0),
			params.Hostinfo,
		)
	}

	// Enforce NodeKey uniqueness across machines. NodeKeys are public
	// (peers learn them from the netmap), so an authenticated party could
	// otherwise register a node carrying a victim's NodeKey, poisoning the
	// NodeKey index so the victim's MapRequest resolves to the
	// wrong node and is rejected by getAndValidateNode's MachineKey check
	// (a DoS). createAndSaveNewNode only runs for a machine that has no
	// existing node, so any current holder of this NodeKey is a different
	// machine; mirror the 1:1 binding getAndValidateNode enforces at poll
	// time and reject before allocating any resources.
	if s.nodeKeyTaken(params.NodeKey, params.MachineKey) {
		return types.NodeView{}, ErrNodeKeyInUse
	}

	// Prepare the node for registration
	nodeToRegister := types.Node{
		CreatedByUserID: new(params.User.ID),
		Hostname:        params.Hostname,
		MachineKey:      params.MachineKey,
		NodeKey:         params.NodeKey,
		DiscoKey:        params.DiscoKey,
		Hostinfo:        params.Hostinfo,
		LastSeen:        new(time.Now()),
		UpdatedAt:       time.Now(),
		IsOnline: new(
			false,
		), // Explicitly offline until [State.Connect] is called
		RegisterMethod: params.RegisterMethod,
		Expiry:         params.Expiry,
	}

	// Assign ownership based on PreAuthKey
	if params.PreAuthKey != nil {
		if params.PreAuthKey.IsTagged() {
			// Tagged nodes are owned by their tags, not a user.
			// UserID is intentionally left nil.
			nodeToRegister.Tags = params.PreAuthKey.Tags
			nodeToRegister.KeyExpiryDisabled = true
		} else {
			// USER-OWNED NODE
			nodeToRegister.UserID = &params.PreAuthKey.User.ID
			nodeToRegister.User = params.PreAuthKey.User
			nodeToRegister.Tags = nil
		}

		nodeToRegister.AuthKey = params.PreAuthKey.JoinKey()
		nodeToRegister.CreatedByUserID = keyUser(params.PreAuthKey)
		nodeToRegister.AuthKeyID = &params.PreAuthKey.ID

		nodeToRegister.Ephemeral = params.PreAuthKey.Ephemeral
		if params.RequestedTags != nil {
			nodeToRegister.Tags = params.RequestedTags
			nodeToRegister.UserID = nil
			nodeToRegister.User = nil
			nodeToRegister.KeyExpiryDisabled = true
		}
	} else {
		// Non-PreAuthKey registration (OIDC, CLI) - always user-owned
		nodeToRegister.UserID = &params.User.ID
		nodeToRegister.User = &params.User
		nodeToRegister.Tags = nil
	}

	// Process RequestTags (from tailscale up --advertise-tags) ONLY for non-PreAuthKey registrations.
	// Validate early before IP allocation to avoid resource leaks on failure.
	if params.PreAuthKey == nil && params.Hostinfo != nil &&
		len(params.Hostinfo.RequestTags) > 0 {
		// Validate all tags before applying - reject if any tag is not permitted
		refused := refusedTags(
			s.policyManager(),
			params.User.View(),
			params.Hostinfo.RequestTags,
		)
		if len(refused) > 0 {
			return types.NodeView{}, &TagsNotPermittedError{Tags: refused}
		}

		// All tags are approved - apply them
		approvedTags := params.Hostinfo.RequestTags
		if len(approvedTags) > 0 {
			// Sort a copy: approvedTags is the node's reported Hostinfo.
			nodeToRegister.Tags = slices.Compact(
				slices.Sorted(slices.Values(approvedTags)),
			)

			// Node is now tagged, so clear user ownership.
			// Tagged nodes are owned by their tags, not a user.
			nodeToRegister.UserID = nil
			nodeToRegister.User = nil

			nodeToRegister.KeyExpiryDisabled = true

			log.Info().
				Str(zf.NodeName, nodeToRegister.Hostname).
				Strs(zf.NodeTags, nodeToRegister.Tags).
				Msg("approved advertise-tags during registration")
		}
	}

	// Validate before saving
	err := validateNodeOwnership(&nodeToRegister)
	if err != nil {
		return types.NodeView{}, err
	}

	// Allocate new IPs
	ipv4, ipv6, err := s.ipAlloc.Next()
	if err != nil {
		return types.NodeView{}, fmt.Errorf("allocating IPs: %w", err)
	}

	nodeToRegister.IPv4 = ipv4
	nodeToRegister.IPv6 = ipv6

	// Seed GivenName from the sanitised raw hostname. [world.PutNode]
	// bumps on collision and falls back to "node" if the sanitised
	// result is empty (pure non-ASCII / punctuation input).
	if nodeToRegister.GivenName == "" {
		nodeToRegister.GivenName = dnsname.SanitizeHostname(nodeToRegister.Hostname)
	}

	name := nodeToRegister.GivenName
	profiles := s.Snapshot().profiles(params.MachineKey)

	// What the other nodes decide of this one is of one moment: a delete of the
	// device's last other node is before both or after both.
	s.world.update(func(nodes *nodeEdit) {
		s.decideAgain(name, profiles, false)(nodes, &nodeToRegister)
		nodes.holdName(nodeToRegister.GivenName, nameHolder{login: &nodeToRegister})
	})

	// Also if the write panics. A doubt keeps the name until it ends.
	defer func() {
		if !errors.Is(err, hsdb.ErrCommitUnknown) {
			s.world.loginOver(&nodeToRegister)
		}
	}()

	// Before the node is stored, for the owner this login gives it.
	s.judgeRoutes(types.NodeView{}, &nodeToRegister)

	if !s.stillTakes(params.MachineKey, params.actor(), 0) {
		s.ipAlloc.FreeIPs(nodeToRegister.IPs())

		return types.NodeView{}, ErrLoginNodeChanged
	}

	// New node - database first to get ID, then memory
	stored, err := s.writeLogin(
		params.LoginUser,
		&nodeToRegister,
		func(tx *gorm.DB) (bool, error) {
			if params.approves() {
				err := s.admit(tx, &nodeToRegister)
				if err != nil {
					return false, fmt.Errorf("approving the device: %w", err)
				}
			}

			// Omit the AuthKey association: only auth_key_id is persisted here, the
			// credential row is owned by the credential CRUD and must not be
			// upserted from this node's (possibly stale) in-memory copy (#2862).
			// Nor the User: gorm would insert it, on every join.
			err := tx.Omit("AuthKey", "User").Save(&nodeToRegister).Error
			if err != nil {
				return false, fmt.Errorf("saving node: %w", err)
			}

			if params.PreAuthKey != nil {
				err := hsdb.ClaimPreAuthKey(
					tx,
					params.PreAuthKey,
					!params.PreAuthKey.Reusable,
				)
				if err != nil {
					return false, fmt.Errorf("using pre auth key: %w", err)
				}
			}

			return params.approves(), nil
		},
	)
	if err != nil {
		s.joinEnded(&nodeToRegister, err)

		// The graph never had the node, and its row is rolled back. If it may
		// be there it holds its addresses, and a server does not start with two
		// nodes of one address.
		if !errors.Is(err, hsdb.ErrCommitUnknown) {
			s.ipAlloc.FreeIPs(nodeToRegister.IPs())
		}

		return types.NodeView{}, err
	}

	if s.nodeInserted != nil {
		s.nodeInserted()
	}

	node := s.world.PutNewNode(
		&nodeToRegister,
		s.loginUpdates(&nodeToRegister, stored),
		s.decideAgain(name, profiles, params.approves()),
	)

	// The published index now owns the claim. Release it before name repair
	// takes a row lock, since reauthentication takes those locks in reverse.
	releaseClaim()

	if node.GivenName() != nodeToRegister.GivenName {
		// The registration lock keeps every other decision on the device out.
		err := s.persistNode(node, "Approved")
		if err != nil {
			// The name is stored later, as what any node's row lacks. No later write
			// brings an approval, and the row has one that nobody gave the device as
			// it is now.
			if node.Approved() != nodeToRegister.Approved {
				s.doubt(
					device{machine: params.MachineKey},
					func(d *deviceDoubt) { d.decided = true },
				)
			}

			return node, fmt.Errorf("persisting resolved node name: %w", err)
		}
	}

	return node, nil
}

// refusedTags is what of tags a login by user may not give a node. A tag the
// policy gives to other tags or to autogroup:tagged is refused also when the
// node it takes over has such a tag: a login answers for itself, as Tailscale
// SaaS does for a user's auth key
// (servertest/testdata/steps/tag-tagged.hujson, tt-relogin).
func refusedTags(owners tagOwners, user types.UserView, tags []string) []string {
	var refused []string

	for _, tag := range tags {
		if !owners.UserCanHaveTag(user, tag) {
			refused = append(refused, tag)
		}
	}

	return refused
}

// takeAskedTags gives node, a private copy, the tags that a login of user asks for, and
// no others, or says why the login is refused.
func takeAskedTags(
	owners tagOwners,
	node *types.Node,
	user *types.User,
	asked []string,
) error {
	if tags := refusedTags(owners, user.View(), asked); len(tags) > 0 {
		return &TagsNotPermittedError{Tags: tags}
	}

	node.Hostinfo = cmp.Or(node.Hostinfo, &tailcfg.Hostinfo{})
	node.Hostinfo.RequestTags = slices.Clone(asked)

	err := types.ValidateHostinfo(node.Hostinfo)
	if err != nil {
		return err
	}

	processReauthTags(node, asked, user, node.Tags)

	node.AskRefused = false

	// The login that keeps the device makes it its user's, as on
	// Tailscale (tag-claim).
	if user != nil {
		node.CreatedByUserID = new(user.ID)
	}

	return nil
}

// processReauthTags handles tag changes during node re-authentication.
// It processes RequestTags from the client, which the user may give, and
// updates node tags accordingly.
func processReauthTags(
	node *types.Node,
	requestTags []string,
	user *types.User,
	oldTags []string,
) {
	wasAuthKeyTagged := node.AuthKey != nil && len(node.AuthKey.Tags) > 0

	logEvent := log.Debug().
		Uint64(zf.NodeID, uint64(node.ID)).
		Str(zf.NodeName, node.Hostname).
		Strs(zf.RequestTags, requestTags).
		Strs(zf.CurrentTags, node.Tags).
		Bool(zf.IsTagged, node.IsTagged()).
		Bool(zf.WasAuthKeyTagged, wasAuthKeyTagged)
	logEvent.Msg("processing RequestTags during reauth")

	// Empty RequestTags means untag node (transition to user-owned)
	if len(requestTags) == 0 {
		if node.IsTagged() {
			log.Info().
				Uint64(zf.NodeID, uint64(node.ID)).
				Str(zf.NodeName, node.Hostname).
				Strs(zf.RemovedTags, node.Tags).
				Str(zf.UserName, user.Name).
				Bool(zf.WasAuthKeyTagged, wasAuthKeyTagged).
				Msg("Reauth: removing all tags, returning node ownership to user")

			node.Tags = nil
			node.UserID = &user.ID
			node.User = user

			// The node is no longer tagged, so it must not keep a reference to
			// the tagged auth key. Clearing the reference is persisted via the
			// AuthKeyID column added to this path's write below. It stays
			// ephemeral, as on Tailscale SaaS.
			node.AuthKey = nil
			node.AuthKeyID = nil
		}

		return
	}

	newTags := slices.Compact(slices.Sorted(slices.Values(requestTags)))
	wasTagged := node.IsTagged()
	node.Tags = newTags

	// Tagged nodes are owned by their tags, not a user.
	node.UserID = nil
	node.User = nil

	if !wasTagged {
		log.Info().
			Uint64(zf.NodeID, uint64(node.ID)).
			Str(zf.NodeName, node.Hostname).
			Strs(zf.NewTags, newTags).
			Str(zf.OldUser, user.Name).
			Msg("Reauth: applying tags, transferring node to tagged-devices")
	} else {
		log.Info().
			Uint64(zf.NodeID, uint64(node.ID)).
			Str(zf.NodeName, node.Hostname).
			Strs(zf.OldTags, oldTags).
			Strs(zf.NewTags, newTags).
			Msg("Reauth: updating tags on already-tagged node")
	}
}

// HandleNodeFromAuthPath handles node registration through authentication flow (like OIDC).
func (s *State) HandleNodeFromAuthPath(
	authID types.AuthID,
	userID types.UserID,
	expiry *time.Time,
	registrationMethod string,
) (types.NodeView, error) {
	nv, _, err := s.HandleNodeFromAuthPathBy(
		context.Background(),
		authID,
		nil,
		userID,
		expiry,
		registrationMethod,
	)

	return nv, err
}

// HandleNodeFromAuthPathBy is [State.HandleNodeFromAuthPath] that also
// returns the user it registered the node to, as the registration read it: the
// maker of a tagged node, which names no user of its own. It is invalid when
// the registration did not get as far as reading the user. req is the
// request the caller read as authID, or nil to read it here; ctx ends a wait
// for another answer's claim, see [State.claimAuthRequest]. A failure before
// the node is made is the registration's own error, and leaves the verdict to
// another answer or to the timeout; one after it returns the node with the
// error, and the machine is told the node.
func (s *State) HandleNodeFromAuthPathBy(
	ctx context.Context,
	authID types.AuthID,
	req *types.AuthRequest,
	userID types.UserID,
	expiry *time.Time,
	registrationMethod string,
) (types.NodeView, types.UserView, error) {
	// An OIDC token's expiry arrives here without passing handleRegister.
	if expiry != nil {
		utc, err := types.ValidateExpiry(*expiry)
		if err != nil {
			return types.NodeView{}, types.UserView{}, err
		}

		expiry = &utc
	}

	// Claimed, the login is this approval's to decide: another approval
	// waits for how it ends, and expiry decides it only if it fails.
	regEntry, err := s.claimAuthRequest(ctx, authID, req)
	if err != nil {
		return types.NodeView{}, types.UserView{}, err
	}

	var by *types.User

	nv, err := s.registerAuthRequest(
		authID,
		regEntry,
		userID,
		expiry,
		registrationMethod,
		&by,
		nil,
	)

	return nv, by.View(), err
}

// registerAuthRequest is [State.HandleNodeFromAuthPath] under the claim of
// regEntry: it delivers the verdict, or releases the claim when it fails.
//
// mayFinish is nil for a person. Else nobody looks at the login: it adds no device, and
// mayFinish can refuse it once the locks of its write are held.
func (s *State) registerAuthRequest(
	authID types.AuthID,
	regEntry *types.AuthRequest,
	userID types.UserID,
	expiry *time.Time,
	registrationMethod string,
	by **types.User,
	mayFinish func() error,
) (types.NodeView, error) {
	// An administrator who registers a device by hand has reviewed it.
	approve := registrationMethod == util.RegisterMethodCLI

	delivered := false

	defer func() {
		if !delivered {
			s.releaseAuthRequest(authID, regEntry)
		}
	}()

	if s.authRequestClaimed != nil {
		s.authRequestClaimed()
	}

	if !regEntry.IsRegistration() {
		return types.NodeView{}, ErrAuthRequestKind
	}

	regData := regEntry.RegistrationData()

	// Hostname is the raw hostname the registering node reported, as
	// [registrationDataFromRequest] cached it. Build the initial Hostinfo
	// from the cached client-supplied Hostinfo (or an empty stub if the
	// client did not send one).
	hostname := regData.Hostname

	hostinfo := &tailcfg.Hostinfo{}
	if regData.Hostinfo != nil {
		hostinfo = regData.Hostinfo.Clone()
	}

	hostinfo.Hostname = hostname

	// Lookup existing nodes
	machineKey := regData.MachineKey

	err := s.askFirst(device{machine: machineKey})
	if err != nil {
		return types.NodeView{}, err
	}

	// Serialise registration for this machine so concurrent auth callbacks
	// resolve to a single node rather than racing the find-then-create section.
	defer s.lockRegistration(machineKey)()

	s.policyMu.RLock()
	defer s.policyMu.RUnlock()

	s.ownersMu.RLock()

	unlockOwners := sync.OnceFunc(s.ownersMu.RUnlock)
	defer unlockOwners()

	err = s.settleDevice(device{machine: machineKey})
	if err != nil {
		return types.NodeView{}, err
	}

	// Get the user
	user, err := s.db.GetUserByID(userID)
	if err != nil {
		return types.NodeView{}, fmt.Errorf("finding user: %w", err)
	}

	*by = user

	// Create logger with common fields for all auth operations
	logger := log.With().
		Str(zf.RegistrationID, authID.String()).
		Str(zf.UserName, user.Name).
		Str(zf.MachineKey, machineKey.ShortString()).
		Str(zf.Method, registrationMethod).
		Logger()

	// Common params for update operations
	updateParams := authNodeUpdateParams{
		Approve:        approve,
		RegData:        regData,
		Hostname:       hostname,
		User:           user,
		Expiry:         expiry,
		RegisterMethod: registrationMethod,
		MayFinish:      mayFinish,
	}

	var finalNode types.NodeView

	err = s.takeOver(func() (types.NodeID, error) {
		var exists bool

		updateParams.ExistingNode, exists = s.LoginNode(machineKey, user.View())
		if !exists && mayFinish != nil {
			return 0, errWaitingLoginMoved
		}

		if !exists {
			finalNode, err = s.createNewNodeFromAuth(
				logger,
				user,
				regData,
				hostname,
				hostinfo.Clone(), // the turn puts network facts in it
				expiry,
				registrationMethod,
				approve,
				s.siblingNode(machineKey, logger),
			)

			return 0, err
		}

		finalNode, err = s.applyAuthNodeUpdate(updateParams)

		return updateParams.ExistingNode.ID(), err
	})
	if err != nil && !finalNode.Valid() {
		return finalNode, err
	}

	// The row and graph now agree on the owner. User refreshes have their own lock.
	unlockOwners()

	// The entry stays cached so a follow-up that looks it up after this
	// still reads the verdict.
	regEntry.Deliver(types.AuthVerdict{Node: finalNode})

	delivered = true

	// The login may have created the user (OIDC), which the policy must see.
	s.refreshUsersAfterRegistration(finalNode, user)

	return finalNode, err
}

// refreshUsersAfterRegistration refreshes the policy's users once a
// registration has committed node. A failure is logged, not returned: the
// node exists, so failing the request would have the client retry a
// registration that already happened (D29). The next user change refreshes
// again.
//
// user is what the login's own write read last ([State.writeLogin]). While the
// world lists the same content, as for nearly every login, there is nothing to
// publish, and no login waits here for the others' reads. The node took its copy
// from that list as it was committed, and whoever changes the user later
// publishes that.
func (s *State) refreshUsersAfterRegistration(
	node types.NodeView,
	user *types.User,
) {
	if !s.policyUsersStale.Load() && slices.ContainsFunc(
		s.Snapshot().Users(),
		func(listed types.User) bool {
			return listed.ID == user.ID && sameUserForNodes(listed, *user)
		},
	) {
		return
	}

	err := s.refreshUser(types.UserID(user.ID))
	if err != nil {
		s.policyUsersStale.Store(true)
		log.Error().
			Err(err).
			EmbedObject(node).
			Msg("refreshing policy users after registration; the policy sees the new user on the next user change")
	}
}

// writeLogin is [hsdb.Write] for the write of a login to node, which then reads user, the
// login's copy, again in the same transaction: a change that committed since the
// login began is seen, though its writer may not have published it yet.
func (s *State) writeLogin(
	user *types.User,
	node *types.Node,
	write func(tx *gorm.DB) (approves bool, err error),
) (loginStored, error) {
	return hsdb.Write(s.deviceDB(), func(tx *gorm.DB) (loginStored, error) {
		parted, err := s.partNodeKey(tx, node)
		if err != nil {
			return loginStored{}, err
		}

		approves, err := write(tx)
		stored := loginStored{approves: approves, parted: parted}

		refusal := hsdb.NodeRefusal(err)
		if refusal != nil {
			// A deletion that ended without an answer committed since the key or
			// the user was read.
			err = fmt.Errorf("%w: %w", refusal, err)
		}

		if err != nil || user == nil {
			return stored, err
		}

		current, err := hsdb.GetUserByID(tx, types.UserID(user.ID))
		if err != nil {
			// PostgreSQL stores nothing of a transaction that had an error.
			return stored, fmt.Errorf("reading the user of the login: %w", err)
		}

		*user = *current

		return stored, nil
	})
}

// writeLoginRow gives the row of prior what a login made of it, and candidate
// the time by which [lostLogin.stored] knows the row again.
func writeLoginRow(tx *gorm.DB, columns []string, prior, candidate *types.Node) error {
	// Later than what the row has, whatever the clock says, in the microseconds that
	// PostgreSQL keeps.
	now, next := time.Now(), prior.UpdatedAt.Add(time.Microsecond)
	if now.Before(next) {
		now = next
	}

	candidate.UpdatedAt = now.Truncate(time.Microsecond)

	result := tx.
		Select(append(slices.Clip(columns), "NodeKey", "UpdatedAt")).
		Updates(nodeRow(candidate, prior))
	if result.Error != nil {
		return fmt.Errorf("saving node: %w", result.Error)
	}

	if result.RowsAffected == 0 {
		return ErrNodeNotInNodeStore
	}

	return nil
}

// createNewNodeFromAuth creates a new node during auth callback.
// This is used for both new registrations and when a machine already has a node
// for a different user.
func (s *State) createNewNodeFromAuth(
	logger zerolog.Logger,
	user *types.User,
	regData *types.RegistrationData,
	hostname string,
	validHostinfo *tailcfg.Hostinfo,
	expiry *time.Time,
	registrationMethod string,
	approve bool,
	existingNodeForNetinfo types.NodeView,
) (types.NodeView, error) {
	logger.Debug().
		Interface("expiry", expiry).
		Msg("Registering new node from auth callback")

	return s.createAndSaveNewNode(newNodeParams{
		Approve:                approve,
		User:                   *user,
		LoginUser:              user,
		MachineKey:             regData.MachineKey,
		NodeKey:                regData.NodeKey,
		DiscoKey:               regData.DiscoKey,
		Hostname:               hostname,
		Hostinfo:               validHostinfo,
		Expiry:                 s.loginExpiry(expiry, regData.Expiry),
		RegisterMethod:         registrationMethod,
		ExistingNodeForNetinfo: existingNodeForNetinfo,
	})
}

// pakReregister reports whether re-registering n with pak at now logs it in
// (true) or only wakes it (false). As on Tailscale SaaS, the machine and node
// keys prove a node's identity and a pre-auth key only authorises a new node
// key. Under its own, unexpired node key the node only wakes, whatever key it
// sends: tsnet programs, containerboot and a --config auth key send theirs on
// every start, and it may be spent, expired, revoked, another node's or carry
// other tags. That key is not judged, not spent and changes nothing (see
// reregisterNodeWithPAK). A new node key needs a valid key that speaks for
// the node; an expired node is asked for one first.
//
// It is a pure function of the node, and mayTake of whether the key may take
// it ([mayTake]), so the write can decide again on the node it actually
// replaces.
func pakReregister(
	n types.NodeView,
	pak *types.PreAuthKey,
	nodeKey key.NodePublic,
	mayTake bool,
	now time.Time,
) (bool, error) {
	if n.NodeKey() == nodeKey {
		if n.IsExpiredAt(now) {
			return false, ErrNodeKeyExpired
		}

		return false, nil
	}

	err := pak.ValidAt(now)
	if err != nil {
		return false, err
	}

	if !mayTake {
		return false, ErrLoginNodeChanged
	}

	return true, nil
}

// HandleNodeFromPreAuthKey registers the client of machineKey with the auth
// key it sends: it wakes the node its node key names, or logs in. With
// [ErrNodeKeyExpired] it returns the expired node.
func (s *State) HandleNodeFromPreAuthKey(
	regReq tailcfg.RegisterRequest,
	machineKey key.MachinePublic,
) (types.NodeView, error) {
	err := s.askFirst(device{machine: machineKey})
	if err != nil {
		return types.NodeView{}, err
	}

	// Serialise registration for this machine so concurrent restarts resolve
	// to a single node rather than racing the find-then-create section.
	defer s.lockRegistration(machineKey)()

	s.policyMu.RLock()
	defer s.policyMu.RUnlock()

	s.ownersMu.RLock()

	unlockOwners := sync.OnceFunc(s.ownersMu.RUnlock)
	defer unlockOwners()

	err = s.settleDevice(device{machine: machineKey})
	if err != nil {
		return types.NodeView{}, err
	}

	pak, keyErr := s.GetPreAuthKey(regReq.Auth.AuthKey)

	// Only of a key that is not there: another error says nothing of the key.
	gone := errors.Is(keyErr, hsdb.ErrPreAuthKeyFailedToParse) ||
		errors.Is(keyErr, gorm.ErrRecordNotFound)
	if keyErr != nil && !gone {
		return types.NodeView{}, keyErr
	}

	if gone {
		_, restarts := restartingNode(s.Snapshot(), machineKey, regReq.NodeKey)
		if !restarts {
			return types.NodeView{}, keyErr
		}

		// A node that restarts needs no key, so one deleted since, as with
		// its user, does not stop it. This one is nobody's and logs nothing in.
		pak = &types.PreAuthKey{Reusable: true, Revoked: &time.Time{}}
	}

	// Other machines may log in with the same key at once. Of a single-use key
	// the claim in the login's transaction then lets one through and answers
	// the others that it is used ([hsdb.ClaimPreAuthKey]).
	var (
		finalNode types.NodeView
		loginUser *types.User
	)

	err = s.takeOver(func() (types.NodeID, error) {
		// A write marks the key and reads its user again, so each turn has its own:
		// a restart can end as a login.
		turn := *pak
		if pak.User != nil {
			turn.User = new(*pak.User)
		}

		existing, exists := s.nodeForKey(machineKey, &turn, regReq.NodeKey)

		finalNode, loginUser, err = s.registerNodeWithPAK(
			existing,
			&turn,
			regReq,
			machineKey,
		)
		if !exists {
			return 0, err
		}

		return existing.ID(), err
	})

	// A user's keys go with the user.
	if errors.Is(err, hsdb.ErrUserNotFound) && !pak.IsTagged() {
		return types.NodeView{}, fmt.Errorf("%w: %w", hsdb.ErrPreAuthKeyNotFound, err)
	}

	// The node went away or changed its node key meanwhile, so this was a login:
	// what refused it is the stand-in, and the client's key is not there.
	_, refused := errors.AsType[types.PAKError](err)
	if gone && refused {
		return types.NodeView{}, keyErr
	}

	if err != nil {
		return finalNode, err
	}

	// The row and graph now agree on the owner. User refreshes have their own lock.
	unlockOwners()

	if loginUser != nil {
		s.refreshUsersAfterRegistration(finalNode, loginUser)
	}

	return finalNode, nil
}

// registerNodeWithPAK logs existing in with pak, wakes it, or makes a new node
// when existing is not valid. It also returns the user of a login as its write read
// them: nil for a restart, and for a key of no user.
func (s *State) registerNodeWithPAK(
	existing types.NodeView,
	pak *types.PreAuthKey,
	regReq tailcfg.RegisterRequest,
	machineKey key.MachinePublic,
) (types.NodeView, *types.User, error) {
	requestedTags, tagsErr := s.requestedTagsForPreAuthKey(regReq.Hostinfo, pak)

	// This decision is only an early reject that keeps a key error ahead of
	// ErrNodeKeyInUse. An in-place re-registration decides again in the
	// commit, on the node it replaces; see reregisterNodeWithPAK.
	var err error

	reauth := true
	if existing.Valid() {
		reauth, err = pakReregister(
			existing,
			pak,
			regReq.NodeKey,
			true, // as nodeForKey chose it
			time.Now(),
		)
	} else {
		err = pak.Validate()
	}

	// As on Tailscale SaaS, a key is refused once one of its tags leaves the
	// policy; it stays valid, and the nodes that hold the tag keep it. A
	// wake-up does not use the key.
	if tag, undefined := s.policyManager().UndefinedTag(pak.Tags); err == nil &&
		reauth && undefined {
		err = types.PAKError("key tagged with non-existent tag: " + tag)
	}

	// A wake-up writes no tags, so the tags it asks for are not refused.
	if requestedTagsErrorTakesPrecedence(tagsErr, err, reauth) {
		return types.NodeView{}, nil, tagsErr
	}

	if errors.Is(err, ErrNodeKeyExpired) {
		return existing, nil, err
	}

	if err != nil {
		return types.NodeView{}, nil, err
	}

	// Preserve the raw hostname as reported by the client. Sanitisation
	// for the DNS label lives on node.GivenName, not on node.Hostname;
	// see HOSTNAME.md.
	var hostname string
	if regReq.Hostinfo != nil {
		hostname = regReq.Hostinfo.Hostname
	}

	// Ensure we have valid hostinfo
	validHostinfo := cmp.Or(regReq.Hostinfo.Clone(), &tailcfg.Hostinfo{})

	log.Debug().
		Caller().
		Str(zf.NodeName, hostname).
		Str(zf.MachineKey, machineKey.ShortString()).
		Str(zf.NodeKey, regReq.NodeKey.ShortString()).
		Str(zf.UserName, pak.Username()).
		Msg("Registering node with pre-auth key")

	if existing.Valid() {
		return s.reregisterNodeWithPAK(
			existing,
			pak,
			requestedTags,
			regReq,
			machineKey,
			hostname,
			validHostinfo,
		)
	}

	// For tags-only keys the user is empty: createAndSaveNewNode takes the
	// owner from the key.
	var pakUser types.User
	if pak.User != nil {
		pakUser = *pak.User
	}

	node, err := s.createAndSaveNewNode(newNodeParams{
		User:       pakUser,
		LoginUser:  pak.User,
		MachineKey: machineKey,
		NodeKey:    regReq.NodeKey,
		// DiscoKey not available in RegisterRequest
		DiscoKey:               key.DiscoPublic{},
		Hostname:               hostname,
		Hostinfo:               validHostinfo,
		Expiry:                 s.loginExpiry(nil, &regReq.Expiry),
		RegisterMethod:         util.RegisterMethodAuthKey,
		PreAuthKey:             pak,
		RequestedTags:          requestedTags,
		ExistingNodeForNetinfo: s.siblingNode(machineKey, log.Logger),
	})
	if err != nil {
		return node, nil, fmt.Errorf("creating new node: %w", err)
	}

	return node, pak.User, nil
}

// reregisterNodeWithPAK updates an existing node in place for a pre-auth key
// re-registration: authorise a private candidate, persist it and consume the
// key in one transaction, then publish the committed identity.
//
// The caller's lookup view goes stale before the writer runs: an
// admin or logout expiry, a node key reconcile, a retag or a deletion can land
// in between, and the key or the node can expire. So the writer decides
// whether the key must be valid on the node it replaces, at its own clock, and
// leaves the node untouched when it is not. existingNode is used only
// for its ID and for logging. [ErrNodeKeyExpired] comes with the node that is
// expired. The user is that of [State.registerNodeWithPAK].
func (s *State) reregisterNodeWithPAK(
	existingNode types.NodeView,
	pak *types.PreAuthKey,
	requestedTags []string,
	regReq tailcfg.RegisterRequest,
	machineKey key.MachinePublic,
	hostname string,
	validHostinfo *tailcfg.Hostinfo,
) (types.NodeView, *types.User, error) {
	log.Trace().
		Caller().
		Str(zf.NodeName, existingNode.Hostname()).
		Uint64(zf.NodeID, existingNode.ID().Uint64()).
		Str(zf.MachineKey, machineKey.ShortString()).
		Str(zf.NodeKey, existingNode.NodeKey().ShortString()).
		Str(zf.UserName, pak.Username()).
		Msg("Node re-registering with existing machine key and user, updating in place")

	// prior is the staging baseline for preserving concurrent map updates.
	var (
		prior, candidate *types.Node
		authErr          error
		reauth           bool
	)

	// Held through publication so a concurrent persistNode cannot overwrite
	// the durable registration with the old identity still in memory.
	unlock, err := s.lockRow(existingNode.ID())
	if err != nil {
		return types.NodeView{}, nil, err
	}
	defer unlock()

	// Claim the rotated key across the staged write: a fresh registration
	// claiming it must finish its insert first, so the check below sees it.
	defer s.lockNodeKey(regReq.NodeKey)()

	// Re-registration rotates the NodeKey to the client-supplied value.
	// Enforce the same 1:1 NodeKey<->MachineKey binding the auth path
	// (applyAuthNodeUpdate) and poll-time validation enforce: a NodeKey
	// already bound to a different machine must not be claimed here, or a
	// re-registering node could rotate its key to a victim's and poison the
	// NodeKey index, denying the victim service.
	// Check under the row lock and the keyed claim, after earlier claims of this
	// key — re-authentications and fresh inserts alike — have published.
	if s.nodeKeyTaken(regReq.NodeKey, machineKey) {
		return types.NodeView{}, nil, ErrNodeKeyInUse
	}

	s.world.update(func(nodes *nodeEdit) {
		var ok bool

		// A retried batch runs this again: set every result on each run.
		candidate, authErr, reauth = nil, nil, false

		prior, ok = nodes.Get(existingNode.ID())
		if !ok {
			return
		}

		node := prior.Clone()
		// One clock read, so the whole mutation is decided at one instant.
		now := time.Now()

		// The node was chosen from an older snapshot: the rule is asked again
		// here. The row lock keeps the answer until the login is published.
		reauth, authErr = pakReregister(
			node.View(),
			pak,
			regReq.NodeKey,
			mayTake(s.policyManager(), keyActor(pak), node.View()) &&
				s.stillTakes(node.MachineKey, keyActor(pak), node.ID),
			now,
		)
		if authErr != nil {
			return
		}

		// A client that was not restarted since it joined sends its auth key
		// with every request, so also when it only asks for an expiry.
		if !reauth && !regReq.Expiry.IsZero() {
			authErr = askExpiry(node, regReq.NodeKey, regReq.Expiry)
			if authErr != nil {
				return
			}
		}

		nodes.setHostname(node, hostname)

		// TODO(kradalby): We should ensure we use the same hostinfo and node merge semantics
		// when a node re-registers as we do when it sends a map request (UpdateNodeFromMapRequest).

		// Preserve NetInfo from existing node when re-registering. A copy
		// per run: a retried run must start from the request, not from
		// what an earlier run wrote into it.
		hostinfo := validHostinfo.Clone()
		hostinfo.NetInfo = preserveNetInfo(prior.View(), prior.ID, validHostinfo)

		// This is no login: the map request that follows is judged by what the
		// client asked for before ([State.judgeAskedTags]).
		if !reauth {
			hostinfo.RequestTags = prior.RequestTags()
		}

		node.Hostinfo = hostinfo

		// Preserve online state during re-registration so a live node does
		// not appear offline before the client restarts its map stream.
		node.LastSeen = new(now)

		if !reauth {
			s.judgeRoutes(prior.View(), node)

			candidate = node
			nodes.holdLoginName(prior, candidate)

			return
		}

		node.NodeKey = regReq.NodeKey
		node.AskRefused = false

		node.RegisterMethod = util.RegisterMethodAuthKey

		node.Expiry = s.takeoverExpiry(node, nil, &regReq.Expiry)

		// A login gives the node its tags, as on Tailscale SaaS: the key's, or
		// those it was allowed to request instead. It replaces what an admin
		// set since, also with the key the node joined with; a restart under
		// the node's own key does not get here.
		tags := pak.Tags
		if requestedTags != nil {
			tags = requestedTags
		}

		switch {
		case len(tags) > 0:
			node.Tags = tags
			node.UserID = nil
			node.User = nil
		case node.IsTagged():
			// A user's key takes the node back as that user's device. It
			// stays ephemeral, and key expiry stays as it was.
			node.Tags = nil
			node.UserID = &pak.User.ID
			node.User = pak.User
		}

		// A login that leaves the node tagged turns key expiry off, whatever
		// key gave the tags, as on Tailscale SaaS. An admin may turn it on
		// again.
		if node.IsTagged() {
			node.KeyExpiryDisabled = true
		}

		node.AuthKey = pak.JoinKey()
		node.AuthKeyID = &pak.ID
		node.CreatedByUserID = keyUser(pak)

		s.judgeRoutes(prior.View(), node)

		candidate = node
		nodes.holdLoginName(prior, candidate)
	})

	// A nil prior means the writer never saw the node (deleted), so nothing
	// was decided and nothing may be persisted.
	if prior == nil {
		return types.NodeView{}, nil, fmt.Errorf(
			"%w: %d",
			ErrNodeNotInNodeStore,
			existingNode.ID(),
		)
	}

	if authErr != nil {
		log.Debug().
			Caller().
			Uint64(zf.NodeID, existingNode.ID().Uint64()).
			Str(zf.MachineKey, machineKey.ShortString()).
			Uint64(zf.AuthKeyID, pak.ID).
			Err(authErr).
			Msg("Re-registration needs a valid auth key when it applies, rejecting")

		if errors.Is(authErr, ErrNodeKeyExpired) {
			return prior.View(), nil, authErr
		}

		return types.NodeView{}, nil, authErr
	}

	defer func() {
		if !errors.Is(err, hsdb.ErrCommitUnknown) {
			s.world.loginOver(candidate)
		}
	}()

	// A restart needs no key, so nor the key's user, who may be deleted by now.
	var user *types.User
	if reauth {
		user = pak.User
	}

	stored, err := s.persistPAKReregistration(prior, candidate, pak, user, reauth)
	if err != nil {
		s.deviceWriteEnded(
			prior.MachineKey,
			prior.ID,
			&lostLogin{prior: prior, candidate: candidate},
			err,
		)

		return types.NodeView{}, nil, fmt.Errorf(
			"writing node to database: %w",
			err,
		)
	}

	updatedNodeView, err := s.publishRegistration(prior, candidate, stored)
	if err != nil {
		return types.NodeView{}, nil, err
	}

	// The time it asked for can have passed.
	if updatedNodeView.IsExpired() {
		s.clearSSHCheckAuthForNode(updatedNodeView.ID())
	}

	log.Trace().
		Caller().
		Str(zf.NodeName, updatedNodeView.Hostname()).
		Uint64(zf.NodeID, updatedNodeView.ID().Uint64()).
		Str(zf.MachineKey, machineKey.ShortString()).
		Str(zf.NodeKey, updatedNodeView.NodeKey().ShortString()).
		Str(zf.UserName, pak.Username()).
		Msg("Node re-authorized")

	return updatedNodeView, user, nil
}

// persistPAKReregistration writes a staged pre-auth key re-registration in
// one transaction: the node row, its key reference when the key
// re-authenticated it, and a single-use key's consumption.
func (s *State) persistPAKReregistration(
	prior, candidate *types.Node,
	pak *types.PreAuthKey,
	user *types.User,
	reauth bool,
) (loginStored, error) {
	return s.writeLogin(user, candidate, func(tx *gorm.DB) (bool, error) {
		// Explicitly select all node columns so GORM includes nil/zero-value fields
		// (see nodeUpdateColumns comment). AuthKeyID is excluded on MapRequest
		// so a deleted key's stale reference is not persisted, but
		// re-registration presents a key just loaded from the database, so
		// its ID must be persisted here — otherwise a restart reloads the old
		// key and any key-scoped property (e.g. Ephemeral) silently reverts.
		// A wake-up keeps the prior key, which may have been deleted (#2862).
		reregColumns := nodeUpdateColumns
		if reauth {
			reregColumns = append(
				slices.Clone(nodeUpdateColumns),
				"AuthKeyID",
				"CreatedByUserID",
			)
		} else if s.isBehind(prior.ID) {
			// As in [State.writeRowLocked].
			reregColumns = append(slices.Clone(nodeUpdateColumns), "CreatedByUserID")
		}

		err := writeLoginRow(tx, reregColumns, prior, candidate)
		if err != nil {
			return false, err
		}

		// Only mark the key used on the *first* registration. On
		// re-registration the same key is already used and the
		// atomic compare-and-set in [hsdb.ClaimPreAuthKey] would otherwise
		// reject it as "authkey already used", locking out containers
		// that restart with the same one-shot key.
		if reauth {
			err := hsdb.ClaimPreAuthKey(tx, pak, shouldConsumePreAuthKey(pak))
			if err != nil {
				return false, fmt.Errorf("using pre auth key: %w", err)
			}

			// As on Tailscale SaaS, a new login with a pre-approved key
			// approves the device again. A restart with the same node key
			// is not a login and keeps the decision.
			if pak.Preapproved {
				return true, s.admit(tx, candidate)
			}
		}

		return false, nil
	})
}

// UpdatePolicyManagerUsersForTest loads the database's users into memory,
// for tests that create users with CreateUserForTest().
func (s *State) UpdatePolicyManagerUsersForTest() error {
	return s.refreshUsers()
}

// PingDB checks if the database connection is healthy.
func (s *State) PingDB(ctx context.Context) error {
	return s.db.PingDB(ctx)
}

// isAutoDerivedGivenName recognizes the hostname label and its bounded collision suffix.
func isAutoDerivedGivenName(given, hostname string) bool {
	base := dnsname.SanitizeHostname(hostname)
	if given == base {
		return true
	}

	_, suffix, ok := strings.CutLast(given, "-")
	if !ok {
		return false
	}

	n, err := strconv.Atoi(suffix)
	if err != nil {
		return false
	}

	if given == bumpedLabel(base, n) {
		return true
	}

	// Keep following labels generated before cut-point hyphens were trimmed.
	suffix = "-" + strconv.Itoa(n)

	return given == base[:min(len(base), util.LabelHostnameLength-len(suffix))]+suffix
}

// UpdateNodeFromMapRequest is the sync point where Hostinfo changes,
// endpoint updates, and route advertisements from a [tailcfg.MapRequest]
// land in memory, and in the database when they are worth persisting.
//
// Every request is handled on its own, so an older one can come here after a
// newer one, which the client then takes as delivered. One the client gave up
// on, as ctx says, is refused, so that it cannot put back what the newer one
// replaced; the client sends its state again after it.
//
// When a field is added to a MapRequest that is stored on the node, also add
// it to [types.Node.PeerChangeFromMapRequest], [types.Node.ApplyPeerChange],
// and (if the policy reads it) [types.NodeView.HasPolicyChange].
func (s *State) UpdateNodeFromMapRequest(
	ctx context.Context,
	id types.NodeID,
	req tailcfg.MapRequest,
) error {
	log.Trace().
		Caller().
		Uint64(zf.NodeID, id.Uint64()).
		EmbedObject(zlog.MapRequest(&req)).
		Msg("Processing MapRequest for node")

	var (
		delta       mapRequestDelta
		routeChange bool
		updateErr   error
	)

	// Other tags than the client asked for last can change the owner: under the
	// locks that a login holds too.
	tagsHeld := false

	if node, ok := s.GetNodeByID(id); ok && asksOtherTags(node, req.Hostinfo) {
		// A login of the device can have chosen its node, and take the node key of
		// this request from that one.
		defer s.lockRegistration(node.MachineKey())()

		s.policyMu.RLock()
		defer s.policyMu.RUnlock()

		s.ownersMu.RLock()
		defer s.ownersMu.RUnlock()

		unlock, err := s.lockRow(id)
		if err != nil {
			return err
		}
		defer unlock()

		tagsHeld = true
	}

	// Only for the debug line below; a concurrent writer can move it too.
	prevPrimaries := s.Snapshot().PrimariesRev()

	// We need to ensure we update the node as it is in memory at the time of
	// the request.
	snap := s.world.update(func(nodes *nodeEdit) {
		// A retried batch runs this again: set every result on each run.
		updateErr, delta, routeChange = nil, mapRequestDelta{}, false

		stored, ok := nodes.Get(id)
		if !ok {
			updateErr = fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, id)
			return
		}
		// A login that memory lacks may have replaced the key of this request.
		// Asked here, so that no doubt ends without what a report changed.
		if s.stillInDoubt(deviceOf(stored.MachineKey, id)) {
			updateErr = ErrDeviceUnsure
			return
		}
		// Noise authentication precedes this write; reauthentication may have replaced its key.
		if stored.NodeKey != req.NodeKey {
			updateErr = ErrNodeKeyChanged
			return
		}

		// Here, not before: a newer request may have come while this waited.
		err := ctx.Err()
		if err != nil {
			updateErr = fmt.Errorf("map request: %w", err)
			return
		}

		otherTags := asksOtherTags(stored.View(), req.Hostinfo)
		if otherTags && !tagsHeld {
			updateErr = errAskedTagsMoved
			return
		}

		// This closed mutation replaces every reference it changes. The
		// unchanged immutable fields, including routes, stay shared.
		current := *stored
		currentNode := &current

		delta = mapRequestDeltaOf(currentNode, req)
		if delta.persistWorthy {
			currentNode.ReportGen = s.reportSeq.Add(1)
		}

		hostinfoToStore := delta.hostinfoChanged || delta.derpChanged

		currentNode.ApplyPeerChange(&delta.peerChange)

		// Peers read it as [tailcfg.Node.Cap]; a repeated version leaves
		// the node rendering the same and wakes nobody.
		currentNode.CapVer = req.Version

		if hostinfoToStore {
			// The snapshot outlives the request; deep-copy so its slices and NetInfo are never shared.
			currentNode.Hostinfo = delta.hostinfo.Clone()
		}

		if delta.renamed {
			nodes.setHostname(currentNode, delta.hostinfo.Hostname)
		}

		if otherTags {
			s.judgeAskedTags(currentNode, req.Hostinfo.RequestTags)
		}

		// Every report comes here.
		if delta.routesChanged || otherTags {
			routeChange = s.judgeRoutes(stored.View(), currentNode)
		}

		nodes.Set(id, currentNode)
	})

	if errors.Is(updateErr, errAskedTagsMoved) {
		return s.UpdateNodeFromMapRequest(ctx, id, req)
	}

	if updateErr != nil {
		return updateErr
	}

	updatedNode, ok := snap.GetNode(id)
	if !ok {
		return fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, id)
	}

	if tagsHeld && updatedNode.IsExpired() {
		s.clearSSHCheckAuthForNode(id)
	}

	// SubnetRoutes = announced ∩ approved, so a Hostinfo update can
	// move a primary without ever touching ApprovedRoutes.
	if s.Snapshot().PrimariesRev() != prevPrimaries {
		log.Debug().
			Caller().
			Uint64(zf.NodeID, id.Uint64()).
			Strs(zf.RoutesAnnounced, util.PrefixViewToString(updatedNode.AnnouncedRoutes())).
			Strs(zf.ApprovedRoutes, util.PrefixViewToString(updatedNode.ApprovedRoutes())).
			Strs(zf.AllApprovedRoutes, util.PrefixesToString(updatedNode.AllApprovedRoutes())).
			Msg("primary route assignment shifted after MapRequest")
	}

	var err error
	if tagsHeld {
		_, err = s.persistNodeLocked(updatedNode, "CreatedByUserID")
	} else {
		err = s.persistReport(updatedNode)
	}

	if err != nil {
		return err
	}

	log.Trace().
		Uint64(zf.NodeID, id.Uint64()).
		Bool("routes.approved", routeChange).
		EmbedObject(delta).
		Msg("processed MapRequest")

	return nil
}

var errAskedTagsMoved = errors.New("the tags the client asked for last changed")

// asksOtherTags reports whether a client that sends hi asks for other tags than it did
// last, in any order. What it asked last is in the stored Hostinfo, and without one it
// asked for nothing. A request that an older version stored and left unanswered is no
// new one: an upgrade alone expires no node.
func asksOtherTags(node types.NodeView, hi *tailcfg.Hostinfo) bool {
	return hi != nil && !sameTags(node.RequestTags(), hi.RequestTags)
}

func sameTags(a, b []string) bool {
	return set.SetOf(a).Equal(set.SetOf(b))
}

// askedTagsPast is how long ago the key of a node expired that asked for tags it may
// not have, as on Tailscale SaaS.
const askedTagsPast = 24 * time.Hour

// judgeAskedTags answers, as Tailscale SaaS does, a client that asks for other tags
// under its live node key: the node takes them if its owner may give each of them, else
// its key expires and the policy finds a user's device as nobody's. The owner is its
// user, or the tags it has now, for which [policy.PolicyManager.TagsRefused] says what
// they may give. Key expiry stays as it is with the tags. The caller holds the row of n,
// ownersMu and policyMu.
func (s *State) judgeAskedTags(n *types.Node, asked []string) {
	n.AskRefused = false

	if sameTags(n.Tags, asked) {
		return
	}

	pm := s.policyManager()

	var refused []string
	if n.IsTagged() {
		refused = pm.TagsRefused(n.Tags, asked)
	} else {
		refused = refusedTags(pm, n.User.View(), asked)
	}

	logger := log.With().EmbedObject(n).Strs(zf.RequestTags, asked).Logger()

	// Without tags to ask for, a tagged node has no owner to go back to.
	if len(asked) == 0 || len(refused) > 0 {
		n.KeyExpiryDisabled = false
		n.AskRefused = !n.IsTagged()
		n.Expiry = new(types.StoredExpiry(time.Now().Add(-askedTagsPast)))
		s.clearSSHCheckAuthForNode(n.ID)

		logger.Warn().
			Msg("the client asks for tags the node may not have: its key expires, log in again")

		return
	}

	if n.UserID != nil {
		n.CreatedByUserID = new(*n.UserID)
	}

	n.Tags = slices.Compact(slices.Sorted(slices.Values(asked)))
	n.UserID = nil
	n.User = nil

	logger.Info().Msg("the node takes the tags its client asks for")
}

// persistReport writes the row of a node a map request updated, unless a
// row write already covered every report the node holds. A no-op
// MapRequest (identical re-send / reconnect with matching state) then
// leaves the row untouched; one repeating a report whose write is still in
// flight, or failed, writes the row before it is acknowledged.
func (s *State) persistReport(node types.NodeView) error {
	if s.isDurable(node) {
		return nil
	}

	err := s.persistNode(node)
	if err != nil {
		return fmt.Errorf("saving to database: %w", err)
	}

	return nil
}

func routesChanged(oldNode types.NodeView, newHI *tailcfg.Hostinfo) bool {
	// Copies, as they are sorted below; the view reads without cloning
	// the whole node.
	var oldRoutes []netip.Prefix
	if oldNode.Valid() && oldNode.Hostinfo().Valid() {
		oldRoutes = oldNode.Hostinfo().RoutableIPs().AsSlice()
	}

	newRoutes := slices.Clone(newHI.RoutableIPs)

	slices.SortFunc(oldRoutes, netip.Prefix.Compare)
	slices.SortFunc(newRoutes, netip.Prefix.Compare)

	return !slices.Equal(oldRoutes, newRoutes)
}

// peerChangePersistWorthy reports whether a peer change carries anything that
// warrants a database write. It deliberately ignores LastSeen, which
// [Node.PeerChangeFromMapRequest] always stamps: a keepalive that only bumps
// LastSeen should not trigger a full-row UPDATE and policy rescan.
func peerChangePersistWorthy(peerChange tailcfg.PeerChange) bool {
	return peerChange.Key != nil ||
		peerChange.DiscoKey != nil ||
		peerChange.Online != nil ||
		peerChange.Endpoints != nil ||
		peerChange.DERPRegion != 0 ||
		peerChange.KeyExpiry != nil
}

// BringNodeExpiryForward stores the expiry the client of nodeKey on machine asks for, as
// Tailscale SaaS does. While key expiry is on it may not be later than the stored
// one, else [ErrExpiryExtension]: a client that got no answer asks for the same
// again. While it is off any time is stored, and counts once an admin turns key
// expiry on. A refusal, as [ErrNodeKeyExpired] of an expired node, comes with the node.
func (s *State) BringNodeExpiryForward(
	machine key.MachinePublic,
	nodeKey key.NodePublic,
	expiry time.Time,
) (types.NodeView, error) {
	utc, err := types.ValidateExpiry(expiry)
	if err != nil {
		return types.NodeView{}, err
	}

	unlockMachine, err := s.lockSettled(device{machine: machine})
	if err != nil {
		return types.NodeView{}, err
	}
	defer unlockMachine()

	holder, err := s.keyHolderLocked(machine, nodeKey)
	if err != nil {
		return types.NodeView{}, err
	}

	nodeID := holder.ID()

	unlock, err := s.lockRow(nodeID)
	if err != nil {
		return types.NodeView{}, err
	}
	defer unlock()

	var refused error

	snap := s.world.update(func(nodes *nodeEdit) {
		refused = nil

		node, ok := nodes.Get(nodeID)
		if !ok {
			return
		}

		n := node.Clone()

		refused = askExpiry(n, nodeKey, utc)
		if refused != nil {
			return
		}

		if n.IsExpired() {
			s.clearSSHCheckAuthForNode(nodeID)
		}

		nodes.Set(nodeID, n)
	})

	node, ok := snap.GetNode(nodeID)
	if !ok {
		return types.NodeView{}, fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, nodeID)
	}

	if errors.Is(refused, ErrNodeKeyExpired) && s.isBehind(nodeID) {
		// As for a logout: told that it is over, the client asks no more.
		_, err = s.updateNodeExpiryLocked(nodeID, func(*types.Node) {})
		if err != nil {
			return types.NodeView{}, err
		}
	}

	if refused != nil {
		return node, refused
	}

	if node.IsExpired() {
		s.clearSSHCheckAuthForNode(nodeID)
	}

	return s.persistNodeLocked(node)
}

// askExpiry gives node the time the client of nodeKey asks for; see
// [State.BringNodeExpiryForward]. The time it has already stays as it is stored.
func askExpiry(node *types.Node, nodeKey key.NodePublic, asked time.Time) error {
	if node.NodeKey != nodeKey {
		return ErrNodeKeyNotCurrent
	}

	if node.IsExpired() {
		return ErrNodeKeyExpired
	}

	asked = types.StoredExpiry(asked)

	if node.Expiry != nil && !node.Expiry.IsZero() {
		switch asked.Compare(*node.Expiry) {
		case 0:
			return nil
		case 1:
			if !node.KeyExpiryDisabled {
				return ErrExpiryExtension
			}
		}
	}

	node.Expiry = &asked

	return nil
}

func (s *State) clearSSHCheckAuthForNode(nodeID types.NodeID) {
	s.sshCheckMu.Lock()
	defer s.sshCheckMu.Unlock()

	for pair := range s.sshCheckAuth {
		if pair.Src == nodeID {
			delete(s.sshCheckAuth, pair)
		}
	}
}

func sameOwner(a, b types.NodeView) bool {
	if !a.Valid() || !b.Valid() || a.IsTagged() != b.IsTagged() {
		return false
	}

	if a.IsTagged() {
		return views.SliceEqualAnyOrder(a.Tags(), b.Tags())
	}

	return a.UserID().Valid() && b.UserID().Valid() &&
		a.UserID().Get() == b.UserID().Get()
}

// setHostname gives node a hostname, and the name made from it if it has no other. The
// name is unique here already: a row that has the name of another node would give one of
// them another at the next start.
func (e *nodeEdit) setHostname(node *types.Node, hostname string) {
	if hostname == node.Hostname {
		return
	}

	autoDerived := isAutoDerivedGivenName(node.GivenName, node.Hostname)

	node.Hostname = hostname
	if autoDerived {
		node.GivenName = uniqueGivenName(
			e,
			node.ID,
			dnsname.SanitizeHostname(hostname),
		)
	}
}

// requestedTagsForPreAuthKey is the tags that a client asks for beside pak, nil if none,
// or the error for those that the key, or the user of a key without tags, may not give.
func (s *State) requestedTagsForPreAuthKey(
	hostinfo *tailcfg.Hostinfo,
	pak *types.PreAuthKey,
) ([]string, error) {
	if hostinfo == nil || len(hostinfo.RequestTags) == 0 {
		return nil, nil
	}

	var refused []string
	if pak.IsTagged() {
		refused = s.policyManager().TagsRefused(pak.Tags, hostinfo.RequestTags)
	} else {
		refused = refusedTags(s.policyManager(), pak.User.View(), hostinfo.RequestTags)
	}

	if len(refused) > 0 {
		return nil, fmt.Errorf(
			"%w %v are invalid or not permitted",
			ErrRequestedTagsInvalidOrNotPermitted,
			refused,
		)
	}

	// Sort a copy: RequestTags is the node's reported Hostinfo.
	return slices.Compact(slices.Sorted(slices.Values(hostinfo.RequestTags))), nil
}

// requestedTagsErrorTakesPrecedence: as on Tailscale, a bad key is named
// before a tag the login may not have; a wake-up uses no key and writes no tags.
func requestedTagsErrorTakesPrecedence(tagsErr, keyErr error, reauth bool) bool {
	return tagsErr != nil && keyErr == nil && reauth
}

func sortedPrefixes(p []netip.Prefix) []netip.Prefix {
	return slices.SortedFunc(slices.Values(p), netip.Prefix.Compare)
}

// sameApprovals reports whether a and b have the same routes approved, by the same: a
// route that only the policy approved can go with the owner.
func sameApprovals(a types.NodeView, b *types.Node) bool {
	return slices.Equal(a.ApprovedRoutes().AsSlice(), b.ApprovedRoutes) &&
		samePrefixes(a.AutoApprovedRoutes().AsSlice(), b.AutoApprovedRoutes)
}

// samePrefixes reports whether a and b hold the same prefixes, in any order.
func samePrefixes(a, b []netip.Prefix) bool {
	return slices.Equal(a, b) || slices.Equal(sortedPrefixes(a), sortedPrefixes(b))
}

// judgeRoutes gives n, made of before, the announced routes that the policy lets it
// approve, as part of the write that makes n. As on Tailscale SaaS a new node key,
// another announced set and another owner have all routes judged again that only the
// policy approved; without one of them none is, whatever the policy says since. What
// an administrator enabled stays. It reports whether an approval changed.
func (s *State) judgeRoutes(before types.NodeView, n *types.Node) bool {
	if sameOwner(before, n.View()) && before.NodeKey() == n.NodeKey &&
		samePrefixes(before.AnnouncedRoutes().AsSlice(), n.AnnouncedRoutes()) {
		return false
	}

	approved, auto := n.ApprovedRoutes, n.AutoApprovedRoutes
	byPolicy := set.SetOf(auto)
	byAdmin := slices.DeleteFunc(slices.Clone(approved), byPolicy.Contains)
	enabled := set.SetOf(byAdmin)

	n.ApprovedRoutes, _ = policy.ApproveRoutesWithPolicy(
		s.Snapshot().Policy(),
		n.View(),
		byAdmin,
		views.SliceOf(n.AnnouncedRoutes()),
	)

	n.AutoApprovedRoutes = nil
	for _, r := range n.ApprovedRoutes {
		if !enabled.Contains(r) {
			n.AutoApprovedRoutes = append(n.AutoApprovedRoutes, r)
		}
	}

	if len(n.AllApprovedRoutes()) == 0 {
		n.Unhealthy = false
	}

	return !samePrefixes(approved, n.ApprovedRoutes) ||
		!samePrefixes(auto, n.AutoApprovedRoutes)
}

func (s *State) SetLastControlAddress(id types.NodeID, addr netip.Addr) error {
	// A zero address would be stored as text that no longer parses, failing
	// every later read of the node.
	if !addr.IsValid() {
		return ErrInvalidLastControlAddress
	}

	// The zone names the server's interface, or is header text from a proxy.
	addr = addr.Unmap().WithZone("")

	node, ok := s.GetNodeByID(id)
	if !ok {
		return fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, id)
	}

	if node.LastControlAddress().GetOr(netip.Addr{}) == addr && !s.isBehind(id) {
		return nil
	}

	var unsure bool

	node, ok = s.world.UpdateNode(id, func(n *types.Node) {
		// As in [State.UpdateNodeFromMapRequest].
		unsure = s.stillInDoubt(deviceOf(n.MachineKey, id))
		if !unsure {
			n.LastControlAddress = &addr
		}
	})
	if !ok {
		return fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, id)
	}

	if unsure {
		return ErrDeviceUnsure
	}

	err := s.persistNode(node)

	return err
}

func (s *State) WarnNodesHoldingExtraRecords() []types.NodeID {
	var ids []types.NodeID

	for _, n := range s.Snapshot().ListNodes().All() {
		if !reservedLabel(s.Snapshot().DNS(), n.GivenName()) {
			continue
		}

		ids = append(ids, n.ID())
		log.Warn().
			Uint64(zf.NodeID, n.ID().Uint64()).
			Str("record", n.GivenName()+"."+s.Snapshot().DNS().BaseDomain()).
			Msg("node keeps a name that is also an extra DNS record")
	}

	return ids
}

// AuthenticateAPIKeyContext is [State.AuthenticateAPIKey] for a request: it
// gives up when ctx ends.
func (s *State) AuthenticateAPIKeyContext(
	ctx context.Context,
	keyStr string,
) (*types.APIKey, error) {
	return hsdb.AuthenticateAPIKey(s.db.DB.WithContext(ctx), keyStr)
}

// Vacuum compacts the database; see [hsdb.HSDatabase.Vacuum].
func (s *State) Vacuum(ctx context.Context) error {
	return s.db.Vacuum(ctx)
}

// GetUsersByIDs is the users with ids, by ID, read in one query; an ID no
// user has is missing.
func (s *State) GetUsersByIDs(
	ctx context.Context,
	ids []types.UserID,
) (map[types.UserID]types.UserView, error) {
	users, err := s.db.GetUsersByIDs(ctx, ids)
	if err != nil {
		return nil, err
	}

	out := make(map[types.UserID]types.UserView, len(users))
	for i := range users {
		out[types.UserID(users[i].ID)] = users[i].View()
	}

	return out, nil
}

// releaseAuthRequest ends a claim on req whose answer failed. A request that
// timed out meanwhile, whether or not its eviction has run, is decided with
// the timeout; otherwise it waits for another answer.
func (s *State) releaseAuthRequest(id types.AuthID, req *types.AuthRequest) {
	if !s.authRequestLive(id, req) {
		req.Expire(types.AuthVerdict{Err: ErrRegistrationExpired})
	}

	req.Release()
}

// NodeSnapshot is the newest graph snapshot, so that a page of nodes and
// the fields computed for it show one moment.
func (s *State) NodeSnapshot() *Snapshot {
	return s.Snapshot()
}

// TagExists reports whether tag is in the policy's tagOwners.
func (p TagPolicy) TagExists(tag string) bool { return p.pm.TagExists(tag) }

// nodeWriteRefused is the error of a guarded graph write that wrote
// nothing: a node that is gone reads as before guarded writes existed.
func nodeWriteRefused(nodeID types.NodeID, err error) error {
	if errors.Is(err, ErrNodeNotFound) {
		return fmt.Errorf("%w: %d", ErrNodeNotInNodeStore, nodeID)
	}

	return err
}

// claimAuthRequest claims req, the request id names, for one answer: of two
// answers one gives the verdict, and the other waits, then finds it answered,
// or claims it if the first failed. req nil is read from the cache. A request
// that is no longer id's in the cache timed out even when its eviction has
// not run yet: the claim records that, and is refused. A ctx that ends while
// it waits, or before it hands the claim over, is its error (see
// [types.AuthRequest.ClaimWait]): a caller that went away does not answer.
func (s *State) claimAuthRequest(
	ctx context.Context,
	id types.AuthID,
	req *types.AuthRequest,
) (*types.AuthRequest, error) {
	if req == nil {
		var ok bool

		req, ok = s.GetAuthCacheEntry(id)
		if !ok {
			return nil, hsdb.ErrNodeNotFoundRegistrationCache
		}
	}

	ok, err := req.ClaimWait(ctx)
	if err != nil {
		return nil, err
	}

	if !ok {
		return nil, hsdb.ErrNodeNotFoundRegistrationCache
	}

	if !s.authRequestLive(id, req) {
		req.Expire(types.AuthVerdict{Err: ErrRegistrationExpired})
		req.Release()

		return nil, hsdb.ErrNodeNotFoundRegistrationCache
	}

	return req, nil
}

func nodeIDs(nodes types.Nodes) []types.NodeID {
	ids := make([]types.NodeID, len(nodes))
	for i, n := range nodes {
		ids[i] = n.ID
	}

	return ids
}

// DeleteUserIf removes a user, the auth keys and API keys it owns and, with
// withNodes, its nodes, in one transaction; tagged nodes and keys it made
// stay and forget it. A user that owns nodes without withNodes is
// [hsdb.ErrUserStillHasNodes]; a non-empty expect that is not the
// deletion's own is [ErrUserChanged]; both remove nothing. A dryRun answers
// what would be removed and removes nothing; it reads, and locks nothing.
//
// It runs under ownersMu and the user's rows ([hsdb.LockUserContents]), so
// what it reads is what it removes: a node or a key that comes for the user
// meanwhile waits, then finds the user gone. Once the transaction commits,
// the nodes leave the graph in one write, their addresses are freed and
// their peers are told. ownersMu is held exclusive for one transaction and
// one graph write, however many nodes the user has: every registration
// in the server waits for it. A failure after the commit is logged; the
// delete happened, and its answer says what it removed.
func (s *State) DeleteUserIf(
	userID types.UserID,
	withNodes, dryRun bool,
	expect string,
) (*UserDeletion, error) {
	if dryRun {
		var del *UserDeletion

		err := s.db.Read(func(rx *gorm.DB) error {
			c, err := hsdb.ReadUserContents(rx, userID)
			if err != nil {
				return err
			}

			del, err = deletionOf(c, withNodes, expect)

			return err
		})
		if err != nil {
			return nil, err
		}

		return del, nil
	}

	s.ownersMu.Lock()

	unlockOwners := sync.OnceFunc(s.ownersMu.Unlock)
	defer unlockOwners()

	// Its row can have tags already, or be gone: the deletion would leave it, and
	// it would be served without an owner.
	for _, n := range s.Snapshot().ListNodesByUser(userID).All() {
		if s.stillInDoubt(deviceOf(n.MachineKey(), n.ID())) {
			return nil, ErrDeviceUnsure
		}
	}

	del, err := s.destroyUser(userID, withNodes, expect)
	if errors.Is(err, hsdb.ErrCommitUnknown) {
		s.userEndUnsureLocked(del)
		s.startLearner(func() { s.learnUserDeletion(del) })
	}

	if err != nil {
		return nil, err
	}

	s.userDeleted(del, unlockOwners)

	return del, nil
}

// userDeleted does the rest of del, which is stored. The caller holds ownersMu,
// which unlockOwners releases.
func (s *State) userDeleted(del *UserDeletion, unlockOwners func()) {
	s.forgetDeletedUser(del)

	unlockOwners()

	log.Info().Uint64(zf.UserID, uint64(del.User.ID)).Str(zf.UserName, del.User.Name).
		Int(zf.UserNodeCount, len(del.Nodes)).
		Int(zf.UserAuthKeyCount, len(del.AuthKeys)).
		Int(zf.UserAPIKeyCount, len(del.APIKeys)).
		Msg("user deleted")

	err := s.publishDeletedUser(del.User.ID)
	if err != nil {
		log.Error().Err(err).Msg("refreshing users after deletion")
	}
}

// CreateOAuthClientIf makes the client c describes when check passes, and
// returns it as stored and once its secret. See [underPolicy].
func (s *State) CreateOAuthClientIf(
	c hsdb.NewOAuthClient,
	check func(TagPolicy) error,
) (*types.Credential, string, error) {
	type made struct {
		stored *types.Credential
		secret string
	}

	m, err := underPolicy(s, check, func(tx *gorm.DB) (made, error) {
		stored, secret, err := hsdb.CreateOAuthClientFrom(tx, c)

		return made{stored, secret}, err
	})

	return m.stored, m.secret, err
}

// SetAuthEvictionHookForTesting runs fn in the auth cache's eviction
// callback, after the cache let the entry go and before the timeout is
// recorded on the request, so a test can hold the time in between; nil
// removes it.
func (s *State) SetAuthEvictionHookForTesting(fn func()) {
	if fn == nil {
		s.authEvicted.Store(nil)

		return
	}

	s.authEvicted.Store(&fn)
}

// ListUsersPage retrieves at most limit users matching filter, in ID order,
// after the user with ID after.
func (s *State) ListUsersPage(
	ctx context.Context,
	filter *types.User,
	after types.UserID,
	limit int,
) ([]types.User, error) {
	return hsdb.ListUsersPage(s.db.DB.WithContext(ctx), filter, after, limit)
}

// RevokeAPIKey ends an API key from its next request on; its record stays,
// revoked, until the removal.
func (s *State) RevokeAPIKey(id uint64) error {
	return s.db.RevokeAPIKey(id)
}

// AuthRequest is the auth request id while it waits for an answer: it did
// not time out and nothing answered it.
func (s *State) AuthRequest(id types.AuthID) (*types.AuthRequest, bool) {
	req, ok := s.authCache.Peek(id)
	if !ok || req.IsFinished() {
		return nil, false
	}

	return req, true
}

// GetOAuthClientCredentialContext is [State.GetOAuthClientCredential] for a
// request: it gives up when ctx ends.
func (s *State) GetOAuthClientCredentialContext(
	ctx context.Context,
	clientID string,
) (*types.Credential, error) {
	return hsdb.GetOAuthClientCredential(s.db.DB.WithContext(ctx), clientID)
}

// CreateAPIKeyFrom makes the API key k describes, and returns it as stored
// and once its secret.
func (s *State) CreateAPIKeyFrom(k hsdb.NewAPIKey) (*types.Credential, string, error) {
	type made struct {
		stored *types.Credential
		secret string
	}

	m, err := hsdb.Write(s.db.DB, func(tx *gorm.DB) (made, error) {
		stored, secret, err := hsdb.CreateAPIKeyFrom(tx, k)

		return made{stored, secret}, err
	})

	return m.stored, m.secret, err
}

// ListNodesByUsers returns the nodes each user in ids owns, all from one
// snapshot of the graph, so a page of users shows one moment.
func (s *State) ListNodesByUsers(
	ids []types.UserID,
) map[types.UserID]views.Slice[types.NodeView] {
	snap := s.Snapshot()

	out := make(map[types.UserID]views.Slice[types.NodeView], len(ids))
	for _, id := range ids {
		out[id] = snap.ListNodesByUser(id)
	}

	return out
}

// TagsRefused returns which of asked a holder of held may not give, nil when it may give
// them all.
func (p TagPolicy) TagsRefused(held, asked []string) []string {
	return p.pm.TagsRefused(held, asked)
}

// destroyUser is the transaction of [State.DeleteUserIf], under
// userUpdateMu, which keeps a user write from committing around it.
func (s *State) destroyUser(
	userID types.UserID,
	withNodes bool,
	expect string,
) (*UserDeletion, error) {
	unlock, err := s.lockUsers()
	if err != nil {
		return nil, err
	}
	defer unlock()

	var del *UserDeletion

	err = s.db.Write(func(tx *gorm.DB) error {
		c, err := hsdb.LockUserContents(tx, userID)
		if err != nil {
			return err
		}

		// Its tags are in force and not stored yet.
		for _, n := range c.Nodes {
			if held, ok := s.GetNodeByID(n.ID); ok && held.IsTagged() {
				return ErrDeviceUnsure
			}
		}

		del, err = deletionOf(c, withNodes, expect)
		if err != nil {
			return err
		}

		return hsdb.DestroyUserContents(tx, c)
	})

	return del, err
}

// CreateLocalUser creates a user that Headscale owns. Its name and email
// must not equal a text of another user ([hsdb.CheckLocalUserTexts]); the
// check and the insert run under the lock of every user write, as no unique
// index holds the rule.
func (s *State) CreateLocalUser(user types.User) (*types.User, error) {
	unlock, err := s.lockUsers()
	if err != nil {
		return nil, err
	}
	defer unlock()

	created, err := hsdb.Write(s.db.DB, func(tx *gorm.DB) (*types.User, error) {
		err := hsdb.CheckLocalUserTexts(tx, 0, user.Name, user.Email)
		if err != nil {
			return nil, err
		}

		return hsdb.CreateUser(tx, user)
	})
	if created != nil {
		s.userWriteEnded(created.ID, err)
	}

	if err != nil {
		return nil, err
	}

	return created, s.publishWrittenUser(*created)
}

// SetNodeInsertedHookForTesting runs fn after each new node's row commits
// and before the node enters the graph; nil removes it.
func (s *State) SetNodeInsertedHookForTesting(fn func()) {
	s.nodeInserted = fn
}

// SetDeleteNodeHookForTesting runs fn as each [State.DeleteNode] starts,
// before it takes a lock; set it before the State is used concurrently.
func (s *State) SetDeleteNodeHookForTesting(fn func()) {
	s.deleteNodeStarted = fn
}

// CatchUpPolicyUsers hands the policy manager the users again after a
// refresh failed, so a committed user write does not wait for the next one to
// take effect.
func (s *State) CatchUpPolicyUsers() {
	if s.policyUsersStale.Load() {
		err := s.refreshUsers()
		if err != nil {
			log.Warn().Err(err).Msg("retrying policy users after a failed refresh")
		}
	}
}

// PolicyTagsAndIndex is [State.PolicyTags] and [State.NodeIndex] of one
// moment: no policy is installed between the two reads, and a tag a node
// takes meanwhile is one the policy has.
func (s *State) PolicyTagsAndIndex() ([]string, *SnapshotIndex) {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()

	snap := s.Snapshot()
	tags := snap.Policy().PolicyTags()

	if s.policyTagsRead != nil {
		s.policyTagsRead()
	}

	return tags, snap.Index()
}

// SetPolicyTagsReadHookForTesting runs fn in [State.PolicyTagsAndIndex]
// after it read the policy's tags and before it reads the nodes'.
func (s *State) SetPolicyTagsReadHookForTesting(fn func()) {
	s.policyTagsRead = fn
}

// DeleteNodeIf holds the row lock from the revision check through graph removal.
func (s *State) DeleteNodeIf(nodeID types.NodeID, revision string) error {
	s.ownersMu.RLock()
	defer s.ownersMu.RUnlock()

	unlock, err := s.lockRow(nodeID)
	if err != nil {
		return err
	}
	defer unlock()

	current, ok := s.Snapshot().GetNode(nodeID)
	if !ok {
		return nodeWriteRefused(nodeID, ErrNodeNotFound)
	}

	if revision != "" && current.Revision() != revision {
		return ErrNodeRevisionChanged
	}

	err = s.deleteRowLocked(current)
	if err != nil && !errors.Is(err, hsdb.ErrNodeNotFound) {
		return err
	}

	s.removeNode(nodeID)

	if err != nil {
		return nodeWriteRefused(nodeID, ErrNodeNotFound)
	}

	return nil
}

// CreateAuthKeyIf makes the key k describes when check passes, and returns
// it as stored and once with its secret. See [underPolicy].
func (s *State) CreateAuthKeyIf(
	k hsdb.NewPreAuthKey,
	check func(TagPolicy) error,
) (*types.PreAuthKey, *types.PreAuthKeyNew, error) {
	type made struct {
		stored *types.PreAuthKey
		new    *types.PreAuthKeyNew
	}

	m, err := underPolicy(s, check, func(tx *gorm.DB) (made, error) {
		stored, secret, err := hsdb.CreatePreAuthKeyFrom(tx, k)

		return made{stored, secret}, err
	})

	return m.stored, m.new, err
}

// underPolicy runs check with the policy, then write in one transaction,
// under the lock that every policy write takes. What the check reads of the
// policy, such as which tags a token may give, then holds for the write: a
// policy that took a tag from the caller has either not been installed yet,
// or the check sees it.
func underPolicy[T any](
	s *State,
	check func(TagPolicy) error,
	write func(tx *gorm.DB) (T, error),
) (T, error) {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()

	err := check(TagPolicy{s.policyManager()})
	if err != nil {
		var none T

		return none, err
	}

	return hsdb.Write(s.db.DB, write)
}

// GetAPIKeyCredentialContext is [State.GetAPIKeyCredential] for a request:
// it gives up when ctx ends.
func (s *State) GetAPIKeyCredentialContext(
	ctx context.Context,
	id uint64,
) (*types.Credential, error) {
	return hsdb.GetAPIKeyCredential(s.db.DB.WithContext(ctx), id)
}

// SetApprovedRoutesIf is [State.SetApprovedRoutes] when the node still has
// revision; else it writes nothing and returns [ErrNodeRevisionChanged].
func (s *State) SetApprovedRoutesIf(
	nodeID types.NodeID,
	routes []netip.Prefix,
	revision string,
) (types.NodeView, error) {
	// TODO(kradalby): In principle we should call the AutoApprove logic here
	// because even if the CLI removes an auto-approved route, it will be added
	// back automatically.
	unlock, err := s.lockRow(nodeID)
	if err != nil {
		return types.NodeView{}, err
	}
	defer unlock()

	n, err := s.editNodeIf(
		nodeID,
		revision,
		true,
		func(_ *nodeEdit, node *types.Node) error {
			node.ApprovedRoutes = slices.Clone(routes)
			node.AutoApprovedRoutes = nil
			// A node with no approved routes is no longer an HA
			// candidate; drop any stale Unhealthy bit (mirrors the
			// legacy routes.SetRoutes(empty) auto-clear).
			if len(node.AllApprovedRoutes()) == 0 {
				node.Unhealthy = false
			}

			return nil
		},
	)
	if err != nil {
		return types.NodeView{}, err
	}

	return s.persistNodeLocked(n)
}

// keyUser is a copy of the user a key speaks for, whom a node it registers
// records as its creator: the owner of a user's key, the maker of a tagged
// one, which the legacy APIs record as the owner and v0 apart; none for a
// key a token made.
func keyUser(k *types.PreAuthKey) *uint {
	if k.CreatedByToken {
		return nil
	}

	uid := cmp.Or(k.UserID, k.CreatedByUserID)
	if uid == nil || *uid == types.MakerGone {
		return nil
	}

	return new(*uid)
}

// AuthenticateAccessTokenContext is [State.AuthenticateAccessToken] for a
// request: it gives up when ctx ends.
func (s *State) AuthenticateAccessTokenContext(
	ctx context.Context,
	token string,
) (*types.OAuthAccessToken, error) {
	return hsdb.AuthenticateAccessToken(s.db.DB.WithContext(ctx), token)
}

// SetNodeTagsIf is [State.SetNodeTags] when check passes, and the node still
// has the revision check returns ("" guards nothing); else it writes nothing
// and returns check's error or [ErrNodeRevisionChanged]. check runs with the
// policy under the lock of every policy write, which the write holds too;
// see [underPolicy].
func (s *State) SetNodeTagsIf(
	nodeID types.NodeID,
	tags []string,
	check func(TagPolicy) (string, error),
) (types.NodeView, error) {
	// Keep tag authorization current through the write. Independent tag writes share this lock.
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()

	// A tag takes the node from its user; see ownersMu.
	s.ownersMu.RLock()
	defer s.ownersMu.RUnlock()

	revision, err := check(TagPolicy{s.policyManager()})
	if err != nil {
		return types.NodeView{}, err
	}

	n, err := s.setNodeTags(nodeID, tags, revision)

	return n, err
}

// sameKeyRef says whether a and b refer to the same auth key, whatever the
// state of their copies.
func sameKeyRef(a, b *types.Node) bool {
	return reflect.DeepEqual(a.AuthKeyID, b.AuthKeyID) &&
		(a.AuthKey == nil) == (b.AuthKey == nil)
}

// sameAuthKey says whether a and b hold the same auth key and the same of it.
func sameAuthKey(a, b *types.Node) bool {
	return reflect.DeepEqual(a.AuthKeyID, b.AuthKeyID) &&
		reflect.DeepEqual(a.AuthKey, b.AuthKey)
}

// deletionOf is the deletion of c, or why it is refused.
func deletionOf(
	c *hsdb.UserContents,
	withNodes bool,
	expect string,
) (*UserDeletion, error) {
	del := &UserDeletion{UserContents: *c, Expect: c.Token()}

	switch {
	case len(c.Nodes) > 0 && !withNodes:
		return nil, &hsdb.UserHasNodesError{Nodes: c.Nodes}
	case expect != "" && expect != del.Expect:
		return nil, ErrUserChanged
	}

	return del, nil
}

// UsersMoment holds off every write and delete of a user until the returned
// release runs, so the users a read takes from the database, the copies the
// graph holds of them and the nodes they own are of one moment: that of
// the graph snapshot it takes. Nodes may come and change meanwhile; they
// show in a later snapshot. A caller must not hold it twice.
func (s *State) UsersMoment() func() {
	s.ownersMu.RLock()
	s.userUpdateMu.RLock()

	return func() {
		s.userUpdateMu.RUnlock()
		s.ownersMu.RUnlock()
	}
}

// DestroyRevokedCredentialsBefore removes the auth keys, API keys and OAuth
// clients revoked before cutoff, but an auth key a node refers to, and
// returns how many.
func (s *State) DestroyRevokedCredentialsBefore(cutoff time.Time) (int64, error) {
	return s.db.DestroyRevokedCredentialsBefore(cutoff)
}

// ExpireNodeIf expires the node now and turns key expiry on, so it must log
// in again whatever the switch held, when the node still has revision.
func (s *State) ExpireNodeIf(
	nodeID types.NodeID,
	revision string,
) (types.NodeView, error) {
	now := time.Now()

	return s.PatchNode(nodeID, revision, NodePatch{Expiry: &now})
}

// AnswerAuthRequest approves an SSH check, or rejects an auth request of
// either kind, under its claim; see [State.claimAuthRequest]. req is the
// request the caller read as id, or nil to read it here. Approve on a
// registration is [ErrAuthRequestKind]; a registration is answered with
// [State.HandleNodeFromAuthPath]. A request that timed out or was answered is
// [hsdb.ErrNodeNotFoundRegistrationCache]. An answer that fails returns its
// own error and leaves the verdict to another answer or to the timeout.
func (s *State) AnswerAuthRequest(
	ctx context.Context,
	id types.AuthID,
	req *types.AuthRequest,
	approve bool,
) error {
	req, err := s.claimAuthRequest(ctx, id, req)
	if err != nil {
		return err
	}

	if approve && !req.IsSSHCheck() {
		s.releaseAuthRequest(id, req)

		return ErrAuthRequestKind
	}

	verdict := types.AuthVerdict{}
	if !approve {
		verdict.Err = ErrAuthRequestRejected
	}

	req.Deliver(verdict)

	return nil
}

// ListAPIKeysPage is up to limit API keys with an ID above after, in ID
// order, expired and revoked too; owner 0 is every owner.
func (s *State) ListAPIKeysPage(
	ctx context.Context,
	after uint64,
	limit int,
	owner types.UserID,
) ([]types.Credential, error) {
	return s.db.ListAPIKeysPage(ctx, after, limit, owner)
}

// ListAuthKeysPage is up to limit auth keys with an ID above after, in ID
// order, revoked ones too, that f matches; and the IDs among them that a
// node refers to. See [hsdb.HSDatabase.ListPreAuthKeysPage].
func (s *State) ListAuthKeysPage(
	ctx context.Context,
	after uint64,
	limit int,
	f hsdb.PreAuthKeyFilter,
) ([]types.PreAuthKey, set.Set[uint64], error) {
	return s.db.ListPreAuthKeysPage(ctx, after, limit, f)
}

// UpdateLocalUser changes a user that Headscale owns, in one transaction.
// A user from an identity provider is refused: the provider owns its
// fields. A name or an email that changes must not equal a text of another
// user ([hsdb.CheckLocalUserTexts]).
func (s *State) UpdateLocalUser(
	userID types.UserID,
	updateFn func(*types.User),
) (*types.User, error) {
	return s.writeUser(userID, func(tx *gorm.DB, user *types.User) error {
		if user.FromIdentityProvider() {
			return hsdb.ErrCannotChangeOIDCUser
		}

		before := *user
		updateFn(user)

		var name, email string
		if user.Name != before.Name {
			name = user.Name
		}

		if user.Email != before.Email {
			email = user.Email
		}

		return hsdb.CheckLocalUserTexts(tx, userID, name, email)
	})
}

// GetAPIKeyCredential is the API key with id, revoked or not.
func (s *State) GetAPIKeyCredential(id uint64) (*types.Credential, error) {
	return s.db.GetAPIKeyCredential(id)
}

// GetUserByIDContext is [State.GetUserByID] for a request: it gives up when
// ctx ends.
func (s *State) GetUserByIDContext(
	ctx context.Context,
	userID types.UserID,
) (*types.User, error) {
	return hsdb.GetUserByID(s.db.DB.WithContext(ctx), userID)
}

// SetAuthRequestClaimedHookForTesting runs fn in
// [State.HandleNodeFromAuthPath] right after it claimed its request; nil
// removes it.
func (s *State) SetAuthRequestClaimedHookForTesting(fn func()) {
	s.authRequestClaimed = fn
}

// PolicyTags is every tag in the policy's tagOwners, sorted.
func (s *State) PolicyTags() []string {
	return s.Snapshot().Policy().PolicyTags()
}

// TagsOwnedByTags returns ownerTags and every tag they directly own, sorted, for an
// answer that shows them.
func (s *State) TagsOwnedByTags(ownerTags []string) []string {
	return s.policyManager().TagsOwnedByTags(ownerTags)
}

// refersTo reports whether n names the user uid, other than as its owner,
// or one of the auth keys gone.
func refersTo(n types.NodeView, uid uint, gone set.Set[uint64]) bool {
	k := n.AuthKey()

	return n.CreatedByUserID().Get() == uid || gone.Contains(n.AuthKeyID().Get()) ||
		k.Valid() && (k.UserID().Get() == uid || k.CreatedByUserID().Get() == uid)
}

// forgetUser drops from n what [refersTo] finds. The key is replaced, not
// changed, so earlier snapshots keep theirs.
func forgetUser(n *types.Node, uid uint, gone set.Set[uint64]) {
	if n.CreatedByUserID != nil && *n.CreatedByUserID == uid {
		n.CreatedByUserID = nil
	}

	if n.AuthKeyID != nil && gone.Contains(*n.AuthKeyID) {
		n.AuthKeyID, n.AuthKey = nil, nil
	}

	if n.AuthKey == nil {
		return
	}

	key := *n.AuthKey
	if key.UserID != nil && *key.UserID == uid {
		key.UserID = nil
		key.CreatedByUserID = new(types.MakerGone)
	}

	if key.CreatedByUserID != nil && *key.CreatedByUserID == uid {
		key.CreatedByUserID = new(types.MakerGone)
	}

	n.AuthKey = &key
}

// GetOAuthClientCredential is the OAuth client with clientID, revoked or not.
func (s *State) GetOAuthClientCredential(clientID string) (*types.Credential, error) {
	return s.db.GetOAuthClientCredential(clientID)
}

// ListOAuthClientsPage is up to limit OAuth clients made after the one with
// the row ID after, in the order they were made, revoked too.
func (s *State) ListOAuthClientsPage(
	ctx context.Context,
	after uint64,
	limit int,
) ([]types.Credential, error) {
	return s.db.ListOAuthClientsPage(ctx, after, limit)
}

// NodeIndex groups a single snapshot by ID and tag for pagination.
func (s *State) NodeIndex() *SnapshotIndex {
	return s.Snapshot().Index()
}

// GetAuthKey is the auth key with id, revoked or not, and whether a node
// refers to it.
func (s *State) GetAuthKey(
	ctx context.Context,
	id uint64,
) (*types.PreAuthKey, bool, error) {
	return s.db.GetPreAuthKeyWithReference(ctx, id)
}

// authRequestLive reports whether req is still the request the cache holds
// as id. The cache hides an entry once it is due, before its eviction runs.
func (s *State) authRequestLive(id types.AuthID, req *types.AuthRequest) bool {
	cur, ok := s.authCache.Peek(id)

	return ok && cur == req
}

// PatchNode changes the name and the expiry of a node in one graph
// write, when the node still has revision ("" guards nothing). A name
// another node has is [ErrNodeNameNotUnique] and changes nothing; a name
// with a capital letter is [ErrGivenNameInvalid], never lowered on the quiet.
func (s *State) PatchNode(
	nodeID types.NodeID,
	revision string,
	p NodePatch,
) (types.NodeView, error) {
	if p.Expiry != nil && p.NeverExpires {
		return types.NodeView{}, ErrNodePatchExpiryAndNever
	}

	if p.Name != nil && *p.Name != "" {
		name := *p.Name
		if name != strings.ToLower(name) {
			return types.NodeView{}, fmt.Errorf(
				"%w: %q has a capital letter",
				ErrGivenNameInvalid,
				name,
			)
		}

		err := types.ValidateGivenName(name, s.Snapshot().DNS().BaseDomain())
		if err != nil {
			return types.NodeView{}, fmt.Errorf("%w: %w", ErrGivenNameInvalid, err)
		}
	}

	var expiry time.Time

	if p.Expiry != nil {
		var err error

		expiry, err = types.ValidateExpiry(*p.Expiry)
		if err != nil {
			return types.NodeView{}, err
		}
	}

	reset := p.Name != nil && *p.Name == ""

	edit := func(nodes *nodeEdit, node *types.Node) error {
		switch {
		case reset:
			node.GivenName = uniqueGivenName(
				nodes,
				node.ID,
				dnsname.SanitizeHostname(node.Hostname),
			)
		case p.Name != nil:
			if nodes.nameTaken(node.ID, *p.Name) {
				return ErrGivenNameTaken
			}

			node.GivenName = *p.Name
		}

		switch {
		case p.Expiry != nil:
			node.Expiry = &expiry
			node.KeyExpiryDisabled = false
		case p.NeverExpires:
			node.KeyExpiryDisabled = true
		}

		node.IsOnline = new(node.ShouldBeOnline())

		return nil
	}

	n, err := s.editExpiry(nodeID, revision, p.NeverExpires, edit)
	if errors.Is(err, ErrGivenNameTaken) {
		return types.NodeView{}, fmt.Errorf(
			"name %q is %w",
			*p.Name,
			ErrNodeNameNotUnique,
		)
	}

	return n, err
}

// editExpiry gives node id edit, a change of its expiry among others, and stores it. off
// says that it turns key expiry off.
func (s *State) editExpiry(
	id types.NodeID,
	revision string,
	off bool,
	edit func(*nodeEdit, *types.Node) error,
) (types.NodeView, error) {
	writeLocked := func() (types.NodeView, error) {
		n, err := s.editNodeIf(id, revision, false, edit)
		if err != nil {
			return types.NodeView{}, err
		}

		if n.IsExpired() {
			s.clearSSHCheckAuthForNode(id)
		}

		return s.persistNodeLocked(n)
	}

	if off {
		return s.expiryOff(id, writeLocked)
	}

	unlock, err := s.lockRow(id)
	if err != nil {
		return types.NodeView{}, err
	}
	defer unlock()

	return writeLocked()
}

type UserDeletion struct {
	hsdb.UserContents

	// Expect stands for the user and what is removed with it: see
	// [hsdb.UserContents.Token].
	Expect string
}

type NodePatch struct {
	// Name is the new name; "" resets it to the one made from the
	// hostname, bumped as at registration when another node has it.
	Name *string
	// Expiry is the new expiry, with key expiry turned on.
	Expiry *time.Time
	// NeverExpires turns key expiry off and keeps the stored time.
	NeverExpires bool
}

type TagPolicy struct {
	pm policy.PolicyManager
}

var ErrAuthRequestKind = errors.New("auth request is of another kind")

var ErrAuthRequestRejected = errors.New("auth request rejected")

var ErrNodePatchExpiryAndNever = errors.New("an expiry and never expires in one change")

var ErrUserChanged = errors.New("the user changed since the dry run")

func (s *State) forgetDeletedUser(del *UserDeletion) {
	uid := del.User.ID
	gone := set.SetOf(del.AuthKeys)

	var (
		made []types.NodeID
		held set.Set[types.NodeID]
		// joins are the unanswered logins that ended with their node.
		joins []*types.Node
	)

	s.world.update(func(nodes *nodeEdit) {
		// A retried batch runs this again.
		made, held = nil, make(set.Set[types.NodeID])

		for _, n := range del.Nodes {
			if _, ok := nodes.Get(n.ID); ok {
				held.Add(n.ID)
			}

			nodes.Delete(n.ID)
		}

		for _, n := range nodes.All() {
			if !refersTo(n.View(), uid, gone) {
				continue
			}

			if n.CreatedByUserID != nil && *n.CreatedByUserID == uid {
				made = append(made, n.ID)
			}

			next := n.Clone()
			forgetUser(next, uid, gone)
			// Metadata no map shows: not a write of the node, which would
			// apply its due key.
			nodes.MapEdit.Set(next.ID, next)
		}
	})

	// A write of what a row lacked can have put the creator back, from memory,
	// after the user was gone from the rows.
	for _, id := range made {
		unlock := s.rows.lock(id)
		s.rowBehind(id)
		unlock()
	}

	for _, n := range del.Nodes {
		// This frees its addresses, once, and its node key. The caller holds
		// ownersMu, as one who settles the device does.
		s.doubts.Compute(
			deviceOf(n.MachineKey, n.ID),
			func(d *deviceDoubt, ok bool) (*deviceDoubt, xsync.ComputeOp) {
				if !ok {
					return nil, xsync.CancelOp
				}

				next := &deviceDoubt{
					join: d.join, nodes: maps.Clone(d.nodes), decided: d.decided,
				}
				delete(next.nodes, n.ID)

				if d.join != nil && d.join.ID == n.ID {
					next.join = nil

					held.Add(n.ID)

					joins = append(joins, d.join)
				}

				return next, xsync.UpdateOp
			},
		)

		// Another deletion that found the row gone took the node out of memory, and
		// its addresses can be another node's by now.
		if held.Contains(n.ID) {
			s.finishNodeDeletion(n.View())
		}
	}

	for _, login := range joins {
		s.world.loginOver(login)
	}
}

var ErrNodeRevisionChanged = errors.New("node changed since its revision was read")

// editNodeIf checks the revision in the graph write that publishes the edit.
// An explicit route write also wakes map streams when its values match.
func (s *State) editNodeIf(
	id types.NodeID,
	revision string,
	publishUnchanged bool,
	edit func(*nodeEdit, *types.Node) error,
) (types.NodeView, error) {
	var err error

	snap := s.world.update(func(nodes *nodeEdit) {
		cur, ok := nodes.Get(id)
		if !ok {
			err = nodeWriteRefused(id, ErrNodeNotFound)

			return
		}

		if revision != "" && cur.View().Revision() != revision {
			err = ErrNodeRevisionChanged

			return
		}

		next := cur.Clone()

		err = edit(nodes, next)
		if err == nil && (publishUnchanged || !reflect.DeepEqual(cur, next)) {
			nodes.Set(id, next)
		}
	})

	if err != nil {
		return types.NodeView{}, err
	}

	node, ok := snap.GetNode(id)
	if !ok {
		return types.NodeView{}, nodeWriteRefused(id, ErrNodeNotFound)
	}

	return node, nil
}

func (s *State) setNodeTags(
	nodeID types.NodeID,
	tags []string,
	revision string,
) (types.NodeView, error) {
	if len(tags) == 0 {
		return types.NodeView{}, types.ErrCannotRemoveAllTags
	}

	existingNode, exists := s.Snapshot().GetNode(nodeID)
	if !exists {
		return types.NodeView{}, fmt.Errorf("%w: %d", ErrNodeNotFound, nodeID)
	}

	// The caller holds policyMu, so this is what the policy says until the write.
	invalidTags := slices.DeleteFunc(slices.Clone(tags), func(tag string) bool {
		return strings.HasPrefix(tag, "tag:") && s.policyManager().TagExists(tag)
	})

	// The tags that a node has may be given again when the policy has lost them.
	permitted := func(node types.NodeView) error {
		if len(invalidTags) == 0 || node.HasExactlyTags(tags) {
			return nil
		}

		return &TagsNotPermittedError{Tags: invalidTags}
	}

	err := permitted(existingNode)
	if err != nil {
		return types.NodeView{}, err
	}

	validatedTags := slices.Compact(slices.Sorted(slices.Values(tags)))

	// Held across both writes, as by SetNodeExpiry: a re-auth must not
	// publish staged ownership over a later admin retag.
	unlock, err := s.lockRow(nodeID)
	if err != nil {
		return types.NodeView{}, err
	}
	defer unlock()

	var (
		before types.NodeView
		same   bool
	)

	n, err := s.editNodeIf(
		nodeID,
		revision,
		false,
		func(_ *nodeEdit, node *types.Node) error {
			old := *node
			before = old.View()

			// Again: the tags may have changed since they were read.
			err := permitted(before)
			if err != nil {
				return err
			}

			same = before.HasExactlyTags(validatedTags)
			if same {
				return nil
			}

			node.Tags = validatedTags
			node.AskRefused = false

			// The user keeps the right to log the node in again, as on
			// Tailscale SaaS; a node older than the record gets it here.
			if node.UserID != nil {
				node.CreatedByUserID = new(*node.UserID)
			}

			// Tagged nodes are owned by their tags, not a user.
			node.UserID = nil
			node.User = nil

			s.judgeRoutes(before, node)

			return nil
		},
	)
	if err != nil {
		return types.NodeView{}, err
	}

	// An answered write is stored, also what an earlier one left behind.
	if same && !s.isBehind(nodeID) {
		return n, nil
	}

	logTagOperation(before, validatedTags)

	return s.persistNodeLocked(n, "CreatedByUserID")
}

func shouldConsumePreAuthKey(pak *types.PreAuthKey) bool {
	return !pak.Reusable && !pak.Used
}
