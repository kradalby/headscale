package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/db/pgtest"
	"github.com/juanfont/headscale/hscontrol/graph"
	"github.com/juanfont/headscale/hscontrol/lockorder"
	"github.com/juanfont/headscale/hscontrol/policy"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// persistTestSetup pre-creates a sqlite database on disk with a single
// registered node, then constructs a State that loads it. The on-disk
// path is returned so the test can close the State and re-open one
// against the same file to simulate a server restart. The State is
// closed when the test ends, and may be closed before for the restart;
// persistTestReopen handles the second State's lifecycle.
func persistTestSetup(t *testing.T) (string, *State, types.NodeID) {
	t.Helper()

	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	// Each close is registered as its part is made; both are safe to repeat.
	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = database.Close() })

	user := database.CreateUserForTest("persist-user")
	node := database.CreateRegisteredNodeForTest(user, "persist-node")

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	return dbPath, s, node.ID
}

// persistTestReopen constructs a fresh State pointed at the same
// sqlite file and registers a cleanup to close it at the end of the
// test. Use it to simulate a server restart after the first State has
// been explicitly closed by the caller.
func persistTestReopen(t *testing.T, dbPath string) *State {
	t.Helper()

	s, err := NewState(t.Context(), persistTestConfig(dbPath))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	return s
}

func persistTestConfig(dbPath string) *types.Config {
	prefixV4 := netip.MustParsePrefix("100.64.0.0/10")
	prefixV6 := netip.MustParsePrefix("fd7a:115c:a1e0::/48")

	return &types.Config{
		Database: types.DatabaseConfig{
			Type: types.DatabaseSqlite,
			Sqlite: types.SqliteConfig{
				Path: dbPath,
				// WAL as in production: a commit then needs no fsync.
				WriteAheadLog: true,
			},
		},
		Prefixes: types.PrefixesConfig{
			V4:         &prefixV4,
			V6:         &prefixV6,
			Allocation: types.IPAllocationStrategySequential,
		},
		DNSConfig: types.DNSConfig{BaseDomain: "headscale.test"},
		Policy: types.PolicyConfig{
			Mode: types.PolicyModeDB,
		},
		Tuning: types.Tuning{
			NodeStoreBatchSize:    5,
			NodeStoreBatchTimeout: 5 * time.Millisecond,
		},
	}
}

// TestPersistEmptyApprovedRoutes covers the State.SetApprovedRoutes
// path. The gRPC handler builds the slice via append from a nil
// declaration, so when the operator passes `-r ""` the persist layer
// receives a nil []netip.Prefix. GORM's struct Updates skips nil
// slices, so the column would stay populated with the previously
// approved routes and a restart would re-apply them.
func TestPersistEmptyApprovedRoutes(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)

	route := netip.MustParsePrefix("10.0.0.0/8")

	_, err := s.SetApprovedRoutes(nodeID, []netip.Prefix{route})
	require.NoError(t, err)

	gotAfterApprove, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)
	require.Equal(
		t,
		[]netip.Prefix{route},
		gotAfterApprove.ApprovedRoutes.List(),
		"approved_routes should hold the seeded route",
	)

	var noRoutes []netip.Prefix

	_, err = s.SetApprovedRoutes(nodeID, noRoutes)
	require.NoError(t, err)

	gotAfterClear, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)
	assert.Empty(
		t,
		gotAfterClear.ApprovedRoutes,
		"approved_routes should be empty after rejecting all routes, got %v",
		gotAfterClear.ApprovedRoutes,
	)

	require.NoError(t, s.Close())

	s2 := persistTestReopen(t, dbPath)

	nv, ok := s2.GetNodeByID(nodeID)
	require.True(t, ok, "node should be loaded from DB after restart")
	assert.Empty(
		t,
		nv.AsStruct().ApprovedRoutes,
		"after restart, memory should reflect the cleared routes",
	)
}

// TestPersistEmptyTags exercises the same persist path for the tags
// column. State.SetNodeTags rejects an empty slice at the API level
// (tags are one-way), so the test drives the bug surface directly via
// world + persistNode, which is the same code path the public
// SetApprovedRoutes call exercises.
func TestPersistEmptyTags(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)

	// Tags take the node from its user, as tagging does.
	var owner *uint

	_, ok := s.world.UpdateNode(nodeID, func(n *types.Node) {
		owner, n.UserID = n.UserID, nil
		n.Tags = []string{"tag:test"}
	})
	require.True(t, ok)

	seeded, ok := s.Snapshot().GetNode(nodeID)
	require.True(t, ok)

	err := s.persistNode(seeded)
	require.NoError(t, err)

	gotAfterSeed, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)
	require.Equal(
		t,
		[]string{"tag:test"},
		gotAfterSeed.Tags.List(),
		"tags should hold the seeded value",
	)

	cleared, ok := s.world.UpdateNode(nodeID, func(n *types.Node) {
		n.Tags, n.UserID = nil, owner
	})
	require.True(t, ok)

	err = s.persistNode(cleared)
	require.NoError(t, err)

	gotAfterClear, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)
	assert.Empty(
		t,
		gotAfterClear.Tags,
		"tags should be empty after clear, got %v",
		gotAfterClear.Tags,
	)

	require.NoError(t, s.Close())

	s2 := persistTestReopen(t, dbPath)

	nv, ok := s2.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Empty(
		t,
		nv.AsStruct().Tags,
		"after restart, memory should reflect the cleared tags",
	)
}

// TestPersistEmptyEndpoints covers the endpoints column. Endpoints
// arrive via MapRequest in production; the test reaches the persist
// layer directly because the bug is in serialization, not in
// upstream parsing.
func TestPersistEmptyEndpoints(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)

	endpoint := netip.MustParseAddrPort("198.51.100.1:41641")

	_, ok := s.world.UpdateNode(nodeID, func(n *types.Node) {
		n.Endpoints = []netip.AddrPort{endpoint}
	})
	require.True(t, ok)

	seeded, ok := s.Snapshot().GetNode(nodeID)
	require.True(t, ok)

	err := s.persistNode(seeded)
	require.NoError(t, err)

	gotAfterSeed, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)
	require.Equal(
		t,
		[]netip.AddrPort{endpoint},
		gotAfterSeed.Endpoints.List(),
		"endpoints should hold the seeded value",
	)

	cleared, ok := s.world.UpdateNode(nodeID, func(n *types.Node) {
		n.Endpoints = nil
	})
	require.True(t, ok)

	err = s.persistNode(cleared)
	require.NoError(t, err)

	gotAfterClear, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)
	assert.Empty(
		t,
		gotAfterClear.Endpoints,
		"endpoints should be empty after clear, got %v",
		gotAfterClear.Endpoints,
	)

	require.NoError(t, s.Close())

	s2 := persistTestReopen(t, dbPath)

	nv, ok := s2.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Empty(
		t,
		nv.AsStruct().Endpoints,
		"after restart, memory should reflect the cleared endpoints",
	)
}

// TestRegistrationRejectsNodeKeyClaimedByAnotherMachine proves a new
// registration cannot claim a NodeKey already bound to a different machine.
// NodeKeys are public (peers learn them from the netmap), so without this
// check an authenticated party can register a node carrying a victim's
// NodeKey. That poisons the NodeKey index (a map keyed on NodeKey,
// last writer wins), so the victim's MapRequest resolves to the attacker's
// node and is rejected by getAndValidateNode's MachineKey check (noise.go) —
// a denial of service against the victim. getAndValidateNode already enforces
// a 1:1 NodeKey<->MachineKey binding at poll time; this enforces the same
// invariant at registration time.
func TestRegistrationRejectsNodeKeyClaimedByAnotherMachine(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("nk-user")
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	sharedNodeKey := key.NewNode()

	_, err = s.createAndSaveNewNode(newNodeParams{
		User:           *user,
		MachineKey:     key.NewMachine().Public(),
		NodeKey:        sharedNodeKey.Public(),
		DiscoKey:       key.NewDisco().Public(),
		Hostname:       "victim",
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, err)

	// A different machine tries to register carrying the victim's NodeKey.
	_, err = s.createAndSaveNewNode(newNodeParams{
		User:           *user,
		MachineKey:     key.NewMachine().Public(),
		NodeKey:        sharedNodeKey.Public(),
		DiscoKey:       key.NewDisco().Public(),
		Hostname:       "attacker",
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.Error(
		t,
		err,
		"registering a NodeKey already bound to another machine must be rejected",
	)
}

// TestRegistrationKeepsRequestTagsIntact guards the node's reported
// Hostinfo.RequestTags against the in-place sort/compact that derives the
// approved tag set: the two must not share a backing array.
func TestRegistrationKeepsRequestTagsIntact(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("tagger")
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	_, err = s.SetPolicy(
		[]byte(`{"tagOwners":{"tag:a":["tagger@"],"tag:b":["tagger@"]}}`),
	)
	require.NoError(t, err)

	node, err := s.createAndSaveNewNode(newNodeParams{
		User:       *user,
		MachineKey: key.NewMachine().Public(),
		NodeKey:    key.NewNode().Public(),
		DiscoKey:   key.NewDisco().Public(),
		Hostname:   "node",
		Hostinfo: &tailcfg.Hostinfo{
			RequestTags: []string{"tag:b", "tag:a", "tag:a"},
		},
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, err)

	assert.Equal(
		t,
		[]string{"tag:a", "tag:b"},
		node.Tags().AsSlice(),
	)
	assert.Equal(
		t,
		[]string{"tag:b", "tag:a", "tag:a"},
		node.Hostinfo().RequestTags().AsSlice(),
		"reported RequestTags rewritten by tag approval",
	)
}

// TestReauthRejectsNodeKeyClaimedByAnotherMachine proves the re-auth/update
// path enforces the same 1:1 NodeKey<->MachineKey binding as the create path
// (TestRegistrationRejectsNodeKeyClaimedByAnotherMachine) and the poll path
// (getAndValidateNode). Without it, a node re-authenticating could rotate its
// NodeKey to a victim's, poisoning the NodeKey index so the victim's
// MapRequest resolves to the attacker's node and is rejected — a DoS.
func TestReauthRejectsNodeKeyClaimedByAnotherMachine(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	attacker := database.CreateUserForTest("attacker")
	victim := database.CreateUserForTest("victim")
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	victimNodeKey := key.NewNode()
	attackerMachine := key.NewMachine()

	// Victim's node holds victimNodeKey.
	_, err = s.createAndSaveNewNode(newNodeParams{
		User:           *victim,
		MachineKey:     key.NewMachine().Public(),
		NodeKey:        victimNodeKey.Public(),
		DiscoKey:       key.NewDisco().Public(),
		Hostname:       "victim",
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, err)

	// Attacker registers its own node.
	attackerNode, err := s.createAndSaveNewNode(newNodeParams{
		User:           *attacker,
		MachineKey:     attackerMachine.Public(),
		NodeKey:        key.NewNode().Public(),
		DiscoKey:       key.NewDisco().Public(),
		Hostname:       "attacker",
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, err)

	// Attacker re-authenticates its own node but supplies the victim's NodeKey.
	_, err = s.applyAuthNodeUpdate(authNodeUpdateParams{
		ExistingNode: attackerNode,
		RegData: &types.RegistrationData{
			MachineKey: attackerMachine.Public(),
			NodeKey:    victimNodeKey.Public(),
			Hostname:   "attacker",
			Hostinfo:   &tailcfg.Hostinfo{},
		},
		Hostname:       "attacker",
		User:           attacker,
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.Error(
		t,
		err,
		"re-auth claiming a NodeKey bound to another machine must be rejected",
	)
}

// TestReauthPreservesEndpointsWhenClientOmitsThem proves the re-auth/update
// path keeps a node's live WireGuard endpoints when the originating
// RegisterRequest carried none. Clients report endpoints via MapRequest,
// never register; wiping the stored endpoints would advertise the re-keyed node to peers endpoint-less, which
// drives head/unstable tailscale clients into one-way disco-deafness.
func TestReauthPreservesEndpointsWhenClientOmitsThem(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("user")
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	machine := key.NewMachine()
	endpoints := []netip.AddrPort{
		netip.MustParseAddrPort("192.168.1.5:41641"),
		netip.MustParseAddrPort("10.0.0.5:41641"),
	}

	// Node is registered and has reported live endpoints (as after its first
	// MapRequest).
	created, err := s.createAndSaveNewNode(newNodeParams{
		User:           *user,
		MachineKey:     machine.Public(),
		NodeKey:        key.NewNode().Public(),
		DiscoKey:       key.NewDisco().Public(),
		Hostname:       "node",
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, err)

	node, ok := s.world.UpdateNode(
		created.ID(),
		func(n *types.Node) { n.Endpoints = endpoints },
	)
	require.True(t, ok)
	require.Equal(
		t,
		endpoints,
		node.Endpoints().AsSlice(),
		"precondition: node has live endpoints",
	)

	// Node re-authenticates, rotating its NodeKey. The RegisterRequest carries
	// no endpoints.
	updated, err := s.applyAuthNodeUpdate(authNodeUpdateParams{
		ExistingNode: node,
		RegData: &types.RegistrationData{
			MachineKey: machine.Public(),
			NodeKey:    key.NewNode().Public(),
			Hostname:   "node",
			Hostinfo:   &tailcfg.Hostinfo{},
		},
		Hostname:       "node",
		User:           user,
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, err)

	assert.Equal(
		t,
		endpoints,
		updated.Endpoints().AsSlice(),
		"re-auth without reported endpoints must preserve the node's live endpoints",
	)
}

// TestPreAuthKeyReauthRejectsNodeKeyClaimedByAnotherMachine is the pre-auth-key
// analogue of TestReauthRejectsNodeKeyClaimedByAnotherMachine: re-registering
// via a pre-auth key must enforce the same 1:1 NodeKey<->MachineKey binding the
// auth path and poll-time validation enforce, so a node cannot rotate its key
// to a victim's and poison the NodeKey index.
func TestPreAuthKeyReauthRejectsNodeKeyClaimedByAnotherMachine(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	attacker := s.CreateUserForTest("attacker")
	victim := s.CreateUserForTest("victim")

	victimMachine := key.NewMachine()
	victimNodeKey := key.NewNode()
	_, err = s.createAndSaveNewNode(newNodeParams{
		User:           *victim,
		MachineKey:     victimMachine.Public(),
		NodeKey:        victimNodeKey.Public(),
		DiscoKey:       key.NewDisco().Public(),
		Hostname:       "victim",
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, err)

	// Attacker registers its own node with a reusable pre-auth key.
	pak, err := s.CreatePreAuthKey(attacker.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	attackerMachine := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "attacker"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}
	_, err = s.HandleNodeFromPreAuthKey(regReq, attackerMachine.Public())
	require.NoError(t, err)

	// Attacker re-registers its own node but supplies the victim's NodeKey.
	attack := regReq
	attack.NodeKey = victimNodeKey.Public()
	_, err = s.HandleNodeFromPreAuthKey(attack, attackerMachine.Public())
	require.ErrorIs(
		t,
		err,
		ErrNodeKeyInUse,
		"pre-auth-key re-registration claiming another machine's NodeKey must be rejected",
	)

	// The victim still owns its NodeKey.
	owner, ok := s.GetNodeByNodeKey(victimNodeKey.Public())
	require.True(t, ok)
	require.Equal(
		t,
		victimMachine.Public(),
		owner.MachineKey(),
		"victim's NodeKey index entry must be untouched",
	)
}

var (
	errInjectedNodeUpdate = errors.New("injected node update failure")
	errInjectedNodeDelete = errors.New("injected node delete failure")
)

func TestDeleteNodeKeepsStoreOnDBFailure(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	require.NotZero(t, s.Connect(nodeID))

	var stopped atomic.Int64

	s.OnNodeDeleted(func(types.NodeID) { stopped.Add(1) })

	require.NoError(t, s.db.DB.Callback().Delete().Before("gorm:delete").
		Register("fail_node_delete", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				_ = tx.AddError(errInjectedNodeDelete)
			}
		}))
	t.Cleanup(func() { _ = s.db.DB.Callback().Delete().Remove("fail_node_delete") })

	err := s.DeleteNode(node)
	require.NoError(t, s.db.DB.Callback().Delete().Remove("fail_node_delete"))
	require.ErrorIs(t, err, errInjectedNodeDelete)
	require.Zero(
		t,
		stopped.Load(),
		"an uncommitted deletion must not stop the node's session",
	)

	current, ok := s.GetNodeByID(nodeID)
	assert.True(t, ok, "a database failure must leave the in-memory node available")
	require.True(t, current.Valid())
	assert.Equal(t, 1, current.ActiveSessions())
	assert.True(t, current.IsOnline().Get(), "the existing session must remain online")

	_, err = s.db.GetNodeByID(nodeID)
	assert.NoError(
		t,
		err,
		"a failed deletion must leave the durable node row available",
	)
}

// TestPreAuthKeyReauthRevertsMemoryOnDBFailure ensures a failed database
// write during pre-auth-key re-registration does not leave memory
// holding a node key that was never persisted: a restart would reload the old
// row and the client's current key would no longer resolve, locking it out.
func TestPreAuthKeyReauthRevertsMemoryOnDBFailure(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("reauth-user")

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "reauth-node"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}
	node, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)

	origNodeKey := node.NodeKey()

	// Fail the node row update. A session connects during the transaction;
	// refusing the registration must not undo it.
	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("fail_node_update", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				lockorder.Elsewhere(func() { s.Connect(node.ID()) })

				_ = tx.AddError(errInjectedNodeUpdate)
			}
		}))

	reReg := regReq
	reReg.NodeKey = key.NewNode().
		Public()
		// The failed transaction must not publish this rotation.
	_, err = s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(t, s.db.DB.Callback().Update().Remove("fail_node_update"))
	require.Error(t, err, "re-registration must fail when the database write fails")

	got, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	require.Equal(
		t,
		origNodeKey,
		got.NodeKey(),
		"memory must keep the persisted node key when the write fails",
	)

	online, known := got.IsOnline().GetOk()
	require.True(
		t,
		known,
	)
	require.True(
		t,
		online,
		"failed auth must keep the session that connected during the write",
	)
}

// TestConcurrentPreAuthKeyRegistrationSameMachineKey ensures concurrent
// registrations of the same machine key resolve to a single node. Without
// serialising the find-then-create section, each request sees "no existing
// node" and creates its own, leaving duplicate nodes and IP allocations for
// one machine.
func TestConcurrentPreAuthKeyRegistrationSameMachineKey(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("concurrent-user")

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()

	const n = 12

	var wg sync.WaitGroup

	start := make(chan struct{})
	errs := make(chan error, n)

	for range n {
		wg.Go(func() {
			regReq := tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "concurrent-node"},
				Expiry:   time.Now().Add(24 * time.Hour),
			}

			<-start

			_, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
			errs <- err
		})
	}

	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}

	require.Equal(
		t,
		1,
		s.ListNodes().Len(),
		"concurrent registrations of one machine key must yield a single node",
	)
	require.Zero(
		t,
		s.registerLocks.Size(),
		"registration locks must not outlive the registrations using them",
	)
}

// TestRejectedRegistrationLeavesNoRegisterLock pins that a refused
// registration keeps nothing. The lock is taken before the pre-auth key is
// checked, so a client without a credential reaches it with as many machine
// keys as it likes.
func TestRejectedRegistrationLeavesNoRegisterLock(t *testing.T) {
	s, err := NewState(t.Context(), persistTestConfig(t.TempDir()+"/headscale.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	for range 100 {
		_, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:    &tailcfg.RegisterResponseAuth{AuthKey: "not-a-key"},
				NodeKey: key.NewNode().Public(),
			},
			key.NewMachine().Public(),
		)
		require.Error(t, err)
	}

	require.Zero(t, s.registerLocks.Size())
}

// TestUpdatePolicyManagerUsersUnchangedKeepsSnapshot ensures re-sending the
// same user list commits nothing, so it neither recompiles the policy nor
// wakes a map stream, while a real user change recompiles.
func TestUpdatePolicyManagerUsersUnchangedKeepsSnapshot(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	before := s.Snapshot()

	require.NoError(t, s.UpdatePolicyManagerUsersForTest())
	require.Equal(
		t,
		before.Rev(),
		s.Snapshot().Rev(),
		"unchanged users must not publish a snapshot",
	)

	_, err := s.CreateUser(types.User{Name: "second"})
	require.NoError(t, err)
	require.NotEqual(
		t,
		before.PolicyRev(),
		s.Snapshot().PolicyRev(),
		"a user change must recompile the policy",
	)
}

// TestSingleUsePreAuthKeyUsedInMemory asserts that consuming a single-use
// key marks it used in both the database and the node's cached AuthKey, on
// first registration and when re-registering with a fresh single-use key.
func TestSingleUsePreAuthKeyUsedInMemory(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"

	s, err := NewState(t.Context(), persistTestConfig(dbPath))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("single-use")
	machine := key.NewMachine()

	register := func(t *testing.T) types.NodeView {
		t.Helper()

		pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		node, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "single-use"},
				Expiry:   time.Now().Add(24 * time.Hour),
			},
			machine.Public(),
		)
		require.NoError(t, err)

		cached, ok := s.GetNodeByID(node.ID())
		require.True(t, ok)
		require.True(t, cached.AuthKey().Valid())
		assert.Equal(t, pak.ID, cached.AuthKey().ID())

		stored, err := s.db.GetPreAuthKeyByID(pak.ID)
		require.NoError(t, err)
		assert.True(t, stored.Used, "database row must be marked used")

		return cached
	}

	first := register(t)
	second := register(t)
	assert.Equal(t, first.ID(), second.ID(), "second key re-registers the same node")
}

// TestAdminNodeWritesRecompileOnlyPolicyInputs proves each admin node write but one
// that names the tags of the node is one commit, so every map stream re-renders it and the O(n^2) peer build
// runs at most once, and recompiles the policy only when it moved something
// the policy reads.
func TestAdminNodeWritesRecompileOnlyPolicyInputs(t *testing.T) {
	taggingPolicy := `{
		"tagOwners": {"tag:ci": ["persist-user@"]},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`

	approveRoute := func(t *testing.T, s *State, nodeID types.NodeID) {
		t.Helper()

		_, err := s.SetApprovedRoutes(
			nodeID,
			[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		)
		require.NoError(t, err)
	}

	tests := []struct {
		name        string
		policy      string
		setup       func(t *testing.T, s *State, nodeID types.NodeID)
		run         func(t *testing.T, s *State, nodeID types.NodeID)
		wantCompile bool
		noCommit    bool
	}{
		{
			name: "RenameNode is no policy input",
			run: func(t *testing.T, s *State, nodeID types.NodeID) {
				t.Helper()

				nv, err := s.RenameNode(nodeID, "renamed")
				require.NoError(t, err)
				require.Equal(t, "renamed", nv.GivenName())
			},
		},
		{
			name:   "SetNodeTags with a real tag assignment is a policy input",
			policy: taggingPolicy,
			run: func(t *testing.T, s *State, nodeID types.NodeID) {
				t.Helper()

				nv, err := s.SetNodeTags(nodeID, []string{"tag:ci"})
				require.NoError(t, err)
				require.True(t, nv.IsTagged())
			},
			wantCompile: true,
		},
		{
			name:     "SetNodeTags re-applying identical tags changes nothing",
			policy:   taggingPolicy,
			noCommit: true,
			setup: func(t *testing.T, s *State, nodeID types.NodeID) {
				t.Helper()

				_, err := s.SetNodeTags(nodeID, []string{"tag:ci"})
				require.NoError(t, err)
			},
			run: func(t *testing.T, s *State, nodeID types.NodeID) {
				t.Helper()

				_, err := s.SetNodeTags(nodeID, []string{"tag:ci"})
				require.NoError(t, err)
			},
		},
		{
			name:  "SetApprovedRoutes re-applying identical routes is no policy input",
			setup: approveRoute,
			run:   approveRoute,
		},
		{
			name:        "SetApprovedRoutes of an unannounced route is a wildcard policy input",
			wantCompile: true,
			run:         approveRoute,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, s, nodeID := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			if tt.policy != "" {
				_, err := s.SetPolicy([]byte(tt.policy))
				require.NoError(t, err)
			}

			if tt.setup != nil {
				tt.setup(t, s, nodeID)
			}

			before := s.Snapshot()

			tt.run(t, s, nodeID)

			want := before.Rev() + 1
			if tt.noCommit {
				want = before.Rev()
			}

			after := s.Snapshot()
			assert.Equal(
				t,
				want,
				after.Rev(),
				"the commits of the write",
			)
			assert.Equal(
				t,
				tt.wantCompile,
				after.PolicyRev() != before.PolicyRev(),
				"policy recompiled",
			)
			checkPeersMatchFullBuild(t, after)
		})
	}
}

// TestConcurrentTagWritesBothReachPolicy runs two SetNodeTags on different
// nodes at once. Each commit compiles against the nodes of its own
// snapshot, so the later one must hold both tags and its peers must match
// a full build.
func TestConcurrentTagWritesBothReachPolicy(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	nodes := database.CreateRegisteredNodesForTest(
		database.CreateUserForTest("pb-user"),
		3,
		"pb-node",
	)
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	_, err = s.SetPolicy([]byte(`{
		"tagOwners": {"tag:a": ["pb-user@"], "tag:b": ["pb-user@"]},
		"acls": [{"action": "accept", "src": ["tag:a"], "dst": ["tag:b:*"]}]
	}`))
	require.NoError(t, err)

	tags := [2]string{"tag:a", "tag:b"}

	for round := range 20 {
		var (
			wg   sync.WaitGroup
			errs [2]error
		)

		for i := range 2 {
			wg.Go(func() {
				_, errs[i] = s.SetNodeTags(nodes[1+i].ID, []string{tags[(i+round)%2]})
			})
		}

		wg.Wait()

		snap := s.Snapshot()

		for i := range 2 {
			require.NoError(t, errs[i])

			nv, ok := snap.GetNode(nodes[1+i].ID)
			require.True(t, ok)
			require.Equal(
				t,
				[]string{tags[(i+round)%2]},
				nv.Tags().AsSlice(),
				"round %d writer %d",
				round,
				i,
			)
		}

		require.Contains(
			t,
			snap.ListPeerIDs(nodes[1].ID),
			nodes[2].ID,
			"round %d: tag:a reaches tag:b",
			round,
		)
		checkPeersMatchFullBuild(t, snap)
	}
}

// TestFailedPersistKeepsPolicyMove proves a policy move made by a write whose
// database persist failed still reaches the compiled policy. Memory is
// written first, so clients are served the move; an identical retry then
// only has to persist it.
func TestSaveNodePayloadPolicyCutoff(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	before := s.Snapshot()
	original, ok := before.GetNode(id)
	require.True(t, ok)

	oldCopy := original.AsStruct()
	replacement := original.AsStruct()
	replacement.Hostinfo = &tailcfg.Hostinfo{Hostname: "saved-payload"}
	// SaveNode's callerless wrapper is retired. Exercise its actual graph
	// replacement and persistence operations without restoring that API.
	view := s.world.PutNode(*replacement)
	err := s.persistNode(view)
	require.NoError(t, err)

	after := s.Snapshot()
	live, ok := after.GetNode(id)
	require.True(t, ok)
	assert.Equal(t, "saved-payload", live.Hostinfo().Hostname())
	assert.Equal(t, original.Hostname(), live.Hostname())
	assert.Equal(t, original.GivenName(), live.GivenName())

	row, err := s.db.GetNodeByID(id)
	require.NoError(t, err)
	assert.Equal(t, "saved-payload", row.Hostinfo.Hostname)
	assert.Equal(t, original.Hostname(), row.Hostname)
	assert.Equal(t, original.GivenName(), row.GivenName)
	assert.Same(t, before.Policy(), after.Policy())
	assert.Equal(t, before.PolicyRev(), after.PolicyRev())
	assert.Same(t, before.s.Get(before.w.peers), after.s.Get(after.w.peers))
	assert.Equal(t, oldCopy, original.AsStruct())
}

func TestDeleteNodeReturnsRemovalOnPolicyFailure(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(id)
	require.True(t, ok)

	peer := s.CreateRegisteredNodeForTest(node.User().AsStruct(), "policy-failure-peer")
	s.world.PutNode(*peer)
	good := s.Snapshot().Policy()
	_, err := s.world.g.Update(func(tx *graph.Tx) error {
		graph.Set(tx, s.world.policySrc, policyInput{source: []byte("{invalid")})
		return nil
	})
	require.NoError(t, err)

	before := s.Snapshot()
	require.Error(t, before.PolicyErr())
	require.Same(t, good, before.Policy())
	require.Equal(t, []types.NodeID{id}, before.ListPeerIDs(peer.ID))

	stopped := make(chan types.NodeID, 1)

	s.OnNodeDeleted(func(id types.NodeID) { stopped <- id })

	sub := s.Subscribe()
	defer sub.Close()
	// The graph reports compilation failure on the snapshot; a successful
	// durable deletion still completes and invokes the real stop callback.
	require.NoError(t, s.DeleteNode(node))
	after := s.Snapshot()
	require.Error(t, after.PolicyErr())
	assert.Same(t, good, after.Policy())

	select {
	case stopID := <-stopped:
		assert.Equal(t, id, stopID)
	case <-time.After(time.Second):
		t.Fatal("the committed deletion did not stop its node")
	}

	select {
	case <-sub.C:
	case <-time.After(time.Second):
		t.Fatal("the committed deletion did not wake graph consumers")
	}

	assert.Contains(t, after.Since(before).Nodes, id)
	_, ok = after.GetNode(id)
	assert.False(t, ok)
	assert.Empty(t, after.ListPeerIDs(peer.ID))
	assert.Zero(t, after.ListPeers(peer.ID).Len())

	_, err = s.db.GetNodeByID(id)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound)
}

func TestNodeWriteChangeWhenPolicyRefreshFails(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy(
		[]byte(
			`{"tagOwners":{"tag:ci":["persist-user@"]},"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`,
		),
	)
	require.NoError(t, err)

	node, ok := s.GetNodeByID(id)
	require.True(t, ok)

	peer := s.CreateRegisteredNodeForTest(node.User().AsStruct(), "policy-failure-peer")
	s.world.PutNode(*peer)
	good := s.Snapshot().Policy()
	_, err = s.world.g.Update(func(tx *graph.Tx) error {
		graph.Set(tx, s.world.policySrc, policyInput{source: []byte("{invalid")})
		return nil
	})
	require.NoError(t, err)

	fault := s.Snapshot()
	require.Error(t, fault.PolicyErr())
	require.Same(t, good, fault.Policy())

	for _, operation := range []string{"SetNodeTags", "RenameNode", "SetNodeExpiry"} {
		t.Run(operation, func(t *testing.T) {
			before := s.Snapshot()

			sub := s.Subscribe()
			defer sub.Close()

			var (
				returned types.NodeView
				writeErr error
			)

			switch operation {
			case "SetNodeTags":
				returned, writeErr = s.SetNodeTags(id, []string{"tag:ci"})
			case "RenameNode":
				returned, writeErr = s.RenameNode(id, "renamed")
			case "SetNodeExpiry":
				returned, writeErr = s.SetNodeExpiry(id, nil)
			}

			require.NoError(
				t,
				writeErr,
				"successful SQL remains usable under the last good policy",
			)

			after := s.Snapshot()
			require.Error(
				t,
				after.PolicyErr(),
				"the compile failure remains observable on the snapshot",
			)
			assert.Same(t, good, after.Policy())

			select {
			case <-sub.C:
			case <-time.After(time.Second):
				t.Fatal("the committed node write did not wake consumers")
			}

			assert.Contains(t, after.Since(before).Nodes, id)
			live, exists := after.GetNode(id)
			require.True(t, exists)
			assert.Equal(t, live.AsStruct(), returned.AsStruct())

			peers := after.ListPeers(peer.ID)
			require.Equal(t, 1, peers.Len())
			assert.Equal(
				t,
				id,
				peers.At(0).ID(),
			)
			assert.Equal(
				t,
				live.AsStruct(),
				peers.At(0).AsStruct(),
				"peer reads must use the current payload",
			)

			row, readErr := s.db.GetNodeByID(id)
			require.NoError(t, readErr)
			assert.Equal(t, live.NodeKey(), row.NodeKey)
			assert.Equal(t, live.GivenName(), row.GivenName)
			assert.Equal(t, live.Tags().AsSlice(), []string(row.Tags))
			assert.Equal(t, live.Expiry().Valid(), row.Expiry != nil)

			if row.Expiry != nil {
				assert.Equal(t, live.Expiry().Get().UnixNano(), row.Expiry.UnixNano())
			}

			switch operation {
			case "SetNodeTags":
				assert.Equal(t, []string{"tag:ci"}, live.Tags().AsSlice())
				assert.Nil(t, row.UserID)
			case "RenameNode":
				assert.Equal(t, "renamed", live.GivenName())
			case "SetNodeExpiry":
				assert.False(t, live.Expiry().Valid())
				assert.Nil(t, row.Expiry)
			}
		})
	}
}

func TestFailedPersistPolicyChangeSurvivesDroppedChange(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy(
		[]byte(
			`{"tagOwners":{"tag:ci":["persist-user@"]},"acls":[{"action":"accept","src":["autogroup:member"],"dst":["autogroup:self:*"]}]}`,
		),
	)
	require.NoError(
		t,
		err,
	)
	require.NoError(
		t,
		s.db.DB.Callback().
			Update().
			Before("gorm:update").
			Register("fail_node_update", func(tx *gorm.DB) {
				if tx.Statement.Table == "nodes" {
					_ = tx.AddError(errInjectedNodeUpdate)
				}
			}),
	)
	t.Cleanup(func() { _ = s.db.DB.Callback().Update().Remove("fail_node_update") })

	sub := s.Subscribe()
	defer sub.Close()

	before := s.Snapshot()
	_, err = s.SetNodeTags(id, []string{"tag:ci"})
	require.ErrorIs(t, err, errInjectedNodeUpdate)
	require.NoError(t, s.db.DB.Callback().Update().Remove("fail_node_update"))
	failed := s.Snapshot()
	require.NotEqual(t, before.PolicyRev(), failed.PolicyRev())
	node, ok := failed.GetNode(id)
	require.True(t, ok)
	require.Equal(t, []string{"tag:ci"}, node.Tags().AsSlice())

	row, err := s.db.GetNodeByID(id)
	require.NoError(t, err)
	require.Empty(t, row.Tags)
	// Graph publication is independent of callers returning or dispatching a
	// Change. The intervening request's result has no dispatch work to perform.
	require.NoError(t, s.UpdateNodeFromMapRequest(t.Context(), id, tailcfg.MapRequest{
		NodeKey:  node.NodeKey(),
		DiscoKey: node.DiscoKey(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: node.Hostname()},
	}))
	_, err = s.SetNodeTags(id, []string{"tag:ci"})
	require.NoError(t, err)

	after := s.Snapshot()
	assert.Same(
		t,
		failed.Policy(),
		after.Policy(),
		"the policy move cannot be lost or rolled back by the ignored intermediate result",
	)

	row, err = s.db.GetNodeByID(id)
	require.NoError(t, err)
	assert.Equal(t, []string{"tag:ci"}, row.Tags.List())

	select {
	case <-sub.C:
	case <-time.After(time.Second):
		t.Fatal("the policy move was lost before a consumer observed it")
	}
}

func TestFailedPersistKeepsPolicyMove(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{
		"tagOwners": {"tag:ci": ["persist-user@"]},
		"acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}]
	}`))
	require.NoError(t, err)

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("fail_node_update", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				_ = tx.AddError(errInjectedNodeUpdate)
			}
		}))
	t.Cleanup(func() { _ = s.db.DB.Callback().Update().Remove("fail_node_update") })

	before := s.Snapshot()

	_, err = s.SetNodeTags(nodeID, []string{"tag:ci"})
	require.ErrorIs(t, err, errInjectedNodeUpdate)
	require.NoError(t, s.db.DB.Callback().Update().Remove("fail_node_update"))

	failed := s.Snapshot()
	nv, ok := failed.GetNode(nodeID)
	require.True(t, ok)
	assert.True(t, nv.IsTagged(), "memory keeps the write the database lost")
	assert.NotEqual(
		t,
		before.PolicyRev(),
		failed.PolicyRev(),
		"the policy must be compiled with the write the database lost",
	)

	row, err := s.db.GetNodeByID(nodeID)
	require.NoError(t, err)
	assert.Empty(t, row.Tags, "precondition: the database lost the write")

	_, err = s.SetNodeTags(nodeID, []string{"tag:ci"})
	require.NoError(t, err)

	row, err = s.db.GetNodeByID(nodeID)
	require.NoError(t, err)
	assert.Equal(
		t,
		[]string{"tag:ci"},
		row.Tags.List(),
		"the retry must persist the write",
	)
}

// TestReloadPolicyKeepsApprovalOnAutoApproveFailure covers a policy reload
// whose route auto-approval fails to persist. Memory is written first, so
// the approval and the policy compiled with it are served despite the
// error.
func TestReloadPolicyKeepsApprovalOnAutoApproveFailure(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	route := netip.MustParsePrefix("10.9.0.0/24")
	_, ok := s.world.UpdateNode(nodeID, func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
	})
	require.True(t, ok)

	_, err := s.db.SetPolicy(`{
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
		"autoApprovers": {"routes": {"10.9.0.0/24": ["persist-user@"]}}
	}`)
	require.NoError(t, err)

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("fail_node_update", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				_ = tx.AddError(errInjectedNodeUpdate)
			}
		}))
	t.Cleanup(func() { _ = s.db.DB.Callback().Update().Remove("fail_node_update") })

	before := s.Snapshot()

	_, err = s.ReloadPolicy()
	require.NoError(
		t,
		err,
		"reload installs policy without approving existing announcements",
	)

	afterReload := s.Snapshot()
	beforeApproval, ok := afterReload.GetNode(nodeID)
	require.True(t, ok)
	require.Empty(t, beforeApproval.ApprovedRoutes().AsSlice())
	err = s.AutoApproveRoutesForTest(beforeApproval)
	require.ErrorIs(t, err, errInjectedNodeUpdate)

	after := s.Snapshot()
	assert.Equal(
		t,
		afterReload.PolicySource(),
		after.PolicySource(),
		"route persistence failure cannot undo installed policy",
	)
	approved, ok := after.GetNode(nodeID)
	require.True(t, ok)
	require.Contains(
		t,
		approved.ApprovedRoutes().AsSlice(),
		route,
		"memory holds the approval the database write lost",
	)
	assert.Contains(t, approved.SubnetRoutes(), route)
	assert.NotEqual(
		t,
		before.PolicyRev(),
		after.PolicyRev(),
		"the policy must be compiled with the approved route",
	)
}

// TestBackfillNodeIPsRecompilesPolicy pins that assigning a missing address
// recompiles the policy: the address is a policy input, and peers would
// otherwise only learn it from whichever unrelated write next recompiled.
func TestBackfillNodeIPsRecompilesPolicy(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	nodes := database.CreateRegisteredNodesForTest(
		database.CreateUserForTest("bf-user"),
		2,
		"bf-node",
	)
	require.NoError(
		t,
		database.DB.Model(&types.Node{}).
			Where("id = ?", nodes[0].ID).
			Update("ipv4", nil).
			Error,
	)
	// Backfill copies the stored Hostinfo, which a registered client always has.
	require.NoError(
		t,
		database.DB.Model(&types.Node{}).Where("1 = 1").Update("host_info", "{}").Error,
	)
	require.NoError(
		t,
		database.Close(),
	)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	before := s.Snapshot()

	backfilled, err := s.BackfillNodeIPs()
	require.NoError(t, err)
	require.NotEmpty(t, backfilled)

	after := s.Snapshot()
	nv, ok := after.GetNode(nodes[0].ID)
	require.True(t, ok)
	assert.True(t, nv.IPv4().Valid(), "backfill must assign the missing address")
	assert.NotEqual(
		t,
		before.PolicyRev(),
		after.PolicyRev(),
		"backfill must recompile the policy",
	)
	checkPeersMatchFullBuild(t, after)
}

// TestBackfillNodeIPsSurvivesConcurrentPersist guards the backfill against a
// node persist landing between its database write and the memory reload:
// that persist writes the old addresses back and the backfill is lost.
func TestBackfillNodeIPsSurvivesConcurrentPersist(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)
	require.NoError(t, s.Close())

	// Dropping the IPv6 prefix gives the backfill work to do.
	cfg := persistTestConfig(dbPath)
	cfg.Prefixes.V6 = nil

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	nv, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	require.True(t, nv.IPv6().Valid(), "precondition: node has an IPv6 address")

	// The backfill reads the nodes table twice: inside its write, then to
	// reload memory. Persist the node just before the reload.
	var reads atomic.Int32

	persisted := make(chan struct{})

	require.NoError(t, s.db.DB.Callback().Query().Before("gorm:query").
		Register("persist_before_reload", func(tx *gorm.DB) {
			if tx.Statement.Table != "nodes" || reads.Add(1) != 2 {
				return
			}

			go func() {
				_ = s.persistNode(nv)

				close(persisted)
			}()

			// Give an unserialised persist time to land before the reload.
			select {
			case <-persisted:
			case <-time.After(200 * time.Millisecond):
			}
		}))
	t.Cleanup(func() { _ = s.db.DB.Callback().Query().Remove("persist_before_reload") })

	_, err = s.BackfillNodeIPs()
	require.NoError(t, err)
	<-persisted

	nv, ok = s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.False(t, nv.IPv6().Valid(), "memory kept the removed IPv6 address")

	dbNode, err := s.db.GetNodeByID(nodeID)
	require.NoError(t, err)
	assert.Nil(t, dbNode.IPv6, "database kept the removed IPv6 address")
}

// TestConcurrentDeletesShareACommit deletes two nodes while a commit is in
// flight: both deletions must land in the next commit together. Serialising
// deletes across the world write would put them in a commit each, so under
// churn every delete would wait out its own.
func TestConcurrentDeletesShareACommit(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("delete-batch-user")
	nodes := database.CreateRegisteredNodesForTest(user, 2, "delete-batch-node")

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	inCommit, release := make(chan struct{}), make(chan struct{})

	go s.world.update(func(*nodeEdit) {
		close(inCommit)
		<-release
	})

	<-inCommit

	before := s.Snapshot().Rev()

	var wg sync.WaitGroup

	for _, n := range nodes {
		node, ok := s.GetNodeByID(n.ID)
		require.True(t, ok)

		wg.Go(func() { assert.NoError(t, s.DeleteNode(node)) })
	}

	// Both deletions wait behind the commit in flight.
	require.Eventually(t, func() bool {
		s.world.writeMu.Lock()
		defer s.world.writeMu.Unlock()

		return len(s.world.writes) == 2
	}, 5*time.Second, time.Millisecond, "both deletions must queue for the next commit")

	close(release)
	wg.Wait()

	// The held commit changed nothing, so it published no revision.
	assert.Equal(t, before+1, s.Snapshot().Rev(), "both deletions commit together")
}

// TestAuthReauthRevertsMemoryOnDBFailure fails the database write of an
// interactive re-auth: memory must keep the persisted node key and owner,
// as the pre-auth-key path does, so a restart does not change what clients
// already saw.
func TestAuthReauthRevertsMemoryOnDBFailure(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("auth-reauth-user")
	machine := key.NewMachine()

	node, err := s.createAndSaveNewNode(newNodeParams{
		User:           *user,
		MachineKey:     machine.Public(),
		NodeKey:        key.NewNode().Public(),
		DiscoKey:       key.NewDisco().Public(),
		Hostname:       "auth-reauth-node",
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, err)

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("fail_node_update", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				_ = tx.AddError(errInjectedNodeUpdate)
			}
		}))

	_, err = s.applyAuthNodeUpdate(authNodeUpdateParams{
		ExistingNode: node,
		RegData: &types.RegistrationData{
			MachineKey: machine.Public(),
			NodeKey:    key.NewNode().Public(),
			Hostname:   "renamed",
			Hostinfo:   &tailcfg.Hostinfo{},
		},
		Hostname:       "renamed",
		User:           user,
		RegisterMethod: util.RegisterMethodCLI,
	})
	require.NoError(t, s.db.DB.Callback().Update().Remove("fail_node_update"))
	require.Error(t, err, "re-auth must fail when the database write fails")

	got, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.Equal(
		t,
		node.NodeKey(),
		got.NodeKey(),
		"memory must keep the persisted node key",
	)
	assert.Equal(
		t,
		node.Hostname(),
		got.Hostname(),
		"and the persisted hostname",
	)
}

// reauthEntryPoints prepares a re-authentication of node, with a fresh
// node key, through each way a node re-authenticates: interactively and by
// pre-auth key. The returned func runs the staged transaction and publication.
var reauthEntryPoints = map[string]func(t *testing.T, s *State, node types.NodeView) func() error{
	"interactive": func(_ *testing.T, s *State, node types.NodeView) func() error {
		return func() error {
			_, err := s.applyAuthNodeUpdate(authNodeUpdateParams{
				ExistingNode: node,
				RegData: &types.RegistrationData{
					MachineKey: node.MachineKey(),
					NodeKey:    key.NewNode().Public(),
					Hostname:   "reauth",
					Expiry:     new(time.Now().Add(time.Hour)),
				},
				Hostname: "reauth",
				User:     node.User().AsStruct(),
			})

			return err
		}
	},
	"pre-auth key": func(t *testing.T, s *State, node types.NodeView) func() error {
		t.Helper()

		uid := types.UserID(node.User().ID())
		created, err := s.CreatePreAuthKey(&uid, true, false, nil, nil)
		require.NoError(t, err)

		pak, err := s.GetPreAuthKey(created.Key)
		require.NoError(t, err)

		return func() error {
			hi := &tailcfg.Hostinfo{Hostname: "reauth"}
			_, _, err := s.reregisterNodeWithPAK(
				node,
				pak,
				nil,
				tailcfg.RegisterRequest{
					NodeKey:  key.NewNode().Public(),
					Expiry:   time.Now().Add(time.Hour),
					Hostinfo: hi,
				},
				node.MachineKey(),
				"reauth",
				hi,
			)

			return err
		}
	},
}

func TestReauthPublishesOnlyAfterCommit(t *testing.T) {
	for _, path := range []string{"interactive", "pre-auth key"} {
		for _, succeeds := range []bool{false, true} {
			name := "failure"
			if succeeds {
				name = "success"
			}

			t.Run(path+"/"+name, func(t *testing.T) {
				_, s, id := persistTestSetup(t)
				t.Cleanup(func() { _ = s.Close() })

				_, err := s.SetPolicy(
					[]byte(`{"tagOwners":{"tag:auth":["persist-user@"]}}`),
				)
				require.NoError(t, err)
				_, err = s.SetNodeExpiry(id, new(time.Now().Add(-time.Hour)))
				require.NoError(t, err)
				s.Connect(id)
				node, ok := s.GetNodeByID(id)
				require.True(t, ok)

				created, err := s.CreatePreAuthKey(
					new(node.TypedUserID()),
					false,
					false,
					nil,
					[]string{"tag:auth"},
				)
				require.NoError(t, err)
				pak, err := s.GetPreAuthKey(created.Key)
				require.NoError(t, err)

				if path == "pre-auth key" && !succeeds {
					// Lose the credential CAS after the auth lookup read an unused key.
					require.NoError(t, s.db.Write(func(tx *gorm.DB) error {
						return db.UsePreAuthKey(tx, &types.PreAuthKey{ID: pak.ID})
					}))
				}

				sub := s.Subscribe()
				defer sub.Close()

				before := s.Snapshot().Rev()
				keyAfter := key.NewNode().Public()
				checked := 0

				require.NoError(
					t,
					s.db.DB.Callback().
						Update().
						Before("gorm:update").
						Register("observe_auth", func(tx *gorm.DB) {
							if tx.Statement.Table != "nodes" &&
								tx.Statement.Table != "credentials" {
								return
							}

							checked++
							live, found := s.GetNodeByID(id)
							assert.True(t, found)
							assert.Equal(
								t,
								pakFieldsOf(node.AsStruct()),
								pakFieldsOf(live.AsStruct()),
								"uncommitted identity must stay private",
							)
							assert.Equal(
								t,
								before,
								s.Snapshot().Rev(),
								"staging must not publish a graph revision",
							)
							_, found = s.GetNodeByNodeKey(keyAfter)
							assert.False(
								t,
								found,
								"uncommitted node key must not authenticate",
							)

							select {
							case <-sub.C:
								t.Error("staging woke graph subscribers")
							default:
							}

							if path == "interactive" && !succeeds {
								_ = tx.AddError(errInjectedNodeUpdate)
							}
						}),
				)
				t.Cleanup(
					func() { _ = s.db.DB.Callback().Update().Remove("observe_auth") },
				)

				hi := &tailcfg.Hostinfo{
					Hostname:    "reauth",
					RequestTags: []string{"tag:auth"},
				}
				if path == "interactive" {
					_, err = s.applyAuthNodeUpdate(authNodeUpdateParams{
						ExistingNode: node,
						RegData: &types.RegistrationData{
							MachineKey: node.MachineKey(),
							NodeKey:    keyAfter,
							Hostinfo:   hi,
						},
						Hostname: hi.Hostname, User: node.User().AsStruct(),
					})
				} else {
					_, _, err = s.reregisterNodeWithPAK(
						node,
						pak,
						nil,
						tailcfg.RegisterRequest{
							NodeKey: keyAfter, Hostinfo: hi,
						},
						node.MachineKey(),
						hi.Hostname,
						hi,
					)
				}

				require.Positive(t, checked, "the test must reach the transaction")

				live, ok := s.GetNodeByID(id)
				require.True(t, ok)

				if succeeds {
					require.NoError(t, err)
					assert.Equal(t, keyAfter, live.NodeKey())
					assert.Equal(t, []string{"tag:auth"}, live.Tags().AsSlice())
					assert.False(t, live.UserID().Valid())
					assert.False(t, live.Expiry().Valid())
					assert.True(
						t,
						live.IsOnline().Get(),
						"committed reauth revives a connected expired node",
					)
					assert.Equal(
						t,
						before+1,
						s.Snapshot().Rev(),
						"publish the committed identity once",
					)
				} else {
					if path == "interactive" {
						require.ErrorIs(t, err, errInjectedNodeUpdate)
					} else {
						require.ErrorIs(t, err, types.PAKError("authkey already used"))
					}

					assert.Equal(
						t,
						pakFieldsOf(node.AsStruct()),
						pakFieldsOf(live.AsStruct()),
					)
					assert.Equal(
						t,
						before,
						s.Snapshot().Rev(),
						"failed auth needs no rollback publication",
					)
					assert.False(
						t,
						live.IsOnline().Get(),
						"failed auth leaves the connected node expired",
					)
				}

				durable, err := s.db.GetNodeByID(id)
				require.NoError(t, err)
				assert.Equal(t, pakFieldsOf(durable), pakFieldsOf(live.AsStruct()))
			})
		}
	}
}

func TestReauthPublicationKeepsConcurrentMapUpdate(t *testing.T) {
	for name, reauthWith := range reauthEntryPoints {
		for _, keepHostname := range []bool{false, true} {
			caseName := "changed hostname"
			if keepHostname {
				caseName = "unchanged hostname"
			}

			t.Run(name+"/"+caseName, func(t *testing.T) {
				dbPath, s, id := persistTestSetup(t)
				t.Cleanup(func() { _ = s.Close() })

				node, ok := s.GetNodeByID(id)
				require.True(t, ok)
				run := reauthWith(t, s, node)

				req := tailcfg.MapRequest{
					NodeKey:  node.NodeKey(),
					DiscoKey: key.NewDisco().Public(),
					Endpoints: []netip.AddrPort{
						netip.MustParseAddrPort("192.0.2.1:4242"),
					},
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "concurrent",
						OS:       "linux",
						NetInfo:  &tailcfg.NetInfo{PreferredDERP: 7},
					},
				}
				if keepHostname {
					req.Hostinfo.Hostname = node.Hostname()
				}

				updated := make(chan error, 1)

				var (
					concurrent types.NodeView
					once       sync.Once
				)

				require.NoError(
					t,
					s.db.DB.Callback().
						Update().
						Before("gorm:update").
						Register("map_during_auth", func(tx *gorm.DB) {
							if tx.Statement.Table != "nodes" {
								return
							}

							once.Do(func() {
								lockorder.Elsewhere(func() { s.Connect(id) })

								go func() { updated <- s.UpdateNodeFromMapRequest(t.Context(), id, req) }()

								require.Eventually(t, func() bool {
									concurrent, _ = s.GetNodeByID(id)

									return concurrent.Hostinfo().Valid() &&
										concurrent.Hostinfo().OS() == "linux"
								}, 5*time.Second, time.Millisecond, "map updates must progress during the auth transaction")
							})
						}),
				)
				t.Cleanup(
					func() { _ = s.db.DB.Callback().Update().Remove("map_during_auth") },
				)

				require.NoError(t, run())
				require.NoError(t, <-updated)

				live, ok := s.GetNodeByID(id)
				require.True(t, ok)
				assert.Equal(t, req.DiscoKey, live.DiscoKey())
				assert.NotEqual(
					t,
					node.NodeKey(),
					live.NodeKey(),
					"the old stream must not undo committed reauth",
				)
				assert.Equal(t, req.Endpoints, live.Endpoints().AsSlice())
				assert.Equal(t, req.Hostinfo, live.Hostinfo().AsStruct())
				assert.Equal(t, req.Hostinfo.Hostname, live.Hostname())
				assert.Equal(t, concurrent.LastSeen(), live.LastSeen())
				assert.Equal(t, concurrent.ActiveSessions(), live.ActiveSessions())
				assert.True(t, live.IsOnline().Get())

				durable, err := s.db.GetNodeByID(id)
				require.NoError(t, err)
				assert.Equal(t, live.NodeKey(), durable.NodeKey)
				assert.Equal(t, req.Endpoints, []netip.AddrPort(durable.Endpoints))
				assert.Equal(t, req.Hostinfo, durable.Hostinfo)
				assert.Equal(t, req.Hostinfo.Hostname, durable.Hostname)

				req.NodeKey = live.NodeKey()
				require.NoError(t, s.UpdateNodeFromMapRequest(t.Context(), id, req))
				require.NoError(t, s.Close())
				reopened := persistTestReopen(t, dbPath)
				reloaded, ok := reopened.GetNodeByID(id)
				require.True(t, ok)
				assert.Equal(t, req.Hostinfo.Hostname, reloaded.Hostname())
				assert.Equal(t, req.Hostinfo, reloaded.Hostinfo().AsStruct())
			})
		}
	}
}

func TestConcurrentReauthCannotClaimSameNodeKey(t *testing.T) {
	for _, path := range []string{"interactive", "pre-auth key"} {
		t.Run(path, func(t *testing.T) {
			_, s, id := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			first, ok := s.GetNodeByID(id)
			require.True(t, ok)

			second, err := s.createAndSaveNewNode(newNodeParams{
				User: *first.User().AsStruct(), MachineKey: key.NewMachine().Public(),
				NodeKey: key.NewNode().Public(), Hostname: "second",
			})
			require.NoError(t, err)

			uid := types.UserID(first.User().ID())
			created, err := s.CreatePreAuthKey(&uid, true, false, nil, nil)
			require.NoError(t, err)
			pak, err := s.GetPreAuthKey(created.Key)
			require.NoError(t, err)

			claimed := key.NewNode().Public()
			done := make(chan error, 2)

			unlock := sync.OnceFunc(s.rows.lockAll())
			defer unlock()

			for _, node := range []types.NodeView{first, second} {
				go func() {
					hi := &tailcfg.Hostinfo{Hostname: node.Hostname()}

					var err error
					if path == "interactive" {
						_, err = s.applyAuthNodeUpdate(authNodeUpdateParams{
							ExistingNode: node,
							RegData: &types.RegistrationData{
								MachineKey: node.MachineKey(),
								NodeKey:    claimed,
							},
							Hostname: hi.Hostname,
							User:     node.User().AsStruct(),
						})
					} else {
						_, _, err = s.reregisterNodeWithPAK(
							node,
							pak,
							nil,
							tailcfg.RegisterRequest{NodeKey: claimed},
							node.MachineKey(),
							hi.Hostname,
							hi,
						)
					}

					done <- err
				}()
			}
			// Both requests must have reached persistence before either proceeds.
			require.Eventually(t, func() bool {
				// The dump grows until it fits: a cut dump can miss a
				// parked registration and under-count the waiters.
				buf := make([]byte, 64<<10)

				n := runtime.Stack(buf, true)
				for n == len(buf) {
					buf = make([]byte, 2*len(buf))
					n = runtime.Stack(buf, true)
				}

				waiting := 0

				for g := range strings.SplitSeq(string(buf[:n]), "\n\n") {
					if strings.Contains(g, "[sync.RWMutex.RLock") &&
						(strings.Contains(g, ".applyAuthNodeUpdate(") || strings.Contains(g, ".reregisterNodeWithPAK(")) {
						waiting++
					}
				}

				return waiting == 2
			}, 5*time.Second, time.Millisecond)
			unlock()

			a, b := <-done, <-done
			if a == nil {
				require.ErrorIs(t, b, ErrNodeKeyInUse)
			} else {
				require.ErrorIs(t, a, ErrNodeKeyInUse)
				require.NoError(t, b)
			}
		})
	}
}

// TestConcurrentFreshJoinsCommitTogether pins that a fresh join does not
// serialise the whole tailnet behind one lock: distinct machines joining
// concurrently must all queue their PutNode into one held batch, as any other
// burst of world writes does. A global lock held across each join's
// INSERT and publish would leave the burst stuck behind the first join's
// commit and defeat the group-commit batching the world documents.
func TestConcurrentFreshJoinsCommitTogether(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(id)
	require.True(t, ok)

	user := node.User().AsStruct()

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })

	var wg sync.WaitGroup

	t.Cleanup(func() { unblock(); wg.Wait() })

	wg.Go(func() {
		s.world.update(func(*nodeEdit) { close(entered); <-release })
	})
	<-entered

	const joins = 8

	done := make(chan error, joins)
	for range joins {
		go func() {
			_, err := s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					NodeKey:  key.NewNode().Public(),
					Hostinfo: &tailcfg.Hostinfo{Hostname: "batched-join"},
				},
				key.NewMachine().Public(),
			)
			done <- err
		}()
	}

	// Every join must reach the held batch while the leader is parked:
	// the burst costs one commit, not one per join.
	require.Eventually(t, func() bool {
		s.world.writeMu.Lock()
		defer s.world.writeMu.Unlock()

		return len(s.world.writes) == joins
	}, 5*time.Second, time.Millisecond, "fresh joins must batch, not serialise behind the first join")

	unblock()
	wg.Wait()

	for range joins {
		require.NoError(t, <-done)
	}

	assert.Zero(
		t,
		s.claimLocks.Size(),
		"claim locks must not outlive their registrations",
	)
}

func TestFreshRegistrationCannotRaceNodeKeyClaim(t *testing.T) {
	for _, firstPath := range []string{"fresh", "interactive", "pre-auth key"} {
		t.Run(firstPath, func(t *testing.T) {
			dbPath, s, id := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			node, ok := s.GetNodeByID(id)
			require.True(t, ok)

			user := node.User().AsStruct()
			uid := types.UserID(user.ID)
			created, err := s.CreatePreAuthKey(&uid, true, false, nil, nil)
			require.NoError(t, err)
			pak, err := s.GetPreAuthKey(created.Key)
			require.NoError(t, err)

			claimed := key.NewNode().Public()
			fresh := func() error {
				_, err := s.createAndSaveNewNode(newNodeParams{
					User:       *user,
					MachineKey: key.NewMachine().Public(),
					NodeKey:    claimed,
					Hostname:   "fresh",
					Hostinfo:   &tailcfg.Hostinfo{Hostname: "fresh"},
				})

				return err
			}

			sqlDB, err := s.db.DB.DB()
			require.NoError(t, err)
			held, err := sqlDB.Conn(t.Context())
			require.NoError(t, err)

			release := sync.OnceFunc(func() { assert.NoError(t, held.Close()) })
			defer release()

			waits := sqlDB.Stats().WaitCount
			done := make(chan error, 2)

			go func() {
				hi := &tailcfg.Hostinfo{Hostname: node.Hostname()}

				var err error

				switch firstPath {
				case "fresh":
					err = fresh()
				case "interactive":
					_, err = s.applyAuthNodeUpdate(authNodeUpdateParams{
						ExistingNode: node,
						RegData: &types.RegistrationData{
							MachineKey: node.MachineKey(),
							NodeKey:    claimed,
						},
						Hostname: hi.Hostname,
						User:     user,
					})
				case "pre-auth key":
					_, _, err = s.reregisterNodeWithPAK(
						node,
						pak,
						nil,
						tailcfg.RegisterRequest{NodeKey: claimed},
						node.MachineKey(),
						hi.Hostname,
						hi,
					)
				}

				done <- err
			}()

			require.Eventually(
				t,
				func() bool { return sqlDB.Stats().WaitCount > waits },
				5*time.Second,
				time.Millisecond,
			)

			go func() { done <- fresh() }()

			require.Eventually(t, func() bool {
				if sqlDB.Stats().WaitCount > waits+1 {
					return true
				}

				// The dump grows until it fits: a cut dump can miss the
				// parked claim and lose the race it is probing.
				buf := make([]byte, 64<<10)

				n := runtime.Stack(buf, true)
				for n == len(buf) {
					buf = make([]byte, 2*len(buf))
					n = runtime.Stack(buf, true)
				}

				for g := range strings.SplitSeq(string(buf[:n]), "\n\n") {
					if strings.Contains(g, "[sync.Mutex.Lock") &&
						strings.Contains(g, ".createAndSaveNewNode(") {
						return true
					}
				}

				return false
			}, 5*time.Second, time.Millisecond, "both claims must reach their persistence wait")
			release()

			a, b := <-done, <-done
			if a == nil {
				require.ErrorIs(t, b, ErrNodeKeyInUse)
			} else {
				require.ErrorIs(t, a, ErrNodeKeyInUse)
				require.NoError(t, b)
			}

			rows, err := s.db.ListNodes()
			require.NoError(t, err)

			var holders []types.NodeID

			for _, row := range rows {
				if row.NodeKey == claimed {
					holders = append(holders, row.ID)
				}
			}

			require.Len(t, holders, 1, "only one durable claim may survive")

			winner, ok := s.GetNodeByNodeKey(claimed)
			require.True(t, ok)
			assert.Equal(t, holders[0], winner.ID())
			require.NoError(t, s.Close())
			reopened := persistTestReopen(t, dbPath)
			reloaded, ok := reopened.GetNodeByNodeKey(claimed)
			require.True(t, ok)
			assert.Equal(t, winner.MachineKey(), reloaded.MachineKey())
		})
	}
}

func TestReauthRejectsDeletedRowBeforePublication(t *testing.T) {
	for name, reauthWith := range reauthEntryPoints {
		t.Run(name, func(t *testing.T) {
			_, s, id := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			node, ok := s.GetNodeByID(id)
			require.True(t, ok)
			run := reauthWith(t, s, node)
			// DeleteNode releases the row lock before removing the graph node.
			require.NoError(t, s.db.DeleteNode(node.AsStruct()))
			before := s.Snapshot().Rev()

			require.ErrorIs(t, run(), ErrNodeNotInNodeStore)
			assert.Equal(t, before, s.Snapshot().Rev())
			_, err := s.db.GetNodeByID(id)
			require.ErrorIs(t, err, gorm.ErrRecordNotFound)
		})
	}
}

func TestReauthPublicationExpiresPastSweepWatermark(t *testing.T) {
	for name, reauthWith := range reauthEntryPoints {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, s, id := persistTestSetup(t)
				t.Cleanup(func() { _ = s.Close() })

				_, err := s.SetNodeExpiry(id, new(time.Now().Add(2*time.Hour)))
				require.NoError(t, err)
				s.Connect(id)
				node, ok := s.GetNodeByID(id)
				require.True(t, ok)
				require.True(t, node.IsOnline().Get())
				run := reauthWith(t, s, node)
				watermark := time.Now()

				require.NoError(
					t,
					s.db.DB.Callback().
						Update().
						Before("gorm:update").
						Register("delay_auth_expiry", func(tx *gorm.DB) {
							if tx.Statement.Table != "nodes" {
								return
							}

							<-time.After(90 * time.Minute)

							var expired bool

							watermark, expired = s.ExpireExpiredNodes(watermark)
							assert.False(
								t,
								expired,
								"the still-private earlier expiry is invisible to the sweep",
							)
							<-time.After(time.Hour)
						}),
				)
				t.Cleanup(
					func() { _ = s.db.DB.Callback().Update().Remove("delay_auth_expiry") },
				)
				require.NoError(t, run())

				_, expired := s.ExpireExpiredNodes(watermark)
				assert.False(t, expired, "the new expiry predates the last sweep")

				live, ok := s.GetNodeByID(id)
				require.True(t, ok)
				assert.True(t, live.IsExpired())
				assert.False(
					t,
					live.IsOnline().Get(),
					"publication must not retain expired online state",
				)
			})
		})
	}
}

// TestExpireExpiredNodesTakesAConnectedNodeOffline pins the sweep itself:
// a key that expires by the clock alone leaves the online bit until the
// sweep recomputes it, and the sweep's write stops there — the node's
// sessions stay as they are.
func TestExpireExpiredNodesTakesAConnectedNodeOffline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, s, id := persistTestSetup(t)
		t.Cleanup(func() { _ = s.Close() })

		_, err := s.SetNodeExpiry(id, new(time.Now().Add(time.Hour)))
		require.NoError(t, err)
		s.Connect(id)

		node, ok := s.GetNodeByID(id)
		require.True(t, ok)
		require.True(t, node.Online(), "test sanity: the node is online")

		// The key expires with no write at all, as the clock passes it.
		watermark := time.Now()

		<-time.After(90 * time.Minute)

		stale, ok := s.GetNodeByID(id)
		require.True(
			t,
			ok,
		)
		require.True(
			t,
			stale.IsExpired(),
		)
		require.True(
			t,
			stale.Online(),
			"expiry by the clock alone has not written anything",
		)

		_, found := s.ExpireExpiredNodes(watermark)
		assert.True(t, found, "the sweep sees the node expired since the last check")

		after, ok := s.GetNodeByID(id)
		require.True(t, ok)
		assert.False(t, after.Online(), "the sweep takes a connected node offline")
		assert.Equal(
			t,
			1,
			after.ActiveSessions(),
			"the sweep does not touch the node's sessions",
		)
	})
}

func BenchmarkPublishRegistrationUnchangedOwner(b *testing.B) {
	for _, count := range []int{1, 100, 1000} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			users := make([]types.User, count)
			for i := range users {
				users[i] = types.User{ID: uint(i + 1), Name: "user" + strconv.Itoa(i)}
			}

			owner := &users[count-1]
			node := &types.Node{
				ID:       1,
				NodeKey:  key.NewNode().Public(),
				UserID:   &owner.ID,
				User:     owner,
				IPv4:     new(netip.MustParseAddr("100.64.0.1")),
				LastSeen: new(time.Now()),
			}
			w, err := newWorld(types.Nodes{node}, users, nil, types.DNSView{})
			require.NoError(b, err)

			s := &State{world: w}
			candidate := node.Clone()

			defer s.rows.lock(node.ID)()

			b.ReportAllocs()

			for b.Loop() {
				_, err := s.publishRegistration(node, candidate, loginStored{})
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkPublishRegistrationChangedOwner covers the merge branch the
// unchanged-owner benchmark skips: a candidate carrying a different owner
// re-resolves it against the snapshot's user list, so its cost follows that
// list, not the tailnet's node count. The candidate alternates between two
// owners near the end of the list each iteration, so the re-resolve branch
// and its full scan run on every operation, not just the first.
func BenchmarkPublishRegistrationChangedOwner(b *testing.B) {
	for _, count := range []int{100, 1000} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			users := make([]types.User, count)
			for i := range users {
				users[i] = types.User{ID: uint(i + 1), Name: "user" + strconv.Itoa(i)}
			}

			owner := &users[count-1]
			node := &types.Node{
				ID:       1,
				NodeKey:  key.NewNode().Public(),
				UserID:   &owner.ID,
				User:     owner,
				IPv4:     new(netip.MustParseAddr("100.64.0.1")),
				LastSeen: new(time.Now()),
			}
			w, err := newWorld(types.Nodes{node}, users, nil, types.DNSView{})
			require.NoError(b, err)

			s := &State{world: w}
			candidate := node.Clone()

			owners := [2]*types.User{&users[count-2], owner}

			defer s.rows.lock(node.ID)()

			b.ReportAllocs()

			var i int

			for b.Loop() {
				newOwner := owners[i%2]
				i++

				candidate.UserID = &newOwner.ID
				candidate.User = newOwner

				_, err := s.publishRegistration(node, candidate, loginStored{})
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestReauthPublicationUsesCurrentOwner(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:auth":["persist-user@"]}}`))
	require.NoError(t, err)

	node, ok := s.GetNodeByID(id)
	require.True(t, ok)

	user := node.User().AsStruct()
	node, err = s.SetNodeTags(id, []string{"tag:auth"})
	require.NoError(t, err)

	// A user rename has committed, but its graph refresh lands during reauth.
	renamed := *user
	renamed.Name = "renamed-owner"
	require.NoError(
		t,
		s.db.DB.Model(&renamed).Update("name", renamed.Name).Error,
	)
	require.NoError(
		t,
		s.db.DB.Callback().
			Update().
			Before("gorm:update").
			Register("refresh_owner", func(tx *gorm.DB) {
				if tx.Statement.Table == "nodes" {
					require.NoError(t, s.world.SetUsers([]types.User{renamed}))
				}
			}),
	)
	t.Cleanup(func() { _ = s.db.DB.Callback().Update().Remove("refresh_owner") })

	got, err := s.applyAuthNodeUpdate(authNodeUpdateParams{
		ExistingNode: node,
		RegData: &types.RegistrationData{
			MachineKey: node.MachineKey(),
			NodeKey:    key.NewNode().Public(),
		},
		Hostname:       node.Hostname(),
		User:           user,
		RegisterMethod: util.RegisterMethodOIDC,
	})
	require.NoError(t, err)
	require.False(t, got.IsTagged())
	assert.Equal(t, renamed.Name, got.User().Name())
	require.NoError(t, s.refreshUsers())
	got, ok = s.GetNodeByID(id)
	require.True(t, ok)
	assert.Equal(
		t,
		renamed.Name,
		got.User().Name(),
		"an unchanged user list will not repair a stale owner",
	)
}

func TestReauthAuthorizesBeforeConcurrentPolicyChange(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:auth":["persist-user@"]}}`))
	require.NoError(t, err)

	node, ok := s.GetNodeByID(id)
	require.True(t, ok)
	require.NoError(
		t,
		s.db.DB.Callback().
			Update().
			Before("gorm:update").
			Register("change_policy", func(tx *gorm.DB) {
				if tx.Statement.Table == "nodes" {
					// Removing a tag owner does not revoke a grant already authorised.
					_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:auth":[]}}`))
					assert.NoError(t, err)

					live, found := s.GetNodeByID(id)
					assert.True(t, found)
					assert.False(
						t,
						live.IsTagged(),
						"the authorised candidate still waits for commit",
					)
				}
			}),
	)
	t.Cleanup(func() { _ = s.db.DB.Callback().Update().Remove("change_policy") })

	hi := &tailcfg.Hostinfo{
		Hostname:    node.Hostname(),
		RequestTags: []string{"tag:auth"},
	}
	got, err := s.applyAuthNodeUpdate(authNodeUpdateParams{
		ExistingNode: node,
		RegData: &types.RegistrationData{
			MachineKey: node.MachineKey(),
			NodeKey:    key.NewNode().Public(),
			Hostinfo:   hi,
		},
		Hostname: node.Hostname(),
		User:     node.User().AsStruct(),
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"tag:auth"}, got.Tags().AsSlice())
	assert.False(t, s.Snapshot().Policy().UserCanHaveTag(node.User(), "tag:auth"))
}

// expiryWaits reports whether a SetNodeExpiry is blocked on its row lock or,
// past its memory write, on the database connection.
func expiryWaits() bool {
	buf := make([]byte, 1<<20)

	n := runtime.Stack(buf, true)
	for n == len(buf) {
		buf = make([]byte, 2*len(buf))
		n = runtime.Stack(buf, true)
	}

	for g := range strings.SplitSeq(string(buf[:n]), "\n\n") {
		if !strings.Contains(g, ".SetNodeExpiry(") {
			continue
		}

		onLock := strings.Contains(g, "[sync.Mutex.Lock") &&
			!strings.Contains(g, "(*world).update(")
		if onLock || strings.Contains(g, "database/sql.(*DB).conn(") {
			return true
		}
	}

	return false
}

// TestAdminExpiryDuringReauthReachesTheRow expires a node while a
// re-authentication that succeeds waits for its transaction, the single
// database connection held so the admin's write
// could slip in first: the row must end as memory does, or a restart
// brings the revoked node back unexpired. Who gets the connection first is
// random, so each entry point runs several times.
func TestAdminExpiryDuringReauthReachesTheRow(t *testing.T) {
	for name, reauthWith := range reauthEntryPoints {
		t.Run(name, func(t *testing.T) {
			for range 10 {
				_, s, id := persistTestSetup(t)

				node, ok := s.GetNodeByID(id)
				require.True(t, ok)

				run := reauthWith(t, s, node)

				sqlDB, err := s.db.DB.DB()
				require.NoError(t, err)

				held, err := sqlDB.Conn(t.Context())
				require.NoError(t, err)

				waits := sqlDB.Stats().WaitCount
				reauth := make(chan error, 1)

				go func() { reauth <- run() }()

				require.Eventually(t, func() bool {
					return sqlDB.Stats().WaitCount > waits
				}, 5*time.Second, time.Millisecond, "test sanity: the re-auth is waiting for its transaction")

				admin := make(chan error, 1)

				go func() {
					_, err := s.SetNodeExpiry(id, new(time.Now().Add(-time.Hour)))
					admin <- err
				}()

				// Serialised, the expiry waits for the row lock; unserialised,
				// it lands in memory and queues for the connection.
				require.Eventually(t, expiryWaits, 5*time.Second, time.Millisecond)
				require.NoError(t, held.Close())
				require.NoError(t, <-reauth)
				require.NoError(t, <-admin)

				got, ok := s.GetNodeByID(id)
				require.True(t, ok)
				require.True(t, got.IsExpired(), "the later expiry stands")

				durable, err := s.DB().GetNodeByID(id)
				require.NoError(t, err)
				require.Equal(
					t,
					got.IsExpired(),
					durable.IsExpired(),
					"the row a restart loads matches memory",
				)

				require.NoError(t, s.Close())
			}
		})
	}
}

// TestAuthReauthRollbackKeepsLaterAdminWrites fails a re-auth's database
// write, interactive or by pre-auth key, while an admin expires or retags
// the node. Both admin writes wait for the re-auth's private candidate to
// be discarded, then their values must remain in memory and the database.
func TestAuthReauthRollbackKeepsLaterAdminWrites(t *testing.T) {
	admins := map[string]struct {
		write func(t *testing.T, s *State, id types.NodeID)
		// waits is set for a write that serialises with the re-auth.
		waits bool
	}{
		"expiry": {
			waits: true,
			write: func(t *testing.T, s *State, id types.NodeID) {
				t.Helper()

				_, err := s.SetNodeExpiry(id, new(time.Now().Add(-time.Hour)))
				assert.NoError(t, err)
			},
		},
		"retag": {
			waits: true,
			write: func(t *testing.T, s *State, id types.NodeID) {
				t.Helper()

				_, err := s.SetNodeTags(id, []string{"tag:admin"})
				assert.NoError(t, err)
			},
		},
	}

	for reauthName, reauthWith := range reauthEntryPoints {
		for adminName, admin := range admins {
			t.Run(reauthName+"/"+adminName, func(t *testing.T) {
				testReauthRollbackKeepsAdminWrite(
					t,
					reauthWith,
					admin.write,
					admin.waits,
				)
			})
		}
	}
}

func testReauthRollbackKeepsAdminWrite(
	t *testing.T,
	reauthWith func(t *testing.T, s *State, node types.NodeView) func() error,
	admin func(t *testing.T, s *State, id types.NodeID),
	waits bool,
) {
	t.Helper()

	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:admin":["persist-user@"]},
		"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`))
	require.NoError(t, err)

	node, ok := s.GetNodeByID(id)
	require.True(t, ok)

	// The re-auth's update waits, then fails; the admin's passes.
	entered, release := make(chan struct{}), make(chan struct{})

	var paused atomic.Bool

	require.NoError(
		t,
		s.db.DB.Callback().
			Update().
			Before("gorm:update").
			Register("pause_reauth", func(tx *gorm.DB) {
				if tx.Statement.Table == "nodes" && paused.CompareAndSwap(false, true) {
					close(entered)
					<-release

					_ = tx.AddError(errInjectedNodeUpdate)
				}
			}),
	)
	t.Cleanup(func() { _ = s.db.DB.Callback().Update().Remove("pause_reauth") })

	reauth := make(chan error, 1)

	run := reauthWith(t, s, node)

	go func() { reauth <- run() }()

	<-entered

	adminDone := make(chan struct{})

	go func() {
		defer close(adminDone)

		admin(t, s, id)
	}()

	// Both a retag and an expiry wait for the whole re-auth under the row lock.
	landed := func() bool {
		n, _ := s.GetNodeByID(id)

		return n.IsExpired() || n.IsTagged()
	}

	var want types.NodeView

	if waits {
		assert.Never(
			t,
			landed,
			100*time.Millisecond,
			time.Millisecond,
			"the admin write waits for the re-auth",
		)
	} else {
		require.Eventually(
			t,
			landed,
			5*time.Second,
			time.Millisecond,
			"test sanity: the admin write is live",
		)

		want, _ = s.GetNodeByID(id)
	}

	close(release)
	require.ErrorIs(t, <-reauth, errInjectedNodeUpdate)
	<-adminDone

	if waits {
		require.True(t, landed(), "the admin's write lands after the re-auth")

		want, _ = s.GetNodeByID(id)
	}

	got, ok := s.GetNodeByID(id)
	require.True(t, ok)
	assert.Equal(
		t,
		node.NodeKey(),
		got.NodeKey(),
		"the failed write must not publish its node key",
	)
	assert.Equal(
		t,
		want.IsExpired(),
		got.IsExpired(),
		"the admin's expiry stands",
	)
	assert.Equal(
		t,
		want.Tags().AsSlice(),
		got.Tags().AsSlice(),
		"the admin's tags stand",
	)

	durable, err := s.DB().GetNodeByID(id)
	require.NoError(t, err)
	assert.Equal(
		t,
		durable.IsExpired(),
		got.IsExpired(),
		"memory matches the row a restart loads",
	)
	assert.Equal(
		t,
		[]string(durable.Tags),
		got.Tags().AsSlice(),
	)
	assert.Equal(
		t,
		durable.NodeKey,
		got.NodeKey(),
	)
}

// TestReauthRollbackKeepsSameBatchWrite batches a Hostinfo write with
// re-auth staging, then fails the re-auth's database write. Discarding the
// private candidate must keep the batched Hostinfo; an admin retag cannot
// join the batch because it waits for the whole re-auth under the row lock.
func TestReauthRollbackKeepsSameBatchWrite(t *testing.T) {
	for name, reauthWith := range reauthEntryPoints {
		for kind, batched := range map[string]func(s *State, id types.NodeID) error{
			"hostinfo": func(s *State, id types.NodeID) error {
				s.world.UpdateNode(id, func(n *types.Node) {
					n.Hostinfo = &tailcfg.Hostinfo{Hostname: n.Hostname, OS: "batched"}
				})

				return nil
			},
			"retag": func(s *State, id types.NodeID) error {
				_, err := s.SetNodeTags(id, []string{"tag:admin"})

				return err
			},
		} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				_, s, id := persistTestSetup(t)
				t.Cleanup(func() { _ = s.Close() })

				_, err := s.SetPolicy(
					[]byte(`{"tagOwners":{"tag:admin":["persist-user@"]},
					"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`),
				)
				require.NoError(t, err)

				node, ok := s.GetNodeByID(id)
				require.True(t, ok)

				run := reauthWith(t, s, node)

				var failed atomic.Bool

				require.NoError(
					t,
					s.db.DB.Callback().
						Update().
						Before("gorm:update").
						Register("fail_reauth_once", func(tx *gorm.DB) {
							if tx.Statement.Table == "nodes" &&
								failed.CompareAndSwap(false, true) {
								_ = tx.AddError(errInjectedNodeUpdate)
							}
						}),
				)
				t.Cleanup(
					func() { _ = s.db.DB.Callback().Update().Remove("fail_reauth_once") },
				)

				// Hold a commit so staging and the Hostinfo write queue together;
				// an admin retag waits for the re-auth instead.
				entered, release, held := make(
					chan struct{},
				), make(
					chan struct{},
				), make(
					chan struct{},
				)

				go func() {
					defer close(held)

					s.world.update(func(*nodeEdit) { close(entered); <-release })
				}()

				<-entered

				var releaseOnce sync.Once

				t.Cleanup(func() { releaseOnce.Do(func() { close(release) }); <-held })

				queued := func() int {
					s.world.writeMu.Lock()
					defer s.world.writeMu.Unlock()

					return len(s.world.writes)
				}

				reauth := make(chan error, 1)

				go func() { reauth <- run() }()

				require.Eventually(
					t,
					func() bool { return queued() == 1 },
					5*time.Second,
					time.Millisecond,
				)

				other := make(chan error, 1)

				go func() { other <- batched(s, id) }()

				if kind == "retag" {
					assert.Never(
						t,
						func() bool { return queued() == 2 },
						100*time.Millisecond,
						time.Millisecond,
						"a retag waits for the re-auth instead of joining its batch",
					)
				} else {
					require.Eventually(
						t,
						func() bool { return queued() == 2 },
						5*time.Second,
						time.Millisecond,
					)
				}

				releaseOnce.Do(func() { close(release) })
				require.ErrorIs(t, <-reauth, errInjectedNodeUpdate)
				require.NoError(t, <-other)

				live, ok := s.GetNodeByID(id)
				require.True(t, ok)
				assert.Equal(
					t,
					node.NodeKey(),
					live.NodeKey(),
					"the failed re-auth's key must not publish",
				)

				durable, err := s.DB().GetNodeByID(id)
				require.NoError(t, err)

				if kind == "retag" {
					assert.Equal(
						t,
						[]string{"tag:admin"},
						live.Tags().AsSlice(),
						"the admin's retag stands",
					)
					assert.Equal(
						t,
						[]string{"tag:admin"},
						[]string(durable.Tags),
						"and reaches the row",
					)
				} else {
					require.True(
						t,
						live.Hostinfo().Valid(),
						"the batched write keeps its value",
					)
					assert.Equal(
						t,
						"batched",
						live.Hostinfo().OS(),
						"the batched write keeps its value",
					)
				}
			})
		}
	}
}

// TestReauthRollbackKeepsAConcurrentUserRename renames the node's owner
// while a re-auth waits on its database write, which then fails. Discarding
// the private candidate must keep the renamed user, as an unchanged user
// list will not refresh it again. Retagged covers a failed candidate that
// would have removed user ownership.
func TestReauthRollbackKeepsAConcurrentUserRename(t *testing.T) {
	retagged := func(_ *testing.T, s *State, node types.NodeView) func() error {
		return func() error {
			_, err := s.applyAuthNodeUpdate(authNodeUpdateParams{
				ExistingNode: node,
				RegData: &types.RegistrationData{
					MachineKey: node.MachineKey(),
					NodeKey:    key.NewNode().Public(),
					Hostname:   "reauth",
					Hostinfo:   &tailcfg.Hostinfo{RequestTags: []string{"tag:admin"}},
				},
				Hostname: "reauth",
				User:     node.User().AsStruct(),
			})

			return err
		}
	}

	entries := maps.Clone(reauthEntryPoints)
	entries["retagged"] = retagged

	for name, reauthWith := range entries {
		t.Run(name, func(t *testing.T) {
			_, s, id := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:admin":["persist-user@"]},
				"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`))
			require.NoError(t, err)

			node, ok := s.GetNodeByID(id)
			require.True(t, ok)

			run := reauthWith(t, s, node)

			// The rename pauses after listing the users, the re-auth inside
			// its row write.
			listed, letRefresh := make(chan struct{}), make(chan struct{})
			inWrite, letFail := make(chan struct{}), make(chan struct{})

			var (
				listedOnce, wroteOnce atomic.Bool
				refreshOnce, failOnce sync.Once
			)

			t.Cleanup(func() {
				refreshOnce.Do(func() { close(letRefresh) })
				failOnce.Do(func() { close(letFail) })
			})

			require.NoError(
				t,
				s.db.DB.Callback().
					Query().
					After("gorm:query").
					Register("pause_user_list", func(tx *gorm.DB) {
						_, isList := tx.Statement.Dest.(*[]types.User)
						if tx.Statement.Table == "users" && isList &&
							listedOnce.CompareAndSwap(false, true) {
							close(listed)
							<-letRefresh
						}
					}),
			)
			require.NoError(
				t,
				s.db.DB.Callback().
					Update().
					Before("gorm:update").
					Register("fail_reauth_write", func(tx *gorm.DB) {
						if tx.Statement.Table == "nodes" &&
							wroteOnce.CompareAndSwap(false, true) {
							close(inWrite)
							<-letFail

							_ = tx.AddError(errInjectedNodeUpdate)
						}
					}),
			)
			t.Cleanup(func() {
				_ = s.db.DB.Callback().Query().Remove("pause_user_list")
				_ = s.db.DB.Callback().Update().Remove("fail_reauth_write")
			})

			renamed := make(chan error, 1)

			go func() {
				_, err := s.RenameUser(types.UserID(node.User().ID()), "renamed-user")
				renamed <- err
			}()

			<-listed

			reauth := make(chan error, 1)

			go func() { reauth <- run() }()

			<-inWrite
			refreshOnce.Do(func() { close(letRefresh) })
			require.NoError(t, <-renamed)

			failOnce.Do(func() { close(letFail) })
			require.ErrorIs(t, <-reauth, errInjectedNodeUpdate)

			live, ok := s.GetNodeByID(id)
			require.True(
				t,
				ok,
			)
			require.True(
				t,
				live.User().Valid(),
				"the node must keep its user ownership",
			)
			assert.Equal(
				t,
				"renamed-user",
				live.User().Name(),
				"failed auth must keep the rename",
			)

			require.NoError(t, s.refreshUsers())

			again, _ := s.GetNodeByID(id)
			assert.Equal(
				t,
				"renamed-user",
				again.User().Name(),
				"and nothing refreshes a stale one later",
			)
		})
	}
}

// TestNewStateBoundsStoredClientReport covers legacy reports before they reach peers.
func TestNewStateBoundsStoredClientReport(t *testing.T) {
	endpoints := make([]netip.AddrPort, types.MaxEndpoints+1)
	for i := range endpoints {
		endpoints[i] = netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(i))
	}

	routes := make([]netip.Prefix, types.MaxRoutableIPs+1)
	for i := range routes {
		routes[i] = netip.PrefixFrom(
			netip.AddrFrom16([16]byte{0xfd, byte(i >> 8), byte(i)}),
			64,
		)
	}

	for _, tt := range []struct {
		name          string
		hostname      string
		endpoints     []netip.AddrPort
		routes        []netip.Prefix
		wantHostname  string
		wantEndpoints []netip.AddrPort
		wantRoutes    []netip.Prefix
	}{
		{
			name:          "at limits",
			hostname:      strings.Repeat("h", types.MaxHostnameLength),
			endpoints:     endpoints[:types.MaxEndpoints],
			routes:        routes[:types.MaxRoutableIPs],
			wantHostname:  strings.Repeat("h", types.MaxHostnameLength),
			wantEndpoints: endpoints[:types.MaxEndpoints],
			wantRoutes:    routes[:types.MaxRoutableIPs],
		},
		{
			name:          "over limits",
			hostname:      strings.Repeat("h", types.MaxHostnameLength+1),
			endpoints:     endpoints,
			routes:        routes,
			wantHostname:  strings.Repeat("h", types.MaxHostnameLength),
			wantEndpoints: endpoints[:types.MaxEndpoints],
			wantRoutes:    routes[:types.MaxRoutableIPs],
		},
		{
			name:     "multibyte hostname and zoned endpoint",
			hostname: strings.Repeat("h", types.MaxHostnameLength-1) + "é",
			endpoints: []netip.AddrPort{
				netip.MustParseAddrPort("[fe80::1%eth0]:41641"), endpoints[0],
			},
			wantHostname:  strings.Repeat("h", types.MaxHostnameLength-1),
			wantEndpoints: endpoints[:1],
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dbPath := t.TempDir() + "/headscale.db"
			cfg := persistTestConfig(dbPath)
			database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
			require.NoError(t, err)

			user := database.CreateUserForTest("bound-user")
			node := database.CreateRegisteredNodeForTest(user, "bounded")
			err = database.DB.Model(node).Select("Hostname", "Endpoints", "Hostinfo").
				Updates(&types.Node{
					Hostname:  tt.hostname,
					Endpoints: tt.endpoints,
					Hostinfo: &tailcfg.Hostinfo{
						Hostname:    tt.hostname,
						RoutableIPs: tt.routes,
						NetInfo: &tailcfg.NetInfo{
							PreferredDERP: 1,
							DERPLatency:   map[string]float64{"1-v4": 0.01},
						},
					},
				}).Error
			require.NoError(t, err)
			require.NoError(t, database.Close())

			s, err := NewState(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			nv, ok := s.GetNodeByID(node.ID)
			require.True(t, ok)
			require.True(t, nv.Hostinfo().Valid())
			assert.Equal(
				t,
				tailcfg.DERPRegionID(1),
				nv.Hostinfo().NetInfo().PreferredDERP(),
			)
			assert.Nil(t, nv.Hostinfo().AsStruct().NetInfo.DERPLatency)
			assert.Equal(t, tt.wantHostname, nv.Hostname())
			assert.Equal(t, tt.wantHostname, nv.Hostinfo().Hostname())
			assert.Equal(t, tt.wantEndpoints, nv.Endpoints().AsSlice())
			assert.Equal(t, tt.wantRoutes, nv.Hostinfo().RoutableIPs().AsSlice())

			err = s.UpdateNodeFromMapRequest(t.Context(), node.ID, tailcfg.MapRequest{
				NodeKey: nv.NodeKey(), DiscoKey: key.NewDisco().Public(),
			})
			require.NoError(t, err)

			reported, ok := s.GetNodeByID(node.ID)
			require.True(t, ok)
			assert.Equal(
				t,
				tt.wantEndpoints,
				reported.Endpoints().AsSlice(),
				"peers are sent the bounded endpoints",
			)

			row, err := s.DB().GetNodeByID(node.ID)
			require.NoError(t, err)
			assert.Equal(
				t,
				tt.wantHostname,
				row.Hostname,
				"the next persist rewrites the row",
			)
			assert.True(
				t,
				slices.Equal(tt.wantEndpoints, row.Endpoints),
				"persisted endpoints match the bounded report",
			)
			assert.Equal(t, tt.wantRoutes, row.Hostinfo.RoutableIPs)
		})
	}
}

func TestNewStateDiscardsOversizedHostinfo(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)
	err := s.DB().DB.Model(&types.Node{ID: nodeID}).Select("Hostinfo").
		Updates(&types.Node{Hostinfo: &tailcfg.Hostinfo{
			OSVersion: strings.Repeat("v", types.MaxHostinfoSize),
		}}).Error
	require.NoError(t, err)
	require.NoError(t, s.Close())

	nv, ok := persistTestReopen(t, dbPath).GetNodeByID(nodeID)
	require.True(t, ok)
	assert.False(
		t,
		nv.Hostinfo().Valid(),
		"oversized Hostinfo is dropped until the node reports again",
	)
}

// TestNewStateChecksNodeAddresses pins which stored addresses refuse a start.
func TestNewStateChecksNodeAddresses(t *testing.T) {
	const (
		v4a, v4b = "100.64.0.1", "100.64.0.2"
		v6a, v6b = "fd7a:115c:a1e0::1", "fd7a:115c:a1e0::2"
	)

	for _, tt := range []struct {
		name string
		// ipv4 and ipv6 of nodes alpha and beta; nil stores NULL.
		addrs   [2][2]any
		wantErr []string
	}{
		{
			name:    "shared IPv4",
			addrs:   [2][2]any{{v4a, v6a}, {v4a, v6b}},
			wantErr: []string{v4a, `"alpha"`, `"beta"`},
		},
		{
			name:    "shared IPv6",
			addrs:   [2][2]any{{v4a, v6a}, {v4b, v6a}},
			wantErr: []string{v6a, `"alpha"`, `"beta"`},
		},
		{
			name:    "no address",
			addrs:   [2][2]any{{v4a, v6a}, {nil, nil}},
			wantErr: []string{"no tailnet address", `"beta"`},
		},
		{
			name:  "one family each",
			addrs: [2][2]any{{v4a, nil}, {nil, v6b}},
		},
		{
			name:    "outside the Tailscale ranges",
			addrs:   [2][2]any{{v4a, v6a}, {"10.0.0.2", "2001:db8::2"}},
			wantErr: []string{"outside the Tailscale ranges", `"beta"`, "10.0.0.2", "2001:db8::2"},
		},
		{
			name:    "one family outside",
			addrs:   [2][2]any{{v4a, v6a}, {"10.0.0.2", v6b}},
			wantErr: []string{"outside the Tailscale ranges", `"beta"`, "10.0.0.2"},
		},
		{
			name:    "in the ChromeOS block",
			addrs:   [2][2]any{{v4a, v6a}, {"100.115.92.2", v6b}},
			wantErr: []string{"outside the Tailscale ranges", `"beta"`, "100.115.92.2"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dbPath := t.TempDir() + "/headscale.db"
			cfg := persistTestConfig(dbPath)
			database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
			require.NoError(t, err)

			user := database.CreateUserForTest("address-user")

			for i, hostname := range []string{"alpha", "beta"} {
				node := database.CreateRegisteredNodeForTest(user, hostname)
				require.NoError(
					t,
					database.DB.Exec(
						"UPDATE nodes SET ipv4 = ?, ipv6 = ? WHERE id = ?",
						tt.addrs[i][0],
						tt.addrs[i][1],
						node.ID,
					).Error,
				)
			}

			require.NoError(t, database.Close())

			s, err := NewState(t.Context(), cfg)
			if tt.wantErr == nil {
				require.NoError(t, err)
				require.NoError(t, s.Close())

				return
			}

			for _, want := range tt.wantErr {
				require.ErrorContains(t, err, want)
			}
		})
	}
}

// TestBootKeepsHostinfoTheMapPathStored pins that the startup check keeps
// what the map path accepted. A report without NetInfo keeps the stored one,
// so a stored Hostinfo can combine fields from two reports.
func TestBootKeepsHostinfoTheMapPathStored(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)

	nv, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	for _, hi := range []*tailcfg.Hostinfo{
		{
			Hostname: nv.Hostname(),
			NetInfo: &tailcfg.NetInfo{
				PreferredDERP: 1,
				LinkType:      strings.Repeat("l", 60<<10),
			},
		},
		{
			Hostname:  nv.Hostname(),
			OSVersion: strings.Repeat("v", 60<<10),
		},
	} {
		req := tailcfg.MapRequest{
			NodeKey: nv.NodeKey(), DiscoKey: nv.DiscoKey(), Hostinfo: hi,
		}
		require.NoError(t, types.ValidateHostinfo(req.Hostinfo))

		err := s.UpdateNodeFromMapRequest(t.Context(), nodeID, req)
		require.NoError(t, err)
	}

	require.NoError(t, s.Close())

	reloaded, ok := persistTestReopen(t, dbPath).GetNodeByID(nodeID)
	require.True(
		t,
		ok,
	)
	require.True(
		t,
		reloaded.Hostinfo().Valid(),
		"the startup check must keep a Hostinfo the map path stored",
	)
	assert.Equal(
		t,
		tailcfg.DERPRegionID(1),
		reloaded.Hostinfo().NetInfo().PreferredDERP(),
	)

	osVersionLen := len(reloaded.Hostinfo().OSVersion())
	assert.Equal(t, 60<<10, osVersionLen)
}

// TestSetNodeExpiryRejectsUnencodableExpiry proves an admin cannot store a key
// expiry that every map carrying the node would fail to encode.
func TestSetNodeExpiryRejectsUnencodableExpiry(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	beyond, err := time.Parse(time.RFC3339, "9999-12-31T23:59:59-23:59")
	require.NoError(t, err)

	before := s.Snapshot().Rev()

	_, err = s.SetNodeExpiry(nodeID, &beyond)
	require.ErrorIs(t, err, types.ErrExpiryOutOfRange)
	require.Equal(
		t,
		before,
		s.Snapshot().Rev(),
		"a refused expiry must not reach the world",
	)

	latest := time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)
	_, err = s.SetNodeExpiry(nodeID, &latest)
	require.NoError(t, err)
}

// TestAuthPathRejectsUnencodableExpiry proves an expiry handed to the auth
// path, such as an OIDC token's, cannot store what SetNodeExpiry refuses.
func TestAuthPathRejectsUnencodableExpiry(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("auth-path-user")
	nodeKey := key.NewNode().Public()
	authID := types.MustAuthID()
	require.NoError(
		t,
		s.SetAuthCacheEntry(
			authID,
			types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: key.NewMachine().Public(),
				NodeKey:    nodeKey,
				Hostname:   "auth-path-node",
			}),
		),
	)

	// How go-oidc reads an exp claim in the year 10000.
	beyond := time.Unix(253402300800, 0)

	_, err := s.HandleNodeFromAuthPath(
		authID,
		types.UserID(user.ID),
		&beyond,
		util.RegisterMethodOIDC,
	)
	require.ErrorIs(t, err, types.ErrExpiryOutOfRange)

	_, found := s.GetNodeByNodeKey(nodeKey)
	require.False(t, found, "a refused expiry must not create a node")
}

// TestAcceptedExpirySurvivesRestart proves an accepted expiry that is already in
// the year 10000 in its own zone is stored so SQLite can load it at the next
// start. go-oidc reads a token's exp in the server's zone, east of UTC here.
func TestAcceptedExpirySurvivesRestart(t *testing.T) {
	latest := time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)
	east := latest.In(time.FixedZone("", 60*60))

	dbPath, s, adminID := persistTestSetup(t)

	_, err := s.SetNodeExpiry(adminID, &east)
	require.NoError(t, err)

	user := s.CreateUserForTest("oidc-user")
	authID := types.MustAuthID()
	require.NoError(
		t,
		s.SetAuthCacheEntry(
			authID,
			types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: key.NewMachine().Public(),
				NodeKey:    key.NewNode().Public(),
				Hostname:   "oidc-node",
			}),
		),
	)

	oidcNode, err := s.HandleNodeFromAuthPath(
		authID,
		types.UserID(user.ID),
		&east,
		util.RegisterMethodOIDC,
	)
	require.NoError(t, err)
	require.NoError(t, s.Close())

	s = persistTestReopen(t, dbPath)

	for _, id := range []types.NodeID{adminID, oidcNode.ID()} {
		nv, ok := s.GetNodeByID(id)
		require.True(t, ok)
		assert.True(t, latest.Equal(nv.Expiry().Get()), "node %d", id)
	}
}

// TestLoadedExpiryIsUTC proves an expiry the database returns in another zone is
// served in UTC. PostgreSQL returns the server's zone, where the latest accepted
// expiry is in the year 10000 and cannot be encoded.
func TestLoadedExpiryIsUTC(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)
	require.NoError(t, s.Close())

	expiry := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)

	database, err := db.NewHeadscaleDatabase(t.Context(), persistTestConfig(dbPath))
	require.NoError(t, err)
	require.NoError(t, database.DB.Model(&types.Node{}).Where("id = ?", nodeID).
		Update("expiry", expiry.In(time.FixedZone("", 60*60))).Error)
	require.NoError(t, database.Close())

	s = persistTestReopen(t, dbPath)

	nv, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	got := nv.Expiry().Get()
	assert.True(t, expiry.Equal(got))
	assert.Equal(t, time.UTC, got.Location())
}

// TestReauthKeepsOperationalMetadata covers a relogin before the next map request.
// Pending registrations carry only auth metadata; live connectivity must survive.
func TestReauthKeepsOperationalMetadata(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	route := netip.MustParsePrefix("10.0.0.0/24")

	node, ok := s.world.UpdateNode(nodeID, func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{
			Hostname: n.Hostname, RoutableIPs: []netip.Prefix{route},
			OS: "linux", OSVersion: "6.12.0",
			Services:     []tailcfg.Service{{Proto: tailcfg.PeerAPI4, Port: 41641}},
			SSH_HostKeys: []string{"ssh-ed25519 key"},
			NetInfo:      &tailcfg.NetInfo{PreferredDERP: 1},
		}
		n.DiscoKey = key.NewDisco().Public()
		n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641")}
		n.ApprovedRoutes = []netip.Prefix{route}
	})
	require.True(t, ok)

	epoch := s.Connect(nodeID)
	require.NotZero(t, epoch)
	require.Equal(
		t,
		[]netip.Prefix{route},
		s.GetNodePrimaryRoutes(nodeID),
		"precondition: the node serves its route",
	)

	authID := types.MustAuthID()
	require.NoError(
		t,
		s.SetAuthCacheEntry(
			authID,
			types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: node.MachineKey(),
				NodeKey:    key.NewNode().Public(),
				Hostname:   node.Hostname(),
				Hostinfo:   &tailcfg.Hostinfo{Hostname: node.Hostname()},
			}),
		),
	)

	relogged, err := s.HandleNodeFromAuthPath(
		authID,
		node.TypedUserID(),
		nil,
		util.RegisterMethodOIDC,
	)
	require.NoError(t, err)
	require.Equal(t, nodeID, relogged.ID(), "relogin must update the existing node")

	assert.Equal(t, []netip.Prefix{route}, relogged.AnnouncedRoutes().AsSlice())
	assert.Equal(t, []netip.Prefix{route}, s.GetNodePrimaryRoutes(nodeID))
	assert.True(t, node.Hostinfo().Equal(relogged.Hostinfo()))
	assert.Equal(t, node.DiscoKey(), relogged.DiscoKey())
	assert.Equal(t, node.Endpoints(), relogged.Endpoints())
}

// TestReauthKeepsNetInfoReportedDuringAuth pins that a relogin keeps the
// NetInfo the node reported while the relogin was in flight: the merged
// Hostinfo comes from the node the write replaces, not from the view the
// auth path looked up first.
func TestReauthKeepsNetInfoReportedDuringAuth(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.world.UpdateNode(nodeID, func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{
			Hostname: n.Hostname,
			NetInfo:  &tailcfg.NetInfo{PreferredDERP: 1},
		}
	})
	require.True(t, ok)

	authID := types.MustAuthID()
	require.NoError(
		t,
		s.SetAuthCacheEntry(
			authID,
			types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: node.MachineKey(),
				NodeKey:    key.NewNode().Public(),
				Hostname:   node.Hostname(),
				Hostinfo:   &tailcfg.Hostinfo{Hostname: node.Hostname()},
			}),
		),
	)

	// A map request lands between the auth path's lookup and its write.
	s.beforeAuthWrite = func() {
		_, ok := s.world.UpdateNode(nodeID, func(n *types.Node) {
			n.Hostinfo = n.Hostinfo.Clone()
			n.Hostinfo.NetInfo = &tailcfg.NetInfo{PreferredDERP: 2}
		})
		require.True(t, ok)
	}

	relogged, err := s.HandleNodeFromAuthPath(
		authID,
		node.TypedUserID(),
		nil,
		util.RegisterMethodOIDC,
	)
	require.NoError(t, err)
	require.Equal(t, nodeID, relogged.ID())
	assert.Equal(
		t,
		tailcfg.DERPRegionID(2),
		relogged.Hostinfo().NetInfo().PreferredDERP(),
		"a relogin must not restore the NetInfo its lookup saw",
	)
}

func TestReauthReplacesReportedTags(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy(
		[]byte(`{"tagOwners":{"tag:a":["persist-user@"],"tag:b":["persist-user@"]}}`),
	)
	require.NoError(t, err)

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	userID := node.TypedUserID()

	for _, tags := range [][]string{{"tag:a"}, nil, {"tag:b"}} {
		want := slices.Clone(tags)
		authID := types.MustAuthID()
		require.NoError(
			t,
			s.SetAuthCacheEntry(
				authID,
				types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: node.MachineKey(),
					NodeKey:    key.NewNode().Public(),
					Hostname:   node.Hostname(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname:    node.Hostname(),
						RequestTags: tags,
					},
				}),
			),
		)
		relogged, err := s.HandleNodeFromAuthPath(
			authID,
			userID,
			nil,
			util.RegisterMethodOIDC,
		)
		require.NoError(t, err)
		require.Equal(t, nodeID, relogged.ID())
		assert.Equal(t, want, relogged.Hostinfo().RequestTags().AsSlice())
		assert.Equal(t, len(want) > 0, relogged.IsTagged())

		if len(tags) > 0 {
			tags[0] = "tag:changed"
		}

		stored, ok := s.GetNodeByID(nodeID)
		require.True(t, ok)
		assert.Equal(
			t,
			want,
			stored.Hostinfo().RequestTags().AsSlice(),
			"cached tags must not alias stored Hostinfo",
		)

		row, err := s.DB().GetNodeByID(nodeID)
		require.NoError(t, err)
		assert.Equal(t, want, row.Hostinfo.RequestTags)
	}
}

func TestReauthRejectsOversizedMergedHostinfo(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	hi := &tailcfg.Hostinfo{Hostname: node.Hostname(), OSVersion: "v"}
	encoded, err := json.Marshal(hi)
	require.NoError(t, err)

	hi.OSVersion = strings.Repeat("v", types.MaxHostinfoSize-len(encoded)+1)
	require.NoError(t, types.ValidateHostinfo(hi))
	err = s.UpdateNodeFromMapRequest(t.Context(), nodeID, tailcfg.MapRequest{
		NodeKey: node.NodeKey(), DiscoKey: node.DiscoKey(), Hostinfo: hi,
	})
	require.NoError(t, err)

	before, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	rowBefore, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)

	hostname := strings.Repeat("h", types.MaxHostnameLength)
	require.NoError(t, types.ValidateHostinfo(&tailcfg.Hostinfo{Hostname: hostname}))

	authID := types.MustAuthID()
	require.NoError(
		t,
		s.SetAuthCacheEntry(
			authID,
			types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: node.MachineKey(), NodeKey: key.NewNode().Public(),
				Hostname: hostname, Hostinfo: &tailcfg.Hostinfo{Hostname: hostname},
			}),
		),
	)
	_, err = s.HandleNodeFromAuthPath(
		authID,
		node.TypedUserID(),
		nil,
		util.RegisterMethodOIDC,
	)
	require.ErrorIs(t, err, types.ErrHostinfoTooLarge)

	after, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Equal(
		t,
		before.AsStruct(),
		after.AsStruct(),
		"rejected merge leaves the live node unchanged",
	)

	rowAfter, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err)
	assert.Equal(
		t,
		rowBefore,
		rowAfter,
		"rejected merge leaves the stored node unchanged",
	)
}

func TestDeleteNodeTwiceReleasesAddressOnce(t *testing.T) {
	prefix := netip.MustParsePrefix("100.64.0.0/30")
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	cfg.Prefixes.V4 = &prefix
	cfg.Prefixes.V6 = nil
	cfg.Prefixes.Allocation = types.IPAllocationStrategyRandom

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("delete-user")
	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)
	node, err := s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "delete-node"},
		},
		key.NewMachine().Public(),
	)
	require.NoError(t, err)

	stale := node

	_, _, err = s.ipAlloc.Next()
	require.NoError(t, err)
	err = s.DeleteNode(node)
	require.NoError(t, err)
	reissued, _, err := s.ipAlloc.Next()
	require.NoError(t, err)
	require.Equal(t, node.IPv4().Get(), *reissued)

	before := s.Snapshot().Rev()
	require.ErrorIs(
		t,
		s.DeleteNode(stale),
		ErrNodeNotInNodeStore,
		"the delete that finds the row gone reports it",
	)
	assert.Equal(t, before, s.Snapshot().Rev(), "the second delete announces nothing")

	_, _, err = s.ipAlloc.Next()
	require.ErrorIs(t, err, db.ErrCouldNotAllocateIP)
}

// TestLockRegistrationSerialisesSameMachineKey pins that dropping unused
// locks never lets two registrations of one machine key run at once.
func TestLockRegistrationSerialisesSameMachineKey(t *testing.T) {
	s, err := NewState(t.Context(), persistTestConfig(t.TempDir()+"/headscale.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	machineKey := key.NewMachine().Public()

	var (
		wg      sync.WaitGroup
		holders atomic.Int32
		overlap atomic.Bool
	)

	for range 64 {
		wg.Go(func() {
			defer s.lockRegistration(machineKey)()

			if holders.Add(1) != 1 {
				overlap.Store(true)
			}

			runtime.Gosched()
			holders.Add(-1)
		})
	}

	wg.Wait()

	require.False(t, overlap.Load(), "two registrations held the lock at once")
	require.Zero(t, s.registerLocks.Size())
}

// TestLingeringRowWriteLeavesOtherNodesPersisting holds a node's re-auth
// or expiry in an HA outage's batch wait, between its memory write and its
// row write: a map request persisting another node must finish while that
// write still waits. The wait only ends when the test releases it, so the
// order is checked, not how long anything took.
func TestLingeringRowWriteLeavesOtherNodesPersisting(t *testing.T) {
	const linger = time.Hour

	writers := maps.Clone(reauthEntryPoints)
	writers["expiry"] = func(_ *testing.T, s *State, node types.NodeView) func() error {
		return func() error {
			_, err := s.SetNodeExpiry(node.ID(), new(time.Now().Add(time.Hour)))

			return err
		}
	}

	for name, writeWith := range writers {
		t.Run(name, func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")
			cfg.Tuning.NodeStoreBatchTimeout = linger

			database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
			require.NoError(t, err)

			user := database.CreateUserForTest("linger-user")
			lingering := database.CreateRegisteredNodeForTest(user, "lingering")
			other := database.CreateRegisteredNodeForTest(user, "other")

			require.NoError(t, database.Close())

			s, err := NewState(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			node, ok := s.GetNodeByID(lingering.ID)
			require.True(t, ok)

			run := writeWith(t, s, node)

			s.world.inOutage.Store(true)

			done := make(chan error, 1)

			go func() { done <- run() }()

			require.Eventually(t, func() bool {
				s.world.writeMu.Lock()
				defer s.world.writeMu.Unlock()

				return len(s.world.writes) > 0
			}, 5*time.Second, time.Millisecond, "test sanity: the write waits for its batch")

			peer, ok := s.GetNodeByID(other.ID)
			require.True(t, ok)

			persisted := make(chan error, 1)

			go func() {
				err := s.persistNode(peer)
				persisted <- err
			}()

			select {
			case err := <-persisted:
				require.NoError(t, err)
			case err := <-done:
				t.Fatalf(
					"test sanity: the lingering write ended before release: %v",
					err,
				)
			case <-time.After(10 * time.Second):
				t.Fatal("another node's persist waits for the lingering write")
			}

			select {
			case err := <-done:
				t.Fatalf(
					"test sanity: the lingering write ended before release: %v",
					err,
				)
			default:
			}

			require.NoError(t, releaseLingeringWrites(t, s, done))
		})
	}
}

// releaseLingeringWrites ends the batch waits of s's writes, each one as
// it starts, until done reports, and returns what done reported.
func releaseLingeringWrites(t *testing.T, s *State, done <-chan error) error {
	t.Helper()

	deadline := time.After(10 * time.Second)

	for {
		select {
		case err := <-done:
			return err
		case s.world.full <- struct{}{}:
		case <-deadline:
			t.Fatal("the lingering write did not finish once released")
		case <-time.After(time.Millisecond):
		}
	}
}

var errInjectedUserList = errors.New("injected user listing failure")

func TestRegistrationUserQueries(t *testing.T) {
	for _, method := range []string{"auth", "pre-auth key", "tagged key", "system tagged key"} {
		t.Run(method, func(t *testing.T) {
			_, s, nodeID := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			node, ok := s.GetNodeByID(nodeID)
			require.True(t, ok)

			userID := node.TypedUserID()

			users := make([]types.User, 100)
			for i := range users {
				users[i].Name = "bystander-" + strconv.Itoa(i)
			}

			require.NoError(t, s.db.DB.Create(&users).Error)
			require.NoError(t, s.refreshUsers())

			var tags []string
			if strings.Contains(method, "tagged") {
				tags = []string{"tag:server"}
			}

			creator := &userID
			if method == "system tagged key" {
				creator = nil
			}

			pak, err := s.CreatePreAuthKey(creator, true, false, nil, tags)
			require.NoError(t, err)

			var rows []int64

			require.NoError(
				t,
				s.db.DB.Callback().
					Query().
					After("gorm:query").
					Register("test:user-query-rows", func(tx *gorm.DB) {
						if tx.Statement.Table == "users" {
							rows = append(rows, tx.RowsAffected)
							t.Logf(
								"users query: %s; rows=%d",
								tx.Statement.SQL.String(),
								tx.RowsAffected,
							)
						}
					}),
			)

			machineKey := key.NewMachine().Public()
			nodeKey := key.NewNode().Public()

			var registeredID types.NodeID

			for range 2 {
				var registered types.NodeView

				if method == "auth" {
					authID := types.MustAuthID()
					require.NoError(
						t,
						s.SetAuthCacheEntry(
							authID,
							types.NewRegisterAuthRequest(&types.RegistrationData{
								MachineKey: machineKey,
								NodeKey:    nodeKey,
								Hostname:   "query-node",
							}),
						),
					)
					registered, err = s.HandleNodeFromAuthPath(
						authID,
						userID,
						nil,
						util.RegisterMethodOIDC,
					)
				} else {
					registered, err = s.HandleNodeFromPreAuthKey(
						tailcfg.RegisterRequest{
							Auth: &tailcfg.RegisterResponseAuth{
								AuthKey: pak.Key,
							},
							NodeKey:  nodeKey,
							Hostinfo: &tailcfg.Hostinfo{Hostname: "query-node"},
						},
						machineKey,
					)
				}

				require.NoError(t, err)
				require.True(t, registered.Valid())

				if registeredID != 0 {
					assert.Equal(
						t,
						registeredID,
						registered.ID(),
						"reauth must keep the registered node",
					)
				}

				registeredID = registered.ID()
				assert.Equal(t, len(tags) != 0, registered.IsTagged())
			}

			for _, count := range rows {
				assert.LessOrEqual(
					t,
					count,
					int64(1),
					"registration must not materialize unrelated users",
				)
			}

			assert.Len(
				t,
				s.Snapshot().Users(),
				101,
				"registration must preserve every policy user",
			)
		})
	}
}

func TestRegistrationPublishesFreshUser(t *testing.T) {
	for _, method := range []string{"auth", "pre-auth key", "tagged key"} {
		for _, existing := range []bool{false, true} {
			t.Run(method+"/existing="+strconv.FormatBool(existing), func(t *testing.T) {
				_, s, _ := persistTestSetup(t)
				t.Cleanup(func() { _ = s.Close() })

				user := types.User{
					Name:     "login-user",
					Provider: util.RegisterMethodOIDC,
					ProviderIdentifier: sql.NullString{
						String: "https://issuer.example/old",
						Valid:  true,
					},
				}

				var (
					created *types.User
					err     error
				)
				if existing {
					created, err = s.CreateUser(user)
				} else {
					created, err = s.db.CreateUser(user)
				}

				require.NoError(t, err)

				before := s.Snapshot()

				_, err = s.SetPolicy(
					[]byte(
						`{"tagOwners":{"tag:server":[]},"nodeAttrs":[{"target":["current@example.com"],"attr":["randomize-client-port"]}]}`,
					),
				)
				require.NoError(t, err)

				var tags []string
				if method == "tagged key" {
					tags = []string{"tag:server"}
				}

				pak, err := s.CreatePreAuthKey(
					created.TypedID(),
					true,
					false,
					nil,
					tags,
				)
				require.NoError(t, err)

				// Change the row after registration loaded its identity, before its node commits.
				require.NoError(
					t,
					s.db.DB.Callback().
						Create().
						Before("gorm:create").
						Register("test:fresh-login-user", func(tx *gorm.DB) {
							if tx.Statement.Table == "nodes" {
								err := tx.Session(&gorm.Session{NewDB: true}).
									Model(&types.User{}).
									Where("id = ?", created.ID).
									Updates(map[string]any{
										"name":                "current-user",
										"email":               "current@example.com",
										"display_name":        "Current User",
										"profile_pic_url":     "https://example.com/current",
										"provider_identifier": "https://issuer.example/current",
									}).
									Error
								_ = tx.AddError(err)
							}
						}),
				)

				machineKey := key.NewMachine().Public()
				nodeKey := key.NewNode().Public()

				var node types.NodeView

				if method == "auth" {
					authID := types.MustAuthID()
					require.NoError(
						t,
						s.SetAuthCacheEntry(
							authID,
							types.NewRegisterAuthRequest(&types.RegistrationData{
								MachineKey: machineKey,
								NodeKey:    nodeKey,
								Hostname:   "fresh-user-node",
							}),
						),
					)
					node, err = s.HandleNodeFromAuthPath(
						authID,
						types.UserID(created.ID),
						nil,
						util.RegisterMethodOIDC,
					)
				} else {
					node, err = s.HandleNodeFromPreAuthKey(
						tailcfg.RegisterRequest{
							Auth: &tailcfg.RegisterResponseAuth{
								AuthKey: pak.Key,
							},
							NodeKey:  nodeKey,
							Hostinfo: &tailcfg.Hostinfo{Hostname: "fresh-user-node"},
						},
						machineKey,
					)
				}

				require.NoError(t, err)

				stored, err := s.GetUserByID(types.UserID(created.ID))
				require.NoError(t, err)
				require.Equal(t, "current-user", stored.Name)

				users := s.Snapshot().Users()
				require.Len(t, users, 2)
				idx := slices.IndexFunc(
					users,
					func(u types.User) bool { return u.ID == created.ID },
				)
				require.NotEqual(t, -1, idx)
				assert.Equal(
					t,
					*stored,
					users[idx],
					"policy users must carry the fresh identity and profile",
				)

				current, ok := s.GetNodeByID(node.ID())
				require.True(t, ok)

				if method == "tagged key" {
					assert.True(t, current.IsTagged())
					assert.False(t, current.UserID().Valid())
				} else {
					assert.Equal(
						t,
						stored.TailscaleUserProfile(),
						current.User().TailscaleUserProfile(),
					)
					assert.NotEmpty(
						t,
						s.Snapshot().Policy().NodeCapMap(node.ID()),
						"the current email must resolve in policy",
					)
				}

				for _, old := range before.Users() {
					assert.NotEqual(
						t,
						"current-user",
						old.Name,
						"old snapshots must retain their user values",
					)
				}
			})
		}
	}
}

func TestRegistrationUserAmbiguity(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy(
		[]byte(
			`{"nodeAttrs":[{"target":["persist-user@"],"attr":["randomize-client-port"]}]}`,
		),
	)
	require.NoError(t, err)
	require.NotEmpty(t, s.Snapshot().Policy().NodeCapMap(nodeID))

	user, err := s.db.CreateUser(types.User{
		Name:     "persist-user",
		Provider: util.RegisterMethodOIDC,
		ProviderIdentifier: sql.NullString{
			String: "https://issuer.example/other",
			Valid:  true,
		},
	})
	require.NoError(t, err)

	validations := 0
	s.beforeAmbiguityCheck = func() { validations++ }
	machineKey := key.NewMachine().Public()
	nodeKey := key.NewNode().Public()

	for range 2 {
		authID := types.MustAuthID()
		require.NoError(
			t,
			s.SetAuthCacheEntry(
				authID,
				types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: machineKey,
					NodeKey:    nodeKey,
					Hostname:   "ambiguous-user-node",
				}),
			),
		)
		_, err := s.HandleNodeFromAuthPath(
			authID,
			types.UserID(user.ID),
			nil,
			util.RegisterMethodOIDC,
		)
		require.NoError(t, err)
		assert.Empty(
			t,
			s.Snapshot().Policy().NodeCapMap(nodeID),
			"a newly ambiguous name must grant nothing",
		)
		assert.Equal(
			t,
			1,
			validations,
			"only the first registration changes the identity set",
		)
	}
}

// changeUserUnseen changes user id in the database alone, as a write of it that
// has committed and is not published yet, so the next login of the user has
// something to publish.
func changeUserUnseen(t *testing.T, s *State, id types.UserID) {
	t.Helper()

	require.NoError(t, s.db.DB.Model(&types.User{}).Where("id = ?", id).
		Update("display_name", "unseen").Error)
}

// TestLoginLeavesAnUnchangedUserAlone: a login of a user the world lists as they
// are reads and publishes no user, and one of a user it lists otherwise does.
func TestLoginLeavesAnUnchangedUserAlone(t *testing.T) {
	for _, browser := range []bool{false, true} {
		t.Run(fmt.Sprintf("browser=%t", browser), func(t *testing.T) {
			_, s, nodeID := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			node, ok := s.GetNodeByID(nodeID)
			require.True(t, ok)

			userID := node.TypedUserID()
			pak, err := s.CreatePreAuthKey(&userID, true, false, nil, nil)
			require.NoError(t, err)

			published := 0
			s.beforeUsersPublish = func() { published++ }

			login := func() {
				t.Helper()

				nodeKey := key.NewNode().Public()

				if !browser {
					_, err := s.HandleNodeFromPreAuthKey(
						tailcfg.RegisterRequest{
							Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
							NodeKey:  nodeKey,
							Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
						},
						node.MachineKey(),
					)
					require.NoError(t, err)

					return
				}

				id := types.MustAuthID()
				require.NoError(t, s.SetAuthCacheEntry(
					id,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: node.MachineKey(),
						NodeKey:    nodeKey,
						Hostname:   "device",
						Hostinfo:   &tailcfg.Hostinfo{Hostname: "device"},
					}),
				))

				_, err := s.HandleNodeFromAuthPath(
					id,
					userID,
					nil,
					util.RegisterMethodOIDC,
				)
				require.NoError(t, err)
			}

			login()
			require.Zero(t, published)

			changeUserUnseen(t, s, userID)
			login()
			require.Equal(t, 1, published)
			require.Equal(t, "unseen", s.Snapshot().Users()[0].DisplayName)

			node, ok = s.GetNodeByID(nodeID)
			require.True(t, ok)
			require.Equal(t, "unseen", node.User().DisplayName())

			// A refresh that failed leaves the rest to the next one.
			s.policyUsersStale.Store(true)
			login()
			require.Equal(t, 2, published)
		})
	}
}

// TestRegistrationUserPublicationOrder: a login publishes no older users than a
// change of them that lands meanwhile.
func TestRegistrationUserPublicationOrder(t *testing.T) {
	for _, mutation := range []string{"rename", "create", "delete"} {
		t.Run(mutation, func(t *testing.T) {
			_, s, nodeID := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			node, ok := s.GetNodeByID(nodeID)
			require.True(t, ok)

			userID := node.TypedUserID()
			pak, err := s.CreatePreAuthKey(&userID, true, false, nil, nil)
			require.NoError(t, err)

			changeUserUnseen(t, s, userID)

			resume := make(chan struct{})

			release := sync.OnceFunc(func() { close(resume) })
			defer release()

			reached := make(chan struct{})

			var paused atomic.Bool

			s.beforeUsersPublish = func() {
				if !paused.Swap(true) {
					close(reached)
					<-resume
				}
			}
			before := s.Snapshot()
			registered := make(chan error, 1)

			go func() {
				_, err := s.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth: &tailcfg.RegisterResponseAuth{
							AuthKey: pak.Key,
						},
						NodeKey:  key.NewNode().Public(),
						Hostinfo: &tailcfg.Hostinfo{Hostname: node.Hostname()},
					},
					node.MachineKey(),
				)
				registered <- err
			}()

			<-reached

			if mutation == "delete" {
				err := s.DeleteNode(node)
				require.NoError(t, err)
			}

			changed := make(chan error, 1)

			go func() {
				var err error

				switch mutation {
				case "rename":
					_, err = s.RenameUser(userID, "current-user")
				case "create":
					_, err = s.CreateUser(types.User{Name: "created-user"})
				case "delete":
					err = s.DeleteUser(userID)
				}

				changed <- err
			}()

			require.Eventually(t, func() bool {
				if mutation == "create" {
					_, err := s.GetUserByName("created-user")
					return err == nil
				}

				u, err := s.GetUserByID(userID)
				if mutation == "delete" {
					return errors.Is(err, db.ErrUserNotFound)
				}

				return err == nil && u.Name == "current-user"
			}, 5*time.Second, time.Millisecond, "user mutation must commit while registration holds publication")

			release()
			require.NoError(t, <-registered)
			require.NoError(t, <-changed)

			users, err := s.ListAllUsers()
			require.NoError(t, err)
			assert.Equal(
				t,
				users,
				s.Snapshot().Users(),
				"registration must not overwrite a newer full refresh",
			)
			assert.Equal(
				t,
				"persist-user",
				before.Users()[0].Name,
			)

			if mutation == "delete" {
				recreated, err := s.CreateUser(types.User{Name: "persist-user"})
				require.NoError(t, err)
				assert.NotEqual(t, uint(userID), recreated.ID)
				require.Len(t, s.Snapshot().Users(), 1)
				assert.Equal(t, recreated.ID, s.Snapshot().Users()[0].ID)
			}
		})
	}
}

// BenchmarkRegistrationUsers holds the node population fixed while user count grows.
func BenchmarkRegistrationUsers(b *testing.B) {
	for _, count := range []int{10, 100, 500, 1000} {
		b.Run("users="+strconv.Itoa(count), func(b *testing.B) {
			cfg := persistTestConfig(b.TempDir() + "/headscale.db")
			database, err := db.NewHeadscaleDatabase(b.Context(), cfg)
			require.NoError(b, err)

			users := make([]types.User, count)
			for i := range users {
				users[i].Name = "bench-user-" + strconv.Itoa(i)
			}

			require.NoError(b, database.DB.CreateInBatches(&users, 100).Error)
			require.NoError(b, database.Close())

			s, err := NewState(b.Context(), cfg)
			require.NoError(b, err)
			b.Cleanup(func() { _ = s.Close() })

			userID := types.UserID(users[count-1].ID)
			pak, err := s.CreatePreAuthKey(&userID, true, false, nil, nil)
			require.NoError(b, err)

			request := tailcfg.RegisterRequest{
				Auth: &tailcfg.RegisterResponseAuth{
					AuthKey: pak.Key,
				},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "bench-node"},
			}
			machineKey := key.NewMachine().Public()
			_, err = s.HandleNodeFromPreAuthKey(request, machineKey)
			require.NoError(b, err)

			var rows, queries int64

			require.NoError(
				b,
				s.db.DB.Callback().
					Query().
					After("gorm:query").
					Register("bench:user-query-rows", func(tx *gorm.DB) {
						if tx.Statement.Table == "users" {
							rows += tx.RowsAffected
							queries++
						}
					}),
			)

			b.ReportAllocs()

			for b.Loop() {
				_, err := s.HandleNodeFromPreAuthKey(request, machineKey)
				if err != nil {
					b.Fatal(err)
				}
			}

			b.ReportMetric(float64(rows)/float64(b.N), "user-rows/op")
			b.ReportMetric(float64(queries)/float64(b.N), "user-queries/op")
		})
	}
}

// TestCommittedRegistrationSurvivesUserRefreshFailure pins D29: once a
// registration has committed its node, a failure to refresh the policy's
// users must not fail the request. The client would see an error for a
// node that exists and retry a registration that already happened.
func TestCommittedRegistrationSurvivesUserRefreshFailure(t *testing.T) {
	// failUserListsAfterSave fails every users query once a login is stored,
	// which reaches the refresh but not the registration's own lookups.
	failUserListsAfterSave := func(t *testing.T, s *State) *atomic.Int32 {
		t.Helper()

		var (
			saved  atomic.Bool
			failed atomic.Int32
		)

		// Else the login has nothing to refresh.
		s.policyUsersStale.Store(true)

		s.nodeInserted = func() { saved.Store(true) }
		require.NoError(
			t,
			s.DB().DB.Callback().
				Query().
				Before("gorm:query").
				Register("test:fail-users", func(tx *gorm.DB) {
					if saved.Load() && tx.Statement.Table == "users" {
						failed.Add(1)

						_ = tx.AddError(errInjectedUserList)
					}
				}),
		)

		return &failed
	}

	t.Run("pre-auth key", func(t *testing.T) {
		_, s, _ := persistTestSetup(t)
		t.Cleanup(func() { _ = s.Close() })

		user := s.CreateUserForTest("refresh-pak")
		pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		failed := failUserListsAfterSave(t, s)

		nodeKey := key.NewNode().Public()
		node, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  nodeKey,
				Hostinfo: &tailcfg.Hostinfo{Hostname: "refresh-pak-node"},
			},
			key.NewMachine().Public(),
		)
		require.NoError(t, err, "a committed registration must not fail on the refresh")
		require.True(t, node.Valid())
		assert.EqualValues(
			t,
			1,
			failed.Load(),
			"the refresh after the login fails",
		)

		stored, ok := s.GetNodeByNodeKey(nodeKey)
		require.True(t, ok)
		assert.Equal(t, node.ID(), stored.ID())
	})

	t.Run("auth path", func(t *testing.T) {
		_, s, _ := persistTestSetup(t)
		t.Cleanup(func() { _ = s.Close() })

		user := s.CreateUserForTest("refresh-auth")

		failed := failUserListsAfterSave(t, s)

		nodeKey := key.NewNode().Public()
		authID := types.MustAuthID()
		require.NoError(
			t,
			s.SetAuthCacheEntry(
				authID,
				types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: key.NewMachine().Public(),
					NodeKey:    nodeKey,
					Hostname:   "refresh-auth-node",
					Hostinfo:   &tailcfg.Hostinfo{Hostname: "refresh-auth-node"},
				}),
			),
		)

		node, err := s.HandleNodeFromAuthPath(
			authID,
			types.UserID(user.ID),
			nil,
			util.RegisterMethodOIDC,
		)
		require.NoError(t, err, "a committed registration must not fail on the refresh")
		require.True(t, node.Valid())
		assert.EqualValues(
			t,
			1,
			failed.Load(),
			"the refresh after the login fails",
		)

		stored, ok := s.GetNodeByNodeKey(nodeKey)
		require.True(t, ok)
		assert.Equal(t, node.ID(), stored.ID())
	})
}

// TestLoginThatCannotReadItsUser: the read of the user is part of the login's
// write, so a login whose read fails is not stored, says why, and leaves its key
// unused.
func TestLoginThatCannotReadItsUser(t *testing.T) {
	for _, database := range []string{"sqlite", "postgres"} {
		t.Run(database, func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/state.db")
			if database == "postgres" {
				cfg = postgresTestConfig(t)
			}

			s, err := NewState(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			user := s.CreateUserForTest("alice")
			pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
			require.NoError(t, err)

			var stored atomic.Bool

			gdb := s.DB().DB
			require.NoError(t, gdb.Callback().Create().After("gorm:create").Register(
				"test:node-stored",
				func(tx *gorm.DB) { stored.Store(tx.Statement.Table == "nodes") },
			))
			// The database refuses the read, which on PostgreSQL ends the
			// transaction.
			require.NoError(t, gdb.Callback().Query().Before("gorm:query").Register(
				"test:no-users",
				func(tx *gorm.DB) {
					if tx.Statement.Table == "users" && stored.Load() {
						tx.Statement.Table = "no_users"
					}
				},
			))

			login := func() error {
				_, err := s.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
						NodeKey:  key.NewNode().Public(),
						Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
					},
					key.NewMachine().Public(),
				)

				return err
			}

			require.ErrorContains(t, login(), "no_users")
			assert.Zero(t, s.ListNodes().Len())

			stored.Store(false)
			require.NoError(t, gdb.Callback().Query().Remove("test:no-users"))
			require.NoError(t, login())
			assert.Equal(t, 1, s.ListNodes().Len())
		})
	}
}

// TestRetriedReportIsDurableBeforeAcknowledged pins D22: a lite map report
// whose row write fails must not be acknowledged by its identical retry
// until the row holds it. Memory already has the report, so the retry finds
// no change; acknowledging it without a write would leave the database on
// the old state, and a restart followed by a read-only stream reconnect
// would never repair it.
func TestRetriedReportIsDurableBeforeAcknowledged(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)

	var failNext atomic.Bool

	require.NoError(
		t,
		s.DB().
			DB.Callback().
			Update().
			Before("gorm:update").
			Register("test:fail-node-update", func(tx *gorm.DB) {
				if tx.Statement.Table == "nodes" &&
					failNext.CompareAndSwap(true, false) {
					_ = tx.AddError(errInjectedNodeUpdate)
				}
			}),
	)

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	endpoints := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.7:41641")}
	report := tailcfg.MapRequest{
		NodeKey:   node.NodeKey(),
		DiscoKey:  node.DiscoKey(),
		Endpoints: endpoints,
	}

	failNext.Store(true)
	require.ErrorIs(
		t,
		s.UpdateNodeFromMapRequest(t.Context(), nodeID, report),
		errInjectedNodeUpdate,
		"test sanity: the first write fails",
	)

	require.NoError(
		t,
		s.UpdateNodeFromMapRequest(t.Context(), nodeID, report),
		"the retry succeeds",
	)

	var stored types.Node
	require.NoError(t, s.DB().DB.First(&stored, nodeID).Error)
	assert.Equal(
		t,
		endpoints,
		[]netip.AddrPort(stored.Endpoints),
		"an acknowledged report is in the row",
	)

	require.NoError(t, s.Close())

	reopened := persistTestReopen(t, dbPath)
	got, ok := reopened.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Equal(
		t,
		endpoints,
		got.Endpoints().AsSlice(),
		"a restart serves the acknowledged report",
	)
}

// TestOverlappingReportIsDurableBeforeAcknowledged sends a report whose row
// write is still in flight, then the identical report again, as a client
// that timed out does; the first write then fails. The second request may
// only succeed once the row holds the report: memory already has it, so
// it changes nothing, and nothing failed yet when it arrived (D22).
func TestOverlappingReportIsDurableBeforeAcknowledged(t *testing.T) {
	dbPath, s, nodeID := persistTestSetup(t)

	entered, release := make(chan struct{}), make(chan struct{})

	var blockNext atomic.Bool

	require.NoError(
		t,
		s.DB().
			DB.Callback().
			Update().
			Before("gorm:update").
			Register("test:hold-node-update", func(tx *gorm.DB) {
				if tx.Statement.Table == "nodes" &&
					blockNext.CompareAndSwap(true, false) {
					close(entered)
					<-release

					_ = tx.AddError(errInjectedNodeUpdate)
				}
			}),
	)

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	endpoints := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.8:41641")}
	report := tailcfg.MapRequest{
		NodeKey:   node.NodeKey(),
		DiscoKey:  node.DiscoKey(),
		Endpoints: endpoints,
	}

	blockNext.Store(true)

	first := make(chan error, 1)

	go func() { first <- s.UpdateNodeFromMapRequest(t.Context(), nodeID, report) }()

	<-entered

	retry := make(chan error, 1)

	go func() { retry <- s.UpdateNodeFromMapRequest(t.Context(), nodeID, report) }()

	// The retry either waits for the held write or answers at once; both
	// orders must keep D22. The wait only picks the order.
	var retryErr error

	select {
	case retryErr = <-retry:
		close(release)
	case <-time.After(100 * time.Millisecond):
		close(release)

		retryErr = <-retry
	}

	require.ErrorIs(
		t,
		<-first,
		errInjectedNodeUpdate,
		"test sanity: the first write fails",
	)

	if retryErr == nil {
		var stored types.Node
		require.NoError(t, s.DB().DB.First(&stored, nodeID).Error)
		assert.Equal(
			t,
			endpoints,
			[]netip.AddrPort(stored.Endpoints),
			"an acknowledged report is not in the row",
		)

		require.NoError(t, s.Close())

		got, ok := persistTestReopen(t, dbPath).GetNodeByID(nodeID)
		require.True(t, ok)
		assert.Equal(
			t,
			endpoints,
			got.Endpoints().AsSlice(),
			"a restart lost an acknowledged report",
		)
	}
}

// TestDeletedNodeLeavesNoDurableRecord lands a row write between a
// deletion's row delete and its removal of the world node: the write still
// finds the node, matches no row, and must not record the deleted node as
// durable after the deletion dropped its record.
func TestDeletedNodeLeavesNoDurableRecord(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(id)
	require.True(t, ok)

	deleted, writing, release := make(
		chan struct{},
	), make(
		chan struct{},
	), make(
		chan struct{},
	)

	gdb := s.DB().DB
	require.NoError(
		t,
		gdb.Callback().
			Delete().
			After("gorm:delete").
			Register("test:row-deleted", func(tx *gorm.DB) {
				if tx.Statement.Table == "nodes" {
					close(deleted)
				}
			}),
	)
	require.NoError(
		t,
		gdb.Callback().
			Update().
			Before("gorm:update").
			Register("test:row-writing", func(tx *gorm.DB) {
				if tx.Statement.Table == "nodes" {
					close(writing)
					<-release
				}
			}),
	)

	// Holding the world's write queue keeps the node in memory after its
	// row is gone, as the deletion's world write waits behind it.
	s.world.writeMu.Lock()

	deletion := make(chan error, 1)

	go func() { deletion <- s.DeleteNode(node) }()

	<-deleted
	lockorder.Elsewhere(func() { s.rows.lock(id)() }) // the deletion released the row

	persisted := make(chan error, 1)

	go func() {
		err := s.persistNode(node)
		persisted <- err
	}()

	<-writing
	s.world.writeMu.Unlock()
	require.NoError(t, <-deletion)
	close(release)

	require.ErrorIs(
		t,
		<-persisted,
		ErrNodeNotInNodeStore,
		"a write matching no row reports the node gone",
	)

	s.durableMu.Lock()
	_, kept := s.durable[id]
	s.durableMu.Unlock()
	assert.False(t, kept, "a late write recorded the deleted node as durable")
}

// TestRetriedPAKReregistrationKeepsItsOwnNetInfo pins that a pre-auth key
// re-registration retried by a panicked batch starts from the request's
// Hostinfo, not one its first run mutated: the first run copied a NetInfo
// only that run saw into the request's Hostinfo, and the retry stored it.
func TestRetriedPAKReregistrationKeepsItsOwnNetInfo(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("retry-pak")
	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine().Public()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "retry-pak-node"},
	}
	node, err := s.HandleNodeFromPreAuthKey(regReq, machineKey)
	require.NoError(t, err)

	setDERP := func(derp tailcfg.DERPRegionID) func(*types.Node) {
		return func(n *types.Node) {
			hi := n.Hostinfo.Clone()
			hi.NetInfo = &tailcfg.NetInfo{PreferredDERP: derp}
			n.Hostinfo = hi
		}
	}

	s.world.UpdateNode(node.ID(), setDERP(1))

	pakRow, err := s.GetPreAuthKey(pak.Key)
	require.NoError(t, err)

	inCommit, release := make(chan struct{}), make(chan struct{})

	go s.world.update(func(*nodeEdit) {
		close(inCommit)
		<-release
	})

	<-inCommit

	queued := func(n int) {
		require.Eventually(t, func() bool {
			s.world.writeMu.Lock()
			defer s.world.writeMu.Unlock()

			return len(s.world.writes) == n
		}, time.Second, time.Millisecond)
	}

	var wg sync.WaitGroup

	// Reports DERP 2 only in the batch: the retry runs it on fresh state.
	first := true

	wg.Go(func() {
		s.world.UpdateNode(node.ID(), func(n *types.Node) {
			if first {
				setDERP(2)(n)
			}

			first = false
		})
	})
	queued(1)

	var reregErr error

	wg.Go(func() {
		_, _, reregErr = s.reregisterNodeWithPAK(
			node,
			pakRow,
			nil,
			regReq,
			machineKey,
			"retry-pak-node",
			&tailcfg.Hostinfo{Hostname: "retry-pak-node"},
		)
	})
	queued(2)
	wg.Go(func() {
		defer func() { _ = recover() }()

		s.world.UpdateNode(node.ID(), func(*types.Node) { panic("boom") })
	})
	queued(3)

	close(release)
	wg.Wait()

	require.NoError(t, reregErr)

	got, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.Equal(
		t,
		tailcfg.DERPRegionID(1),
		got.Hostinfo().NetInfo().PreferredDERP(),
		"the retry keeps the NetInfo its own state holds, not the failed run's",
	)
}

// TestReauthDuringOutageDoesNotStallPersistNode pins that a reauthentication
// during an HA outage does not hold a global lock across a world write: every
// commit then lingers for the batch timeout, and persistNode — the synchronous
// MapRequest path — waits behind it. Both reauthentication writers are
// covered: the interactive one and the pre-auth key one.
func TestReauthDuringOutageDoesNotStallPersistNode(t *testing.T) {
	// The batch waits end only when the test releases them, so the order
	// of the persist and the reauthentication is checked, not timings.
	const batchTimeout = time.Hour

	// setup returns a state in an HA outage, a node to reauthenticate and
	// another one to persist.
	setup := func(t *testing.T) (*State, *types.User, *types.Node, types.NodeID) {
		t.Helper()

		dbPath := t.TempDir() + "/headscale.db"
		cfg := persistTestConfig(dbPath)
		cfg.Tuning.NodeStoreBatchTimeout = batchTimeout

		database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
		require.NoError(t, err)

		user := database.CreateUserForTest("outage-user")
		routers := []types.NodeID{
			database.CreateRegisteredNodeForTest(user, "router-1").ID,
			database.CreateRegisteredNodeForTest(user, "router-2").ID,
		}
		reauthed := database.CreateRegisteredNodeForTest(user, "reauth-node")

		require.NoError(t, database.Close())

		s, err := NewState(t.Context(), cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })

		route := netip.MustParsePrefix("10.0.0.0/24")

		for _, id := range routers {
			_, ok := s.world.UpdateNode(id, func(n *types.Node) {
				n.Hostinfo = &tailcfg.Hostinfo{
					Hostname:    n.Hostname,
					RoutableIPs: []netip.Prefix{route},
				}
				n.ApprovedRoutes = []netip.Prefix{route}
				n.IsOnline = new(true)
			})
			require.True(t, ok)
		}

		s.world.UpdateNodes(map[types.NodeID]UpdateNodeFunc{
			routers[0]: func(n *types.Node) { n.Unhealthy = true },
			routers[1]: func(n *types.Node) { n.Unhealthy = true },
		})
		require.True(
			t,
			s.world.inOutage.Load(),
			"test sanity: the route is in an outage",
		)

		return s, user, reauthed, routers[0]
	}

	// persistDuring persists other while reauth holds its row lock, and
	// requires the persist to finish while reauth still waits for its batch.
	persistDuring := func(t *testing.T, s *State, other types.NodeID, reauth func() (types.NodeView, error)) types.NodeView {
		t.Helper()

		view, ok := s.GetNodeByID(other)
		require.True(t, ok)

		var relogged types.NodeView

		done := make(chan error, 1)

		go func() {
			node, err := reauth()
			relogged = node

			done <- err
		}()

		require.Eventually(t, func() bool {
			// Every row lock holder shares rows.all.
			if s.rows.all.TryLock() {
				s.rows.all.Unlock()

				return false
			}

			return true
		}, 5*time.Second, 100*time.Microsecond, "the reauthentication never took its row lock")

		persisted := make(chan error, 1)

		go func() {
			err := s.persistNode(view)
			persisted <- err
		}()

		select {
		case err := <-persisted:
			require.NoError(t, err)
		case err := <-done:
			t.Fatalf("test sanity: the reauthentication ended before release: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("persistNode waits for the reauthentication's batched writes")
		}

		select {
		case err := <-done:
			t.Fatalf("test sanity: the reauthentication ended before release: %v", err)
		default:
		}

		require.NoError(t, releaseLingeringWrites(t, s, done))

		return relogged
	}

	t.Run("interactive", func(t *testing.T) {
		s, user, node, other := setup(t)

		authID := types.MustAuthID()
		require.NoError(
			t,
			s.SetAuthCacheEntry(
				authID,
				types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: node.MachineKey,
					NodeKey:    key.NewNode().Public(),
					Hostname:   node.Hostname,
					Hostinfo:   &tailcfg.Hostinfo{Hostname: node.Hostname},
				}),
			),
		)

		relogged := persistDuring(t, s, other, func() (types.NodeView, error) {
			return s.HandleNodeFromAuthPath(
				authID,
				types.UserID(user.ID),
				nil,
				util.RegisterMethodOIDC,
			)
		})
		require.Equal(t, node.ID, relogged.ID())
	})

	t.Run("pre-auth key", func(t *testing.T) {
		s, user, _, other := setup(t)

		pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		machine := key.NewMachine().Public()
		req := tailcfg.RegisterRequest{
			Auth: &tailcfg.RegisterResponseAuth{
				AuthKey: pak.Key,
			},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "reauth-node"},
		}
		// The first registration's writes linger in the outage too.
		var first types.NodeView

		registered := make(chan error, 1)

		go func() {
			node, err := s.HandleNodeFromPreAuthKey(req, machine)
			first = node

			registered <- err
		}()

		require.NoError(t, releaseLingeringWrites(t, s, registered))

		req.NodeKey = key.NewNode().Public()
		again := persistDuring(t, s, other, func() (types.NodeView, error) {
			return s.HandleNodeFromPreAuthKey(req, machine)
		})
		require.Equal(t, first.ID(), again.ID())
	})
}

// TestStartPartsSharedNames: a start gives each node a name of its own and stores it, so
// no name changes when a node that had it too is deleted before the next start.
func TestStartPartsSharedNames(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)
	cfg.DNSConfig.ExtraRecords = []tailcfg.DNSRecord{
		{Name: "grafana." + cfg.DNSConfig.BaseDomain, Type: "A", Value: "100.64.0.100"},
	}
	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("loaded-name-user")
	long := strings.Repeat("a", 63)
	stored := []string{
		"db",
		"db",
		"DB",
		"",
		"grafana",
		"db-1",
		"x",
		"x",
		"x-1",
		long,
		strings.ToUpper(long),
	}
	want := []string{
		"db",
		"db-2",
		"DB-3",
		"",
		"grafana",
		"db-1",
		"x",
		"x-2",
		"x-1",
		long,
		strings.ToUpper(long[:61]) + "-1",
	}

	ids := make([]types.NodeID, 0, len(stored))
	for _, name := range stored {
		node := database.CreateRegisteredNodeForTest(user)
		require.NoError(t, database.DB.Model(&types.Node{}).Where("id = ?", node.ID).
			Update("given_name", name).Error)
		ids = append(ids, node.ID)
	}

	require.NoError(t, database.Close())

	for start := range 2 {
		s, err := NewState(t.Context(), cfg)
		require.NoError(t, err)

		for i, id := range ids {
			node, ok := s.GetNodeByID(id)
			require.True(t, ok)
			assert.Equal(t, want[i], node.GivenName())

			row, err := s.db.GetNodeByID(id)
			require.NoError(t, err)
			assert.Equal(t, want[i], row.GivenName)
		}

		// The next start does not find the node that kept "db".
		if start == 0 {
			holder, ok := s.GetNodeByID(ids[0])
			require.True(t, ok)
			require.NoError(t, s.DeleteNode(holder))

			ids, want = ids[1:], want[1:]
		}

		require.NoError(t, s.Close())
	}
}

// TestLoginStoresANameOfItsOwn: a node that logs in with the hostname of another gets a
// name of its own with that login's write, also when no later write is stored. A start
// has the lowest ID keep a name that two rows have, which gave the other node's away.
func TestLoginStoresANameOfItsOwn(t *testing.T) {
	for _, withKey := range []bool{false, true} {
		for _, refused := range []bool{false, true} {
			t.Run(
				fmt.Sprintf("auth key %t, later write refused %t", withKey, refused),
				func(t *testing.T) { loginStoresANameOfItsOwn(t, withKey, refused) },
			)
		}
	}
}

func loginStoresANameOfItsOwn(t *testing.T, withKey, refused bool) {
	t.Helper()

	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	alice, bob := s.CreateUserForTest("alice"), s.CreateUserForTest("bob")
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	pak, err := s.CreatePreAuthKey(bob.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	bobs := key.NewMachine().Public()
	login := func(hostname string) types.NodeView {
		t.Helper()

		nv, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: hostname},
			},
			bobs,
		)
		require.NoError(t, err)

		return nv
	}
	older := login("other")

	newer, err := browserLogin(
		t,
		s,
		alice,
		key.NewMachine().Public(),
		key.NewNode().Public(),
	)
	require.NoError(t, err)
	require.Equal(t, "laptop", newer.GivenName())

	if refused {
		require.NoError(t, s.db.DB.Exec(`CREATE TRIGGER refuse BEFORE UPDATE ON nodes
			WHEN OLD.given_name = 'laptop'
			BEGIN SELECT RAISE(ABORT, 'refused'); END`).Error)
	}

	if withKey {
		login("laptop")
	} else {
		_, err = browserLogin(t, s, bob, bobs, key.NewNode().Public())
		require.NoError(t, err)
	}

	require.NoError(t, s.db.DB.Exec("DROP TRIGGER IF EXISTS refuse").Error)

	for range 2 {
		for id, want := range map[types.NodeID]string{
			older.ID(): "laptop-1", newer.ID(): "laptop",
		} {
			node, ok := s.GetNodeByID(id)
			require.True(t, ok)
			assert.Equal(t, want, node.GivenName())

			row, err := s.db.GetNodeByID(id)
			require.NoError(t, err)
			assert.Equal(t, want, row.GivenName)
		}

		require.NoError(t, s.Close())

		s, err = NewState(t.Context(), cfg)
		require.NoError(t, err)
	}
}

func TestRegistrationPersistsResolvedGivenName(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	s, err := NewState(t.Context(), persistTestConfig(dbPath))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("registration-name-user")
	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	want := []string{"db", "db-1", "node"}
	ids := make([]types.NodeID, 0, len(want))

	for i, hostname := range []string{"db", "db", "!!!"} {
		node, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: hostname},
			},
			key.NewMachine().Public(),
		)
		require.NoError(t, err)

		ids = append(ids, node.ID())
		require.Equal(t, want[i], node.GivenName())
		row, err := s.db.GetNodeByID(node.ID())
		require.NoError(t, err)
		assert.Equal(t, want[i], row.GivenName)
	}

	require.NoError(t, s.Close())

	reopened := persistTestReopen(t, dbPath)
	for i, id := range ids {
		node, ok := reopened.GetNodeByID(id)
		require.True(t, ok)
		assert.Equal(t, want[i], node.GivenName())
	}
}

func TestSetLastControlAddressPersists(t *testing.T) {
	for _, test := range []struct {
		name string
		addr string
		want string
	}{
		{name: "IPv4", addr: "203.0.113.10", want: "203.0.113.10"},
		{name: "IPv6", addr: "2001:db8::10", want: "2001:db8::10"},
		{name: "IPv4-mapped", addr: "::ffff:203.0.113.44", want: "203.0.113.44"},
		{name: "zoned", addr: "fe80::1%eth0", want: "fe80::1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dbPath, s, nodeID := persistTestSetup(t)
			want := netip.MustParseAddr(test.want)

			require.NoError(
				t,
				s.SetLastControlAddress(nodeID, netip.MustParseAddr(test.addr)),
			)
			require.NoError(
				t,
				s.SetLastControlAddress(nodeID, netip.MustParseAddr(test.addr)),
			)

			nv, ok := s.GetNodeByID(nodeID)
			require.True(t, ok)
			assert.Equal(t, want, nv.LastControlAddress().Get())

			err := s.UpdateNodeFromMapRequest(t.Context(), nodeID, tailcfg.MapRequest{
				NodeKey:  nv.NodeKey(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "updated-after-control-address"},
			})
			require.NoError(t, err)

			stored, err := s.DB().GetNodeByID(nodeID)
			require.NoError(t, err)
			require.NotNil(t, stored.LastControlAddress)
			assert.Equal(
				t,
				want,
				*stored.LastControlAddress,
				"an unrelated node update must preserve the address",
			)

			require.NoError(t, s.Close())
			s2 := persistTestReopen(t, dbPath)

			reloaded, ok := s2.GetNodeByID(nodeID)
			require.True(t, ok)
			require.True(t, reloaded.LastControlAddress().Valid())
			assert.Equal(t, want, reloaded.LastControlAddress().Get())
		})
	}
}

func TestSetLastControlAddressRejects(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)

	require.ErrorIs(
		t,
		s.SetLastControlAddress(nodeID, netip.Addr{}),
		ErrInvalidLastControlAddress,
	)
	require.ErrorIs(
		t,
		s.SetLastControlAddress(nodeID+999, netip.MustParseAddr("192.0.2.1")),
		ErrNodeNotInNodeStore,
	)

	stored, err := s.DB().GetNodeByID(nodeID)
	require.NoError(t, err, "a rejected address must leave the node readable")
	assert.Nil(t, stored.LastControlAddress)
}

func TestPersistDuringDeleteDoesNotResurrectNode(t *testing.T) {
	// The waits only tell a hang behind the held graph from a slow
	// machine, so the bound is far past a loaded host's scheduling delay.
	const hangBound = 10 * time.Second

	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	// Hold only graph publication; DeleteNode must still finish its SQL deletion.
	entered, release := make(chan struct{}), make(chan struct{})

	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()

	barrierDone := make(chan struct{})

	go func() {
		_, _ = s.world.g.Update(
			func(*graph.Tx) error { close(entered); <-release; return nil },
		)

		close(barrierDone)
	}()

	<-entered

	deleteDone := make(chan error, 1)
	go func() { deleteDone <- s.DeleteNode(node) }()

	require.Eventually(
		t,
		func() bool { _, err := s.db.GetNodeByID(nodeID); return errors.Is(err, gorm.ErrRecordNotFound) },
		hangBound,
		time.Millisecond,
		"SQL delete precedes graph publication",
	)
	// Memory still holds the node: the persist finds no row, and is answered once the node
	// has left the graph too, so that nobody sees one that was said to be gone.
	_, ok = s.GetNodeByID(nodeID)
	require.True(t, ok)

	persistDone := make(chan error, 1)

	go func() { err := s.persistNode(node); persistDone <- err }()

	require.Eventually(t, func() bool {
		return stackContains("(*State).rowGone(")
	}, hangBound, time.Millisecond, "the persist waits for the graph")
	require.Empty(t, persistDone)

	_, err := s.db.GetNodeByID(nodeID)
	require.ErrorIs(
		t,
		err,
		gorm.ErrRecordNotFound,
		"the stale persist must not resurrect the row",
	)
	unblock()
	<-barrierDone
	require.NoError(t, <-deleteDone)

	select {
	case err := <-persistDone:
		require.ErrorIs(
			t,
			err,
			ErrNodeNotInNodeStore,
			"a zero-row UPDATE cannot claim durable success",
		)
	case <-time.After(hangBound):
		t.Error("the persist hangs after the graph delete")
	}

	_, ok = s.GetNodeByID(nodeID)
	assert.False(t, ok)
}

func TestConcurrentDeleteNodesShareNodeStoreBatch(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	cfg.Tuning.NodeStoreBatchSize = 2
	cfg.Tuning.NodeStoreBatchTimeout = time.Hour

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("delete-batch-user")
	nodes := database.CreateRegisteredNodesForTest(user, 2, "delete-batch-node")

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	var wg sync.WaitGroup

	for _, n := range nodes {
		node, ok := s.GetNodeByID(n.ID)
		require.True(t, ok)

		wg.Go(func() {
			err := s.DeleteNode(node)
			assert.NoError(t, err)
		})
	}

	done := make(chan struct{})

	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("concurrent deletes must be able to share a NodeStore batch")
	}

	for _, n := range nodes {
		_, ok := s.GetNodeByID(n.ID)
		assert.False(t, ok, "deleted node must be gone from the NodeStore")
	}
}

func TestPreAuthKeyReauthRevertsNodeStoreOnDBFailure(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("reauth-user")

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "reauth-node"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}
	node, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)

	origNodeKey := node.NodeKey()

	// Fail the node row update so the re-registration's database write errors
	// after the NodeStore has already been mutated. A session connects during
	// the write; the rollback must not undo it.
	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("fail_node_update", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				lockorder.Elsewhere(func() { s.Connect(node.ID()) })

				_ = tx.AddError(errInjectedNodeUpdate)
			}
		}))

	reReg := regReq
	reReg.NodeKey = key.NewNode().
		Public()
		// rotate -> NodeStore mutation, then DB write fails
	_, err = s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(t, s.db.DB.Callback().Update().Remove("fail_node_update"))
	require.Error(t, err, "re-registration must fail when the database write fails")

	got, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	require.Equal(
		t,
		origNodeKey,
		got.NodeKey(),
		"NodeStore must revert to the persisted node key when the write fails",
	)

	online, known := got.IsOnline().GetOk()
	require.True(
		t,
		known,
	)
	require.True(
		t,
		online,
		"rollback dropped the session that connected during the write",
	)
}

func TestSingleUsePreAuthKeyUsedInNodeStore(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"

	s, err := NewState(t.Context(), persistTestConfig(dbPath))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("single-use")
	machine := key.NewMachine()

	register := func(t *testing.T) types.NodeView {
		t.Helper()

		pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		node, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "single-use"},
				Expiry:   time.Now().Add(24 * time.Hour),
			},
			machine.Public(),
		)
		require.NoError(t, err)

		cached, ok := s.GetNodeByID(node.ID())
		require.True(t, ok)
		require.True(t, cached.AuthKey().Valid())
		assert.Equal(t, pak.ID, cached.AuthKey().ID())

		stored, err := s.db.GetPreAuthKeyByID(pak.ID)
		require.NoError(t, err)
		assert.True(t, stored.Used, "database row must be marked used")

		return cached
	}

	first := register(t)
	second := register(t)
	assert.Equal(t, first.ID(), second.ID(), "second key re-registers the same node")
}

func TestReloadPolicyOverlappingWrites(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	const (
		first  = `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`
		second = `{"acls": [{"action": "accept", "src": ["persist-user@"], "dst": ["persist-user@:22"]}]}`
	)

	_, err := s.SetPolicyInDB(second)
	require.NoError(t, err)
	_, err = s.ReloadPolicy()
	require.NoError(t, err)

	want, _ := s.Filter()

	_, err = s.SetPolicyInDB(first)
	require.NoError(t, err)

	var reads atomic.Int32

	written := make(chan struct{})

	require.NoError(t, s.db.DB.Callback().Query().After("gorm:query").
		Register("write_after_load", func(tx *gorm.DB) {
			if tx.Statement.Table != "policies" || reads.Add(1) != 1 {
				return
			}

			go func() {
				defer close(written)

				_, err := s.SetPolicyInDB(second)
				assert.NoError(t, err)
				_, err = s.ReloadPolicy()
				assert.NoError(t, err)
			}()

			// Give the second write time to finish, unless the reload
			// blocks it.
			select {
			case <-written:
			case <-time.After(200 * time.Millisecond):
			}
		}))
	t.Cleanup(func() { _ = s.db.DB.Callback().Query().Remove("write_after_load") })

	_, err = s.ReloadPolicy()
	require.NoError(t, err)
	<-written

	got, _ := s.Filter()
	assert.Equal(t, want, got, "the policy in force must be the one stored last")
}

func TestUpdatePolicyStoreFailure(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	const (
		open = `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`
		ssh  = `{"acls": [{"action": "accept", "src": ["persist-user@"], "dst": ["persist-user@:22"]}]}`
	)

	_, _, err := s.UpdatePolicyContext(t.Context(), []byte(ssh))
	require.NoError(t, err)

	before, _ := s.Filter()

	require.NoError(t, s.db.DB.Exec("ALTER TABLE policies RENAME TO policies_away").Error)

	_, _, err = s.UpdatePolicyContext(t.Context(), []byte(open))
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrInvalidPolicy)

	after, _ := s.Filter()
	assert.Equal(t, before, after, "an unstored policy must not be installed")
}

func TestPostgresPolicyStorageLockDeadlineReleasesGraph(t *testing.T) {
	server := pgtest.New(t)
	dsn, err := server.CreateDatabase(t.Context())
	require.NoError(t, err)
	u, err := url.Parse(dsn)
	require.NoError(t, err)

	pass, _ := u.User.Password()
	port, err := strconv.Atoi(u.Port())
	require.NoError(t, err)

	cfg := persistTestConfig("")
	cfg.Database = types.DatabaseConfig{
		Type: types.DatabasePostgres,
		Postgres: types.PostgresConfig{
			Host: u.Hostname(), Port: port, Name: strings.TrimLeft(u.Path, "/"),
			User: u.User.Username(), Pass: types.Secret(pass), Ssl: "disable",
			MaxOpenConnections: 4, MaxIdleConnections: 4,
		},
	}
	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("persist-user")
	node := database.CreateRegisteredNodeForTest(user, "persist-node")
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	initial := []byte(`{"grants":[]}`)
	stored, _, err := s.UpdatePolicyContext(t.Context(), initial)
	require.NoError(t, err)
	s.SetDERPMap(&tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: {RegionID: 1, RegionCode: "locked-policy", RegionName: "Preserved relay"},
	}})
	s.SetLastSSHAuthForTest(node.ID, 0)
	approved, ok := s.GetLastSSHAuth(node.ID, 0)
	require.True(t, ok)

	before := s.Snapshot()
	sqlDB, err := s.db.DB.DB()
	require.NoError(t, err)
	holder, err := sqlDB.Conn(t.Context())
	require.NoError(t, err)

	defer holder.Close()

	lock, err := holder.BeginTx(t.Context(), nil)
	require.NoError(t, err)

	releaseLock := sync.OnceFunc(func() { require.NoError(t, lock.Rollback()) })
	defer releaseLock()
	// PostgreSQL SHARE conflicts with INSERT's ROW EXCLUSIVE, but permits reads.
	// https://www.postgresql.org/docs/current/sql-lock.html
	_, err = lock.ExecContext(t.Context(), "LOCK TABLE policies IN SHARE MODE")
	require.NoError(t, err)

	var blockerPID int
	require.NoError(
		t,
		lock.QueryRowContext(t.Context(), "SELECT pg_backend_pid()").Scan(&blockerPID),
	)
	observer, err := sqlDB.Conn(t.Context())
	require.NoError(t, err)

	defer observer.Close()

	waitingBefore := sqlDB.Stats().WaitCount
	candidate := []byte(`{"grants":[{"src":["*"],"dst":["*"],"ip":["*"]}]}`)
	done := make(chan error, 1)

	deadline := time.NewTimer(policyPersistTimeout + time.Second)
	defer deadline.Stop()

	go func() { _, _, err := s.UpdatePolicyContext(t.Context(), candidate); done <- err }()

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var waiting bool

		err := observer.QueryRowContext(
			t.Context(),
			`SELECT EXISTS (
			SELECT 1 FROM pg_stat_activity
			WHERE datname = current_database() AND state = 'active'
			AND wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(pid))
			AND query LIKE 'INSERT INTO "policies"%'
		)`,
			blockerPID,
		).Scan(&waiting)
		if !assert.NoError(c, err) {
			return
		}

		assert.True(
			c,
			waiting,
			"policy INSERT must be waiting on the held PostgreSQL table lock",
		)
	}, 2*time.Second, 10*time.Millisecond)
	assert.Equal(
		t,
		waitingBefore,
		sqlDB.Stats().WaitCount,
		"the policy must reach SQL, not wait for a pool connection",
	)

	writerEntered, writerRelease, writerDone := make(
		chan struct{},
	), make(
		chan struct{},
	), make(
		chan struct{},
	)

	releaseWriter := sync.OnceFunc(func() { close(writerRelease) })
	defer releaseWriter()

	go func() {
		s.world.UpdateNode(node.ID, func(n *types.Node) {
			close(writerEntered)
			<-writerRelease

			n.Hostname = "after-postgres-policy-timeout"
		})
		close(writerDone)
	}()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.NotErrorIs(t, err, ErrInvalidPolicy)
		t.Logf("PostgreSQL lock wait ended with bounded storage error: %v", err)
	case <-deadline.C:
		t.Fatal("PostgreSQL policy lock wait did not honor the storage deadline")
	}

	select {
	case <-writerEntered:
	case <-time.After(time.Second):
		t.Fatal("queued graph writer did not resume after PostgreSQL cancellation")
	}

	after := s.Snapshot()
	assert.Equal(t, before.Rev(), after.Rev(), "failed storage publishes no revision")
	assert.Equal(t, initial, after.PolicySource())
	assert.Same(t, before.Policy(), after.Policy())
	assert.Equal(t, before.DERPMap(), after.DERPMap())

	stillApproved, ok := s.GetLastSSHAuth(node.ID, 0)
	require.True(t, ok)
	assert.Equal(t, approved, stillApproved)
	// SHARE still permits this read; the blocker remains held through cancellation.
	row, err := s.GetPolicy()
	require.NoError(t, err)
	assert.Equal(t, stored.ID, row.ID)
	assert.Equal(t, string(initial), row.Data)

	var rows int64
	require.NoError(t, s.db.DB.Unscoped().Model(&types.Policy{}).Count(&rows).Error)
	assert.EqualValues(t, 1, rows)
	releaseWriter()

	select {
	case <-writerDone:
	case <-time.After(time.Second):
		t.Fatal("queued graph writer did not finish")
	}

	releaseLock()

	next, _, err := s.UpdatePolicyContext(t.Context(), candidate)
	require.NoError(t, err)
	require.NotNil(t, next)
	assert.Greater(t, next.ID, stored.ID)
	assert.Equal(t, candidate, s.Snapshot().PolicySource())
	row, err = s.GetPolicy()
	require.NoError(t, err)
	assert.Equal(t, next.ID, row.ID)
	assert.Equal(t, string(candidate), row.Data)
	require.NoError(t, s.db.DB.Unscoped().Model(&types.Policy{}).Count(&rows).Error)
	assert.EqualValues(t, 1, rows)
}

func TestPostgresUpdatePolicyConcurrentWrites(t *testing.T) {
	srv := pgtest.New(t)

	dsn, err := srv.CreateDatabase(t.Context())
	require.NoError(t, err)

	u, err := url.Parse(dsn)
	require.NoError(t, err)

	pass, _ := u.User.Password()
	port, err := strconv.Atoi(u.Port())
	require.NoError(t, err)

	cfg := persistTestConfig("")
	cfg.Database = types.DatabaseConfig{
		Type: types.DatabasePostgres,
		Postgres: types.PostgresConfig{
			Host: u.Hostname(),
			Port: port,
			Name: strings.TrimLeft(u.Path, "/"),
			User: u.User.Username(),
			Pass: types.Secret(pass),
			Ssl:  "disable",
		},
	}

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	const (
		first  = `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`
		second = `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:22"]}]}`
	)

	_, _, err = s.UpdatePolicyContext(t.Context(), []byte(second))
	require.NoError(t, err)

	want, _ := s.Filter()

	var creates atomic.Int32

	written := make(chan struct{})

	require.NoError(t, s.db.DB.Callback().Create().After("gorm:create").
		Register("write_while_storing", func(tx *gorm.DB) {
			if tx.Statement.Table != "policies" || creates.Add(1) != 1 {
				return
			}

			go func() {
				defer close(written)

				_, _, err := s.UpdatePolicyContext(t.Context(), []byte(second))
				assert.NoError(t, err)
			}()

			// Give the second write time to finish, unless the first
			// write blocks it.
			select {
			case <-written:
			case <-time.After(200 * time.Millisecond):
			}
		}))
	t.Cleanup(func() {
		_ = s.db.DB.Callback().Create().Remove("write_while_storing")
	})

	_, _, err = s.UpdatePolicyContext(t.Context(), []byte(first))
	require.NoError(t, err)
	<-written

	var rows int64
	require.NoError(t, s.db.DB.Unscoped().Model(&types.Policy{}).Count(&rows).Error)
	assert.Equal(t, int64(1), rows, "only the current policy may be stored")

	stored, err := s.GetPolicy()
	require.NoError(t, err)
	assert.JSONEq(t, second, stored.Data, "the write that ran last is stored")

	got, _ := s.Filter()
	assert.Equal(t, want, got, "the policy in force must be the one stored")
}

func TestReloadPolicyEmpty(t *testing.T) {
	const pol = `{"acls": [{"action": "accept", "src": ["persist-user@"], "dst": ["persist-user@:22"]}]}`

	t.Run("no policy configured", func(t *testing.T) {
		_, s, _ := persistTestSetup(t)
		t.Cleanup(func() { _ = s.Close() })

		_, err := s.SetPolicy([]byte(pol))
		require.NoError(t, err)

		before, _ := s.Filter()

		_, err = s.ReloadPolicy()
		require.NoError(t, err)

		after, _ := s.Filter()
		assert.Equal(t, before, after)
	})

	t.Run("empty policy file", func(t *testing.T) {
		_, s, _ := persistTestSetup(t)
		t.Cleanup(func() { _ = s.Close() })

		s.cfg.Policy = types.PolicyConfig{
			Mode: types.PolicyModeFile,
			Path: filepath.Join(t.TempDir(), "policy.hujson"),
		}

		require.NoError(t, os.WriteFile(s.cfg.Policy.Path, []byte(pol), 0o600))

		_, err := s.ReloadPolicy()
		require.NoError(t, err)

		before, _ := s.Filter()

		// os.ReadFile gives an empty, non-nil slice here.
		require.NoError(t, os.WriteFile(s.cfg.Policy.Path, nil, 0o600))

		_, err = s.ReloadPolicy()
		require.ErrorIs(t, err, policyv2.ErrPolicyEmpty)

		after, _ := s.Filter()
		assert.Equal(t, before, after)
	})
}

func TestNewStateEmptyPolicyFile(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	cfg.Policy = types.PolicyConfig{
		Mode: types.PolicyModeFile,
		Path: filepath.Join(t.TempDir(), "policy.hujson"),
	}

	require.NoError(t, os.WriteFile(cfg.Policy.Path, nil, 0o600))

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	require.NoError(t, s.Close())
}

// refusedPolicyDocuments are documents headscale refuses at validation,
// as the hosted service does: a tag owner or a group member naming every
// user of a domain, and a via grant whose destination is not a prefix, a
// host or autogroup:internet, or lies in the Tailscale address ranges.
// What a refusal means for a stored document is the same for each, so
// the tests below table-drive them.
var refusedPolicyDocuments = map[string]string{
	"tag-owner-wildcard":    `{"tagOwners": {"tag:web": ["user:*@example.com"]}}`,
	"group-member-wildcard": `{"groups": {"group:eng": ["user:*@example.com"]}}`,
	"via-non-ip-dst":        `{"tagOwners": {"tag:web": []}, "grants": [{"src": ["*"], "dst": ["*"], "via": ["tag:web"], "ip": ["*"]}]}`,
	"via-tailscale-ip-dst":  `{"tagOwners": {"tag:web": []}, "grants": [{"src": ["*"], "dst": ["100.64.0.0/10"], "via": ["tag:web"], "ip": ["*"]}]}`,
}

// TestNewStateRefusesStoredRefusedPolicy pins that a document headscale
// refuses at validation stops startup in either policy mode: an upgrade
// that leaves one stored cannot serve. Recovery is a corrected document:
// edit the file, or store one with `headscale policy set
// --bypass-server-and-access-database-directly` while the server is
// stopped.
func TestNewStateRefusesStoredRefusedPolicy(t *testing.T) {
	for name, pol := range refusedPolicyDocuments {
		t.Run(name+"/database", func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")

			// As an upgrade leaves it: stored without validation.
			d, err := db.NewHeadscaleDatabase(t.Context(), cfg)
			require.NoError(t, err)
			_, err = d.SetPolicy(pol)
			require.NoError(t, err)
			require.NoError(t, d.Close())

			_, err = NewState(t.Context(), cfg)
			require.Error(t, err, "a refused document must stop startup")
		})

		t.Run(name+"/file", func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")
			cfg.Policy = types.PolicyConfig{
				Mode: types.PolicyModeFile,
				Path: filepath.Join(t.TempDir(), "policy.hujson"),
			}

			require.NoError(t, os.WriteFile(cfg.Policy.Path, []byte(pol), 0o600))

			_, err := NewState(t.Context(), cfg)
			require.Error(t, err, "a refused document must stop startup")
		})
	}
}

func TestNodeNameReplayCompat(t *testing.T) {
	c, err := testcapture.Read(
		filepath.Join("..", "servertest", "testdata", "steps", "names.hujson"),
	)
	require.NoError(t, err)

	s, err := NewState(t.Context(), persistTestConfig(t.TempDir()+"/headscale.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	// SaaS keys and admin calls act as the tailnet's admin.
	adminName, _, _ := strings.Cut(c.Tailnet, "@")
	admin := s.CreateUserForTest(adminName)

	type replayNode struct {
		id       types.NodeID
		machine  key.MachinePublic
		nodeKey  key.NodePublic
		hostinfo *tailcfg.Hostinfo
	}

	keys := map[string]string{}
	nodes := map[string]*replayNode{}
	evaluated := map[string]bool{}

	for _, step := range c.Steps {
		outcomes := map[int]string{}

		for i, a := range step.Actions {
			switch {
			case a.Kind == "policy":
				_, err := s.SetPolicy(
					[]byte(
						strings.ReplaceAll(string(a.Body), c.Tailnet, adminName+"@"),
					),
				)
				require.NoError(t, err, "%s: policy", step.Name)

			case a.Kind == "api" && a.Method == http.MethodPost && a.Path == "/tailnet/-/keys":
				var body struct {
					Capabilities struct {
						Devices struct {
							Create struct {
								Tags []string `json:"tags"`
							} `json:"create"`
						} `json:"devices"`
					} `json:"capabilities"`
				}
				require.NoError(
					t,
					json.Unmarshal(a.Body, &body),
					"%s: key body",
					step.Name,
				)

				pak, err := s.CreatePreAuthKey(
					admin.TypedID(),
					true,
					false,
					nil,
					body.Capabilities.Devices.Create.Tags,
				)
				require.NoError(t, err, "%s: mint %s", step.Name, a.Key)

				keys[a.Key] = pak.Key

			case a.Kind == "join":
				n := &replayNode{
					machine:  key.NewMachine().Public(),
					nodeKey:  key.NewNode().Public(),
					hostinfo: &tailcfg.Hostinfo{Hostname: a.Hostname},
				}
				if a.RequestTags != nil {
					n.hostinfo.RequestTags = *a.RequestTags
				}

				nv, err := s.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: keys[a.Key]},
						NodeKey:  n.nodeKey,
						Hostinfo: n.hostinfo.Clone(),
					},
					n.machine,
				)
				require.NoError(t, err, "%s: join %s", step.Name, a.Node)

				n.id = nv.ID()
				nodes[a.Node] = n

			case a.Kind == "restart", a.Kind == "set_hostname":
				// A restarted tailscaled polls with a new disco key.
				n := nodes[a.Node]
				if a.Kind == "set_hostname" {
					n.hostinfo.Hostname = a.Hostname
				}

				err := s.UpdateNodeFromMapRequest(t.Context(), n.id, tailcfg.MapRequest{
					NodeKey:  n.nodeKey,
					DiscoKey: key.NewDisco().Public(),
					Hostinfo: n.hostinfo.Clone(),
				})
				require.NoError(t, err, "%s: %s %s", step.Name, a.Kind, a.Node)

			case a.Kind == "retire", a.Kind == "api" && a.Method == http.MethodDelete:
				alias := a.Node
				if alias == "" {
					alias = captureDeviceAlias(a.Path)
				}

				nv, ok := s.GetNodeByID(nodes[alias].id)
				require.True(t, ok, "%s: delete of a missing %s", step.Name, alias)

				err := s.DeleteNode(nv)
				require.NoError(t, err, "%s: delete %s", step.Name, alias)

			case a.Kind == "api" && strings.HasSuffix(a.Path, "/name"):
				var body struct {
					Name string `json:"name"`
				}
				require.NoError(
					t,
					json.Unmarshal(a.Body, &body),
					"%s: rename body",
					step.Name,
				)

				_, err := s.RenameNode(nodes[captureDeviceAlias(a.Path)].id, body.Name)
				outcomes[i] = renameOutcome(err == nil)

			case a.Kind == "kill", a.Kind == "wait",
				a.Kind == "api" && (a.Method == http.MethodGet || strings.HasPrefix(a.Path, "/tailnet/-/dns/")):
				// A killed daemon only stops polling; reads change nothing,
				// and DNS comes from the config.

			default:
				t.Fatalf(
					"%s: no replay for %s %s %s",
					step.Name,
					a.Kind,
					a.Method,
					a.Path,
				)
			}
		}

		devices, ok := captureDevices(t, step)
		if !ok {
			continue
		}

		reopened := reopenLabels(t, s)

		t.Run(step.Name, func(t *testing.T) {
			prefix := c.TestID + "/" + step.Name + "/"

			var listed, live []string

			for _, d := range devices {
				alias := captureDeviceAlias(d.ID)
				n, ok := nodes[alias]
				require.True(t, ok, "%s never joined", alias)

				listed = append(listed, alias)
				want, _, _ := strings.Cut(d.Name, ".")

				got := "absent"
				if nv, ok := s.GetNodeByID(n.id); ok {
					got = nv.GivenName()
				}

				reload, ok := reopened[n.id]
				if !ok {
					reload = "absent"
				}

				nameCheck(t, prefix, alias+"/label", want, got, evaluated)
				nameCheck(t, prefix, alias+"/reopen", want, reload, evaluated)
			}

			for alias, n := range nodes {
				if _, ok := s.GetNodeByID(n.id); ok {
					live = append(live, alias)
				}
			}

			slices.Sort(listed)
			slices.Sort(live)
			nameCheck(
				t,
				prefix,
				"devices",
				strings.Join(listed, " "),
				strings.Join(live, " "),
				evaluated,
			)

			for _, i := range slices.Sorted(maps.Keys(outcomes)) {
				want := renameOutcome(step.Actions[i].Status == http.StatusOK)
				nameCheck(
					t,
					prefix,
					strconv.Itoa(i)+"/outcome",
					want,
					outcomes[i],
					evaluated,
				)
			}
		})
	}

	for k := range nameSkipReasons {
		if !evaluated[k] {
			t.Errorf("skip entry %q names no check", k)
		}
	}
}

func nameCheck(
	t *testing.T,
	prefix, name, want, got string,
	evaluated map[string]bool,
) {
	t.Helper()

	key := prefix + name
	evaluated[key] = true

	t.Run(name, func(t *testing.T) {
		reason, listed := nameSkipReasons[key]

		switch {
		case listed && got == want:
			t.Errorf("matches SaaS; delete the skip entry %q (%s)", key, reason)
		case listed:
			t.Skip(reason)
		default:
			assert.Equal(t, want, got)
		}
	})
}

func renameOutcome(accepted bool) string {
	if accepted {
		return "accepted"
	}

	return "refused"
}

func captureDevices(
	t *testing.T,
	step testcapture.Step,
) ([]struct{ ID, Name string }, bool) {
	t.Helper()

	for _, a := range slices.Backward(step.Actions) {
		if a.Kind != "api" || a.Method != http.MethodGet ||
			!strings.HasPrefix(a.Path, "/tailnet/-/devices") {
			continue
		}

		var out struct {
			Devices []struct{ ID, Name string } `json:"devices"`
		}
		require.NoError(
			t,
			json.Unmarshal(a.Response, &out),
			"%s: %s",
			step.Name,
			a.Path,
		)

		return out.Devices, true
	}

	return nil, false
}

func captureDeviceAlias(s string) string {
	_, rest, _ := strings.Cut(s, "{device:")
	alias, _, _ := strings.Cut(rest, "}")

	return alias
}

func reopenLabels(t *testing.T, s *State) map[types.NodeID]string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "copy.db")
	require.NoError(t, s.db.DB.Exec("VACUUM INTO ?", path).Error)

	reopened, err := NewState(t.Context(), persistTestConfig(path))
	require.NoError(t, err)

	defer reopened.Close()

	out := map[types.NodeID]string{}
	for _, nv := range reopened.ListNodes().All() {
		out[nv.ID()] = nv.GivenName()
	}

	return out
}

func TestBringNodeExpiryForwardDecidesInWriter(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	read, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	_, err := s.SetNodeExpiry(nodeID, nil)
	require.NoError(t, err)

	soon := time.Now().Add(time.Hour).Truncate(time.Second)
	node, err := s.BringNodeExpiryForward(read.MachineKey(), read.NodeKey(), soon)
	require.NoError(t, err)
	require.True(t, node.Expiry().Valid(), "an earlier expiry turns expiry on")
	assert.True(t, soon.Equal(node.Expiry().Get()))

	_, err = s.BringNodeExpiryForward(
		read.MachineKey(),
		read.NodeKey(),
		soon.Add(time.Nanosecond),
	)
	require.NoError(t, err, "the same time, as PostgreSQL keeps it")

	_, err = s.BringNodeExpiryForward(
		read.MachineKey(),
		read.NodeKey(),
		soon.Add(time.Minute),
	)
	require.ErrorIs(t, err, ErrExpiryExtension, "a later expiry")

	_, err = s.BringNodeExpiryForward(
		read.MachineKey(),
		key.NewNode().Public(),
		soon.Add(-time.Minute),
	)
	require.ErrorIs(t, err, ErrNodeKeyNotCurrent, "another node key")

	past := time.Now().Add(-time.Minute).Truncate(time.Second)
	_, err = s.SetNodeExpiry(nodeID, &past)
	require.NoError(t, err)

	_, err = s.BringNodeExpiryForward(
		read.MachineKey(),
		read.NodeKey(),
		soon.Add(-time.Minute),
	)
	require.ErrorIs(t, err, ErrNodeKeyExpired, "the admin ended it")

	current, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.True(t, current.IsExpired(), "the admin expiry stands")

	stored, err := s.db.GetNodeByID(nodeID)
	require.NoError(t, err)
	require.NotNil(t, stored.Expiry)
	assert.True(t, past.Equal(*stored.Expiry))
}

func TestUpdateUserRefreshesEmailDomainPolicy(t *testing.T) {
	tests := []struct {
		name     string
		email    string
		userName string
		allow    bool
	}{
		{
			name:  "other domain",
			email: "alice@removed.example",
		},
		{
			name:     "cleared email with unchanged profile",
			userName: "alice@allowed.example",
		},
		{
			name: "cleared email",
		},
		{
			name:  "malformed email",
			email: "alice.allowed.example",
		},
		{
			name:  "domain suffix",
			email: "alice@allowed.example.evil",
		},
		{
			name:  "domain prefix",
			email: "alice@notallowed.example",
		},
		{
			name:  "case folded domain",
			email: "alice@ALLOWED.EXAMPLE",
			allow: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")
			database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
			require.NoError(t, err)

			alice := database.CreateUserForTest("alice")

			alice.Email = "alice@allowed.example"
			if tt.userName != "" {
				alice.Name = tt.userName
			}

			require.NoError(t, database.DB.Save(alice).Error)

			source := database.CreateRegisteredNodeForTest(alice, "source")
			targetUser := database.CreateUserForTest("target")
			target := database.CreateRegisteredNodeForTest(targetUser, "target")
			require.NoError(t, database.Close())

			s, err := NewState(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			pol := []byte(
				`{"grants":[{"src":["user:*@allowed.example"],"dst":["target@"],"ip":["*"]}]}`,
			)
			_, err = s.SetPolicy(pol)
			require.NoError(t, err)

			src, ok := s.GetNodeByID(source.ID)
			require.True(t, ok)
			dst, ok := s.GetNodeByID(target.ID)
			require.True(t, ok)

			_, initial := s.Filter()
			require.True(
				t,
				src.CanAccess(initial, dst),
				"the initial email domain grants access",
			)
			require.Equal(t, 1, s.ListPeers(source.ID).Len())

			previousProfile := src.User().TailscaleUserProfile()
			_, err = s.UpdateUser(types.UserID(alice.ID), func(user *types.User) error {
				user.Email = tt.email

				return nil
			})
			require.NoError(t, err)

			src, ok = s.GetNodeByID(source.ID)
			require.True(t, ok)
			assert.Equal(t, tt.email, src.User().Email())

			if tt.userName != "" {
				assert.Equal(
					t,
					previousProfile,
					src.User().TailscaleUserProfile(),
					"the packet filter refresh must not depend on a profile change",
				)
			}

			_, live := s.Filter()
			assert.Equal(
				t,
				tt.allow,
				src.CanAccess(live, dst),
				"the unchanged policy must use the current email domain",
			)

			wantPeers := 0
			if tt.allow {
				wantPeers = 1
			}

			assert.Equal(
				t,
				wantPeers,
				s.ListPeers(source.ID).Len(),
				"peer visibility must follow the current email domain",
			)

			users, err := s.ListAllUsers()
			require.NoError(t, err)

			fresh, err := policyv2.NewPolicyManager(pol, users, s.ListNodes())
			require.NoError(t, err)

			_, full := fresh.Filter()
			assert.Equal(
				t,
				tt.allow,
				src.CanAccess(full, dst),
				"a fresh compile is the policy control",
			)

			_, err = s.SetPolicy(append(pol, '\n'))
			require.NoError(t, err)

			_, reloaded := s.Filter()
			assert.Equal(
				t,
				tt.allow,
				src.CanAccess(reloaded, dst),
				"an explicit reload must agree with the user update",
			)

			_, err = s.UpdateUser(types.UserID(alice.ID), func(user *types.User) error {
				user.Email = "alice@allowed.example"

				return nil
			})
			require.NoError(t, err)

			_, restored := s.Filter()
			assert.True(
				t,
				src.CanAccess(restored, dst),
				"returning to the domain must restore access without a policy write",
			)
			assert.Equal(t, 1, s.ListPeers(source.ID).Len())
		})
	}
}

func TestUpdateUserClearsColumns(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	userID := types.UserID(node.UserID().Get())
	_, err := s.UpdateUser(userID, func(user *types.User) error {
		user.DisplayName = "Display"
		user.Email = "persist@example.com"
		user.ProfilePicURL = "https://example.com/picture"

		return nil
	})
	require.NoError(t, err)
	_, err = s.RenameUser(userID, "renamed")
	require.NoError(t, err)
	user, err := s.GetUserByID(userID)
	require.NoError(t, err)
	assert.Equal(t, "Display", user.DisplayName)
	assert.Equal(t, "persist@example.com", user.Email)
	assert.Equal(t, "https://example.com/picture", user.ProfilePicURL)
	_, err = s.UpdateUser(userID, func(user *types.User) error {
		user.DisplayName = ""
		user.Email = ""
		user.ProfilePicURL = ""

		return nil
	})
	require.NoError(t, err)
	user, err = s.GetUserByID(userID)
	require.NoError(t, err)
	assert.Empty(t, user.DisplayName)
	assert.Empty(t, user.Email)
	assert.Empty(t, user.ProfilePicURL)
	assert.Equal(t, "renamed", user.Name)
}

func TestUpdateUserRefreshesNodeCopies(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	original, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	userID := types.UserID(original.UserID().Get())
	user, err := s.GetUserByID(userID)
	require.NoError(t, err)

	_, ok = s.world.UpdateNode(nodeID, func(n *types.Node) {
		n.AuthKey = &types.JoinKey{ID: 1, UserID: new(user.ID)}
	})
	require.True(t, ok)

	tagged := s.world.PutNode(types.Node{
		ID: nodeID + 1, Hostname: "tagged", Tags: []string{"tag:server"},
		IPv4:       new(netip.MustParseAddr("100.64.9.1")),
		MachineKey: key.NewMachine().Public(), NodeKey: key.NewNode().Public(),
		AuthKey: &types.JoinKey{ID: 2, UserID: new(user.ID)},
	})
	other, err := s.CreateUser(types.User{Name: "other"})
	require.NoError(t, err)

	otherNode := s.world.PutNode(types.Node{
		ID: nodeID + 2, Hostname: "other", UserID: new(other.ID), User: other.Clone(),
		IPv4:       new(netip.MustParseAddr("100.64.9.2")),
		MachineKey: key.NewMachine().Public(), NodeKey: key.NewNode().Public(),
		AuthKey: &types.JoinKey{ID: 3, UserID: new(other.ID)},
	})
	before, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	beforeCommit := s.Snapshot()
	_, err = s.RenameUser(userID, "renamed-user")
	require.NoError(t, err)

	renamedSnapshot := s.Snapshot()
	assert.Contains(t, renamedSnapshot.Since(beforeCommit).Nodes, nodeID)
	assert.NotContains(t, renamedSnapshot.Since(beforeCommit).Nodes, tagged.ID())

	updated, ok := renamedSnapshot.GetNode(nodeID)
	require.True(t, ok)
	assert.Equal(t, "renamed-user", updated.User().Name())
	assert.Equal(t, "persist-user", before.User().Name())

	updatedTagged, ok := renamedSnapshot.GetNode(tagged.ID())
	require.True(t, ok)
	assert.True(t, updatedTagged.IsTagged())

	unchanged, ok := renamedSnapshot.GetNode(otherNode.ID())
	require.True(t, ok)
	assert.Equal(t, "other", unchanged.User().Name())

	snapshot := s.Snapshot()
	_, err = s.RenameUser(userID, "renamed-user")
	require.NoError(t, err)

	unchangedSnapshot := s.Snapshot()
	assert.Empty(t, unchangedSnapshot.Since(snapshot).Nodes)
	assert.Same(
		t,
		snapshot.nodes(),
		unchangedSnapshot.nodes(),
		"an unchanged user must not rebuild the node table",
	)

	profileBefore := updated.User().TailscaleUserProfile()
	_, err = s.UpdateUser(userID, func(user *types.User) error {
		user.Provider = "updated-provider"
		return nil
	})
	require.NoError(t, err)

	providerSnapshot := s.Snapshot()
	providerNode, ok := providerSnapshot.GetNode(nodeID)
	require.True(t, ok)
	assert.Equal(
		t,
		profileBefore,
		providerNode.User().TailscaleUserProfile(),
		"a non-profile column does not alter the wire profile",
	)

	updated, ok = providerSnapshot.GetNode(nodeID)
	require.True(t, ok)
	assert.Equal(t, "updated-provider", updated.User().Provider())
}

func TestUpdateUserPublishesInOrder(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	user := node.User().AsStruct()
	userID := types.UserID(user.ID)
	_, ok = s.world.UpdateNode(nodeID, func(n *types.Node) {
		n.AuthKey = &types.JoinKey{ID: 1, UserID: new(user.ID)}
	})
	require.True(t, ok)

	resume := make(chan struct{})

	releaseFirst := sync.OnceFunc(func() { close(resume) })
	defer releaseFirst()

	reached := make(chan struct{})

	var paused atomic.Bool

	s.beforeUsersPublish = func() {
		if !paused.Swap(true) {
			close(reached)
			<-resume
		}
	}

	update := func(name string) error {
		_, err := s.UpdateUser(userID, func(u *types.User) error {
			u.Name = name
			u.Email = name + "@example.com"
			u.DisplayName = name + " display"
			u.ProfilePicURL = "https://example.com/" + name

			return nil
		})

		return err
	}

	firstDone := make(chan error, 1)
	go func() { firstDone <- update("first-user") }()

	// The first update pauses after its commit, inside the policy user update.
	<-reached

	var secondErr error

	secondDone := make(chan struct{})

	go func() {
		secondErr = update("latest-user")

		close(secondDone)
	}()

	// Give the second update time to overtake the paused first one.
	select {
	case <-secondDone:
	case <-time.After(100 * time.Millisecond):
	}

	releaseFirst()
	require.NoError(t, <-firstDone)
	<-secondDone
	require.NoError(t, secondErr)

	stored, err := s.GetUserByID(userID)
	require.NoError(t, err)
	assert.Equal(t, "latest-user", stored.Name)

	require.Len(t, s.Snapshot().Users(), 1)
	assert.Equal(
		t,
		stored.Name,
		s.Snapshot().Users()[0].Name,
		"policy users must follow the database",
	)

	updated, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Equal(
		t,
		stored.Name,
		updated.User().Name(),
	)
	assert.Equal(
		t,
		stored.TailscaleUserProfile(),
		updated.User().TailscaleUserProfile(),
	)
}

func TestUserListPublishesInOrder(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	resume := make(chan struct{})

	releaseFirst := sync.OnceFunc(func() { close(resume) })
	defer releaseFirst()

	reached := make(chan struct{})

	var paused atomic.Bool

	s.beforeUsersPublish = func() {
		if !paused.Swap(true) {
			close(reached)
			<-resume
		}
	}

	createDone := make(chan error, 1)

	go func() {
		_, err := s.CreateUser(types.User{Name: "created-user"})
		createDone <- err
	}()

	// The creation pauses holding a user list read before the rename commits.
	<-reached

	var renameErr error

	renameDone := make(chan struct{})

	go func() {
		_, renameErr = s.RenameUser(types.UserID(node.User().ID()), "renamed-user")

		close(renameDone)
	}()

	select {
	case <-renameDone:
	case <-time.After(100 * time.Millisecond):
	}

	releaseFirst()
	require.NoError(t, <-createDone)
	<-renameDone
	require.NoError(t, renameErr)

	names := make([]string, 0, len(s.Snapshot().Users()))
	for _, user := range s.Snapshot().Users() {
		names = append(names, user.Name)
	}

	assert.ElementsMatch(
		t,
		[]string{"renamed-user", "created-user"},
		names,
		"policy users must follow the database",
	)
}

func TestUpdateUserRefreshesNodeCopiesWhenPolicyUpdateFails(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	good := s.Snapshot().Policy()
	_, err := s.world.g.Update(func(tx *graph.Tx) error {
		graph.Set(tx, s.world.policySrc, policyInput{source: []byte("{invalid")})
		return nil
	})
	require.NoError(t, err)

	injected := s.Snapshot()
	require.Error(t, injected.PolicyErr())
	assert.Same(t, good, injected.Policy())

	_, err = s.RenameUser(types.UserID(node.User().ID()), "renamed-user")
	after := s.Snapshot()
	require.Error(t, after.PolicyErr())
	require.ErrorIs(t, err, after.PolicyErr())
	assert.Same(t, good, after.Policy(), "failed compile retains last good policy")

	stored, readErr := s.GetUserByID(types.UserID(node.User().ID()))
	require.NoError(t, readErr)
	assert.Equal(t, "renamed-user", stored.Name)

	updated, ok := after.GetNode(nodeID)
	require.True(t, ok)
	assert.Equal(
		t,
		"renamed-user",
		updated.User().Name(),
		"the committed row and its cached copy must agree",
	)
}

func TestUserNameCollisionDoesNotBlockCreationOrRestart(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)
	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("dup")
	node := database.CreateRegisteredNodeForTest(user, "duplicate-name-node")
	_, err = database.SetPolicy(`{
		"acls": [],
		"nodeAttrs": [{"target":["dup@"], "attr":["randomize-client-port"]}]
	}`)
	require.NoError(t, err)
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() {
		if s != nil {
			_ = s.Close()
		}
	})
	require.NotEmpty(t, s.Snapshot().Policy().NodeCapMap(node.ID))

	created, err := s.CreateUser(types.User{
		Name:     "dup",
		Provider: "oidc",
		ProviderIdentifier: sql.NullString{
			String: "https://idp.example/second",
			Valid:  true,
		},
	})
	require.NoError(t, err, "a colliding user must not prevent user creation")
	require.NotNil(t, created)

	_, err = s.CreateUser(types.User{Name: "later"})
	require.NoError(t, err, "a previous collision must not prevent later user creation")
	assert.Empty(t, s.Snapshot().Policy().NodeCapMap(node.ID))
	require.NoError(t, s.Close())
	s = nil

	reopened := persistTestReopen(t, dbPath)
	users, err := reopened.ListAllUsers()
	require.NoError(t, err)
	require.Len(t, users, 3)
	require.Empty(t, reopened.Snapshot().Policy().NodeCapMap(node.ID))
}

func TestSetLastControlAddressWritesNodeStoreOutsidePersistMu(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	addr := netip.MustParseAddr("203.0.113.10")

	s.rows.all.Lock()

	done := make(chan error, 1)
	go func() { done <- s.SetLastControlAddress(nodeID, addr) }()

	assert.Eventually(t, func() bool {
		nv, ok := s.GetNodeByID(nodeID)

		return ok && nv.LastControlAddress().GetOr(netip.Addr{}) == addr
	}, 5*time.Second, 10*time.Millisecond)

	s.rows.all.Unlock()
	require.NoError(t, <-done)
}

var nameSkipReasons = map[string]string{
	"names/N11/pdb/label":   adminNameFollowsHostname,
	"names/N11/pdb/reopen":  adminNameFollowsHostname,
	"names/N11b/pdb/label":  adminNameFollowsHostname,
	"names/N11b/pdb/reopen": adminNameFollowsHostname,
	"names/N12a/pdb/label":  adminNameFollowsHostname,
	"names/N12a/pdb/reopen": adminNameFollowsHostname,
	"names/N12b/pdb/label":  adminNameFollowsHostname,
	"names/N12b/pdb/reopen": adminNameFollowsHostname,
	"names/N13/pdb/label":   adminNameFollowsHostname,
	"names/N13/pdb/reopen":  adminNameFollowsHostname,
}

const adminNameFollowsHostname = "ADMIN_NAME_FOLLOWS_HOSTNAME: an admin name equal to the hostname's label counts as derived from it, so a hostname change replaces it; SaaS keeps an admin name across hostname changes"

// TestCheckFinishesBehindAQueuedPolicyWrite: a policy write that queues
// while a check holds the lock shared waits for that check's write, which
// still finishes: the writer of the NodeStore never waits for the lock.
func TestCheckFinishesBehindAQueuedPolicyWrite(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, _, err := s.UpdatePolicy([]byte(`{"tagOwners": {"tag:ci": []}}`))
	require.NoError(t, err)

	policyDone := make(chan error, 1)

	_, err = s.SetNodeTagsIf(
		nodeID,
		[]string{"tag:ci"},
		func(TagPolicy) (string, error) {
			go func() {
				_, _, err := s.UpdatePolicy(
					[]byte(`{"tagOwners": {"tag:ci": [], "tag:web": []}}`),
				)
				policyDone <- err
			}()

			// A queued writer makes TryRLock fail.
			for s.policyMu.TryRLock() {
				s.policyMu.RUnlock()
				runtime.Gosched()
			}

			return "", nil
		},
	)
	require.NoError(t, err, "the tag write finishes with a policy write queued")
	require.NoError(t, <-policyDone)
}

// TestCreateAuthKeyIfHoldsThePolicy: a key's check reads the policy and the
// key is stored later. A policy write that would refuse the key waits for
// it, so no key is stored under a policy its check did not read. Without
// the lock the policy write finishes first.
func TestCreateAuthKeyIfHoldsThePolicy(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, _, err := s.UpdatePolicy(
		[]byte(`{"tagOwners": {"tag:ci": [], "tag:prod": ["tag:ci"]}}`),
	)
	require.NoError(t, err)

	k := db.NewPreAuthKey{
		Tags:       []string{"tag:prod"},
		Expiration: new(time.Now().Add(time.Hour)),
		ByToken:    true,
	}

	checked, release := make(chan struct{}), make(chan struct{})
	made := make(chan error, 1)

	go func() {
		_, _, err := s.CreateAuthKeyIf(k, func(pol TagPolicy) error {
			if len(pol.TagsRefused([]string{"tag:ci"}, []string{"tag:prod"})) > 0 {
				return errRefused
			}

			close(checked)
			<-release

			return nil
		})
		made <- err
	}()

	<-checked

	policyDone := make(chan error, 1)

	go func() {
		_, _, err := s.UpdatePolicy(
			[]byte(`{"tagOwners": {"tag:ci": [], "tag:prod": []}}`),
		)
		policyDone <- err
	}()

	select {
	case err := <-policyDone:
		t.Fatalf("the policy changed between a key's check and its write (%v)", err)
	case <-time.After(200 * time.Millisecond):
	}

	close(release)
	require.NoError(t, <-made)
	require.NoError(t, <-policyDone)

	_, _, err = s.CreateAuthKeyIf(k, func(pol TagPolicy) error {
		if len(pol.TagsRefused([]string{"tag:ci"}, []string{"tag:prod"})) > 0 {
			return errRefused
		}

		return nil
	})
	require.ErrorIs(t, err, errRefused, "the new policy holds for the next key")
}

// TestCredentialCreatesHoldThePolicy: the check of each credential that
// reads the policy runs under the lock every policy write takes, and the
// write follows before the lock is let go. TryLock shows it without timing;
// TestCreateAuthKeyIfHoldsThePolicy shows a policy write waiting.
func TestCredentialCreatesHoldThePolicy(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, _, err := s.UpdatePolicy([]byte(`{"tagOwners": {"tag:ci": []}}`))
	require.NoError(t, err)

	held := func(TagPolicy) error {
		if s.policyMu.TryLock() {
			s.policyMu.Unlock()

			return errors.New("the check ran without the policy lock") //nolint:err113
		}

		return nil
	}

	_, _, err = s.CreateAuthKeyIf(db.NewPreAuthKey{Tags: []string{"tag:ci"}}, held)
	require.NoError(t, err, "auth key")

	_, _, err = s.CreateOAuthClientIf(
		db.NewOAuthClient{Scopes: []string{"auth_keys"}, Tags: []string{"tag:ci"}},
		held,
	)
	require.NoError(t, err, "OAuth client")

	_, _, err = s.CreateOAuthClientIf(
		db.NewOAuthClient{Scopes: []string{"auth_keys"}},
		func(TagPolicy) error { return errRefused },
	)
	require.ErrorIs(t, err, errRefused, "a refused check writes nothing")

	clients, err := s.ListOAuthClients()
	require.NoError(t, err)
	require.Len(t, clients, 1)

	node := s.CreateRegisteredNodeForTest(s.CreateUserForTest("tagged"), "tagged")
	nv := s.PutNodeInStoreForTest(*node)

	_, err = s.SetNodeTagsIf(
		nv.ID(),
		[]string{"tag:ci"},
		func(pol TagPolicy) (string, error) { return "", held(pol) },
	)
	require.NoError(t, err, "node tags")

	_, err = s.SetNodeTagsIf(
		nv.ID(),
		[]string{"tag:ci"},
		func(TagPolicy) (string, error) { return "", errRefused },
	)
	require.ErrorIs(t, err, errRefused)
}

// TestDeleteNodeIfKeepsNodeWholeOnDBFailure: when the row delete fails, the
// node is as it would be had nobody tried. A write the node made while the
// row was being deleted stays, its name does not move, the delete returns
// no change, and the node takes guarded writes again.
func TestDeleteNodeIfKeepsNodeWholeOnDBFailure(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	before, _ := s.GetNodeByID(id)

	require.NoError(t, s.db.DB.Callback().Delete().Before("gorm:delete").
		Register("fail_node_delete", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				// A session ends while the row is being deleted.
				s.world.UpdateNode(
					id,
					func(n *types.Node) { n.Hostname = "reported-meanwhile" },
				)

				_ = tx.AddError(errInjectedNodeDelete)
			}
		}))
	t.Cleanup(func() { _ = s.db.DB.Callback().Delete().Remove("fail_node_delete") })

	err := s.DeleteNodeIf(id, before.Revision())
	require.ErrorIs(t, err, errInjectedNodeDelete)

	after, ok := s.GetNodeByID(id)
	require.True(t, ok)
	assert.Equal(
		t,
		"reported-meanwhile",
		after.Hostname(),
		"a write made in the window is not lost",
	)
	assert.Equal(
		t,
		before.GivenName(),
		after.GivenName(),
	)
	assert.Equal(
		t,
		before.Revision(),
		after.Revision(),
	)

	_, err = s.PatchNode(id, after.Revision(), NodePatch{Name: new("still-here")})
	require.NoError(t, err, "the node takes guarded writes again")

	_, err = s.db.GetNodeByID(id)
	require.NoError(t, err, "the row stays")
}

// TestDeleteNodeIfRefusesAdminWritesItRaces: an admin write or a rename of
// a node whose guarded delete is under way waits for the delete and then
// finds no node, never writing into a row being removed.
func TestDeleteNodeIfRefusesAdminWritesItRaces(t *testing.T) {
	for name, write := range map[string]func(*State, types.NodeID) error{
		"admin write": func(s *State, id types.NodeID) error {
			_, err := s.PatchNode(id, "", NodePatch{Name: new("renamed")})

			return err
		},
		"rename": func(s *State, id types.NodeID) error {
			_, err := s.RenameNode(id, "renamed")

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, s, id := persistTestSetup(t)

			entered, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			// A failed assertion before the unblock must not leave the delete held.
			t.Cleanup(unblock)
			require.NoError(t, s.db.DB.Callback().Delete().Before("gorm:delete").
				Register("hold_node_delete", func(tx *gorm.DB) {
					if tx.Statement.Table == "nodes" {
						close(entered)
						<-release
					}
				}))

			deleted := make(chan error, 1)

			go func() { deleted <- s.DeleteNodeIf(id, "") }()

			<-entered

			written := make(chan error, 1)

			go func() { written <- write(s, id) }()

			// The write waits for the row the delete holds.
			require.Eventually(t, func() bool {
				return rowHolders(s, id) == 2
			}, 10*time.Second, time.Millisecond)
			require.Empty(t, written, "no write ended while the delete held the row")
			unblock()

			require.NoError(t, within(t, deleted))
			require.ErrorIs(t, within(t, written), ErrNodeNotInNodeStore)

			_, ok := s.GetNodeByID(id)
			assert.False(t, ok)

			_, err := s.db.GetNodeByID(id)
			require.Error(t, err, "the row stays deleted")
		})
	}
}

// rowHolders counts the holders and waiters of id's row lock.
func rowHolders(s *State, id types.NodeID) int {
	s.rows.mu.Lock()
	defer s.rows.mu.Unlock()

	if rl := s.rows.nodes[id]; rl != nil {
		return rl.refs
	}

	return 0
}

// TestDeleteNodeIfPanicGivesClaimBack: a row delete that panics, recovered
// as the HTTP server's recoverer does, leaves no claim behind: the node
// takes admin writes and a delete again.
func TestDeleteNodeIfPanicGivesClaimBack(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	require.NoError(t, s.db.DB.Callback().Delete().Before("gorm:delete").
		Register("panic_node_delete", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				panic("injected")
			}
		}))

	func() {
		defer func() { require.NotNil(t, recover()) }()

		_ = s.DeleteNodeIf(id, "")
	}()

	require.NoError(t, s.db.DB.Callback().Delete().Remove("panic_node_delete"))

	_, err := s.PatchNode(id, "", NodePatch{Name: new("after-panic")})
	require.NoError(t, err, "no claim left behind")

	_, err = s.SetApprovedRoutes(id, nil)
	require.NoError(t, err)

	err = s.DeleteNodeIf(id, "")
	require.NoError(t, err, "persistMu was released")
}

// TestDeleteNodeIfRacingDeleteNoDataRace runs a guarded delete and an old
// delete of one node at once, for the race detector: the node ends deleted
// and its address free. It cannot see a second free, which removes from a
// set; TestDeleteFinishesADeadWinners holds that.
func TestDeleteNodeIfRacingDeleteNoDataRace(t *testing.T) {
	for range 50 {
		s, node := deleteRaceSetup(t)

		var wg sync.WaitGroup

		wg.Go(func() { _ = s.DeleteNodeIf(node.ID(), "") })
		wg.Go(func() { _ = s.DeleteNode(node) })
		wg.Wait()

		_, ok := s.GetNodeByID(node.ID())
		require.False(t, ok)

		_, _, err := s.ipAlloc.Next()
		require.NoError(t, err)

		require.NoError(t, s.Close())
	}
}

// TestDeleteNodeRowOfNoNode: the row delete refuses a node view that holds
// no node rather than dereference it.
func TestDeleteNodeRowOfNoNode(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	err := s.deleteNodeRow(types.NodeView{})
	require.ErrorIs(t, err, ErrNodeNotInNodeStore)
}

// TestLocalUserCannotMovePolicyRules runs the policy's own resolver: a local
// user with a text of another user either moves that user's rule to itself
// or makes it match nobody. The path that does not check shows both; the
// local-user writes refuse them.
func TestLocalUserCannotMovePolicyRules(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	alice, err := database.CreateUser(types.User{
		Name: "alice", Email: "alice@corp.com", Provider: util.RegisterMethodOIDC,
		ProviderIdentifier: sql.NullString{String: "https://idp/alice", Valid: true},
	})
	require.NoError(t, err)

	// An Entra UPN: the name is the address, the email is empty.
	bob, err := database.CreateUser(types.User{
		Name: "bob@corp.com", Provider: util.RegisterMethodOIDC,
		ProviderIdentifier: sql.NullString{String: "https://idp/bob", Valid: true},
	})
	require.NoError(t, err)

	aliceIP := database.CreateRegisteredNodeForTest(alice, "alice-laptop").IPv4.String()
	bobIP := database.CreateRegisteredNodeForTest(bob, "bob-laptop").IPv4.String()

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	_, _, err = s.UpdatePolicy([]byte(`{"acls": [
		{"action": "accept", "src": ["alice@corp.com"], "dst": ["*:22"]},
		{"action": "accept", "src": ["bob@corp.com"], "dst": ["*:80"]}
	]}`))
	require.NoError(t, err)

	sources := func() string {
		rules, _ := s.Filter()

		var all []string
		for _, r := range rules {
			all = append(all, r.SrcIPs...)
		}

		return strings.Join(all, " ")
	}

	before := sources()
	require.Contains(t, before, aliceIP)
	require.Contains(t, before, bobIP)

	_, err = s.CreateLocalUser(types.User{Name: "mallory", Email: "alice@corp.com"})
	require.ErrorIs(t, err, db.ErrUserEmailTaken)

	_, err = s.CreateLocalUser(types.User{Name: "mallory", Email: "bob@corp.com"})
	require.ErrorIs(t, err, db.ErrUserEmailTaken)

	mallory, err := s.CreateLocalUser(types.User{Name: "mallory"})
	require.NoError(t, err)

	_, err = s.UpdateLocalUser(
		types.UserID(mallory.ID),
		func(u *types.User) { u.Email = "bob@corp.com" },
	)
	require.ErrorIs(t, err, db.ErrUserEmailTaken)

	require.Equal(t, before, sources(), "a refused write moves no rule")

	// The same users through the unchecked path, to prove the resolver
	// would have taken them.
	_, err = s.CreateUser(types.User{Name: "eve", Email: "alice@corp.com"})
	require.NoError(t, err)
	require.NotContains(
		t,
		sources(),
		aliceIP,
		"two users with alice's email: her rule matches nobody",
	)

	_, err = s.UpdateUser(types.UserID(mallory.ID), func(u *types.User) error {
		u.Email = "bob@corp.com"

		return nil
	})
	require.NoError(t, err)
	require.NotContains(
		t,
		sources(),
		bobIP,
		"mallory's email wins over bob's name: his rule means her",
	)
}

// TestLocalUserTexts: a local user cannot get a name or an email that
// another user holds, and old rows that clash already stay editable.
func TestLocalUserTexts(t *testing.T) {
	for name, open := range map[string]func(*testing.T) *State{
		"sqlite": func(t *testing.T) *State {
			t.Helper()

			_, s, _ := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			return s
		},
		"postgres": newPostgresStateForTest,
	} {
		t.Run(name, func(t *testing.T) {
			s := open(t)

			oidc, err := s.CreateUser(types.User{
				Name:     "carol",
				Email:    "carol@corp.com",
				Provider: util.RegisterMethodOIDC,
				ProviderIdentifier: sql.NullString{
					String: "https://idp/carol",
					Valid:  true,
				},
			})
			require.NoError(t, err)

			taken := func(t *testing.T, err error, want error, holder *types.User) {
				t.Helper()

				var te *db.UserTakenError

				require.ErrorAs(t, err, &te)
				require.ErrorIs(t, err, want)
				require.Equal(t, holder.ID, te.Holder.ID)
			}

			for _, tt := range []struct {
				name string
				user types.User
				want error
			}{
				{"name equals a name", types.User{Name: "Carol"}, db.ErrUserNameTaken},
				{"name equals an email", types.User{Name: "carol@corp.com"}, db.ErrUserNameTaken},
				{"email equals an email", types.User{Name: "mallory", Email: "CAROL@corp.com"}, db.ErrUserEmailTaken},
				{"email equals a provider identifier", types.User{Name: "mallory", Email: "https://idp/carol"}, db.ErrUserEmailTaken},
				{"name wins when both clash", types.User{Name: "carol", Email: "carol@corp.com"}, db.ErrUserNameTaken},
			} {
				t.Run("create "+tt.name, func(t *testing.T) {
					_, err := s.CreateLocalUser(tt.user)
					taken(t, err, tt.want, oidc)
				})
			}

			dave, err := s.CreateLocalUser(
				types.User{Name: "dave", Email: "dave@corp.com"},
			)
			require.NoError(t, err)

			t.Run("update to another user's email", func(t *testing.T) {
				_, err := s.UpdateLocalUser(
					types.UserID(dave.ID),
					func(u *types.User) { u.Email = "carol@corp.com" },
				)
				taken(t, err, db.ErrUserEmailTaken, oidc)
			})

			t.Run("a user does not clash with itself", func(t *testing.T) {
				_, err := s.UpdateLocalUser(
					types.UserID(dave.ID),
					func(u *types.User) { u.Name, u.Email = "Dave", "DAVE@corp.com" },
				)
				require.NoError(t, err)
			})

			// A row from before the rule, through the path that does not check.
			old, err := s.CreateUser(types.User{Name: "erin", Email: "carol@corp.com"})
			require.NoError(t, err)

			t.Run("an old clash leaves the other fields editable", func(t *testing.T) {
				_, err := s.UpdateLocalUser(
					types.UserID(old.ID),
					func(u *types.User) { u.DisplayName = "Erin" },
				)
				require.NoError(t, err)
			})

			t.Run("an old clash can be repaired", func(t *testing.T) {
				_, err := s.UpdateLocalUser(
					types.UserID(old.ID),
					func(u *types.User) { u.Email = "erin@corp.com" },
				)
				require.NoError(t, err)
			})
		})
	}
}

// TestLoginKeepsItsOwnerOverAProfileRefresh: a refresh of a user's profile
// and a map request of the old session that changes only NetInfo, between a
// login's read of the node and its publish, change neither the node's owner,
// nor its auth key, nor the host name and requested tags of its Hostinfo. The
// login's writes and the map request's NetInfo hold in the NodeStore, in the
// row after the next ordinary persist, for a peer and in what the login
// answers.
func TestLoginKeepsItsOwnerOverAProfileRefresh(t *testing.T) {
	for _, toTag := range []bool{true, false} {
		t.Run(fmt.Sprintf("to tag %t", toTag), func(t *testing.T) {
			loginOnBothDatabases(t, func(t *testing.T, s *State) {
				t.Helper()

				owner := s.CreateUserForTest("owner")
				_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:review":["owner@"]},
					"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`))
				require.NoError(t, err)

				userKey, err := s.CreatePreAuthKey(
					owner.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				require.NoError(t, err)
				tagKey, err := s.CreatePreAuthKey(
					owner.TypedID(),
					true,
					false,
					nil,
					[]string{"tag:review"},
				)
				require.NoError(t, err)

				from, to := userKey, tagKey
				if !toTag {
					from, to = tagKey, userKey
				}

				peer := registerForPAKRereg(t, s, userKey)
				c := registerForPAKRereg(t, s, from)
				require.Equal(t, !toTag, c.node.IsTagged())

				// The login asks for the tags it gets, or for none, so each
				// direction changes RequestTags.
				var wantTags []string
				if toTag {
					wantTags = []string{"tag:review"}
				} else {
					_, ok := s.world.UpdateNode(c.node.ID(), func(n *types.Node) {
						n.Hostinfo = n.Hostinfo.Clone()
						n.Hostinfo.RequestTags = []string{"tag:review"}
					})
					require.True(t, ok)
				}

				mapDone := make(chan error, 1)

				pool := s.db.DB.ConnPool
				barrier := &inCommitLogin{ConnPool: pool, before: func() {
					var err error

					lockorder.Elsewhere(func() {
						_, err = s.UpdateUser(
							types.UserID(owner.ID),
							func(u *types.User) error {
								u.DisplayName = "Refreshed"

								return nil
							},
						)
					})
					require.NoError(t, err)

					// The old session reports a new DERP region and nothing else;
					// it writes the NodeStore, then waits for persistMu.
					old, ok := s.GetNodeByID(c.node.ID())
					require.True(t, ok)

					hi := old.Hostinfo().AsStruct()
					hi.NetInfo = &tailcfg.NetInfo{PreferredDERP: 9}

					go func() {
						err := s.UpdateNodeFromMapRequest(
							t.Context(),
							c.node.ID(),
							tailcfg.MapRequest{
								NodeKey:  old.NodeKey(),
								DiscoKey: old.DiscoKey(),
								Hostinfo: hi,
							},
						)
						mapDone <- err
					}()

					waitParked(t, "[sync.Mutex.Lock", "UpdateNodeFromMapRequest")
				}}
				s.db.DB.ConnPool, s.db.DB.Statement.ConnPool = barrier, barrier

				req := c.regReq
				req.Auth = &tailcfg.RegisterResponseAuth{AuthKey: to.Key}
				req.NodeKey = key.NewNode().Public()
				req.Hostinfo = &tailcfg.Hostinfo{
					Hostname:    "login-host",
					RequestTags: wantTags,
				}
				told, err := s.HandleNodeFromPreAuthKey(req, c.machineKey)

				require.NoError(t, err)
				require.True(
					t,
					barrier.fired.Load(),
					"the refresh ran inside the login",
				)
				require.NoError(t, <-mapDone)

				s.db.DB.ConnPool, s.db.DB.Statement.ConnPool = pool, pool

				live, ok := s.GetNodeByID(c.node.ID())
				require.True(t, ok)

				err = s.persistNode(live)
				require.NoError(t, err)

				row, err := s.db.GetNodeByID(c.node.ID())
				require.NoError(t, err)

				var seen types.NodeView

				for _, p := range s.ListPeers(peer.node.ID()).All() {
					if p.ID() == c.node.ID() {
						seen = p
					}
				}

				require.True(t, seen.Valid(), "the peer sees the node")

				for what, tagged := range map[string]bool{
					"the NodeStore": live.IsTagged(), "the row": row.IsTagged(),
					"the peer": seen.IsTagged(), "the login's answer": told.IsTagged(),
				} {
					assert.Equal(t, toTag, tagged, "%s keeps the login's owner", what)
				}

				for what, n := range map[string]types.NodeView{"the NodeStore": live, "the login's answer": told} {
					assert.Equal(t, to.ID, n.AuthKeyID().Get(), "%s: the key ID", what)
					assert.Equal(t, to.ID, n.AuthKey().ID(), "%s: the key record", what)
				}

				for what, hi := range map[string]tailcfg.HostinfoView{
					"the NodeStore": live.Hostinfo(), "the row": row.View().Hostinfo(),
					"the peer": seen.Hostinfo(), "the login's answer": told.Hostinfo(),
				} {
					assert.Equal(
						t,
						"login-host",
						hi.Hostname(),
						"%s: the login's host name",
						what,
					)
					assert.Equal(
						t,
						wantTags,
						hi.RequestTags().AsSlice(),
						"%s: the login's requested tags",
						what,
					)
					assert.EqualValues(
						t,
						9,
						hi.NetInfo().PreferredDERP(),
						"%s: the map request's NetInfo",
						what,
					)
				}

				require.NotNil(t, row.AuthKeyID)
				assert.Equal(t, to.ID, *row.AuthKeyID, "the row: the key ID")

				if !toTag {
					assert.Equal(
						t,
						owner.ID,
						live.User().ID(),
						"the NodeStore: the owner",
					)
				}
			})
		})
	}
}

// TestLoginSurvivesAPersistBeforeItsPublish: a persist of the node between
// the commit of a login and its publish to the NodeStore writes the login,
// not the node the NodeStore still holds; persistMu is not held across that
// publish.
func TestLoginSurvivesAPersistBeforeItsPublish(t *testing.T) {
	loginOnBothDatabases(t, func(t *testing.T, s *State) {
		t.Helper()

		user := s.CreateUserForTest("window")
		k, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k)
		pak, err := s.GetPreAuthKey(k.Key)
		require.NoError(t, err)

		req := c.regReq
		req.NodeKey = key.NewNode().Public()

		// Hold the writer so the login's publish waits behind it.
		entered, release := make(chan struct{}), make(chan struct{})

		releaseOnce := sync.OnceFunc(func() { close(release) })
		defer releaseOnce()

		pool := s.db.DB.ConnPool
		barrier := &beforeNodeTransaction{ConnPool: pool, before: func() {
			go s.world.UpdateNode(c.node.ID(), func(*types.Node) {
				close(entered)
				<-release
			})

			<-entered
		}}

		s.db.DB.ConnPool, s.db.DB.Statement.ConnPool = barrier, barrier
		defer func() { s.db.DB.ConnPool, s.db.DB.Statement.ConnPool = pool, pool }()

		done := make(chan error, 1)

		go func() {
			_, err := c.reregister(c.node, pak, req)
			done <- err
		}()

		waitParkedOnWriter(t, "publishRegistration")

		live, _ := s.GetNodeByID(c.node.ID())
		require.Equal(t, c.regReq.NodeKey, live.NodeKey(), "not published yet")

		// What a map update persists in that window.
		persisted := make(chan error, 1)

		go func() { err := s.persistNode(live); persisted <- err }()

		waitParked(t, "[sync.Mutex.Lock", "persistNode")

		row, err := s.db.GetNodeByID(c.node.ID())
		require.NoError(t, err)
		require.Equal(
			t,
			req.NodeKey,
			row.NodeKey,
			"the persist keeps the committed login",
		)

		releaseOnce()
		require.NoError(t, <-done)
		require.NoError(t, <-persisted)

		row, err = s.db.GetNodeByID(c.node.ID())
		require.NoError(t, err)
		require.Equal(t, req.NodeKey, row.NodeKey)

		live, _ = s.GetNodeByID(c.node.ID())
		require.Equal(t, req.NodeKey, live.NodeKey())
	})
}

// TestNodeWritesRefuseAnOldRevision holds every guarded node write: with
// the revision read before another change, it is ErrNodeRevisionChanged and
// changes nothing; with the current one, it writes.
func TestNodeWritesRefuseAnOldRevision(t *testing.T) {
	writes := map[string]func(s *State, id types.NodeID, rev string) error{
		"patch": func(s *State, id types.NodeID, rev string) error {
			_, err := s.PatchNode(
				id,
				rev,
				NodePatch{Name: new("web-1"), NeverExpires: true},
			)

			return err
		},
		"expire": func(s *State, id types.NodeID, rev string) error {
			_, err := s.ExpireNodeIf(id, rev)

			return err
		},
		"tags": func(s *State, id types.NodeID, rev string) error {
			_, err := s.SetNodeTagsIf(
				id,
				[]string{"tag:ci"},
				func(TagPolicy) (string, error) { return rev, nil },
			)

			return err
		},
		"routes": func(s *State, id types.NodeID, rev string) error {
			_, err := s.SetApprovedRoutesIf(
				id,
				[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
				rev,
			)

			return err
		},
		"delete": func(s *State, id types.NodeID, rev string) error {
			err := s.DeleteNodeIf(id, rev)

			return err
		},
	}

	for name, write := range writes {
		t.Run(name, func(t *testing.T) {
			_, s, id := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			_, err := s.SetPolicy(
				[]byte(`{"tagOwners": {"tag:ci": ["persist-user@"]}}`),
			)
			require.NoError(t, err)

			old, _ := s.GetNodeByID(id)

			_, err = s.RenameNode(id, "moved")
			require.NoError(t, err)

			now, _ := s.GetNodeByID(id)

			require.ErrorIs(t, write(s, id, old.Revision()), ErrNodeRevisionChanged)

			after, ok := s.GetNodeByID(id)
			require.True(t, ok, "a refused write keeps the node")
			assert.Equal(
				t,
				now.Revision(),
				after.Revision(),
				"a refused write changes nothing",
			)

			require.NoError(t, write(s, id, now.Revision()))
		})
	}
}

// TestOrdinarySaveKeepsDeletedCreatorCleared: a save that read a tagged node
// before its creator was deleted does not write the deleted user back. The
// save is held after its read, as a slow one would be.
func TestOrdinarySaveKeepsDeletedCreatorCleared(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("creator")
	node := database.CreateRegisteredNodeForTest(user, "tagged")
	node.UserID = nil
	node.Tags = []string{"tag:ci"}
	node.CreatedByUserID = &user.ID
	require.NoError(
		t,
		database.DB.Model(node).
			Select("UserID", "Tags", "CreatedByUserID").
			Updates(node).
			Error,
	)
	require.NoError(
		t,
		database.Close(),
	)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })

	view, ok := s.GetNodeByID(node.ID)
	require.True(t, ok)
	require.Equal(t, user.ID, view.CreatedByUserID().Get())

	require.NoError(
		t,
		s.db.DB.Callback().
			Update().
			Before("gorm:update").
			Register("delete_creator_after_read", func(tx *gorm.DB) {
				if tx.Statement.Table != "nodes" {
					return
				}
				// The extracted stale values are about to be written. Deleting the user
				// inside this transaction puts the row in its post-deletion state.
				require.NoError(
					t,
					tx.Session(&gorm.Session{NewDB: true}).
						Exec("UPDATE nodes SET created_by_user_id = NULL WHERE id = ?", node.ID).
						Error,
				)
			}),
	)

	err = s.persistNode(view)
	require.NoError(t, err)

	stored, err := s.db.GetNodeByID(node.ID)
	require.NoError(t, err)
	require.True(t, stored.IsTagged())
	require.Nil(
		t,
		stored.CreatedByUserID,
		"an ordinary save wrote the deleted creator back",
	)
}

// TestPatchNode holds the name and the expiry changing together: a name
// taken refuses the expiry too, "" resets to the hostname's name, and null
// keeps the stored time behind the switch.
func TestPatchNode(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	other := s.CreateRegisteredNodeForTest(s.CreateUserForTest("bob"), "other")
	s.PutNodeInStoreForTest(*other)

	before, _ := s.GetNodeByID(id)
	later := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Microsecond)

	_, err := s.PatchNode(id, "", NodePatch{Name: new(other.GivenName), Expiry: &later})
	require.ErrorIs(t, err, ErrNodeNameNotUnique)

	n, _ := s.GetNodeByID(id)
	assert.Equal(t, before.Revision(), n.Revision(), "neither changed")

	_, err = s.PatchNode(id, "", NodePatch{Name: new("Web-1"), Expiry: &later})
	require.ErrorIs(
		t,
		err,
		ErrGivenNameInvalid,
		"a capital letter is refused, not lowered",
	)

	_, err = s.PatchNode(id, "", NodePatch{Expiry: &later, NeverExpires: true})
	require.ErrorIs(t, err, ErrNodePatchExpiryAndNever)

	n, err = s.PatchNode(id, "", NodePatch{Name: new("web-1"), Expiry: &later})
	require.NoError(t, err)
	assert.Equal(t, "web-1", n.GivenName())

	exp, ok := n.KeyExpiry()
	require.True(t, ok)
	assert.True(t, exp.Equal(later))

	// Cut to microseconds, as PostgreSQL keeps it: SQLite would keep the
	// nanoseconds that the answer does not show.
	nanos := time.Date(2099, 7, 1, 0, 0, 0, 123456999, time.UTC)
	n, err = s.PatchNode(id, "", NodePatch{Expiry: &nanos})
	require.NoError(t, err)

	stored, err := s.DB().GetNodeByID(id)
	require.NoError(t, err)
	assert.Equal(t, nanos.Truncate(time.Microsecond), stored.Expiry.UTC())
	assert.Equal(t, nanos.Truncate(time.Microsecond), n.Expiry().Get())

	_, err = s.PatchNode(id, "", NodePatch{Expiry: &later})
	require.NoError(t, err)

	n, err = s.PatchNode(id, "", NodePatch{Name: new(""), NeverExpires: true})
	require.NoError(t, err)
	assert.Equal(t, "persist-node", n.GivenName(), "reset to the hostname's name")

	_, ok = n.KeyExpiry()
	assert.False(t, ok)
	assert.True(t, n.Expiry().Get().Equal(later), "the stored time stays")

	// A reset that ends on the name the node has renames nothing, so the
	// node is not sent a new DNS config.
	beforeReset := s.Snapshot()
	_, err = s.PatchNode(id, "", NodePatch{Name: new("")})
	require.NoError(t, err)
	require.Empty(t, s.Snapshot().Since(beforeReset).Nodes, "no rename, no refresh")
}

// TestPatchNodeResetOntoItsNameTellsNobody: a reset whose base name another
// node holds is bumped back to the name the node already has; peers hear of
// a rename only when the stored name moves.
func TestPatchNodeResetOntoItsNameTellsNobody(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	first, ok := s.GetNodeByID(id)
	require.True(t, ok)

	base := first.Hostname()

	_, err := s.PatchNode(id, "", NodePatch{Name: new("custom")})
	require.NoError(t, err)

	second := s.CreateRegisteredNodeForTest(s.CreateUserForTest("second"), "other")
	s.PutNodeInStoreForTest(*second)

	_, err = s.PatchNode(second.ID, "", NodePatch{Name: &base})
	require.NoError(t, err)

	beforeReset := s.Snapshot()
	n, err := s.PatchNode(id, "", NodePatch{Name: new("")})
	require.NoError(t, err)
	require.NotEqual(t, base, n.GivenName())
	require.Contains(t, s.Snapshot().Since(beforeReset).Nodes, id)
	beforeRepeat := s.Snapshot()
	again, err := s.PatchNode(id, n.Revision(), NodePatch{Name: new("")})
	require.NoError(t, err)
	require.Equal(t, n.GivenName(), again.GivenName())
	require.Equal(t, n.Revision(), again.Revision())
	require.Empty(t, s.Snapshot().Since(beforeRepeat).Nodes)
}

// TestPersistOfAGoneRowFails: a write whose row was deleted after it read
// the NodeStore, as by the delete of the node's user before the NodeStore
// learns, says the node is gone; it once said it had written.
func TestPersistOfAGoneRowFails(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	require.NoError(t, s.db.DB.Unscoped().Delete(&types.Node{}, nodeID).Error)

	_, err := s.SetNodeExpiry(nodeID, new(time.Now().Add(time.Hour)))
	require.ErrorIs(t, err, ErrNodeNotInNodeStore)

	_, err = s.db.GetNodeByID(nodeID)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound, "and wrote nothing")
}

// TestPolicyChecksRunTogether: checks hold the policy lock shared, so tag
// writes and credential creates do not queue behind each other, and tag
// writes share a batch of the NodeStore's writer. Each check waits inside
// the lock until every other is inside too; an exclusive lock fails it.
func TestPolicyChecksRunTogether(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, _, err := s.UpdatePolicy([]byte(`{"tagOwners": {"tag:ci": []}}`))
	require.NoError(t, err)

	user := s.CreateUserForTest("together")

	const writes = 4

	var inside sync.WaitGroup
	inside.Add(writes + 1)

	all := make(chan struct{})

	go func() { inside.Wait(); close(all) }()

	together := func(TagPolicy) error {
		inside.Done()

		select {
		case <-all:
			return nil
		case <-time.After(10 * time.Second):
			return errors.New("a check ran alone") //nolint:err113
		}
	}

	errs := make(chan error, writes+1)

	var wg sync.WaitGroup

	for i := range writes {
		nv := s.PutNodeInStoreForTest(
			*s.CreateRegisteredNodeForTest(user, fmt.Sprintf("together-%d", i)),
		)

		wg.Go(func() {
			_, err := s.SetNodeTagsIf(
				nv.ID(),
				[]string{"tag:ci"},
				func(pol TagPolicy) (string, error) { return "", together(pol) },
			)
			errs <- err
		})
	}

	wg.Go(func() {
		_, _, err := s.CreateAuthKeyIf(
			db.NewPreAuthKey{Tags: []string{"tag:ci"}},
			together,
		)
		errs <- err
	})

	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}
}

// TestPostgresCreateLocalUserConcurrently: no unique index holds the email,
// so the check and the insert must not interleave.
func TestPostgresCreateLocalUserConcurrently(t *testing.T) {
	s := newPostgresStateForTest(t)

	var (
		wg      sync.WaitGroup
		created atomic.Int32
	)

	for i := range 8 {
		wg.Go(func() {
			_, err := s.CreateLocalUser(
				types.User{Name: "racer" + strconv.Itoa(i), Email: "same@corp.com"},
			)
			if err == nil {
				created.Add(1)

				return
			}

			assert.ErrorIs(t, err, db.ErrUserEmailTaken)
		})
	}

	wg.Wait()
	assert.Equal(t, int32(1), created.Load())
}

// TestPostgresUpdateUserRacingDelete: a delete that commits between the read and the
// write of an update leaves no row, and the update says so rather than
// answering a user that no longer exists.
func TestPostgresUpdateUserRacingDelete(t *testing.T) {
	s := newPostgresStateForTest(t)

	u, err := s.CreateUser(types.User{Name: "racer"})
	require.NoError(t, err)

	_, err = s.UpdateUser(types.UserID(u.ID), func(u *types.User) error {
		// Outside the update's transaction, on another connection.
		require.NoError(t, s.db.DB.Unscoped().Delete(&types.User{}, u.ID).Error)

		u.DisplayName = "late"

		return nil
	})
	require.ErrorIs(t, err, db.ErrUserNotFound)
}

// TestRefusedReauthIsNeverVisible: a login with a new node key whose key the
// claim refuses shows that key to no reader, no peer and no other persist,
// before the refusal or after it, also when the row update itself fails.
func TestRefusedReauthIsNeverVisible(t *testing.T) {
	for _, rowFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("row update fails %t", rowFails), func(t *testing.T) {
			loginOnBothDatabases(t, func(t *testing.T, s *State) {
				t.Helper()

				user := s.CreateUserForTest("refused")

				join := func(host string) (types.NodeView, tailcfg.RegisterRequest, key.MachinePublic) {
					made, err := s.CreatePreAuthKey(
						user.TypedID(),
						true,
						false,
						nil,
						nil,
					)
					require.NoError(t, err)

					mk := key.NewMachine().Public()
					req := tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: made.Key},
						NodeKey:  key.NewNode().Public(),
						Hostinfo: &tailcfg.Hostinfo{Hostname: host},
					}

					n, err := s.HandleNodeFromPreAuthKey(req, mk)
					require.NoError(t, err)

					return n, req, mk
				}

				node, regReq, machineKey := join("target")
				peer, _, _ := join("peer")

				// The key passed its checks, then was revoked.
				made, err := s.CreatePreAuthKey(
					user.TypedID(),
					false,
					false,
					new(time.Now().Add(time.Hour)),
					nil,
				)
				require.NoError(t, err)
				pak, err := s.GetPreAuthKey(made.Key)
				require.NoError(t, err)
				require.NoError(t, s.RevokePreAuthKey(pak.ID))

				if rowFails {
					if s.cfg.Database.Type == types.DatabasePostgres {
						require.NoError(
							t,
							s.db.DB.Exec(
								`CREATE FUNCTION refuse() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$ LANGUAGE plpgsql`,
							).Error,
						)
						require.NoError(
							t,
							s.db.DB.Exec(
								`CREATE TRIGGER refuse BEFORE UPDATE ON nodes FOR EACH ROW EXECUTE FUNCTION refuse()`,
							).Error,
						)
					} else {
						require.NoError(
							t,
							s.db.DB.Exec(
								`CREATE TRIGGER refuse BEFORE UPDATE ON nodes BEGIN SELECT RAISE(ABORT, 'refused'); END`,
							).Error,
						)
					}
				}

				req := regReq
				req.NodeKey = key.NewNode().Public()

				requireOldKey := func(why string) {
					t.Helper()

					got, ok := s.GetNodeByID(node.ID())
					require.True(t, ok)
					require.Equal(
						t,
						regReq.NodeKey,
						got.NodeKey(),
						"an admin read, "+why,
					)

					for _, p := range s.ListPeers(peer.ID()).All() {
						if p.ID() == node.ID() {
							require.Equal(
								t,
								regReq.NodeKey,
								p.NodeKey(),
								"a peer, "+why,
							)
						}
					}
				}

				var windowPersist error

				pool := s.db.DB.ConnPool
				barrier := &beforeNodeTransaction{ConnPool: pool, before: func() {
					requireOldKey("while the claim runs")

					// What a map update's persist writes in that window.
					fresh, _ := s.Snapshot().GetNode(node.ID())
					windowPersist = s.db.DB.Select(nodeUpdateColumns).
						Updates(fresh.AsStruct()).
						Error
				}}
				s.db.DB.ConnPool = barrier
				s.db.DB.Statement.ConnPool = barrier

				restore := func() {
					s.db.DB.ConnPool = pool
					s.db.DB.Statement.ConnPool = pool
				}
				defer restore()

				view, _ := s.GetNodeByID(node.ID())
				_, _, err = s.reregisterNodeWithPAK(
					view,
					pak,
					nil,
					req,
					machineKey,
					"target",
					req.Hostinfo.Clone(),
				)

				restore()

				require.True(t, barrier.fired.Load())
				require.Error(t, err)

				if rowFails {
					require.Error(t, windowPersist)
				} else {
					require.ErrorIs(t, err, types.PAKError("authkey revoked"))
					require.NoError(t, windowPersist)
				}

				requireOldKey("after the refusal")

				err = s.persistNode(view)
				require.Equal(t, rowFails, err != nil)

				row, err := s.db.GetNodeByID(node.ID())
				require.NoError(t, err)
				require.Equal(t, regReq.NodeKey, row.NodeKey, "the row")
			})
		})
	}
}

// TestRegistrationRecordsCreator: a node remembers the user who registered
// it — the user of a login, the user of a user's key, the maker of a tagged
// key — and nobody for a key a token made. It stays when the node is
// tagged later.
func TestRegistrationRecordsCreator(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{"tagOwners": {"tag:ci": ["creator-user@"]}}`))
	require.NoError(t, err)

	user := s.CreateUserForTest("creator-user")

	viaKey := func(t *testing.T, pak *types.PreAuthKeyNew) types.NodeView {
		t.Helper()

		nv, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "creator-node"},
			},
			key.NewMachine().Public(),
		)
		require.NoError(t, err)

		return nv
	}

	creator := func(nv types.NodeView) *uint {
		got, _ := s.GetNodeByID(nv.ID())

		return got.AsStruct().CreatedByUserID
	}

	userKey, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	byUserKey := viaKey(t, userKey)
	assert.Equal(t, new(user.ID), creator(byUserKey), "a user's key")

	_, err = s.SetNodeTags(byUserKey.ID(), []string{"tag:ci"})
	require.NoError(t, err)
	assert.Equal(
		t,
		new(user.ID),
		creator(byUserKey),
		"it stays when the node is tagged",
	)

	taggedKey, err := s.CreatePreAuthKey(
		user.TypedID(),
		false,
		false,
		nil,
		[]string{"tag:ci"},
	)
	require.NoError(t, err)
	assert.Equal(
		t,
		new(user.ID),
		creator(viaKey(t, taggedKey)),
		"the maker of a tagged key",
	)

	_, tokenKey, err := s.CreateAuthKeyIf(
		db.NewPreAuthKey{Tags: []string{"tag:ci"}, ByToken: true},
		func(TagPolicy) error { return nil },
	)
	require.NoError(t, err)
	assert.Nil(t, creator(viaKey(t, tokenKey)), "a key a token made")

	_, apiKey, err := s.CreateAuthKeyIf(
		db.NewPreAuthKey{Tags: []string{"tag:ci"}, CreatedBy: user.TypedID()},
		func(TagPolicy) error { return nil },
	)
	require.NoError(t, err)
	assert.Equal(
		t,
		new(user.ID),
		creator(viaKey(t, apiKey)),
		"the maker of a tagged key that records it apart",
	)

	authID := types.MustAuthID()
	require.NoError(
		t,
		s.SetAuthCacheEntry(
			authID,
			types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: key.NewMachine().Public(),
				NodeKey:    key.NewNode().Public(),
				Hostname:   "cli-node",
			}),
		),
	)

	byLogin, err := s.HandleNodeFromAuthPath(
		authID,
		types.UserID(user.ID),
		nil,
		util.RegisterMethodCLI,
	)
	require.NoError(t, err)
	assert.Equal(t, new(user.ID), creator(byLogin), "a login")
}

// TestRegistrationRefusesAKeyEndedAfterItsCheck: a registration read and
// checked its key, then the key was revoked or expired; the write of the node
// refuses it, for a new node and for a login with a new node key. A refused
// new node gives its addresses back, and nodes that joined keep theirs: each
// case has its own server whose address range holds two.
func TestRegistrationRefusesAKeyEndedAfterItsCheck(t *testing.T) {
	setup := func(t *testing.T) (*State, *types.User) {
		t.Helper()

		prefix := netip.MustParsePrefix("100.64.0.0/30")
		cfg := persistTestConfig(t.TempDir() + "/headscale.db")
		cfg.Prefixes.V4 = &prefix
		cfg.Prefixes.V6 = nil
		cfg.Prefixes.Allocation = types.IPAllocationStrategyRandom

		s, err := NewState(t.Context(), cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })

		return s, s.CreateUserForTest("ended-user")
	}

	// checkedKey is a key as a registration holds it after its checks.
	checkedKey := func(t *testing.T, s *State, user *types.User, reusable bool) *types.PreAuthKey {
		t.Helper()

		made, err := s.CreatePreAuthKey(
			user.TypedID(),
			reusable,
			false,
			new(time.Now().Add(time.Hour)),
			nil,
		)
		require.NoError(t, err)

		pak, err := s.GetPreAuthKey(made.Key)
		require.NoError(t, err)
		require.NoError(t, pak.Validate())

		return pak
	}

	join := func(t *testing.T, s *State, user *types.User) (types.NodeView, tailcfg.RegisterRequest, key.MachinePublic, *types.PreAuthKeyNew) {
		t.Helper()

		made, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		machineKey := key.NewMachine().Public()
		req := tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: made.Key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "ended-node"},
		}

		node, err := s.HandleNodeFromPreAuthKey(req, machineKey)
		require.NoError(t, err)

		return node, req, machineKey, made
	}

	ends := []struct {
		name string
		end  func(*State, uint64) error
		want string
	}{
		{"revoked", (*State).RevokePreAuthKey, "authkey revoked"},
		{"expired", (*State).ExpirePreAuthKey, "authkey expired"},
	}

	for _, end := range ends {
		for _, reusable := range []bool{false, true} {
			t.Run(
				fmt.Sprintf("a new node, %s, reusable %t", end.name, reusable),
				func(t *testing.T) {
					s, user := setup(t)
					pak := checkedKey(t, s, user, reusable)
					require.NoError(t, end.end(s, pak.ID))

					_, err := s.createAndSaveNewNode(newNodeParams{
						User:           *pak.User,
						MachineKey:     key.NewMachine().Public(),
						NodeKey:        key.NewNode().Public(),
						Hostname:       "ended-node",
						Hostinfo:       &tailcfg.Hostinfo{Hostname: "ended-node"},
						RegisterMethod: util.RegisterMethodAuthKey,
						PreAuthKey:     pak,
					})

					var pakErr types.PAKError
					require.ErrorAs(t, err, &pakErr)
					require.Equal(t, end.want, pakErr.Error())
					require.Zero(t, s.ListNodes().Len())

					// The refused node took no address, so two nodes join; then
					// both addresses are held.
					join(t, s, user)
					join(t, s, user)

					_, _, err = s.ipAlloc.Next()
					require.ErrorIs(
						t,
						err,
						db.ErrCouldNotAllocateIP,
						"nodes that joined keep their addresses",
					)
				},
			)

			t.Run(
				fmt.Sprintf(
					"a login with a new node key, %s, reusable %t",
					end.name,
					reusable,
				),
				func(t *testing.T) {
					s, user := setup(t)
					node, regReq, machineKey, first := join(t, s, user)

					pak := checkedKey(t, s, user, reusable)
					req := regReq
					req.NodeKey = key.NewNode().Public()

					view, ok := s.GetNodeByID(node.ID())
					require.True(t, ok)

					reauth, err := pakReregister(view, pak, req.NodeKey, true, time.Now())
					require.NoError(t, err)
					require.True(t, reauth, "precondition: the login writes the key")

					require.NoError(t, end.end(s, pak.ID))

					_, _, err = s.reregisterNodeWithPAK(
						view,
						pak,
						nil,
						req,
						machineKey,
						"ended-node",
						req.Hostinfo.Clone(),
					)

					var pakErr types.PAKError
					require.ErrorAs(t, err, &pakErr)
					require.Equal(t, end.want, pakErr.Error())

					after, ok := s.GetNodeByID(node.ID())
					require.True(t, ok)
					require.Equal(
						t,
						regReq.NodeKey,
						after.NodeKey(),
						"the node is as it was",
					)
					require.Equal(
						t,
						first.ID,
						after.AuthKeyID().Get(),
					)
				},
			)
		}
	}
}

// TestReloadPolicyRefusedKeepsPolicyInForce pins what an operator sees
// when the configured document is one headscale refuses at validation: a
// reload (SIGHUP in either mode) returns the error and keeps the policy
// in force, and so does a set through the API or CLI. The stored
// document is not corrected by either.
func TestReloadPolicyRefusedKeepsPolicyInForce(t *testing.T) {
	const allowAll = `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`

	for name, pol := range refusedPolicyDocuments {
		t.Run(name, func(t *testing.T) {
			_, s, _ := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			_, err := s.SetPolicy([]byte(allowAll))
			require.NoError(t, err)

			before, _ := s.Filter()

			t.Run("set", func(t *testing.T) {
				_, err := s.SetPolicy([]byte(pol))
				require.Error(t, err, "a refused document must not be set")

				after, _ := s.Filter()
				assert.Equal(t, before, after, "the policy in force is unchanged")
			})

			t.Run("reload-from-database", func(t *testing.T) {
				_, err := s.SetPolicyInDB(pol)
				require.NoError(t, err)

				_, err = s.ReloadPolicy()
				require.Error(t, err, "a refused document must not reload")

				after, _ := s.Filter()
				assert.Equal(t, before, after, "the policy in force is unchanged")
			})

			t.Run("reload-from-file", func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "policy.hujson")
				require.NoError(t, os.WriteFile(path, []byte(pol), 0o600))
				s.cfg.Policy = types.PolicyConfig{
					Mode: types.PolicyModeFile,
					Path: path,
				}

				_, err := s.ReloadPolicy()
				require.Error(t, err, "a refused document must not reload")

				after, _ := s.Filter()
				assert.Equal(t, before, after, "the policy in force is unchanged")
			})
		})
	}
}

// TestRevisionSurvivesRestart: a revision read before a restart still
// guards the write after it, though the database keeps less of a time than
// memory does.
func TestRevisionSurvivesRestart(t *testing.T) {
	for name, open := range map[string]func(*testing.T) *State{
		"sqlite": func(t *testing.T) *State {
			t.Helper()

			_, s, _ := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			return s
		},
		"postgres": newPostgresStateForTest,
	} {
		t.Run(name, func(t *testing.T) {
			s := open(t)

			node := s.CreateRegisteredNodeForTest(
				s.CreateUserForTest("restart-user"),
				"restart-node",
			)
			s.PutNodeInStoreForTest(*node)

			// A time with nanoseconds, as an expire at the server's clock.
			at := time.Now().
				Add(time.Hour).
				Truncate(time.Microsecond).
				Add(789 * time.Nanosecond)

			n, err := s.PatchNode(node.ID, "", NodePatch{Expiry: &at})
			require.NoError(t, err)

			rev := n.Revision()

			require.NoError(t, s.Close())

			s, err = NewState(t.Context(), s.cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			_, err = s.PatchNode(node.ID, rev, NodePatch{Name: new("after-restart")})
			require.NoError(
				t,
				err,
				"the revision read before the restart still matches",
			)
		})
	}
}

// TestTagWriteAfterUserLoginIsRefused: a tag write read before the node
// logged in again as a user must not take the node from that user. The
// login is the owner change the login path makes, through the same writer.
func TestTagWriteAfterUserLoginIsRefused(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy(
		[]byte(
			`{"tagOwners": {"tag:ci": ["persist-user@"], "tag:db": ["persist-user@"]}}`,
		),
	)
	require.NoError(t, err)

	userOwned, _ := s.GetNodeByID(id)
	owner := userOwned.UserID().Get()

	tagged, err := s.SetNodeTags(id, []string{"tag:ci"})
	require.NoError(t, err)

	read := tagged.Revision()

	s.world.UpdateNode(id, func(n *types.Node) {
		n.Tags = nil
		n.UserID = new(owner)
	})

	_, err = s.SetNodeTagsIf(
		id,
		[]string{"tag:db"},
		func(TagPolicy) (string, error) { return read, nil },
	)
	require.ErrorIs(t, err, ErrNodeRevisionChanged)

	n, _ := s.GetNodeByID(id)
	assert.False(t, n.IsTagged(), "the node stays with its user")
}

// TestSameTagsChangeNothing: the tags that a node has may be given again, also ones that
// the policy has lost, and nothing of the node changes. Any other list that names a lost
// tag is refused.
func TestSameTagsChangeNothing(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	setPolicy := func(tags string) {
		t.Helper()

		_, err := s.SetPolicy([]byte(`{"tagOwners": {` + tags + `}}`))
		require.NoError(t, err)
	}
	setPolicy(`"tag:ci": [], "tag:gone": [], "tag:prod": []`)

	_, err := s.SetNodeTags(id, []string{"tag:prod", "tag:gone"})
	require.NoError(t, err)

	_, err = s.SetNodeExpiry(id, new(time.Now().Add(-time.Hour)))
	require.NoError(t, err)
	setPolicy(`"tag:ci": [], "tag:prod": []`)

	before, _ := s.GetNodeByID(id)
	require.True(t, before.IsExpired())

	rev, rowUpdates := s.Snapshot().Rev(), countNodeRowUpdates(t, s)

	for _, tags := range [][]string{
		{"tag:gone", "tag:prod"},
		{"tag:prod", "tag:gone"},
	} {
		n, err := s.SetNodeTags(id, tags)
		require.NoError(t, err)
		require.Equal(t, before.AsStruct(), n.AsStruct())
	}

	for _, tags := range [][]string{
		{"tag:gone"},
		{"tag:gone", "tag:ci", "tag:prod"},
		{"tag:gone", "tag:gone", "tag:prod"},
		{"tag:gone", "tag:prod", "tag:prod"},
	} {
		_, err := s.SetNodeTags(id, tags)

		var refused *TagsNotPermittedError
		require.ErrorAs(t, err, &refused, tags)
		require.NotContains(t, refused.Tags, "tag:prod")
	}

	_, err = s.SetNodeTagsIf(
		id,
		[]string{"tag:gone", "tag:prod"},
		func(TagPolicy) (string, error) { return "stale", nil },
	)
	require.ErrorIs(t, err, ErrNodeRevisionChanged, "a guard holds for no change too")

	require.Equal(t, rev, s.Snapshot().Rev(), "no client is woken")
	require.Zero(t, rowUpdates.Load(), "no row is written")

	n, err := s.SetNodeTags(id, []string{"tag:prod"})
	require.NoError(t, err)
	require.Equal(t, []string{"tag:prod"}, n.Tags().AsSlice())
}

// changeOnTagExists runs between once, when the policy is asked for a tag.
type changeOnTagExists struct {
	policy.PolicyManager

	once    sync.Once
	between func()
}

func (c *changeOnTagExists) TagExists(tag string) bool {
	c.once.Do(c.between)

	return c.PolicyManager.TagExists(tag)
}

// TestSameTagsAreThoseAtTheWrite: a node that lost a tag beside the write does not get it
// back when the policy has lost it too.
func TestSameTagsAreThoseAtTheWrite(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{"tagOwners": {"tag:prod": []}}`))
	require.NoError(t, err)

	s.world.UpdateNode(id, func(n *types.Node) {
		n.Tags, n.UserID, n.User = []string{"tag:gone", "tag:prod"}, nil, nil
	})
	s.WrapPolicyManagerForTest(func(pm policy.PolicyManager) policy.PolicyManager {
		return &changeOnTagExists{PolicyManager: pm, between: func() {
			s.world.UpdateNode(id, func(n *types.Node) { n.Tags = []string{"tag:prod"} })
		}}
	})

	_, err = s.SetNodeTags(id, []string{"tag:gone", "tag:prod"})
	require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted)

	n, _ := s.GetNodeByID(id)
	require.Equal(t, []string{"tag:prod"}, n.Tags().AsSlice())
}

// TestSameTagsStoreWhatIsBehind: a tag write whose row failed is stored by the next one,
// which has nothing else to change.
func TestSameTagsStoreWhatIsBehind(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{"tagOwners": {"tag:ci": []}}`))
	require.NoError(t, err)

	_, err = s.SetNodeTags(id, []string{"tag:ci"})
	require.NoError(t, err)

	rowUpdates := countNodeRowUpdates(t, s)

	s.rowBehind(id)

	_, err = s.SetNodeTags(id, []string{"tag:ci"})
	require.NoError(t, err)
	require.NotZero(t, rowUpdates.Load())
}

// TestTwoTagWritesFromOneRevision: two writers that read the same revision
// race; exactly one writes.
func TestTwoTagWritesFromOneRevision(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy(
		[]byte(
			`{"tagOwners": {"tag:ci": ["persist-user@"], "tag:db": ["persist-user@"]}}`,
		),
	)
	require.NoError(t, err)

	n, _ := s.GetNodeByID(id)
	rev := n.Revision()

	errs := make(chan error, 2)

	for _, tag := range []string{"tag:ci", "tag:db"} {
		go func() {
			_, err := s.SetNodeTagsIf(
				id,
				[]string{tag},
				func(TagPolicy) (string, error) { return rev, nil },
			)
			errs <- err
		}()
	}

	first, second := <-errs, <-errs
	refused := 0

	for _, err := range []error{first, second} {
		if errors.Is(err, ErrNodeRevisionChanged) {
			refused++
		} else {
			require.NoError(t, err)
		}
	}

	assert.Equal(t, 1, refused)
}

func TestUpdateLocalUserRefusesOIDC(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	local, err := s.CreateUser(types.User{Name: "local-user"})
	require.NoError(t, err)

	oidc, err := s.CreateUser(
		types.User{
			Name:               "oidc-user",
			Provider:           util.RegisterMethodOIDC,
			ProviderIdentifier: sql.NullString{String: "/sub", Valid: true},
		},
	)
	require.NoError(t, err)

	got, err := s.UpdateLocalUser(
		types.UserID(local.ID),
		func(u *types.User) { u.Email = "local@example.com" },
	)
	require.NoError(t, err)
	assert.Equal(t, "local@example.com", got.Email)

	_, err = s.UpdateLocalUser(
		types.UserID(oidc.ID),
		func(u *types.User) { u.DisplayName = "x" },
	)
	require.ErrorIs(t, err, db.ErrCannotChangeOIDCUser)

	stored, err := s.GetUserByID(types.UserID(oidc.ID))
	require.NoError(t, err)
	assert.Empty(t, stored.DisplayName)
}

// TestUserReadsTakeTheirContext: a read of users whose request ended does not
// wait for the database connection: with SQLite's one connection held, it
// returns at once.
func TestUserReadsTakeTheirContext(t *testing.T) {
	s, err := NewState(t.Context(), persistTestConfig(t.TempDir()+"/headscale.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("alice")

	held := s.db.DB.Begin()
	require.NoError(t, held.Error)

	defer held.Rollback()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	for name, read := range map[string]func() error{
		"page": func() error {
			_, err := s.ListUsersPage(ctx, &types.User{}, 0, 10)
			return err
		},
		"by ID": func() error {
			_, err := s.GetUserByIDContext(ctx, types.UserID(user.ID))
			return err
		},
	} {
		done := make(chan error, 1)

		go func() { done <- read() }()

		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled, name)
		case <-time.After(5 * time.Second):
			t.Fatalf("%s waited for the connection", name)
		}
	}
}

// TestUsersByIDsTakesItsContext: GetUsersByIDs, whose request ended, does
// not wait for the database connection, as TestUserReadsTakeTheirContext.
func TestUsersByIDsTakesItsContext(t *testing.T) {
	s, err := NewState(t.Context(), persistTestConfig(t.TempDir()+"/headscale.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("alice")

	held := s.db.DB.Begin()
	require.NoError(t, held.Error)

	defer held.Rollback()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	for name, read := range map[string]func() error{
		"by IDs": func() error {
			_, err := s.GetUsersByIDs(ctx, []types.UserID{types.UserID(user.ID)})
			return err
		},
	} {
		done := make(chan error, 1)

		go func() { done <- read() }()

		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled, name)
		case <-time.After(5 * time.Second):
			t.Fatalf("%s waited for the connection", name)
		}
	}
}

// deleteRaceSetup is a State whose IPv4 range holds two addresses: one node
// has the first, the second is taken, so a free shows in the next
// allocation.
func deleteRaceSetup(t *testing.T) (*State, types.NodeView) {
	t.Helper()

	prefix := netip.MustParsePrefix("100.64.0.0/30")
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	cfg.Prefixes.V4 = &prefix
	cfg.Prefixes.V6 = nil
	cfg.Prefixes.Allocation = types.IPAllocationStrategyRandom

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("delete-user")
	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	node, err := s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "delete-node"},
		},
		key.NewMachine().Public(),
	)
	require.NoError(t, err)

	_, _, err = s.ipAlloc.Next()
	require.NoError(t, err)

	return s, node
}

// loginOnBothDatabases runs test on a State on SQLite and on one on
// PostgreSQL; the PostgreSQL half skips when no server starts.
func loginOnBothDatabases(t *testing.T, test func(t *testing.T, s *State)) {
	t.Helper()

	t.Run("sqlite", func(t *testing.T) {
		s, err := NewState(t.Context(), persistTestConfig(t.TempDir()+"/headscale.db"))
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })

		test(t, s)
	})
	t.Run("postgres", func(t *testing.T) { test(t, newPostgresStateForTest(t)) })
}

// newPostgresStateForTest is a State on a fresh PostgreSQL database; the
// test is skipped where PostgreSQL cannot start.
func newPostgresStateForTest(t *testing.T) *State {
	t.Helper()

	s, err := NewState(t.Context(), postgresTestConfig(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	return s
}

// postgresTestConfig is [persistTestConfig] on a fresh PostgreSQL database.
func postgresTestConfig(t *testing.T) *types.Config {
	t.Helper()

	srv := pgtest.New(t)

	dsn, err := srv.CreateDatabase(t.Context())
	require.NoError(t, err)

	u, err := url.Parse(dsn)
	require.NoError(t, err)

	pass, _ := u.User.Password()
	port, err := strconv.Atoi(u.Port())
	require.NoError(t, err)

	cfg := persistTestConfig("")
	cfg.Database = types.DatabaseConfig{
		Type: types.DatabasePostgres,
		Postgres: types.PostgresConfig{
			Host: u.Hostname(),
			Port: port,
			Name: strings.TrimLeft(u.Path, "/"),
			User: u.User.Username(),
			Pass: types.Secret(pass),
			Ssl:  "disable",
		},
	}

	return cfg
}

var errRefused = errors.New("tag:ci does not own tag:prod")

// TestLoginTakesARenamedUser: a user renamed while one of their devices logs
// in is shown with the new name on its node, as owner and as the key's user.
func TestLoginTakesARenamedUser(t *testing.T) {
	for _, tt := range []struct {
		name    string
		browser bool
		// before is the tags the device logs in with first, nil for a device
		// that has not.
		before []string
	}{
		{name: "new-by-key"},
		{name: "new-by-browser", browser: true},
		{name: "again-by-key", before: []string{}},
		{name: "again-by-browser", browser: true, before: []string{}},
		{name: "tagged-by-browser", browser: true, before: []string{"tag:mine"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, s, _ := persistTestSetup(t)
			user := s.CreateUserForTest("alice")
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			_, err := s.SetPolicy([]byte(`{"tagOwners": {"tag:mine": ["alice@"]}}`))
			require.NoError(t, err)

			machine := key.NewMachine().Public()

			withKey := func(authKey string) error {
				_, err := s.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						NodeKey:  key.NewNode().Public(),
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: authKey},
						Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
					},
					machine,
				)

				return err
			}

			inBrowser := func(tags []string) error {
				id := types.MustAuthID()
				require.NoError(t, s.SetAuthCacheEntry(
					id,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: machine,
						NodeKey:    key.NewNode().Public(),
						Hostname:   "device",
						Hostinfo: &tailcfg.Hostinfo{
							Hostname:    "device",
							RequestTags: tags,
						},
					}),
				))

				_, err := s.HandleNodeFromAuthPath(
					id,
					types.UserID(user.ID),
					nil,
					util.RegisterMethodOIDC,
				)

				return err
			}

			pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			if tt.before != nil {
				require.NoError(t, inBrowser(tt.before))
			}

			// The login has read its user by the time it writes.
			pool := s.db.DB.ConnPool
			use := func(p gorm.ConnPool) {
				s.db.DB.ConnPool, s.db.DB.Statement.ConnPool = p, p
			}
			use(&beforeNodeTransaction{ConnPool: pool, before: func() {
				use(pool)

				renamed := make(chan error, 1)

				go func() {
					_, err := s.RenameUser(types.UserID(user.ID), "renamed")
					renamed <- err
				}()

				assert.NoError(t, <-renamed)
			}})

			if tt.browser {
				err = inBrowser(nil)
			} else {
				err = withKey(pak.Key)
			}

			require.NoError(t, err)

			var node types.NodeView

			for _, n := range s.ListNodes().All() {
				if n.MachineKey() == machine {
					node = n
				}
			}

			require.True(t, node.Valid())
			require.False(t, node.IsTagged())
			assert.Equal(t, "renamed", node.User().Name())
		})
	}
}

// TestLoginStoresTheNameItGot: a login that brings the host name of another
// node gets a name of its own, and its row holds that name. Without it the next
// start gives the name to the node with the lower ID and renames the other.
func TestLoginStoresTheNameItGot(t *testing.T) {
	for _, by := range []string{"key", "browser"} {
		t.Run(by, func(t *testing.T) {
			dbPath, s, _ := persistTestSetup(t)
			user := s.CreateUserForTest("alice")
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			login := func(machine key.MachinePublic, host string) types.NodeID {
				t.Helper()

				req := tailcfg.RegisterRequest{
					NodeKey:  key.NewNode().Public(),
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					Hostinfo: &tailcfg.Hostinfo{Hostname: host},
				}

				if by == "key" {
					node, err := s.HandleNodeFromPreAuthKey(req, machine)
					require.NoError(t, err)

					return node.ID()
				}

				id := types.MustAuthID()
				require.NoError(t, s.SetAuthCacheEntry(
					id,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: machine,
						NodeKey:    req.NodeKey,
						Hostname:   host,
						Hostinfo:   req.Hostinfo,
					}),
				))

				node, err := s.HandleNodeFromAuthPath(
					id,
					types.UserID(user.ID),
					nil,
					util.RegisterMethodOIDC,
				)
				require.NoError(t, err)

				return node.ID()
			}

			machine := key.NewMachine().Public()
			first := login(machine, "laptop")
			second := login(key.NewMachine().Public(), "desktop")
			require.Less(t, first, second)

			// The first device takes the host name of the second.
			require.Equal(t, first, login(machine, "desktop"))

			names := map[types.NodeID]string{first: "desktop-1", second: "desktop"}

			check := func(s *State) {
				t.Helper()

				for id, want := range names {
					node, ok := s.GetNodeByID(id)
					require.True(t, ok)
					assert.Equal(t, want, node.GivenName())

					row, err := s.db.GetNodeByID(id)
					require.NoError(t, err)
					assert.Equal(t, want, row.GivenName)
				}
			}

			check(s)
			require.NoError(t, s.Close())
			check(persistTestReopen(t, dbPath))
		})
	}
}
