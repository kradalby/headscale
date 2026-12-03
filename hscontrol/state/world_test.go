package state

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/graph"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/util/dnsname"
)

func worldNode(id types.NodeID, user *types.User, ip string) *types.Node {
	addr := netip.MustParseAddr(ip)
	uid := user.ID

	return &types.Node{
		ID:         id,
		GivenName:  "node",
		Hostname:   "node",
		MachineKey: key.NewMachine().Public(),
		NodeKey:    key.NewNode().Public(),
		IPv4:       &addr,
		UserID:     &uid,
		User:       user,
		IsOnline:   new(true),
		// What the official client reports of itself.
		Hostinfo: &tailcfg.Hostinfo{GoVersion: "go1.27.3", IPNVersion: "1.94.1"},
	}
}

const ownUserPolicy = `{"acls":[{"action":"accept","src":["alice@"],"dst":["alice@:*"]}]}`

func testWorld(t *testing.T, nodes ...*types.Node) (*world, []types.User) {
	t.Helper()

	users := []types.User{{Name: "alice"}, {Name: "bob"}}
	users[0].ID, users[1].ID = 1, 2

	w, err := newWorld(nodes, users, []byte(ownUserPolicy), types.DNSView{})
	require.NoError(t, err)

	return w, users
}

// createTestNode returns a user-owned node with keys and an IPv4 address
// unique to id.
func createTestNode(id types.NodeID, userID uint, username, hostname string) types.Node {
	ip := netip.MustParseAddr(fmt.Sprintf("100.64.%d.%d", id/256, id%256))
	user := &types.User{Name: username, DisplayName: username}
	user.ID = userID

	return types.Node{
		ID:             id,
		MachineKey:     key.NewMachine().Public(),
		NodeKey:        key.NewNode().Public(),
		DiscoKey:       key.NewDisco().Public(),
		Hostname:       hostname,
		GivenName:      hostname,
		UserID:         new(userID),
		User:           user,
		RegisterMethod: "test",
		IPv4:           &ip,
		Hostinfo:       &tailcfg.Hostinfo{},
	}
}

// newTestWorld returns a world without a policy, so every node sees every
// other, holding nodes as PutNode stores them.
func newTestWorld(t *testing.T, nodes ...types.Node) *world {
	t.Helper()

	w, err := newWorld(nil, nil, nil, types.DNSView{})
	require.NoError(t, err)

	for _, n := range nodes {
		w.PutNode(n)
	}

	return w
}

// fatalfer is what *testing.T and *rapid.T share, so property tests can use
// the checks below.
type fatalfer interface {
	Helper()
	Fatalf(format string, args ...any)
}

// checkPeersMatchFullBuild compares the snapshot's derived peer map against
// a policy compiled from scratch over the same nodes and users. Divergence
// means a cutoff kept a peer map the inputs no longer produce.
func checkPeersMatchFullBuild(t fatalfer, snap *Snapshot) {
	t.Helper()

	nodes := snap.ListNodes()

	fresh, err := policyv2.NewPolicyManager(snap.PolicySource(), snap.Users(), nodes)
	if err != nil {
		t.Fatalf("fresh policy: %v", err)
	}

	want := fresh.BuildPeerMap(nodes)

	for _, nv := range nodes.All() {
		got := snap.ListPeerIDs(nv.ID())

		exp := slices.Sorted(slices.Values(want[nv.ID()]))
		if !slices.Equal(got, exp) {
			t.Fatalf("node %d: peers %v, full build %v", nv.ID(), got, exp)
		}
	}
}

// TestPutNodeGivenNameCollisionBumps is the reproduction for #3188: two
// nodes written with one GivenName get -1, -2, … appended instead of
// sharing it.
func TestPutNodeGivenNameCollisionBumps(t *testing.T) {
	w := newTestWorld(t)

	got1 := w.PutNode(createTestNode(1, 1, "alice", "laptop"))
	got2 := w.PutNode(createTestNode(2, 1, "alice", "laptop"))
	got3 := w.PutNode(createTestNode(3, 1, "alice", "laptop"))

	require.Equal(t, "laptop", got1.GivenName(), "first registration keeps base label")
	require.Equal(t, "laptop-1", got2.GivenName(), "second registration bumps to -1")
	require.Equal(t, "laptop-2", got3.GivenName(), "third registration bumps to -2")
}

// TestPutNodeEmptyGivenNameFallsBackToNode covers the SaaS rule that an
// empty sanitised label becomes the literal "node".
func TestPutNodeEmptyGivenNameFallsBackToNode(t *testing.T) {
	w := newTestWorld(t)

	got1 := w.PutNode(createTestNode(1, 1, "alice", ""))
	got2 := w.PutNode(createTestNode(2, 1, "alice", ""))

	require.Equal(t, "node", got1.GivenName())
	require.Equal(t, "node-1", got2.GivenName())
}

// TestPutNodeIdempotentKeepsLabel asserts re-putting a node does not bump
// its own label.
func TestPutNodeIdempotentKeepsLabel(t *testing.T) {
	w := newTestWorld(t)

	n := createTestNode(1, 1, "alice", "laptop")
	require.Equal(t, "laptop", w.PutNode(n).GivenName())
	require.Equal(
		t,
		"laptop",
		w.PutNode(n).GivenName(),
		"re-put of same node must not bump its own label",
	)
}

// TestUpdateNodeBumpsOnCollision asserts an update that rewrites GivenName
// to a label another node holds is bumped too.
func TestUpdateNodeBumpsOnCollision(t *testing.T) {
	w := newTestWorld(t,
		createTestNode(1, 1, "alice", "laptop"),
		createTestNode(2, 1, "alice", "phone"),
	)

	view, ok := w.UpdateNode(2, func(n *types.Node) { n.GivenName = "laptop" })
	require.True(t, ok)
	require.Equal(t, "laptop-1", view.GivenName(), "UpdateNode must bump on collision")
}

// TestConcurrentPutNodeSameGivenNameAllUnique writes one GivenName from many
// goroutines; every stored label must still be unique.
func TestConcurrentPutNodeSameGivenNameAllUnique(t *testing.T) {
	const n = 20

	w := newTestWorld(t)

	var wg sync.WaitGroup

	results := make(chan string, n)
	for id := range n {
		wg.Go(func() {
			//nolint:gosec // test ids
			results <- w.PutNode(createTestNode(types.NodeID(id+1), 1, "alice", "laptop")).GivenName()
		})
	}

	wg.Wait()
	close(results)

	seen := make(map[string]struct{}, n)
	for label := range results {
		require.NotContains(t, seen, label, "duplicate label across concurrent PutNode")

		seen[label] = struct{}{}
	}

	for i := range n {
		want := "laptop"
		if i > 0 {
			want = fmt.Sprintf("laptop-%d", i)
		}

		assert.Contains(t, seen, want)
	}
}

func TestGetNodesByMachineKeyAllUsers(t *testing.T) {
	mk := key.NewMachine().Public()

	owned1 := createTestNode(1, 1, "user1", "node1")
	owned1.MachineKey = mk
	owned2 := createTestNode(2, 2, "user2", "node2")
	owned2.MachineKey = mk
	tagged := createTestNode(3, 3, "user3", "node3")
	tagged.MachineKey = mk
	tagged.UserID, tagged.User = nil, nil
	tagged.Tags = []string{"tag:foo"}

	require.Empty(t, newTestWorld(t).snapshot().GetNodesByMachineKeyAllUsers(mk))

	t.Run("returns all user-owned nodes keyed by user", func(t *testing.T) {
		all := newTestWorld(t, owned1, owned2).snapshot().GetNodesByMachineKeyAllUsers(mk)
		require.Len(t, all, 2)
		require.Equal(t, types.NodeID(1), all[types.UserID(1)].ID())
		require.Equal(t, types.NodeID(2), all[types.UserID(2)].ID())
	})
	t.Run("tagged node indexed under UserID(0)", func(t *testing.T) {
		all := newTestWorld(t, owned1, tagged).snapshot().GetNodesByMachineKeyAllUsers(mk)
		require.Len(t, all, 2)
		require.Equal(t, types.NodeID(1), all[types.UserID(1)].ID())
		require.True(t, all[types.UserID(0)].IsTagged())
		require.Equal(t, types.NodeID(3), all[types.UserID(0)].ID())
	})

	all := newTestWorld(
		t,
		owned1,
		owned2,
		tagged,
	).snapshot().
		GetNodesByMachineKeyAllUsers(mk)
	require.Len(t, all, 3)
	require.Equal(t, types.NodeID(1), all[types.UserID(1)].ID())
	require.Equal(t, types.NodeID(2), all[types.UserID(2)].ID())
	require.True(
		t,
		all[types.UserID(0)].IsTagged(),
		"tagged node is indexed under UserID(0)",
	)
	require.Equal(t, types.NodeID(3), all[types.UserID(0)].ID())
}

func TestUpdateNodeDiff(t *testing.T) {
	node := createTestNode(1, 1, "user1", "node1")
	w := newTestWorld(t, node)

	newKey := key.NewNode().Public()
	before, after, ok := w.UpdateNodeDiff(1, func(n *types.Node) { n.NodeKey = newKey })
	require.True(t, ok)
	assert.Equal(t, node.NodeKey, before.NodeKey())
	assert.Equal(t, newKey, after.NodeKey())

	rev := w.snapshot().Rev()
	called := false

	before, after, ok = w.UpdateNodeDiff(99, func(*types.Node) { called = true })
	assert.False(t, ok)
	assert.False(t, before.Valid())
	assert.False(t, after.Valid())
	assert.False(t, called, "an update of a missing node must not run")
	assert.Equal(
		t,
		rev,
		w.snapshot().Rev(),
		"an update of a missing node must not commit",
	)
}

func TestPrimaryRoutesForNodeSorted(t *testing.T) {
	node := createTestNode(1, 1, "user1", "router")

	prefixes := make([]netip.Prefix, 0, 8)
	for i := range 8 {
		prefixes = append(
			prefixes,
			netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16),
		)
	}

	node.Hostinfo = &tailcfg.Hostinfo{Hostname: "router", RoutableIPs: prefixes}
	node.ApprovedRoutes = prefixes
	node.IsOnline = new(true)

	snap := newTestWorld(t, node).snapshot()

	// Map iteration order varies per call; repeat to catch an unsorted result.
	for range 20 {
		require.Equal(t, prefixes, snap.PrimaryRoutesForNode(1))
	}
}

// TestListPeersExcludesSelf proves a node is never returned among its own
// peers, also when the caller names it explicitly. The mapper would
// otherwise emit the recipient in its own PeersChanged, and the Tailscale
// client would merge it into its peer map next to the self node.
func TestListPeersExcludesSelf(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("peer-user")
	nodes := database.CreateRegisteredNodesForTest(user, 3, "peer-node")
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	allIDs := make([]types.NodeID, 0, len(nodes))
	for _, n := range nodes {
		allIDs = append(allIDs, n.ID)
	}

	for _, self := range allIDs {
		t.Run(self.String(), func(t *testing.T) {
			for _, peer := range s.ListPeers(self).All() {
				require.NotEqual(t, self, peer.ID(), "node listed in its own peers")
			}

			named := s.ListPeers(self, allIDs...)
			require.Equal(
				t,
				len(allIDs)-1,
				named.Len(),
				"self must be dropped, every other named node kept",
			)

			for _, peer := range named.All() {
				require.NotEqual(t, self, peer.ID(), "node listed in its own named peers")
			}

			require.Zero(
				t,
				s.ListPeers(self, self).Len(),
				"naming only self must yield no peers",
			)
		})
	}
}

func TestPeerIrrelevantWriteReusesPeerMap(t *testing.T) {
	user := &types.User{Name: "alice"}
	user.ID = 1
	w, _ := testWorld(
		t,
		worldNode(1, user, "100.64.0.1"),
		worldNode(2, user, "100.64.0.2"),
	)
	before := w.snapshot()
	newKey := key.NewNode().Public()
	_, ok := w.UpdateNode(1, func(n *types.Node) { n.NodeKey = newKey })
	require.True(t, ok)

	after := w.snapshot()
	assert.Equal(t, before.PeersRev(), after.PeersRev())
	assert.Same(t, before.s.Get(w.peers), after.s.Get(w.peers))
	assert.Same(t, before.Policy(), after.Policy())
	assert.Equal(t, newKey, after.ListPeers(2).At(0).NodeKey())
	assert.NotEqual(t, newKey, before.ListPeers(2).At(0).NodeKey())
}

func TestUpdateNodeDiffSharesUnchangedRoutes(t *testing.T) {
	user := &types.User{Name: "alice"}
	user.ID = 1
	node := worldNode(1, user, "100.64.0.1")
	peer := worldNode(2, user, "100.64.0.2")
	announced := make([]netip.Prefix, 2048)

	ip := netip.MustParseAddr("10.0.0.0")
	for i := range announced {
		announced[i] = netip.PrefixFrom(ip, 32)
		ip = ip.Next()
	}

	node.Hostinfo.RoutableIPs = announced
	node.ApprovedRoutes = []netip.Prefix{announced[0]}
	node.AutoApprovedRoutes = []netip.Prefix{announced[0]}
	lastSeen := time.Now().Add(-time.Minute)
	node.LastSeen = &lastSeen
	w, err := newWorld(types.Nodes{node, peer}, []types.User{*user}, nil, types.DNSView{})
	require.NoError(t, err)

	published := w.snapshot()
	old, ok := published.GetNode(1)
	require.True(t, ok)

	peerIDs := published.PeerView(1)
	require.NotEmpty(t, peerIDs)

	now := time.Now()
	before, after, ok := w.UpdateNodeDiff(1, func(n *types.Node) { n.LastSeen = &now })
	require.True(t, ok)
	assert.Same(t, &before.AnnouncedRoutes()[0], &after.AnnouncedRoutes()[0])
	assert.Same(t, &old.AnnouncedRoutes()[0], &after.AnnouncedRoutes()[0])
	assert.Equal(t, before.ApprovedRoutes().MapKey(), after.ApprovedRoutes().MapKey())
	assert.Equal(t, lastSeen, before.LastSeen().Get())
	assert.Equal(t, lastSeen, old.LastSeen().Get())
	assert.Equal(t, now, after.LastSeen().Get())

	current := w.snapshot()
	assert.Equal(t, published.PeersRev(), current.PeersRev())
	assert.Same(t, &peerIDs[0], &current.PeerView(1)[0])
	assert.Same(t, published.Policy(), current.Policy())
	assert.Equal(t, now, current.ListPeers(2).At(0).LastSeen().Get())
}

func TestNewNodeStoreBumpsDuplicateNames(t *testing.T) {
	nodes := types.Nodes{
		{ID: 4, GivenName: "DB"},
		{ID: 2, GivenName: "db"},
		{ID: 1, GivenName: "db"},
		{ID: 3, GivenName: "db-1"},
		{ID: 5, GivenName: ""},
		{ID: 6, GivenName: ""},
	}
	want := map[types.NodeID]string{
		1: "db", 2: "db-2", 3: "db-1", 4: "DB-3", 5: "", 6: "",
	}

	for range 2 {
		store := newTestWorldFromPointers(t, nodes)
		for id, name := range want {
			node, ok := store.snapshot().GetNode(id)
			require.True(t, ok)
			assert.Equal(t, name, node.GivenName())
		}
	}

	assert.Equal(t, "db", nodes[1].GivenName, "loading must not mutate the input rows")
}

func TestPutNodeBumpsPastReservedLabel(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	cfg.DNSConfig.ExtraRecords = []tailcfg.DNSRecord{
		{Name: "laptop." + cfg.DNSConfig.BaseDomain},
		{Name: "laptop-1." + cfg.DNSConfig.BaseDomain},
	}
	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	node := s.world.PutNode(createTestNode(1, 1, "alice", "laptop"))
	require.Equal(t, "laptop-2", node.GivenName())
}

func TestSetGivenNameRejectsReservedLabel(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	cfg.DNSConfig.ExtraRecords = []tailcfg.DNSRecord{
		{Name: "laptop." + cfg.DNSConfig.BaseDomain},
	}
	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	s.world.PutNode(createTestNode(1, 1, "alice", "phone"))
	_, err = s.world.SetGivenName(1, "laptop")
	require.ErrorIs(t, err, ErrGivenNameTaken)
}

func TestPutNodeBumpCutsLabelToFitSuffix(t *testing.T) {
	store := newTestWorld(t)

	long := strings.Repeat("a", 63)

	got := make([]string, 0, 12)
	for id := range types.NodeID(12) {
		got = append(
			got,
			store.PutNode(createTestNode(id+1, 1, "alice", long)).GivenName(),
		)
	}

	require.Equal(t, long, got[0])
	require.Equal(t, long[:61]+"-1", got[1])
	require.Equal(t, long[:60]+"-10", got[10])
	require.Equal(t, long[:60]+"-11", got[11])
	require.True(t, isAutoDerivedGivenName(got[10], long),
		"a cut label still follows its hostname")
}

func TestSetGivenNameSuccess(t *testing.T) {
	store := newTestWorld(t)

	store.PutNode(createTestNode(1, 1, "alice", "laptop"))

	view, err := store.SetGivenName(1, "workhorse")
	require.NoError(t, err)
	require.Equal(t, "workhorse", view.GivenName())
}

func TestSetGivenNameRejectsTaken(t *testing.T) {
	store := newTestWorld(t)

	store.PutNode(createTestNode(1, 1, "alice", "laptop"))
	store.PutNode(createTestNode(2, 1, "alice", "phone"))

	_, err := store.SetGivenName(2, "laptop")
	require.ErrorIs(t, err, ErrGivenNameTaken)

	view, _ := store.snapshot().GetNode(2)
	require.Equal(t, "phone", view.GivenName(), "rejected rename must not mutate state")
}

func TestGivenNameCollisionIgnoresCase(t *testing.T) {
	store := newTestWorld(t)

	store.PutNode(createTestNode(1, 1, "alice", "Laptop"))
	store.PutNode(createTestNode(2, 1, "alice", "phone"))

	_, err := store.SetGivenName(2, "laptop")
	require.ErrorIs(t, err, ErrGivenNameTaken)

	got := store.PutNode(createTestNode(3, 1, "alice", "laptop"))
	require.Equal(t, "laptop-1", got.GivenName())
}

func TestSetGivenNameRejectsInvalid(t *testing.T) {
	store := newTestWorld(t)

	store.PutNode(createTestNode(1, 1, "alice", "laptop"))

	for _, bad := range []string{"Joe's Mac", "has space", "-leading", "trailing-", "", "dot.in.label"} {
		_, err := store.SetGivenName(1, bad)
		require.ErrorIsf(
			t,
			err,
			ErrGivenNameInvalid,
			"label %q must reject as invalid",
			bad,
		)
	}
}

func TestSetGivenNameRejectsMissingNode(t *testing.T) {
	store := newTestWorld(t)

	_, err := store.SetGivenName(999, "something")
	require.ErrorIs(t, err, ErrNodeNotFound, "got %v", err)
}

func TestSetGivenNameIdempotent(t *testing.T) {
	store := newTestWorld(t)

	store.PutNode(createTestNode(1, 1, "alice", "laptop"))

	view, err := store.SetGivenName(1, "laptop")
	require.NoError(t, err)
	require.Equal(t, "laptop", view.GivenName())
}

func TestPutNodeGivenNameBumpFitsDNSLabel(t *testing.T) {
	maxLabel := strings.Repeat("a", util.LabelHostnameLength)

	tests := []struct {
		name     string
		hostname string
		holders  int
		want     string
	}{
		{
			name:     "short base keeps full base",
			hostname: "laptop",
			holders:  1,
			want:     "laptop-1",
		},
		{
			name:     "max length base trimmed for one digit suffix",
			hostname: maxLabel,
			holders:  1,
			want:     strings.Repeat("a", 61) + "-1",
		},
		{
			name:     "max length base trimmed for two digit suffix",
			hostname: maxLabel,
			holders:  10,
			want:     strings.Repeat("a", 60) + "-10",
		},
		{
			name:     "hyphen left at cut point is stripped",
			hostname: strings.Repeat("a", 60) + "-bb",
			holders:  1,
			want:     strings.Repeat("a", 60) + "-1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newTestWorld(t)

			for id := range tt.holders {
				//nolint:gosec // test ids
				store.PutNode(createTestNode(types.NodeID(id+1), 1, "alice", tt.hostname))
			}

			//nolint:gosec // test ids
			got := store.PutNode(createTestNode(types.NodeID(tt.holders+1), 1, "alice", tt.hostname)).
				GivenName()

			require.Equal(t, tt.want, got)
			require.NoError(t, dnsname.ValidLabel(got))
		})
	}
}

func TestIsAutoDerivedGivenName(t *testing.T) {
	maxLabel := strings.Repeat("a", util.LabelHostnameLength)

	tests := []struct {
		name     string
		given    string
		hostname string
		want     bool
	}{
		{name: "sanitised hostname", given: "laptop", hostname: "laptop", want: true},
		{name: "short bump", given: "laptop-1", hostname: "laptop", want: true},
		{
			name:     "signed suffix is not a generated name",
			given:    "laptop-+1",
			hostname: "laptop",
			want:     false,
		},
		{
			name:     "trimmed max length bump",
			given:    strings.Repeat("a", 61) + "-1",
			hostname: maxLabel,
			want:     true,
		},
		{
			name:     "hyphen trimmed at cut point",
			given:    strings.Repeat("a", 60) + "-1",
			hostname: strings.Repeat("a", 60) + "-bb",
			want:     true,
		},
		{
			name:     "legacy hyphen kept at cut point",
			given:    strings.Repeat("a", 60) + "--1",
			hostname: strings.Repeat("a", 60) + "-bb",
			want:     true,
		},
		{
			name:     "zero padded suffix is not a generated name",
			given:    "laptop-01",
			hostname: "laptop",
			want:     false,
		},
		{
			name:     "admin name with repeated hyphen",
			given:    "laptop--1",
			hostname: "laptop",
			want:     false,
		},
		{
			name:     "trimmed prefix with mismatched suffix length",
			given:    strings.Repeat("a", 61) + "-10",
			hostname: maxLabel,
			want:     false,
		},
		{name: "admin rename", given: "workstation", hostname: "laptop", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, isAutoDerivedGivenName(tt.given, tt.hostname))
		})
	}
}

func newTestWorldFromPointers(t *testing.T, nodes types.Nodes) *world {
	t.Helper()

	w, err := newWorld(nodes, nil, nil, types.DNSView{})
	require.NoError(t, err)

	return w
}

var nodeFieldImpact = map[string]string{
	"ID":                 "relation",
	"IPv4":               "relation",
	"IPv6":               "relation",
	"UserID":             "relation",
	"User":               "relation",
	"Tags":               "relation",
	"ApprovedRoutes":     "relation",
	"Hostinfo":           "relation",
	"AutoApprovedRoutes": "payload",
	"ReportGen":          "payload",
	"CreatedByUserID":    "metadata",
	"IsOnline":           "election",
	"Unhealthy":          "election",
	"MachineKey":         "payload",
	"NodeKey":            "payload",
	"DiscoKey":           "payload",
	"Endpoints":          "payload",
	"Hostname":           "payload",
	"GivenName":          "payload",
	"LastControlAddress": "payload",
	"RegisterMethod":     "payload",
	"AuthKeyID":          "payload",
	"AuthKey":            "payload",
	"Ephemeral":          "payload",
	"Expiry":             "election",
	"KeyExpiryDisabled":  "election",
	"LastSeen":           "payload",
	"CreatedAt":          "payload",
	"CapVer":             "payload",
	"UpdatedAt":          "payload",
	"DeletedAt":          "payload",
	"ActiveSessions":     "payload",
	"SessionEpoch":       "payload",
	"SessionStart":       "election",
}

func TestUpdateChangesCoversEveryNodeField(t *testing.T) {
	typ := reflect.TypeFor[types.Node]()
	for f := range typ.Fields() {
		if !f.IsExported() {
			continue
		}

		if _, ok := nodeFieldImpact[f.Name]; !ok {
			t.Errorf("types.Node.%s is not classified in nodeFieldImpact", f.Name)
		}
	}
}

func TestUpdateChangesReportsRelationFields(t *testing.T) {
	pfx := netip.MustParsePrefix("10.44.0.0/24")
	ip := netip.MustParseAddr("100.64.9.9")

	tests := []struct {
		name         string
		mutate       func(*types.Node)
		wantRelation bool
		wantElection bool
	}{
		{
			name:         "ipv4",
			mutate:       func(n *types.Node) { n.IPv4 = &ip },
			wantRelation: true,
			wantElection: true,
		},
		{
			name:         "tags",
			mutate:       func(n *types.Node) { n.Tags = []string{"tag:x"}; n.UserID, n.User = nil, nil },
			wantRelation: true,
			wantElection: true,
		},
		{
			name:         "user",
			mutate:       func(n *types.Node) { n.UserID = new(uint(99)) },
			wantRelation: true,
			wantElection: true,
		},
		{name: "approved route", mutate: func(n *types.Node) {
			n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{pfx}}
			n.ApprovedRoutes = []netip.Prefix{pfx}
		}, wantRelation: true, wantElection: true},
		{
			// Policy reads served routes; a later approval triggers its own rebuild.
			name: "announced but not approved route",
			mutate: func(n *types.Node) {
				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{pfx}}
			},
		},
		{
			name:         "online",
			mutate:       func(n *types.Node) { n.IsOnline = new(true) },
			wantElection: true,
		},
		{
			name:         "unhealthy",
			mutate:       func(n *types.Node) { n.Unhealthy = true },
			wantElection: true,
		},
		{
			name:         "expiry",
			mutate:       func(n *types.Node) { n.Expiry = new(time.Now().Add(-time.Minute)) },
			wantElection: true,
		},
		{
			name:         "session start",
			mutate:       func(n *types.Node) { n.SessionStart = time.Now() },
			wantElection: true,
		},
		{
			name:   "endpoint",
			mutate: func(n *types.Node) { n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1")} },
		},
		{name: "lastseen", mutate: func(n *types.Node) { n.LastSeen = new(time.Now()) }},
		{
			name:   "last control address",
			mutate: func(n *types.Node) { n.LastControlAddress = new(netip.MustParseAddr("203.0.113.10")) },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pre := createTestNode(1, 1, "u", "n")
			post := *pre.Clone()
			tt.mutate(&post)

			before := graph.NewMap(
				graph.Same[*types.Node],
				map[types.NodeID]*types.Node{pre.ID: &pre},
			)
			after := graph.NewMap(
				graph.Same[*types.Node],
				map[types.NodeID]*types.Node{post.ID: &post},
			)

			relation := policyFactsChanged(before, after)
			if tt.wantElection && !tt.wantRelation {
				// Routeless availability changes are irrelevant; the same input matters on a router.
				assert.False(t, electionInputChanged(before, after))

				routedPre, routedPost := pre.Clone(), post.Clone()
				for _, n := range []*types.Node{routedPre, routedPost} {
					n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{pfx}}
					n.ApprovedRoutes = []netip.Prefix{pfx}
				}

				before = graph.NewMap(
					graph.Same[*types.Node],
					map[types.NodeID]*types.Node{pre.ID: routedPre},
				)
				after = graph.NewMap(
					graph.Same[*types.Node],
					map[types.NodeID]*types.Node{post.ID: routedPost},
				)
			}

			election := electionInputChanged(before, after)

			require.Equal(t, tt.wantRelation, relation, "relation")
			require.Equal(t, tt.wantElection, election, "election")
		})
	}
}

func TestWorldDNSNoOpPublication(t *testing.T) {
	cfg := &types.Config{}
	w, err := newWorld(nil, nil, nil, cfg.DNSView())
	require.NoError(t, err)

	sub := w.g.Subscribe()
	t.Cleanup(sub.Close)

	before := w.snapshot()

	for _, records := range [][]tailcfg.DNSRecord{nil, {}} {
		w.SetExtraRecords(records)
		assert.Equal(t, before.Rev(), w.snapshot().Rev())
		assert.Equal(t, before.DNSRev(), w.snapshot().DNSRev())

		select {
		case <-sub.C:
			t.Fatal("empty no-op publication woke subscribers")
		default:
		}
	}

	records := []tailcfg.DNSRecord{
		{Name: "Service.Example.COM", Type: "A", Value: "100.64.0.99"},
	}
	w.SetExtraRecords(records)
	after := w.snapshot()
	require.Greater(t, after.DNSRev(), before.DNSRev())
	assert.Equal(t, before.PolicyRev(), after.PolicyRev())
	assert.Equal(t, before.CapsRev(), after.CapsRev())
	assert.Equal(t, before.PeersRev(), after.PeersRev())

	select {
	case <-sub.C:
	default:
		t.Fatal("changed DNS publication did not wake subscribers")
	}

	records[0].Name = "service.example.com"
	w.SetExtraRecords(records)
	assert.Equal(t, after.Rev(), w.snapshot().Rev())
	assert.Equal(t, after.DNSRev(), w.snapshot().DNSRev())

	select {
	case <-sub.C:
		t.Fatal("case-normalized no-op publication woke subscribers")
	default:
	}

	records[0].Name = "changed.example.com"
	assert.Equal(t, "service.example.com", after.DNS().ExtraRecords().At(0).Name)
}
