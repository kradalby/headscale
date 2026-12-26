package state

import (
	"database/sql"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"reflect"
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
	"github.com/juanfont/headscale/hscontrol/graph"
	"github.com/juanfont/headscale/hscontrol/lockorder"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"pgregory.net/rapid"
	"tailscale.com/envknob"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/util/dnsname"
)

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

func TestWorldDNSReorderRetainsRevision(t *testing.T) {
	cfg := &types.Config{}
	w, err := newWorld(nil, nil, nil, cfg.DNSView())
	require.NoError(t, err)

	sub := w.g.Subscribe()
	t.Cleanup(sub.Close)

	w.SetExtraRecords([]tailcfg.DNSRecord{
		{Name: "a.example.com", Type: "A", Value: "100.64.0.1"},
		{Name: "b.example.com", Type: "A", Value: "100.64.0.2"},
	})
	before := w.snapshot()

	select {
	case <-sub.C:
	default:
		t.Fatal("first publication must wake subscribers")
	}

	// The records manager republishes sets in map order; a reordered set is
	// a no-op and must retain its revision.
	w.SetExtraRecords([]tailcfg.DNSRecord{
		{Name: "b.example.com", Type: "A", Value: "100.64.0.2"},
		{Name: "a.example.com", Type: "A", Value: "100.64.0.1"},
	})
	after := w.snapshot()

	assert.Equal(t, before.Rev(), after.Rev())
	assert.Equal(t, before.DNSRev(), after.DNSRev())

	select {
	case <-sub.C:
		t.Fatal("reordered no-op publication woke subscribers")
	default:
	}
}

func worldNode(id types.NodeID, user *types.User, ip string) *types.Node {
	addr := netip.MustParseAddr(ip)
	uid := user.ID

	return &types.Node{
		Approved:   true,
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

// TestWorldMembershipWritesWalkNoNodes pins that the policy compile of a join,
// a retag and a delete reads the node the graph says changed, and walks no
// others, however many reports came before: no index of every node is built,
// and no reader of the nodes falls so far behind that it compares them all.
func TestWorldMembershipWritesWalkNoNodes(t *testing.T) {
	// The audit compiles from scratch, which walks them.
	envknob.SetenvForTest(t, "HEADSCALE_DEBUG_POLICY_AUDIT", "false")

	alice := &types.User{Name: "alice"}
	alice.ID = 1

	const pol = `{
		"tagOwners": {"tag:a": ["alice@"], "tag:b": ["alice@"]},
		"autoApprovers": {"routes": {"10.1.0.0/16": ["tag:b"]}},
		"acls": [
			{"action": "accept", "src": ["autogroup:member"], "dst": ["tag:a:*"]},
			{"action": "accept", "src": ["tag:a"], "dst": ["tag:b:*"]}
		]}`

	w, err := newWorld(
		types.Nodes{worldNode(1, alice, "100.64.0.1"), worldNode(2, alice, "100.64.0.2")},
		[]types.User{*alice},
		[]byte(pol),
		types.DNSView{},
	)
	require.NoError(t, err)

	for _, tt := range []struct {
		name  string
		write func()
	}{
		{
			"join",
			func() { w.PutNode(*worldNode(3, alice, "100.64.0.3")) },
		},
		{
			"retag",
			func() {
				w.UpdateNode(3, func(n *types.Node) {
					n.Tags, n.UserID, n.User = []string{"tag:a"}, nil, nil
				})
			},
		},
		{
			"delete",
			func() { w.DeleteNode(3) },
		},
	} {
		// More than an edit log remembers.
		for port := range uint16(1000) {
			w.UpdateNode(1, func(n *types.Node) {
				n.Endpoints = []netip.AddrPort{
					netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), port),
				}
			})
		}

		walks, before := policyv2.NodeWalks(), w.snapshot().PolicyRev()
		misses := graph.MapLogMisses()

		tt.write()

		assert.Greater(t, w.snapshot().PolicyRev(), before, "%s compiled", tt.name)
		assert.Equal(t, walks, policyv2.NodeWalks(), "%s walked every node", tt.name)
		assert.Equal(t, misses, graph.MapLogMisses(), "%s compared every node", tt.name)
	}
}

// worldCommitCount reads the package-global metric counters, and the
// panic tests below read worldCommitPanics the same way, so those tests
// compare deltas and this package's tests must stay serial (no
// t.Parallel anywhere in it).
func worldCommitCount(t *testing.T) float64 {
	t.Helper()

	return testutil.ToFloat64(worldCommits)
}

func TestWorldCommitMetric(t *testing.T) {
	before := worldCommitCount(t)
	w, users := testWorld(
		t,
		worldNode(1, &types.User{}, "100.64.0.1"),
		worldNode(2, &types.User{}, "100.64.0.2"),
	)
	assert.InDelta(t, before, worldCommitCount(t), 0, "initialization is not a write")

	users[0].DisplayName = "Alice"
	pol := []byte(`{"grants":[]}`)
	dm := &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {RegionID: 1}},
	}
	records := []tailcfg.DNSRecord{{Name: "example.test", Type: "A", Value: "192.0.2.1"}}
	update := func(n *types.Node) { n.Hostname += "-updated" }

	for _, tt := range []struct {
		name    string
		write   func()
		commits uint64
	}{
		{
			"node",
			func() { w.UpdateNode(1, update) },
			1,
		},
		{
			"node batch",
			func() { w.UpdateNodes(map[types.NodeID]UpdateNodeFunc{1: update, 2: update}) },
			1,
		},
		// A write that replaces a node with an identical copy still counts:
		// it stages an edit, and the nodes input compares nodes by identity.
		{
			"unchanged node",
			func() { w.UpdateNode(1, func(*types.Node) {}) },
			1,
		},
		{
			"add node",
			func() { w.PutNode(*worldNode(3, &users[0], "100.64.0.3")) },
			1,
		},
		{
			"delete node",
			func() { w.DeleteNode(3) },
			1,
		},
		{
			"missing node",
			func() { w.DeleteNode(99) },
			0,
		},
		{
			"users",
			func() { require.NoError(t, w.SetUsers(users)) },
			1,
		},
		{
			"unchanged users",
			func() { require.NoError(t, w.SetUsers(slices.Clone(users))) },
			0,
		},
		{
			"policy",
			func() {
				changed, err := w.SetPolicy(pol, (*Snapshot).PolicyErr)
				require.NoError(t, err)
				require.True(t, changed)
			},
			1,
		},
		{
			"unchanged policy",
			func() {
				changed, err := w.SetPolicy(slices.Clone(pol), (*Snapshot).PolicyErr)
				require.NoError(t, err)
				require.False(t, changed)
			},
			0,
		},
		{
			"refused policy",
			func() {
				changed, err := w.SetPolicy([]byte(ownUserPolicy), func(*Snapshot) error { return errPolicyInputsMoved })
				require.ErrorIs(t, err, errPolicyInputsMoved)
				require.False(t, changed)
			},
			0,
		},
		{
			"DERP",
			func() { w.SetDERPMap(dm) },
			1,
		},
		{
			"unchanged DERP",
			func() { w.SetDERPMap(dm.Clone()) },
			0,
		},
		{
			"DNS",
			func() { w.SetExtraRecords(records) },
			1,
		},
		{
			"unchanged DNS",
			func() { w.SetExtraRecords(slices.Clone(records)) },
			0,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := worldCommitCount(t)
			rev := w.snapshot().Rev()

			tt.write()
			assert.Equal(t, rev+tt.commits, w.snapshot().Rev())
			assert.InDelta(t, before+float64(tt.commits), worldCommitCount(t), 0)

			assert.InDelta(
				t,
				float64(w.snapshot().ListNodes().Len()),
				testutil.ToFloat64(worldNodes),
				0,
				"node gauge describes published nodes",
			)
		})
	}
}

func TestWorldCommitMetricExcludesDerivationPanic(t *testing.T) {
	for _, kind := range []string{"node", "users"} {
		t.Run(kind, func(t *testing.T) {
			g := graph.New()
			w := &world{g: g}
			w.dns = g.NewInput(
				"dns",
				types.DNSView{},
				types.DNSView.Equal,
			)
			w.nodes = g.NewInput(
				"nodes",
				graph.NewMap[types.NodeID](graph.Same[*types.Node], nil),
				graph.Same[*nodeMap],
			)
			w.users = g.NewInput(
				"users",
				[]types.User(nil),
				slices.Equal[[]types.User],
			)
			// Node writes and user refreshes read the node index; node
			// writes read the users too.
			w.index = graph.NewDerived(
				g,
				"index",
				graph.Same[*nodeIndex],
				func(s *graph.Snapshot, prev *nodeIndex) *nodeIndex {
					return updateIndex(prev, s.Get(w.nodes))
				},
			)
			graph.NewDerived(
				g,
				"panic after staging",
				graph.Same[int],
				func(s *graph.Snapshot, _ int) int {
					s.Get(w.nodes)
					s.Get(w.users)

					if s.Rev() > 1 {
						panic("derivation failed")
					}

					return 0
				},
			)
			_, err := g.Update(func(*graph.Tx) error { return nil })
			require.NoError(t, err)

			before := worldCommitCount(t)
			gaugeBefore := testutil.ToFloat64(worldNodes)

			// A sentinel the batch must not overwrite; restored so later
			// tests read the gauge this package's serial run left behind.
			worldNodes.Set(0)
			t.Cleanup(func() { worldNodes.Set(gaugeBefore) })

			if kind == "node" {
				_, p, _ := w.commitBatch([]*nodeWrite{{fn: func(e *nodeEdit) {
					e.Set(1, &types.Node{ID: 1})
				}}})
				require.Equal(t, "derivation failed", p)
			} else {
				require.PanicsWithValue(
					t,
					"derivation failed",
					func() { require.NoError(t, w.SetUsers([]types.User{{Name: "alice"}})) },
				)
			}

			assert.EqualValues(t, 1, g.Snapshot().Rev(), "a panic publishes nothing")
			assert.Zero(
				t,
				g.Snapshot().Get(w.nodes).Len(),
				"a failed derivation publishes no node",
			)
			assert.InDelta(
				t,
				before,
				worldCommitCount(t),
				0,
				"staging inputs is not a commit",
			)
			assert.Zero(
				t,
				testutil.ToFloat64(worldNodes),
				"a failed derivation must not change the node gauge",
			)
		})
	}
}

// A panicking batch is retried write by write; each surviving write that
// publishes counts separately, which the commit counter's help text states.
// The test drives the real commit loop, not commitBatch alone, so a
// regression in commitWrites' retry wiring changes the count.
func TestWorldCommitMetricCountsPanicRetriesSeparately(t *testing.T) {
	g := graph.New()
	w := &world{g: g}
	w.dns = g.NewInput(
		"dns",
		types.DNSView{},
		types.DNSView.Equal,
	)
	w.nodes = g.NewInput(
		"nodes",
		graph.NewMap[types.NodeID](graph.Same[*types.Node], nil),
		graph.Same[*nodeMap],
	)
	w.users = g.NewInput(
		"users",
		[]types.User(nil),
		slices.Equal[[]types.User],
	)
	// Node writes read the node index and the users.
	w.index = graph.NewDerived(
		g,
		"index",
		graph.Same[*nodeIndex],
		func(s *graph.Snapshot, prev *nodeIndex) *nodeIndex {
			return updateIndex(prev, s.Get(w.nodes))
		},
	)
	// The derivation fails whenever node 1 is staged, so a batch containing
	// it panics and only its sibling writes survive the per-write retry.
	graph.NewDerived(
		g,
		"panic on node 1",
		graph.Same[int],
		func(s *graph.Snapshot, _ int) int {
			nodes := s.Get(w.nodes)

			if s.Rev() > 1 {
				if _, ok := nodes.Get(1); ok {
					panic("derivation failed")
				}
			}

			return 0
		},
	)
	_, err := g.Update(func(*graph.Tx) error { return nil })
	require.NoError(t, err)

	before := worldCommitCount(t)
	gaugeBefore := testutil.ToFloat64(worldNodes)

	t.Cleanup(func() { worldNodes.Set(gaugeBefore) })

	// Hold a first commit open until both writes queue into one batch, as
	// group commit batches concurrent writers (the pattern of
	// TestWorldWritePanicFailsOnlyItsWriter).
	inCommit, release := make(chan struct{}), make(chan struct{})

	// Releasing the hold is cleanup-safe: a failed assertion must not
	// strand the held commit or the writers on their done channels, and
	// the retry loop delivers each write's panic to its own writer, where
	// the recovers below pick it up.
	var releaseOnce sync.Once

	releaseHold := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseHold)

	go w.update(func(*nodeEdit) {
		close(inCommit)
		<-release
	})

	<-inCommit

	var (
		wg        sync.WaitGroup
		panicked  any
		goodPanic any
		good      *Snapshot
	)

	wg.Go(func() {
		defer func() { panicked = recover() }()

		w.update(func(e *nodeEdit) { e.Set(1, &types.Node{ID: 1}) })
	})
	wg.Go(func() {
		defer func() { goodPanic = recover() }()

		good = w.update(func(e *nodeEdit) { e.Set(2, &types.Node{ID: 2}) })
	})

	require.Eventually(t, func() bool {
		w.writeMu.Lock()
		defer w.writeMu.Unlock()

		return len(w.writes) == 2
	}, time.Second, time.Millisecond, "both writes must queue into one batch")

	releaseHold()

	// A regression that stops retrying a panicked batch blocks every
	// writer on its done channel; fail fast with a message instead of
	// hanging the package until its timeout.
	waited := make(chan struct{})

	go func() {
		wg.Wait()
		close(waited)
	}()

	select {
	case <-waited:
	case <-time.After(10 * time.Second):
		t.Fatal(
			"the individual retries did not finish; commitWrites' retry loop looks broken",
		)
	}

	require.Nil(t, goodPanic, "the surviving write must commit, not panic")

	assert.Equal(
		t,
		"derivation failed",
		panicked,
		"the panicking write's retry re-raises it",
	)
	require.NotNil(t, good, "the surviving write commits")

	n2, ok := good.GetNode(2)
	require.True(t, ok, "the survivor's snapshot carries its node")
	assert.Equal(t, types.NodeID(2), n2.ID())

	assert.InDelta(
		t,
		before+1,
		worldCommitCount(t),
		0,
		"the batch attempt counts nothing and the surviving retry counts once",
	)
	assert.InDelta(
		t,
		float64(1),
		testutil.ToFloat64(worldNodes),
		0,
		"only the survivor's node is published",
	)
}

func TestWorldPayloadWriteKeepsPolicy(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w, _ := testWorld(
		t,
		worldNode(1, alice, "100.64.0.1"),
		worldNode(2, alice, "100.64.0.2"),
	)

	before := w.snapshot()

	w.UpdateNode(1, func(n *types.Node) {
		n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641")}
	})

	after := w.snapshot()
	require.Greater(t, after.Rev(), before.Rev())
	assert.Equal(
		t,
		before.PolicyRev(),
		after.PolicyRev(),
		"an endpoint update must not recompile the policy",
	)
	assert.Same(t, before.Policy(), after.Policy())
	assert.Equal(t, []types.NodeID{2}, after.ListPeerIDs(1))

	nv, _ := after.GetNode(1)
	assert.Len(t, nv.Endpoints().AsSlice(), 1, "readers see the write")
}

func TestWorldNodeJoinUpdatesPeers(t *testing.T) {
	alice, bob := &types.User{Name: "alice"}, &types.User{Name: "bob"}
	alice.ID, bob.ID = 1, 2

	w, _ := testWorld(t, worldNode(1, alice, "100.64.0.1"))
	before := w.snapshot()

	w.PutNode(*worldNode(2, alice, "100.64.0.2"))
	w.PutNode(*worldNode(3, bob, "100.64.0.3"))

	after := w.snapshot()
	assert.NotEqual(
		t,
		before.PolicyRev(),
		after.PolicyRev(),
		"a join recompiles the policy",
	)
	assert.Equal(t, []types.NodeID{2}, after.ListPeerIDs(1))
	assert.Empty(t, after.ListPeerIDs(3), "bob's node is outside alice's ACL")

	// The old snapshot is untouched.
	assert.Empty(t, before.ListPeerIDs(1))
}

func TestWorldGivenNamesStayUnique(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w, _ := testWorld(t)

	a := w.PutNode(*worldNode(1, alice, "100.64.0.1"))
	b := w.PutNode(*worldNode(2, alice, "100.64.0.2"))

	assert.Equal(t, "node", a.GivenName())
	assert.Equal(t, "node-1", b.GivenName())

	_, err := w.SetGivenName(2, "NODE")
	require.ErrorIs(t, err, ErrGivenNameTaken)

	_, err = w.SetGivenName(2, "not a label")
	require.ErrorIs(t, err, ErrGivenNameInvalid)

	_, err = w.SetGivenName(9, "x")
	require.ErrorIs(t, err, ErrNodeNotFound)

	nv, err := w.SetGivenName(2, "laptop")
	require.NoError(t, err)
	assert.Equal(t, "laptop", nv.GivenName())
}

func TestWorldPrimaryKeepsHealthyIncumbent(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	route := netip.MustParsePrefix("10.0.0.0/24")
	router := func(id types.NodeID, ip string) *types.Node {
		n := worldNode(id, alice, ip)
		n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
		n.ApprovedRoutes = []netip.Prefix{route}

		return n
	}

	w, _ := testWorld(t, router(1, "100.64.0.1"), router(2, "100.64.0.2"))

	primary, _ := w.snapshot().PrimaryRouteFor(route)
	assert.Equal(t, types.NodeID(1), primary, "lowest ID wins first")

	w.UpdateNode(1, func(n *types.Node) { n.IsOnline = new(false) })
	primary, _ = w.snapshot().PrimaryRouteFor(route)
	assert.Equal(t, types.NodeID(2), primary, "failover")

	w.UpdateNode(
		1,
		func(n *types.Node) { n.IsOnline = new(true); n.SessionStart = time.Now() },
	)
	primary, _ = w.snapshot().PrimaryRouteFor(route)
	assert.Equal(
		t,
		types.NodeID(2),
		primary,
		"a returning router does not take the prefix back",
	)

	w.UpdateNode(2, func(n *types.Node) { n.Unhealthy = true })
	primary, _ = w.snapshot().PrimaryRouteFor(route)
	assert.Equal(t, types.NodeID(1), primary, "an unhealthy primary hands over")
}

func TestWorldPrimaryRouteCutoff(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1
	route := netip.MustParsePrefix("10.0.0.0/24")

	nodes := types.Nodes{
		worldNode(1, alice, "100.64.0.1"),
		worldNode(2, alice, "100.64.0.2"),
		worldNode(3, alice, "100.64.0.3"),
	}
	for _, n := range nodes[:2] {
		n.Hostinfo.RoutableIPs = []netip.Prefix{route}
		n.ApprovedRoutes = []netip.Prefix{route}
	}

	w, _ := testWorld(t, nodes...)

	for _, tt := range []struct {
		name    string
		id      types.NodeID
		update  UpdateNodeFunc
		primary types.NodeID
		changed bool
	}{
		{
			"unrelated endpoint",
			3,
			func(n *types.Node) {
				n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641")}
			},
			1,
			false,
		},
		{
			"router endpoint",
			1,
			func(n *types.Node) {
				n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:41641")}
			},
			1,
			false,
		},
		{
			"unhealthy backup",
			2,
			func(n *types.Node) { n.Unhealthy = true },
			1,
			false,
		},
		{
			"retain unhealthy incumbent",
			1,
			func(n *types.Node) { n.Unhealthy = true },
			1,
			false,
		},
		{
			"healthy backup takes over",
			2,
			func(n *types.Node) { n.Unhealthy = false },
			2,
			true,
		},
		{
			"endpoint after failover",
			3,
			func(n *types.Node) {
				n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.3:41641")}
			},
			2,
			false,
		},
		{
			"older session recovers its primary",
			1,
			func(n *types.Node) { n.Unhealthy = false },
			1,
			true,
		},
		{
			"withdraw standby approval",
			2,
			func(n *types.Node) { n.ApprovedRoutes = nil },
			1,
			false,
		},
		{
			"withdraw final advertisement",
			1,
			func(n *types.Node) { n.Hostinfo.RoutableIPs = nil },
			0,
			true,
		},
		{
			"restore advertisement",
			1,
			func(n *types.Node) { n.Hostinfo.RoutableIPs = []netip.Prefix{route} },
			1,
			true,
		},
		{
			"withdraw final approval",
			1,
			func(n *types.Node) { n.ApprovedRoutes = nil },
			0,
			true,
		},
		{
			"restore final approval",
			1,
			func(n *types.Node) { n.ApprovedRoutes = []netip.Prefix{route} },
			1,
			true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := w.snapshot()
			previous := maps.Clone(before.PrimaryRoutes())

			w.UpdateNode(tt.id, tt.update)

			after := w.snapshot()
			if tt.changed {
				assert.Greater(t, after.PrimariesRev(), before.PrimariesRev())
			} else {
				assert.Equal(
					t,
					before.PrimariesRev(),
					after.PrimariesRev(),
					"equal elections must preserve the cutoff",
				)
			}

			primary, ok := after.PrimaryRouteFor(route)
			assert.Equal(
				t,
				tt.primary != 0,
				ok,
			)
			assert.Equal(
				t,
				tt.primary,
				primary,
			)
			assert.Equal(
				t,
				previous,
				before.PrimaryRoutes(),
				"old snapshots remain immutable",
			)
			assert.Same(
				t,
				after.nodes(),
				after.s.Get(w.primaries).from,
				"equal elections still advance their input cursor",
			)
		})
	}
}

func TestWorldSetUsersRefreshesNodeOwner(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w, users := testWorld(t, worldNode(1, alice, "100.64.0.1"))

	users[0].DisplayName = "Alice A."
	require.NoError(t, w.SetUsers(users))

	nv, _ := w.snapshot().GetNode(1)
	assert.Equal(t, "Alice A.", nv.User().DisplayName())
}

// TestWorldSetUsersRefreshesTheChangedUsersCopies changes one user: every
// node carrying a copy of it is refreshed, a tagged one recording its
// creator and one moved to the user since boot included, and no other
// node is rewritten.
func TestWorldSetUsersRefreshesTheChangedUsersCopies(t *testing.T) {
	alice, bob := &types.User{Name: "alice"}, &types.User{Name: "bob"}
	alice.ID, bob.ID = 1, 2

	tagged := worldNode(3, alice, "100.64.0.3")
	tagged.Tags, tagged.UserID = []string{"tag:srv"}, nil

	w, users := testWorld(
		t,
		worldNode(1, alice, "100.64.0.1"),
		worldNode(2, bob, "100.64.0.2"),
		tagged,
		worldNode(4, bob, "100.64.0.4"),
	)

	w.UpdateNode(4, func(n *types.Node) {
		uid := alice.ID
		n.UserID, n.User = &uid, alice
	})

	before := w.snapshot()

	users[0].DisplayName = "Alice A."
	require.NoError(t, w.SetUsers(users))

	after := w.snapshot()

	for _, id := range []types.NodeID{1, 3, 4} {
		nv, _ := after.GetNode(id)
		assert.Equal(
			t,
			"Alice A.",
			nv.User().DisplayName(),
			"node %d keeps a stale copy",
			id,
		)
	}

	was, _ := before.GetNode(2)
	is, _ := after.GetNode(2)
	assert.True(t, was.SameRender(is), "another user's node is rewritten")
}

// TestWorldNodeWriteTakesTheCurrentUser writes a node carrying a copy of
// its user read before a rename: the stored node must hold the users
// list's copy, as SetUsers refreshes only the nodes of users that change,
// so a stale copy written after it would otherwise stay until the next.
func TestWorldNodeWriteTakesTheCurrentUser(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w, users := testWorld(t, worldNode(1, alice, "100.64.0.1"))

	stale, _ := w.snapshot().GetNode(1)

	users[0].DisplayName = "Alice A."
	require.NoError(t, w.SetUsers(users))

	w.PutNode(*stale.AsStruct())

	nv, _ := w.snapshot().GetNode(1)
	assert.Equal(
		t,
		"Alice A.",
		nv.User().DisplayName(),
		"PutNode stores a stale user copy",
	)

	w.UpdateNode(1, func(n *types.Node) { n.User = stale.AsStruct().User })

	nv, _ = w.snapshot().GetNode(1)
	assert.Equal(
		t,
		"Alice A.",
		nv.User().DisplayName(),
		"UpdateNode stores a stale user copy",
	)
}

func TestWorldFailedCompileKeepsLastPolicy(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w, _ := testWorld(
		t,
		worldNode(1, alice, "100.64.0.1"),
		worldNode(2, alice, "100.64.0.2"),
	)
	good := w.snapshot().Policy()

	// A document only fails to compile on its own; State.SetPolicy refuses
	// it, so this check accepts it to reach the cell.
	_, err := w.SetPolicy(
		[]byte(`{"acls":[{"action":"accept","src":["nohost"],"dst":["*:*"]}]}`),
		func(*Snapshot) error { return nil },
	)
	require.NoError(t, err)

	snap := w.snapshot()
	require.Error(t, snap.PolicyErr())
	assert.Same(t, good, snap.Policy())
}

// createTestNode returns a user-owned node with keys and an IPv4 address
// unique to id.
func createTestNode(id types.NodeID, userID uint, username, hostname string) types.Node {
	ip := netip.MustParseAddr(fmt.Sprintf("100.64.%d.%d", id/256, id%256))
	user := &types.User{Name: username, DisplayName: username}
	user.ID = userID

	return types.Node{
		Approved:       true,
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
	RequireAuditClean(t)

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
	require.Equal(
		t,
		"laptop",
		w.PutNode(n).GivenName(),
	)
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
	w := newTestWorld(
		t,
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

// TestRapidUniqueGivenNameMatchesScan drives generated batches of joins, renames
// and deletes, and row writes that end late or never, and checks every name chosen
// against scanning all nodes and what their rows may have: the name index must see
// the batch's own earlier writes.
func TestRapidUniqueGivenNameMatchesScan(t *testing.T) {
	RequireAuditClean(t)

	pool := []string{"web", "WEB", "web-1", "Web-2", "db", "", "node", "node-1"}

	scan := func(
		nodes *nodeEdit,
		rows map[types.NodeID]map[string]bool,
		self types.NodeID,
		base string,
	) string {
		if base == "" {
			base = fallbackGivenName
		}

		candidate := base

		for i := 1; ; i++ {
			busy := false

			for id, n := range nodes.All() {
				if id != self && strings.EqualFold(n.GivenName, candidate) {
					busy = true
				}
			}

			for id, names := range rows {
				busy = busy || id != self && names[strings.ToLower(candidate)]
			}

			if !busy {
				return candidate
			}

			candidate = base + "-" + strconv.Itoa(i)
		}
	}

	rapid.Check(t, func(rt *rapid.T) {
		w := newTestWorld(t)

		// The names that a row may have though its node has another.
		rows := map[types.NodeID]map[string]bool{}

		for step := range rapid.IntRange(1, 30).Draw(rt, "steps") {
			before := w.snapshot()

			w.update(func(nodes *nodeEdit) {
				for range rapid.IntRange(1, 4).Draw(rt, "batch") {
					id := types.NodeID(rapid.Uint64Range(1, 12).Draw(rt, "id"))

					if rapid.IntRange(0, 4).Draw(rt, "op") == 0 {
						nodes.Delete(id)
						delete(rows, id)

						continue
					}

					base := rapid.SampledFrom(pool).Draw(rt, "base")
					want := scan(nodes, rows, id, base)

					got := uniqueGivenName(nodes, id, base)
					if got != want {
						rt.Errorf(
							"step %d: uniqueGivenName(%d, %q) = %q, scan says %q",
							step,
							id,
							base,
							got,
							want,
						)
					}

					if was, ok := nodes.Get(id); ok &&
						!strings.EqualFold(was.GivenName, got) {
						if rows[id] == nil {
							rows[id] = map[string]bool{}
						}

						rows[id][strings.ToLower(was.GivenName)] = true
					}

					n := createTestNode(id, 1, "alice", got)
					nodes.Set(id, &n)
				}
			})

			// The write of a row takes the node as it was at its start.
			id := types.NodeID(rapid.Uint64Range(1, 12).Draw(rt, "stored"))
			now, there := w.snapshot().GetNode(id)

			stored := now
			if old, ok := before.GetNode(id); ok && rapid.Bool().Draw(rt, "late") {
				stored = old
			}

			if there {
				w.rowStored(stored)

				maps.DeleteFunc(rows[id], func(name string, _ bool) bool {
					return strings.EqualFold(stored.GivenName(), now.GivenName()) ||
						!strings.EqualFold(stored.GivenName(), name)
				})
			}
		}

		for _, n := range w.snapshot().ListNodes().All() {
			w.rowStored(n)
		}

		assert.Empty(rt, w.heldNames())
	})
}

func TestSetGivenName(t *testing.T) {
	w := newTestWorld(
		t,
		createTestNode(1, 1, "alice", "Laptop"),
		createTestNode(2, 1, "alice", "phone"),
	)

	t.Run("free label", func(t *testing.T) {
		view, err := w.SetGivenName(2, "workhorse")
		require.NoError(t, err)
		require.Equal(t, "workhorse", view.GivenName())
	})

	t.Run("own label", func(t *testing.T) {
		view, err := w.SetGivenName(2, "workhorse")
		require.NoError(t, err, "a node's own label is not a collision")
		require.Equal(t, "workhorse", view.GivenName())
	})

	// "Laptop" and "laptop" are one DNS name, so a certificate for one
	// would be valid for the other.
	t.Run("taken ignoring case", func(t *testing.T) {
		_, err := w.SetGivenName(2, "laptop")
		require.ErrorIs(t, err, ErrGivenNameTaken)

		view, _ := w.snapshot().GetNode(2)
		require.Equal(
			t,
			"workhorse",
			view.GivenName(),
			"rejected rename must not mutate state",
		)

		got := w.PutNode(createTestNode(3, 1, "alice", "laptop"))
		require.Equal(t, "laptop-1", got.GivenName())
	})

	t.Run("invalid", func(t *testing.T) {
		for _, bad := range []string{"Joe's Mac", "has space", "-leading", "trailing-", "", "dot.in.label"} {
			_, err := w.SetGivenName(1, bad)
			require.ErrorIsf(
				t,
				err,
				ErrGivenNameInvalid,
				"label %q must reject as invalid",
				bad,
			)
		}
	})

	t.Run("missing node", func(t *testing.T) {
		_, err := w.SetGivenName(999, "something")
		require.ErrorIs(t, err, ErrNodeNotFound)
	})
}

// TestWorldIndex covers the lookups every reader relies on: peers never
// include the node itself, and tagged nodes belong to no user.
func TestWorldIndex(t *testing.T) {
	tagged := createTestNode(4, 1, "user1", "tagged")
	tagged.Tags, tagged.UserID, tagged.User = []string{"tag:srv"}, nil, nil

	snap := newTestWorld(
		t,
		createTestNode(1, 1, "user1", "node1"),
		createTestNode(2, 2, "user2", "node2"),
		createTestNode(3, 1, "user1", "node3"),
		tagged,
	).snapshot()

	assert.Equal(t, 4, snap.ListNodes().Len())
	assert.Equal(t, 2, snap.ListNodesByUser(1).Len())
	assert.Equal(t, 1, snap.ListNodesByUser(2).Len())
	assert.Zero(t, snap.ListNodesByUser(0).Len(), "tagged nodes are owned by no user")

	for _, nv := range snap.ListNodes().All() {
		peers := snap.ListPeerIDs(nv.ID())
		assert.Len(t, peers, 3, "node %d sees every other node", nv.ID())
		assert.NotContains(
			t,
			peers,
			nv.ID(),
			"node %d listed among its own peers",
			nv.ID(),
		)
	}

	assert.Zero(t, newTestWorld(t).snapshot().ListNodes().Len())
}

// TestGetNodesByMachineKey: a machine's nodes come by ID, all of them, also
// several of one user and several tagged ones, whatever order they came in.
func TestGetNodesByMachineKey(t *testing.T) {
	mk := key.NewMachine().Public()
	w := newTestWorld(t)

	require.Empty(t, w.snapshot().GetNodesByMachineKey(mk))

	for _, id := range []types.NodeID{12, 3, 20, 1, 9} {
		n := createTestNode(id, 1, "user1", fmt.Sprintf("node%d", id))
		n.MachineKey = mk

		if id > 9 {
			n.UserID, n.User, n.Tags = nil, nil, []string{"tag:foo"}
		}

		w.PutNode(n)
	}

	w.PutNode(createTestNode(2, 1, "user1", "elsewhere"))

	ids := make([]types.NodeID, 0, 5)
	for _, n := range w.snapshot().GetNodesByMachineKey(mk) {
		ids = append(ids, n.ID())
	}

	require.Equal(t, []types.NodeID{1, 3, 9, 12, 20}, ids)
}

// TestSharedNodeKeyResolvesToNewestNode: rows of an older release can hold one
// node key twice on a machine; the lookup must not depend on map order.
func TestSharedNodeKeyResolvesToNewestNode(t *testing.T) {
	mk, nk := key.NewMachine().Public(), key.NewNode().Public()
	w := newTestWorld(t)

	for id := types.NodeID(1); id <= 8; id++ {
		n := createTestNode(
			id,
			uint(id),
			fmt.Sprintf("user%d", id),
			fmt.Sprintf("node%d", id),
		)
		n.MachineKey, n.NodeKey = mk, nk
		w.PutNode(n)

		got, ok := w.snapshot().GetNodeByNodeKey(nk)
		require.True(t, ok)
		require.Equal(t, id, got.ID())
	}
}

// nodeKeyIndexMismatch describes where snap's NodeKey index disagrees with
// its node list, or returns "" when every listed node, and nothing else, is
// indexed.
func nodeKeyIndexMismatch(snap *Snapshot) string {
	idx := snap.index()
	if keys := idx.byNodeKey.Groups.Len(); keys != len(idx.all.get()) {
		return fmt.Sprintf(
			"index holds %d keys, list holds %d nodes",
			keys,
			len(idx.all.get()),
		)
	}

	for _, nv := range idx.all.get() {
		got, ok := snap.GetNodeByNodeKey(nv.NodeKey())
		if !ok {
			return fmt.Sprintf("node %d: key not indexed", nv.ID())
		}

		if got.ID() != nv.ID() {
			return fmt.Sprintf("node %d: key indexed to node %d", nv.ID(), got.ID())
		}
	}

	return ""
}

// TestWorldNodeKeyIndexMatchesNodes pins the index DERP admission reads:
// every published snapshot indexes exactly its nodes' keys, and a key
// rotated away or deleted stops resolving, also on writes the policy
// ignores.
func TestWorldNodeKeyIndexMatchesNodes(t *testing.T) {
	n1 := createTestNode(1, 1, "user1", "node1")
	n2 := createTestNode(2, 1, "user1", "node2")
	n3 := createTestNode(3, 2, "user2", "node3")
	w := newTestWorld(t, n1, n2, n3)

	// Readers load snapshots while the writes below publish them, so a torn
	// or stale index surfaces here and under -race.
	var (
		firstMismatch atomic.Pointer[string]
		stop          atomic.Bool
		readers       sync.WaitGroup
	)

	for range 4 {
		readers.Go(func() {
			for !stop.Load() {
				if msg := nodeKeyIndexMismatch(w.snapshot()); msg != "" {
					firstMismatch.CompareAndSwap(nil, &msg)
				}
			}
		})
	}

	stopReaders := func() {
		stop.Store(true)
		readers.Wait()
	}
	t.Cleanup(stopReaders)

	requireResolves := func(k key.NodePublic, want types.NodeID) {
		t.Helper()

		nv, ok := w.snapshot().GetNodeByNodeKey(k)
		require.True(t, ok, "key of node %d must resolve", want)
		require.Equal(t, want, nv.ID())
	}

	requireRefused := func(k key.NodePublic) {
		t.Helper()

		_, ok := w.snapshot().GetNodeByNodeKey(k)
		require.False(t, ok, "key must not resolve")
	}

	requireResolves(n1.NodeKey, 1)
	requireResolves(n2.NodeKey, 2)
	requireResolves(n3.NodeKey, 3)

	before := w.snapshot()

	// Repeat the rotation so the readers overlap many publishes.
	current := n1.NodeKey
	for range 50 {
		prev := current
		current = key.NewNode().Public()

		_, ok := w.UpdateNode(1, func(n *types.Node) { n.NodeKey = current })
		require.True(t, ok)

		requireRefused(prev)
		requireResolves(current, 1)
	}

	w.UpdateNode(2, func(n *types.Node) { n.Hostname = "node2-renamed" })

	nv, ok := w.snapshot().GetNodeByNodeKey(n2.NodeKey)
	require.True(t, ok)
	require.Equal(
		t,
		"node2-renamed",
		nv.Hostname(),
		"a payload write must republish the indexed view",
	)

	require.Equal(
		t,
		before.PeersRev(),
		w.snapshot().PeersRev(),
		"rotation and payload writes must not rebuild the peer map",
	)

	w.DeleteNode(3)
	requireRefused(n3.NodeKey)
	requireResolves(current, 1)
	requireResolves(n2.NodeKey, 2)

	stopReaders()

	if msg := firstMismatch.Load(); msg != nil {
		t.Fatalf("snapshot index disagreed with node list: %s", *msg)
	}

	require.Empty(t, nodeKeyIndexMismatch(w.snapshot()))
}

// TestWorldNonPolicyWritesKeepPolicy covers which node writes recompile the
// policy: only fields it reads, so routine map requests and sessions do not
// pay for a compile and a peer-map build.
func TestWorldNonPolicyWritesKeepPolicy(t *testing.T) {
	route := netip.MustParsePrefix("10.0.0.0/24")

	tests := []struct {
		name    string
		write   func(n *types.Node)
		compile bool
	}{
		{
			name:  "last seen",
			write: func(n *types.Node) { n.LastSeen = new(time.Now()) },
		},
		{
			name:  "node key",
			write: func(n *types.Node) { n.NodeKey = key.NewNode().Public() },
		},
		{
			name:  "online",
			write: func(n *types.Node) { n.IsOnline = new(true) },
		},
		{
			name:  "health",
			write: func(n *types.Node) { n.Unhealthy = true },
		},
		{
			name:  "given name",
			write: func(n *types.Node) { n.GivenName = "renamed" },
		},
		{
			name: "announced only",
			write: func(n *types.Node) {
				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
			},
		},
		{
			name:    "tags",
			compile: true,
			write: func(n *types.Node) {
				n.Tags, n.UserID, n.User = []string{"tag:srv"}, nil, nil
			},
		},
		{
			name:    "address",
			compile: true,
			write: func(n *types.Node) {
				n.IPv4 = new(netip.MustParseAddr("100.64.9.9"))
			},
		},
		{
			name:    "announced and approved",
			compile: true,
			write: func(n *types.Node) {
				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
				n.ApprovedRoutes = []netip.Prefix{route}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newTestWorld(
				t,
				createTestNode(1, 1, "user1", "node1"),
				createTestNode(2, 1, "user1", "node2"),
			)
			before := w.snapshot()

			_, ok := w.UpdateNode(1, tt.write)
			require.True(t, ok)

			after := w.snapshot()
			require.Greater(t, after.Rev(), before.Rev())
			assert.Equal(
				t,
				tt.compile,
				after.PolicyRev() != before.PolicyRev(),
				"policy recompiled",
			)

			if !tt.compile {
				assert.Same(t, before.Policy(), after.Policy())
			}
		})
	}
}

// TestWorldRouterWritesKeepPolicy checks that a router whose route facts
// are skipped when unchanged still recompiles and re-elects when they do
// change, with enough routes to take the set lookups.
func TestWorldRouterWritesKeepPolicy(t *testing.T) {
	routes := make([]netip.Prefix, 0, 40)
	for i := range 40 {
		routes = append(
			routes,
			netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16),
		)
	}

	exits := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	}

	tests := []struct {
		name      string
		write     func(n *types.Node)
		compile   bool
		primaries int
	}{
		{
			name:      "endpoint",
			primaries: 40,
			write: func(n *types.Node) {
				n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641")}
			},
		},
		{
			name:      "approvals reordered",
			primaries: 40,
			write: func(n *types.Node) {
				slices.Reverse(n.ApprovedRoutes)
			},
		},
		{
			name:      "offline retains approved announced fallback",
			primaries: 40,
			write:     func(n *types.Node) { n.IsOnline = new(false) },
		},
		{
			name:      "subnet approval dropped",
			compile:   true,
			primaries: 39,
			write: func(n *types.Node) {
				n.ApprovedRoutes = slices.DeleteFunc(
					n.ApprovedRoutes,
					func(p netip.Prefix) bool { return p == routes[7] },
				)
			},
		},
		{
			name:      "exit approval dropped",
			compile:   true,
			primaries: 40,
			write: func(n *types.Node) {
				n.ApprovedRoutes = slices.DeleteFunc(
					n.ApprovedRoutes,
					func(p netip.Prefix) bool { return p == exits[1] },
				)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			alice := &types.User{Name: "alice"}
			alice.ID = 1

			router := worldNode(2, alice, "100.64.0.2")
			router.Hostinfo.RoutableIPs = slices.Concat(routes, exits)
			router.ApprovedRoutes = slices.Concat(routes, exits)

			w, _ := testWorld(t, worldNode(1, alice, "100.64.0.1"), router)
			before := w.snapshot()
			require.Len(t, before.PrimaryRoutes(), 40)

			_, ok := w.UpdateNode(2, tt.write)
			require.True(t, ok)

			after := w.snapshot()
			assert.Equal(
				t,
				tt.compile,
				after.PolicyRev() != before.PolicyRev(),
				"policy recompiled",
			)
			assert.Len(t, after.PrimaryRoutes(), tt.primaries)
		})
	}
}

// TestWorldUpdateNodesIfRefusedCommitsNothing checks a write whose
// writer-side check refuses every node publishes no snapshot, and one it
// accepts in part stores only the accepted nodes.
func TestWorldUpdateNodesIfRefusedCommitsNothing(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w, _ := testWorld(
		t,
		worldNode(1, alice, "100.64.0.1"),
		worldNode(2, alice, "100.64.0.2"),
	)
	before := w.snapshot()

	offline := func(n *types.Node) { n.IsOnline = new(false) }
	updates := map[types.NodeID]UpdateNodeFunc{1: offline, 2: offline}

	require.False(t, w.UpdateNodesIf(updates, func(*types.Node) bool { return false }))
	assert.Equal(t, before.Rev(), w.snapshot().Rev(), "a refused write must not commit")

	require.True(
		t,
		w.UpdateNodesIf(updates, func(n *types.Node) bool { return n.ID == 1 }),
	)

	after := w.snapshot()
	assert.Equal(t, before.Rev()+1, after.Rev())

	one, _ := after.GetNode(1)
	two, _ := after.GetNode(2)

	assert.False(t, one.Online())
	assert.True(t, two.Online(), "a refused node is left as it is")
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

// Policy shapes for TestRapidWorldPeersMatchFullBuild: a global ACL,
// autogroup:self, and a via grant.
const (
	policyGlobal = `{
		"groups": {"group:a": ["u1@"]},
		"tagOwners": {"tag:srv": ["u1@"]},
		"acls": [
			{"action": "accept", "src": ["group:a"], "dst": ["tag:srv:*"]},
			{"action": "accept", "src": ["u2@"], "dst": ["10.33.0.0/24:*"]}
		]}`

	policyAutogroupSelf = `{
		"acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}]}`

	policyVia = `{
		"tagOwners": {"tag:router": ["u1@"]},
		"grants": [{"src": ["u2@"], "dst": ["10.33.0.0/24"], "ip": ["*"], "via": ["tag:router"]}]}`
)

// TestRapidWorldPeersMatchFullBuild drives random node writes through the world
// and checks after every step that the derived peer map, including one the
// policy-nodes cutoff kept from the previous commit, matches a policy
// compiled from scratch. Divergence means the cutoff skipped a field the
// policy reads.
func TestRapidWorldPeersMatchFullBuild(t *testing.T) {
	RequireAuditClean(t)

	subnet := netip.MustParsePrefix("10.33.0.0/24")

	for _, tc := range []struct {
		name string
		pol  string
	}{
		{name: "global", pol: policyGlobal},
		{name: "autogroup-self", pol: policyAutogroupSelf},
		{name: "via", pol: policyVia},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rapid.Check(t, func(rt *rapid.T) {
				users := []types.User{{Name: "u1"}, {Name: "u2"}}
				users[0].ID, users[1].ID = 1, 2

				nodes := make(types.Nodes, 0, 6)

				for i := 1; i <= 6; i++ {
					u := users[i%2]
					n := createTestNode(
						types.NodeID(i),
						u.ID,
						u.Name,
						fmt.Sprintf("n%d", i),
					)
					nodes = append(nodes, &n)
				}

				w, err := newWorld(nodes, users, []byte(tc.pol), types.DNSView{})
				if err != nil {
					rt.Fatalf("world: %v", err)
				}

				steps := rapid.IntRange(1, 20).Draw(rt, "steps")
				for range steps {
					//nolint:gosec // small test ids
					id := types.NodeID(rapid.IntRange(1, 6).Draw(rt, "id"))
					switch rapid.IntRange(0, 5).Draw(rt, "op") {
					case 0: // payload only
						w.UpdateNode(
							id,
							func(n *types.Node) { n.LastSeen = new(time.Now()) },
						)
					case 1: // tag
						tag := rapid.SampledFrom([]string{"tag:srv", "tag:router"}).
							Draw(rt, "tag")

						w.UpdateNode(id, func(n *types.Node) {
							n.Tags, n.UserID, n.User = []string{tag}, nil, nil
						})
					case 2: // announce + approve subnet
						w.UpdateNode(id, func(n *types.Node) {
							n.Hostinfo = &tailcfg.Hostinfo{
								RoutableIPs: []netip.Prefix{subnet},
							}
							n.ApprovedRoutes = []netip.Prefix{subnet}
						})
					case 3: // drop routes
						w.UpdateNode(id, func(n *types.Node) { n.ApprovedRoutes = nil })
					case 4: // online flip
						w.UpdateNode(
							id,
							func(n *types.Node) { n.IsOnline = new(!n.Online()) },
						)
					case 5: // endpoint
						w.UpdateNode(id, func(n *types.Node) {
							n.Endpoints = []netip.AddrPort{
								netip.MustParseAddrPort("192.0.2.1:41641"),
							}
						})
					}

					checkPeersMatchFullBuild(rt, w.snapshot())
				}
			})
		})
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

// TestPolicyCachesSurviveStaleView asks the newly compiled policy about a
// node through a view taken before the write that compiled it, as a caller
// holding an older view does. That answer must not be cached under the
// node's ID, or the fresh view keeps getting it.
func TestPolicyCachesSurviveStaleView(t *testing.T) {
	subnet := netip.MustParsePrefix("10.33.0.0/24")

	pol := `{
		"tagOwners": {"tag:srv": ["u1@"]},
		"acls": [{"action": "accept", "src": ["u2@"], "dst": ["10.33.0.0/24:*"]}],
		"ssh": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self"], "users": ["root"]}]
	}`

	tests := []struct {
		name   string
		mutate func(n *types.Node)
		// probe reports a property of node 1's policy artefact that the
		// write flips from !want to want.
		probe func(pm *policyv2.PolicyManager, view types.NodeView) (bool, error)
		want  bool
	}{
		{
			name: "filter after route approval",
			mutate: func(n *types.Node) {
				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{subnet}}
				n.ApprovedRoutes = []netip.Prefix{subnet}
			},
			probe: func(pm *policyv2.PolicyManager, view types.NodeView) (bool, error) {
				rules, err := pm.FilterForNode(view)
				if err != nil {
					return false, err
				}

				for _, r := range rules {
					for _, d := range r.DstPorts {
						if d.IP == subnet.String() {
							return true, nil
						}
					}
				}

				return false, nil
			},
			want: true,
		},
		{
			// A tagged node is outside autogroup:self, so tagging it must
			// drop its SSH rules.
			name: "ssh after tagging",
			mutate: func(n *types.Node) {
				n.Tags, n.UserID, n.User = []string{"tag:srv"}, nil, nil
			},
			probe: func(pm *policyv2.PolicyManager, view types.NodeView) (bool, error) {
				sshPol, err := pm.SSHPolicy("", view)
				if err != nil {
					return false, err
				}

				return sshPol != nil && len(sshPol.Rules) > 0, nil
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			users := []types.User{{Name: "u1"}, {Name: "u2"}}
			users[0].ID, users[1].ID = 1, 2

			// Node 3 shares node 1's user so autogroup:self has a source
			// for node 1 once node 1 itself is tagged away.
			owners := []int{0, 1, 0}
			nodes := make(types.Nodes, 0, len(owners))

			for i, o := range owners {
				//nolint:gosec // small test ids
				n := createTestNode(
					types.NodeID(i+1),
					users[o].ID,
					users[o].Name,
					fmt.Sprintf("n%d", i+1),
				)
				nodes = append(nodes, &n)
			}

			w, err := newWorld(nodes, users, []byte(pol), types.DNSView{})
			require.NoError(t, err)

			before, ok := w.snapshot().GetNode(1)
			require.True(t, ok)

			pm, ok := w.snapshot().Policy().(*policyv2.PolicyManager)
			require.True(t, ok, "test sanity: a v2 policy")

			got, err := tt.probe(pm, before)
			require.NoError(t, err)
			require.NotEqual(
				t,
				tt.want,
				got,
				"precondition: the write must flip the probed artefact",
			)

			after, ok := w.UpdateNode(1, tt.mutate)
			require.True(t, ok)

			pm, ok = w.snapshot().Policy().(*policyv2.PolicyManager)
			require.True(t, ok, "test sanity: a v2 policy")

			_, err = tt.probe(pm, before)
			require.NoError(t, err)

			got, err = tt.probe(pm, after)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got, "the policy must answer for the written node")
		})
	}
}

// TestWorldGroupCommitsQueuedWrites queues writes behind a stalled commit
// and checks they land together: one more commit, so one policy compile,
// for the whole burst.
func TestWorldGroupCommitsQueuedWrites(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w, _ := testWorld(t, worldNode(1, alice, "100.64.0.1"))
	before := w.snapshot().Rev()

	entered, release := make(chan struct{}), make(chan struct{})

	go w.UpdateNode(1, func(*types.Node) {
		close(entered)
		<-release
	})

	<-entered

	const burst = 10

	var wg sync.WaitGroup

	for i := range burst {
		wg.Go(func() {
			//nolint:gosec // small test IDs
			w.PutNode(
				*worldNode(types.NodeID(i+2), alice, fmt.Sprintf("100.64.0.%d", i+2)),
			)
		})
	}

	require.Eventually(t, func() bool {
		w.writeMu.Lock()
		defer w.writeMu.Unlock()

		return len(w.writes) == burst
	}, 5*time.Second, time.Millisecond)

	close(release)
	wg.Wait()

	after := w.snapshot()
	assert.Equal(
		t,
		before+2,
		after.Rev(),
		"the stalled write and the burst commit once each",
	)
	assert.Equal(
		t,
		burst+1,
		after.ListNodes().Len(),
	)
	assert.Len(t, after.ListPeerIDs(1), burst)
}

func viaElectionWorld(tb testing.TB, scopes int, affected bool) *world {
	tb.Helper()

	alice := &types.User{Name: "alice"}
	alice.ID = 1
	ordinary, scoped := netip.MustParsePrefix(
		"10.1.0.0/24",
	), netip.MustParsePrefix(
		"10.2.0.0/24",
	)
	nodes := make(types.Nodes, 0, 5)

	for i := range 5 {
		n := worldNode(types.NodeID(i+1), alice, fmt.Sprintf("100.64.0.%d", i+1))
		if i < 4 {
			route := ordinary
			if i >= 2 {
				route = scoped
				n.Tags, n.UserID = []string{"tag:via"}, nil
			} else if affected {
				n.Tags, n.UserID = []string{"tag:target"}, nil
			}

			n.Hostinfo.RoutableIPs = []netip.Prefix{route}
			n.ApprovedRoutes = []netip.Prefix{route}
		}

		nodes = append(nodes, n)
	}

	grants := make([]string, scopes)
	for i := range grants {
		grants[i] = `{"src":["100.64.0.5"],"dst":["10.2.0.0/24"],"ip":["*"],"via":["tag:via"]}`
	}

	if affected {
		grants = append(
			grants,
			`{"src":["100.64.0.5"],"dst":["10.1.0.0/24"],"ip":["*"],"via":["tag:target"]}`,
		)
	}

	w, err := newWorld(
		nodes,
		[]types.User{*alice},
		[]byte(
			`{"tagOwners":{"tag:via":["alice@"],"tag:target":["alice@"]},"grants":[`+strings.Join(
				grants,
				",",
			)+`]}`,
		),
		types.DNSView{},
	)
	require.NoError(tb, err)
	require.Len(tb, w.snapshot().PrimaryRoutes(), 2)

	return w
}

func changeViaElectionHealth(w *world, affected bool) *Snapshot {
	return w.update(func(e *nodeEdit) {
		n, _ := e.Get(2)
		n = n.Clone()
		n.Unhealthy = !n.Unhealthy
		e.Set(2, n)

		if affected {
			other, _ := e.Get(1)
			other = other.Clone()
			other.Unhealthy = !other.Unhealthy
			e.Set(1, other)
		}
	})
}

func TestWorldViaElectionAllocationGrowth(t *testing.T) {
	for _, affected := range []bool{false, true} {
		t.Run(fmt.Sprintf("affected=%t", affected), func(t *testing.T) {
			allocations := make([]float64, 0, 2)

			for _, scopes := range []int{1, 128} {
				w := viaElectionWorld(t, scopes, affected)
				before := w.snapshot()
				after := changeViaElectionHealth(w, affected)
				oldNode, _ := before.nodes().Get(2)
				newNode, _ := after.nodes().Get(2)

				require.False(t, oldNode.Unhealthy)
				require.True(t, newNode.Unhealthy)
				require.Equal(t, before.PolicyRev(), after.PolicyRev())

				if !affected {
					require.Equal(t, before.PrimariesRev(), after.PrimariesRev())
				}

				allocations = append(
					allocations,
					testing.AllocsPerRun(
						20,
						func() { changeViaElectionHealth(w, affected) },
					),
				)

				require.Equal(
					t,
					map[netip.Prefix]types.NodeID{
						netip.MustParsePrefix("10.1.0.0/24"): 1,
						netip.MustParsePrefix("10.2.0.0/24"): 3,
					},
					before.PrimaryRoutes(),
					"old snapshot retains its elections",
				)

				if !affected {
					require.Equal(t, before.PrimaryRoutes(), w.snapshot().PrimaryRoutes())
				}
			}

			t.Logf(
				"scopes=1 %.0f allocs/write; scopes=128 %.0f allocs/write",
				allocations[0],
				allocations[1],
			)
			assert.LessOrEqual(
				t,
				allocations[1],
				allocations[0]+32,
				"unrelated via scopes must not be rebuilt on a health write",
			)
		})
	}
}

// TestWorldViaElectionRecompileScopes joins a node unrelated to every via
// scope and checks the same-document recompile keeps every winner and wakes
// none of their viewers.
func TestWorldViaElectionRecompileScopes(t *testing.T) {
	for _, scopes := range []int{1, 128} {
		t.Run(fmt.Sprintf("scopes=%d", scopes), func(t *testing.T) {
			w := viaElectionWorld(t, scopes, false)
			before := w.snapshot()

			alice := &types.User{Name: "alice"}
			alice.ID = 1

			w.update(func(e *nodeEdit) { e.Set(7, worldNode(7, alice, "100.64.0.7")) })
			after := w.snapshot()

			require.Greater(
				t,
				after.PolicyRev(),
				before.PolicyRev(),
				"the join recompiles the policy",
			)
			require.Equal(
				t,
				before.PrimariesRev(),
				after.PrimariesRev(),
				"an unrelated join must not move the election",
			)
			require.Equal(
				t,
				before.PrimaryRoutes(),
				after.PrimaryRoutes(),
			)

			was := before.s.Get(w.primaries).via
			require.Empty(
				t,
				after.s.Get(w.primaries).via.ChangedNodes(was),
				"an unrelated join must not change via winners",
			)
			require.False(
				t,
				after.Since(before).Global,
				"an unrelated join must not broadcast",
			)
		})
	}
}

// TestWorldTouchedNoMoveClones pins the touched-prefix commit that elects
// the same winner structurally: it must not clone the routes map, and a
// commit that moves a winner clones it exactly once. An allocation bound
// cannot tell those apart from unrelated commit cost; the clone count can.
func TestWorldTouchedNoMoveClones(t *testing.T) {
	w := viaElectionWorld(t, 1, false)
	before := w.snapshot()

	// Toggling the spare 10.1 router touches its prefix but keeps the
	// primary: node 1 keeps the route.
	after := changeViaElectionHealth(w, false)
	require.Equal(
		t,
		before.PrimaryRoutes(),
		after.PrimaryRoutes(),
		"the toggle moves no winner",
	)

	clones := w.routesClones.Load()

	changeViaElectionHealth(w, false)
	assert.Equal(
		t,
		clones,
		w.routesClones.Load(),
		"a touched commit that moves no winner clones no routes map",
	)

	// Failing over moves the winner: the map is cloned for the change,
	// whatever the number of touched prefixes. The latch clones once.
	route := netip.MustParsePrefix("10.2.0.0/24")

	clones = w.routesClones.Load()

	w.UpdateNode(3, func(n *types.Node) { n.IsOnline = new(false) })
	require.Equal(
		t,
		types.NodeID(4),
		w.snapshot().PrimaryRoutes()[route],
		"the failover moves the winner",
	)
	assert.Equal(
		t,
		clones+1,
		w.routesClones.Load(),
		"a commit that moves a winner clones the routes map exactly once",
	)

	// Two winners moving in one commit share the latch: still one clone.
	double := w.snapshot()

	clones = w.routesClones.Load()

	w.update(func(e *nodeEdit) {
		for _, id := range []types.NodeID{1, 4} {
			n, _ := e.Get(id)
			c := n.Clone()
			c.IsOnline = new(false)
			e.Set(id, c)
		}
	})
	moved := w.snapshot()
	require.NotEqual(
		t,
		double.PrimaryRoutes(),
		moved.PrimaryRoutes(),
		"the double failover moves two winners",
	)
	assert.Equal(
		t,
		clones+1,
		w.routesClones.Load(),
		"a commit that moves many winners clones the routes map once",
	)
}

// TestWorldCountersAreWorldOwned pins the isolation the strict-delta
// oracles above rely on: one world's writers never move another world's
// counters, so a test's deltas are its own however many worlds run.
func TestWorldCountersAreWorldOwned(t *testing.T) {
	a := viaElectionWorld(t, 1, false)
	a.batchTimeout = time.Millisecond

	b := viaElectionWorld(t, 1, false)

	aClones, aStores := a.routesClones.Load(), a.outageStores.Load()
	bClones, bStores := b.routesClones.Load(), b.outageStores.Load()

	// A failover on a clones its routes map and stores its outage state.
	a.UpdateNode(3, func(n *types.Node) { n.IsOnline = new(false) })

	assert.Greater(
		t,
		a.routesClones.Load(),
		aClones,
		"the failover clones a's routes map",
	)
	assert.Greater(
		t,
		a.outageStores.Load(),
		aStores,
		"the gated write stores a's outage state",
	)
	assert.Equal(
		t,
		bClones,
		b.routesClones.Load(),
		"no other world's clone can move a test's delta",
	)
	assert.Equal(
		t,
		bStores,
		b.outageStores.Load(),
		"no other world's store can move a test's delta",
	)
}

// TestWorldGateCostProfile pins the gate's cost at the gate itself: the
// only difference between the two arms is the changed node's route shape,
// so the bound guards the gate's own budget — the ordered compare and
// the policy-fact walk — not the commit around it. The routed router
// carries many approved routes, so a shape that materializes election
// routes on the equal path — the cost the gate lost once — widens the
// difference well past a one-alloc margin.
func TestWorldGateCostProfile(t *testing.T) {
	w := viaElectionWorld(t, 1, false)

	pair := func(id types.NodeID, change func(n *types.Node)) (*nodeMap, *nodeMap) {
		t.Helper()

		before := w.snapshot().nodes()
		w.UpdateNode(id, change)

		return before, w.snapshot().nodes()
	}

	// Amplify the router's approved set: materializing it must cost more
	// than the fixture's one-alloc margin.
	w.UpdateNode(3, func(n *types.Node) {
		prefixes := make([]netip.Prefix, 64)
		for i := range prefixes {
			prefixes[i] = netip.MustParsePrefix(fmt.Sprintf("10.64.%d.0/24", i))
		}

		n.Hostinfo.RoutableIPs = prefixes
		n.ApprovedRoutes = prefixes
	})

	routedBefore, routedAfter := pair(3, func(n *types.Node) {
		n.Endpoints = []netip.AddrPort{
			netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 1),
		}
	})
	plainBefore, plainAfter := pair(5, func(n *types.Node) {
		n.Endpoints = []netip.AddrPort{
			netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 1),
		}
	})

	routed := testing.AllocsPerRun(
		20,
		func() { electionInputChanged(routedBefore, routedAfter) },
	)
	routeless := testing.AllocsPerRun(
		20,
		func() { electionInputChanged(plainBefore, plainAfter) },
	)
	t.Logf("gate cost: routed %.0f, route-less %.0f allocs/call", routed, routeless)

	// An endpoint write keeps a router's route facts, so the gate builds no
	// route list for it and costs what it does for a route-less node.
	assert.LessOrEqual(
		t,
		routed,
		routeless,
		"the gate builds route lists for a write that kept the route facts",
	)
}

// TestWorldRoutedWriteCostProfile is a routed-cost smoke over the whole
// commit path: an endpoint write on a router must cost about what one on a
// route-less node does. The gate's own cost is pinned directly by
// [TestWorldGateCostProfile]; this test guards the rest of the routed
// commit path.
func TestWorldRoutedWriteCostProfile(t *testing.T) {
	w := viaElectionWorld(t, 1, false)
	w.batchTimeout = time.Millisecond

	endpoint := func(id types.NodeID) {
		t.Helper()

		w.UpdateNode(id, func(n *types.Node) {
			n.Endpoints = []netip.AddrPort{
				netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 1),
			}
		})
	}

	// Warm both shapes: the first commit builds the policy and the peers.
	endpoint(3)
	endpoint(5)

	routed := testing.AllocsPerRun(20, func() { endpoint(3) })
	routeless := testing.AllocsPerRun(20, func() { endpoint(5) })
	t.Logf(
		"routed write cost: %.0f routed, %.0f route-less allocs/write",
		routed,
		routeless,
	)

	// A router's endpoint write keeps its route facts, so it costs about
	// what a route-less node's does; the margin absorbs the routed node's
	// larger render inputs, not route lists rebuilt per write.
	assert.LessOrEqual(
		t,
		routed-routeless,
		float64(4),
		"a routed endpoint write rebuilds what its route facts kept",
	)
}

func TestWorldViaIrrelevantElectionAllocationGrowth(t *testing.T) {
	for _, destination := range []string{"10.2.0.0/24", "autogroup:internet"} {
		t.Run(destination, func(t *testing.T) {
			allocations := make([]float64, 0, 2)

			for _, scopes := range []int{1, 128} {
				alice := &types.User{ID: 1, Name: "alice"}
				route := netip.MustParsePrefix("10.1.0.0/24")
				nodes := make(types.Nodes, 0, 4)

				for i := range 4 {
					n := worldNode(
						types.NodeID(i+1),
						alice,
						fmt.Sprintf("100.64.0.%d", i+1),
					)
					if i < 3 {
						n.Hostinfo.RoutableIPs = []netip.Prefix{route}

						n.ApprovedRoutes = []netip.Prefix{route}
						if i > 0 {
							n.Tags, n.UserID = []string{"tag:via"}, nil
						}
					}

					nodes = append(nodes, n)
				}

				grants := make([]string, scopes)
				for i := range grants {
					grants[i] = fmt.Sprintf(
						`{"src":["100.64.0.4"],"dst":[%q],"ip":["*"],"via":["tag:via"]}`,
						destination,
					)
				}

				w, err := newWorld(
					nodes,
					[]types.User{*alice},
					[]byte(
						`{"tagOwners":{"tag:via":["alice@"]},"grants":[`+strings.Join(
							grants,
							",",
						)+`]}`,
					),
					types.DNSView{},
				)
				require.NoError(t, err)

				before := w.snapshot()
				require.Equal(
					t,
					map[netip.Prefix]types.NodeID{route: 1},
					before.PrimaryRoutes(),
				)

				changeHealth := func() *Snapshot {
					return w.update(func(e *nodeEdit) {
						first, _ := e.Get(2)
						first = first.Clone()
						first.Unhealthy = !first.Unhealthy
						e.Set(2, first)
						second, _ := e.Get(3)
						second = second.Clone()
						second.Unhealthy = !second.Unhealthy
						e.Set(3, second)
					})
				}
				after := changeHealth()
				oldNode, _ := before.nodes().Get(2)
				newNode, _ := after.nodes().Get(2)

				require.False(t, oldNode.Unhealthy)
				require.True(t, newNode.Unhealthy)
				require.Same(t, before.Policy(), after.Policy())
				assert.Equal(t, before.PolicyRev(), after.PolicyRev())
				assert.Equal(t, before.PrimariesRev(), after.PrimariesRev())
				assert.Empty(
					t,
					after.s.Get(
						w.primaries,
					).via.ChangedNodes(
						before.s.Get(w.primaries).via,
					),
				)
				assert.Empty(
					t,
					after.Since(before).Primaries,
					"irrelevant winners must not wake their viewers",
				)
				assert.Equal(
					t,
					before.PrimaryRoutes(),
					after.PrimaryRoutes(),
					"outside-tag incumbent stays unchanged",
				)

				allocations = append(
					allocations,
					testing.AllocsPerRun(20, func() { changeHealth() }),
				)

				assert.Equal(t, before.PrimariesRev(), w.snapshot().PrimariesRev())
				assert.False(
					t,
					w.snapshot().Since(before).Global,
					"coalesced irrelevant elections must not broadcast",
				)
				assert.Equal(
					t,
					map[netip.Prefix]types.NodeID{route: 1},
					before.PrimaryRoutes(),
					"retained snapshot stays unchanged",
				)
			}

			t.Logf(
				"scopes=1 %.0f allocs/write; scopes=128 %.0f allocs/write",
				allocations[0],
				allocations[1],
			)
			assert.LessOrEqual(
				t,
				allocations[1],
				allocations[0]+32,
				"destination-irrelevant grants must not add election work",
			)
		})
	}
}

func TestWorldViaPolicyLifecycle(t *testing.T) {
	w := viaElectionWorld(t, 1, false)
	route := netip.MustParsePrefix("10.2.0.0/24")
	check := func(snap *Snapshot) error { return snap.PolicyErr() }
	winners := func(snap *Snapshot) []types.NodeID {
		t.Helper()

		viewer, _ := snap.GetNode(5)

		var ids []types.NodeID

		for _, id := range []types.NodeID{3, 4} {
			peer, ok := snap.GetNode(id)
			if ok && slices.Contains(snap.RoutesForPeer(viewer, peer), route) {
				ids = append(ids, id)
			}
		}

		return ids
	}
	initial := w.snapshot()
	require.Equal(t, []types.NodeID{3}, winners(initial))
	w.UpdateNode(3, func(n *types.Node) { n.IsOnline = new(false) })
	failed := w.snapshot()
	require.Equal(t, []types.NodeID{4}, winners(failed))
	w.UpdateNode(
		3,
		func(n *types.Node) { n.IsOnline = new(true); n.SessionStart = time.Now() },
	)

	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w.update(func(e *nodeEdit) { e.Set(6, worldNode(6, alice, "100.64.0.6")) })
	recompiled := w.snapshot()
	require.NotSame(t, initial.Policy(), recompiled.Policy())
	require.Equal(
		t,
		[]types.NodeID{4},
		winners(recompiled),
		"same-document compilation preserves the older surviving session",
	)
	require.Equal(
		t,
		[]types.NodeID{3},
		winners(initial),
		"old policy and election stay bound",
	)

	_, err := w.SetPolicy(
		[]byte(`{"tagOwners":{"tag:via":["alice@"]},"grants":[
		{"src":["100.64.0.5"],"dst":["10.2.0.0/24"],"ip":["tcp:443"],"via":["tag:via"]}]}`),
		check,
	)
	require.NoError(t, err)

	replaced := w.snapshot()
	require.Equal(
		t,
		[]types.NodeID{4},
		winners(replaced),
		"a document keeping the via tags and route keeps the incumbent",
	)

	_, err = w.SetPolicy(
		[]byte(`{"tagOwners":{"tag:via":["alice@"]},"grants":[
		{"src":["100.64.0.6"],"dst":["10.2.0.0/24"],"ip":["tcp:443"],"via":["tag:via"]}]}`),
		check,
	)
	require.NoError(t, err)

	revoked := w.snapshot()
	require.Equal(
		t,
		replaced.PrimariesRev(),
		revoked.PrimariesRev(),
		"same winners keep the election cutoff",
	)
	require.Greater(t, revoked.PolicyRev(), replaced.PolicyRev())
	require.Empty(
		t,
		winners(revoked),
		"equal winners must not retain old source authorization",
	)
	require.Equal(t, []types.NodeID{4}, winners(replaced))

	_, err = w.SetPolicy([]byte(`{"grants":[]}`), check)
	require.NoError(t, err)
	require.Empty(t, winners(w.snapshot()))
	require.Equal(t, []types.NodeID{4}, winners(failed))

	_, err = w.SetPolicy(
		[]byte(`{"tagOwners":{"tag:via":["alice@"]},"grants":[
		{"src":["100.64.0.5"],"dst":["10.2.0.0/24"],"ip":["*"],"via":["tag:via"]}]}`),
		check,
	)
	require.NoError(t, err)
	w.UpdateNode(3, func(n *types.Node) { n.Tags, n.UserID = nil, new(n.User.ID) })
	require.Equal(
		t,
		[]types.NodeID{4},
		winners(w.snapshot()),
		"removed tag revokes candidate eligibility",
	)
	w.update(func(e *nodeEdit) { e.Delete(4) })
	require.Empty(
		t,
		winners(w.snapshot()),
		"empty live election must not use static fallback",
	)
	require.Equal(t, []types.NodeID{4}, winners(failed))
}

// TestWorldViaElectionCoalescedDrop pins pure VIA fallback during one
// coalesced outage: the lowest approving candidate stays mapped until
// approvals are withdrawn, even while no candidate is available.
func TestWorldViaElectionCoalescedDrop(t *testing.T) {
	w := viaElectionWorld(t, 1, false)
	route := netip.MustParsePrefix("10.2.0.0/24")
	before := w.snapshot()

	after := w.update(func(e *nodeEdit) {
		incumbent, _ := e.Get(3)
		incumbent = incumbent.Clone()
		incumbent.IsOnline = new(false)
		e.Set(3, incumbent)

		spare, _ := e.Get(4)
		spare = spare.Clone()
		spare.Unhealthy = true
		e.Set(4, spare)
	})

	viewer, _ := after.GetNode(5)
	router, _ := after.GetNode(3)
	result := after.s.Get(w.primaries).via.ForPeer(viewer, router)

	assert.Contains(
		t,
		result.Include,
		route,
		"main VIA fallback retains the lowest approved candidate during the outage",
	)
	assert.Empty(
		t,
		result.Exclude,
	)
	assert.Empty(
		t,
		after.s.Get(w.primaries).via.ChangedNodes(before.s.Get(w.primaries).via),
		"the fallback winner stays equal across the coalesced availability changes",
	)

	w.UpdateNodes(
		map[types.NodeID]UpdateNodeFunc{
			3: func(n *types.Node) { n.ApprovedRoutes = nil },
			4: func(n *types.Node) { n.ApprovedRoutes = nil },
		},
	)
	removed := w.snapshot()
	viewer, _ = removed.GetNode(5)
	router, _ = removed.GetNode(3)
	result = removed.ViaElection().ForPeer(viewer, router)
	assert.Empty(t, result.Include, "without approvals there is no fallback route")
	assert.Empty(t, result.Exclude)
	assert.Equal(
		t,
		[]types.NodeID{3},
		removed.ViaElection().ChangedNodes(before.ViaElection()),
	)
}

// TestElectionRoutesMatchSubnetRoutes pins the invariant the touched-prefix
// computation and via candidacy both rely on: a node's election routes are
// exactly its announced-and-approved subnet routes, exits aside, with an
// approved-but-unannounced route in none of them.
func TestElectionRoutesMatchSubnetRoutes(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	subnet := netip.MustParsePrefix("10.2.0.0/24")
	unannounced := netip.MustParsePrefix("10.3.0.0/24")
	exits := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	}

	n := worldNode(3, alice, "100.64.0.3")
	n.Tags, n.UserID = []string{"tag:via"}, nil

	n.Hostinfo.RoutableIPs = append([]netip.Prefix{subnet}, exits...)
	n.ApprovedRoutes = append([]netip.Prefix{subnet, unannounced}, exits...)

	w, err := newWorld(
		types.Nodes{n},
		[]types.User{*alice},
		[]byte(`{"tagOwners":{"tag:via":["alice@"]},"grants":[
		{"src":["alice@"],"dst":["10.2.0.0/24"],"ip":["*"],"via":["tag:via"]}]}`),
		types.DNSView{},
	)
	require.NoError(t, err)

	node, _ := w.snapshot().nodes().Get(3)

	assert.Equal(
		t,
		node.SubnetRoutes(),
		electionRoutes(node),
		"election routes are the announced-and-approved subnet routes",
	)
}

// TestWorldOutageStoreSites pins every writer of the outage flag through
// the ordered store: reverting any call site to a raw store leaves the
// count behind, and a change that moves no election stores nothing.
func TestWorldOutageStoreSites(t *testing.T) {
	w := viaElectionWorld(t, 1, false)
	w.batchTimeout = time.Millisecond

	flip := func(id types.NodeID) {
		t.Helper()

		w.update(func(e *nodeEdit) {
			n, _ := e.Get(id)
			c := n.Clone()
			c.Unhealthy = !c.Unhealthy
			e.Set(id, c)
		})
	}

	// A route-less node's availability moves no election, so its flip
	// must not store the outage state at all.
	stores := w.outageStores.Load()

	flip(5)
	assert.Equal(
		t,
		stores,
		w.outageStores.Load(),
		"a route-less flip stores no outage state",
	)

	stores = w.outageStores.Load()

	flip(3)
	assert.Greater(
		t,
		w.outageStores.Load(),
		stores,
		"a gated node write stores the outage state",
	)

	stores = w.outageStores.Load()

	_, err := w.SetPolicy(
		[]byte(`{"grants":[]}`),
		func(s *Snapshot) error { return s.PolicyErr() },
	)
	require.NoError(t, err)
	assert.Greater(
		t,
		w.outageStores.Load(),
		stores,
		"a changed policy stores the outage state",
	)

	stores = w.outageStores.Load()

	require.NoError(t, w.SetUsers([]types.User{{ID: 1, Name: "alice-renamed"}}))
	assert.Greater(
		t,
		w.outageStores.Load(),
		stores,
		"a changed user list stores the outage state",
	)
}

// TestWorldStoreOutageOrdering pins the outage store's guard: a state
// computed from an older snapshot must not overwrite one from a newer
// snapshot, whichever of two concurrent writers finishes first.
func TestWorldStoreOutageOrdering(t *testing.T) {
	w := viaElectionWorld(t, 1, false)
	w.batchTimeout = time.Millisecond

	quiet := w.snapshot()

	w.update(func(e *nodeEdit) {
		for _, id := range []types.NodeID{3, 4} {
			n, _ := e.Get(id)
			n = n.Clone()
			n.Unhealthy = true
			e.Set(id, n)
		}
	})

	outage := w.snapshot()

	require.False(t, hasOutage(quiet))
	require.True(t, hasOutage(outage))

	// A late writer on the old snapshot must not un-arm the outage, and a
	// refused store must not count: only the outage store landed.
	landed := w.outageStores.Load()

	w.storeOutage(outage)
	w.storeOutage(quiet)

	require.True(t, w.inOutage.Load(), "a stale writer must not un-arm the outage")
	assert.Equal(t, landed+1, w.outageStores.Load(), "a refused store does not count")

	// Two concurrent writers, either order: under the guard the newer
	// snapshot's state wins whatever the interleaving, deterministically.
	// (The sequential assert above already fails first without the guard;
	// this block's own value is proving the concurrent stores race-free
	// and the guard ordering holds under contention.)
	var wg sync.WaitGroup

	for range 20 {
		wg.Add(2)

		go func() {
			defer wg.Done()

			w.storeOutage(quiet)
		}()

		go func() {
			defer wg.Done()

			w.storeOutage(outage)
		}()
	}

	wg.Wait()

	require.True(
		t,
		w.inOutage.Load(),
		"the newer snapshot's state wins whatever the order",
	)
}

// TestElectionInputChanged pins the outage gate to the election inputs:
// a change fires it only when a router's prefixes or a policy fact can
// move. A route-less node's availability — a plain client, an exit-only
// router — moves nothing, and neither does an endpoint.
func TestElectionInputChanged(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	route := netip.MustParsePrefix("10.1.0.0/24")
	pol := []byte(`{"tagOwners":{"tag:via":["alice@"]},"grants":[
		{"src":["alice@"],"dst":["10.1.0.0/24"],"ip":["*"],"via":["tag:via"]}]}`)

	router := worldNode(2, alice, "100.64.0.2")
	router.Tags, router.UserID = []string{"tag:via"}, nil
	router.Hostinfo.RoutableIPs = []netip.Prefix{route}
	router.ApprovedRoutes = []netip.Prefix{route}

	route2 := netip.MustParsePrefix("10.1.1.0/24")
	reorderRouter := worldNode(5, alice, "100.64.0.5")
	reorderRouter.Hostinfo.RoutableIPs = []netip.Prefix{route, route2}
	reorderRouter.ApprovedRoutes = []netip.Prefix{route, route2}

	exitOnly := worldNode(4, alice, "100.64.0.4")
	exitOnly.Hostinfo.RoutableIPs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	exitOnly.ApprovedRoutes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}

	nodes := types.Nodes{
		worldNode(1, alice, "100.64.0.1"),
		router,
		exitOnly,
		reorderRouter,
	}

	for _, tt := range []struct {
		name   string
		change func(e *nodeEdit)
		want   bool
	}{
		{
			"routeless availability",
			func(e *nodeEdit) {
				n, _ := e.Get(1)
				c := n.Clone()
				c.IsOnline = new(false)
				e.Set(1, c)
			},
			false,
		},
		{
			"exit-only availability",
			func(e *nodeEdit) {
				n, _ := e.Get(4)
				c := n.Clone()
				c.IsOnline = new(false)
				e.Set(4, c)
			},
			false,
		},
		{
			"router availability",
			func(e *nodeEdit) {
				n, _ := e.Get(2)
				c := n.Clone()
				c.Unhealthy = true
				e.Set(2, c)
			},
			true,
		},
		{
			"router online flip",
			func(e *nodeEdit) {
				n, _ := e.Get(2)
				c := n.Clone()
				c.IsOnline = new(false)
				e.Set(2, c)
			},
			true,
		},
		{
			"join",
			func(e *nodeEdit) { e.Set(3, worldNode(3, alice, "100.64.0.3")) },
			true,
		},
		{
			"leave",
			func(e *nodeEdit) { e.Delete(1) },
			true,
		},
		{
			"tags only",
			func(e *nodeEdit) {
				n, _ := e.Get(2)
				c := n.Clone()
				c.Tags, c.UserID = []string{"tag:other"}, nil
				e.Set(2, c)
			},
			true,
		},
		{
			"endpoint only",
			func(e *nodeEdit) {
				n, _ := e.Get(2)
				c := n.Clone()
				c.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1")}
				e.Set(2, c)
			},
			false,
		},
		{
			"route reorder only",
			func(e *nodeEdit) {
				n, _ := e.Get(5)
				c := n.Clone()
				c.Hostinfo.RoutableIPs = []netip.Prefix{route2, route}
				e.Set(5, c)
			},
			true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w, err := newWorld(
				slices.Clone(nodes),
				[]types.User{*alice},
				pol,
				types.DNSView{},
			)
			require.NoError(t, err)

			before := w.snapshot().nodes()
			w.update(tt.change)
			after := w.snapshot().nodes()

			// The gate is a fused copy of the two walks below; it has
			// drifted once. Each row pins it to their union, not just to
			// the table: the ordered route compare catches a same-set
			// reorder that [types.NodeView.HasPolicyChange] (order-
			// insensitive on routes) does not.
			want := len(electionPrefixes(before, after)) > 0 ||
				policyFactsChanged(before, after)
			require.Equal(t, tt.want, want, "the table's expected value is the union's")
			assert.Equal(
				t,
				want,
				electionInputChanged(before, after),
				"the fused gate equals the walks it fused",
			)
		})
	}
}

// TestWorldViaElectionOutageRefresh checks the linger follows the outage
// state when nothing the availability diff sees changed: a policy document
// replacement and a tag revocation can both end an outage without touching
// online state, health or routes.
func TestWorldViaElectionOutageRefresh(t *testing.T) {
	// An untagged router keeps the global election healthy, so only the
	// via scope can be in outage.
	setup := func() *world {
		w := viaElectionWorld(t, 1, false)
		w.batchTimeout = time.Millisecond

		alice := &types.User{Name: "alice"}
		alice.ID = 1

		plain := worldNode(7, alice, "100.64.0.7")
		plain.Hostinfo.RoutableIPs = []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24")}
		plain.ApprovedRoutes = []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24")}

		w.update(func(e *nodeEdit) { e.Set(7, plain) })

		return w
	}

	unhealthyBoth := func(w *world) *Snapshot {
		return w.update(func(e *nodeEdit) {
			for _, id := range []types.NodeID{3, 4} {
				n, _ := e.Get(id)
				n = n.Clone()
				n.Unhealthy = true
				e.Set(id, n)
			}
		})
	}

	t.Run("policy replacement", func(t *testing.T) {
		w := setup()

		require.True(t, hasOutage(unhealthyBoth(w)))
		require.True(t, w.inOutage.Load(), "the via outage arms the linger")

		_, err := w.SetPolicy(
			[]byte(`{"grants":[]}`),
			func(s *Snapshot) error { return s.PolicyErr() },
		)
		require.NoError(t, err)

		require.False(
			t,
			hasOutage(w.snapshot()),
			"the scope is gone",
		)
		require.False(
			t,
			w.inOutage.Load(),
			"a policy-only commit refreshes the outage state",
		)
	})

	t.Run("tag revocation", func(t *testing.T) {
		w := setup()

		require.True(t, hasOutage(unhealthyBoth(w)))
		require.True(t, w.inOutage.Load(), "the via outage arms the linger")

		w.update(func(e *nodeEdit) {
			for _, id := range []types.NodeID{3, 4} {
				n, _ := e.Get(id)
				n = n.Clone()
				n.Tags, n.UserID = nil, new(n.User.ID)
				e.Set(id, n)
			}
		})

		require.False(t, hasOutage(w.snapshot()), "no candidate carries the tag")
		require.False(t, w.inOutage.Load(), "a tag-only write refreshes the outage state")
	})
}

// TestWorldViaElectionOutage arms the outage linger for a via scope: with
// the global election healthy through an untagged router, both of a scope's
// tagged routers going unhealthy is still an outage, because the routers
// coming back should be elected together.
func TestWorldViaElectionOutage(t *testing.T) {
	w := viaElectionWorld(t, 1, false)
	route := netip.MustParsePrefix("10.2.0.0/24")

	alice := &types.User{Name: "alice"}
	alice.ID = 1

	plain := worldNode(7, alice, "100.64.0.7")
	plain.Hostinfo.RoutableIPs = []netip.Prefix{route}
	plain.ApprovedRoutes = []netip.Prefix{route}

	w.update(func(e *nodeEdit) { e.Set(7, plain) })

	before := w.snapshot()
	require.False(t, hasOutage(before), "sanity: every global primary is healthy")

	after := w.update(func(e *nodeEdit) {
		for _, id := range []types.NodeID{3, 4} {
			n, _ := e.Get(id)
			n = n.Clone()
			n.Unhealthy = true
			e.Set(id, n)
		}
	})

	require.True(
		t,
		hasOutage(after),
		"a via scope whose routers are all unavailable is an outage",
	)
}

// TestWorldViaElectionAudit runs the via election under the policy audit
// and checks the from-scratch reference agrees with every incremental
// election: no audit failures across joins, failovers, sticky recovery and
// deletions.
func TestWorldViaElectionAudit(t *testing.T) {
	envknob.SetenvForTest(t, "HEADSCALE_DEBUG_POLICY_AUDIT", "true")

	w := viaElectionWorld(t, 1, false)
	route := netip.MustParsePrefix("10.2.0.0/24")
	failures, runs := PolicyAuditFailures(), PolicyAuditRuns()

	alice := &types.User{Name: "alice"}
	alice.ID = 1

	n := worldNode(6, alice, "100.64.0.6")
	n.Tags, n.UserID = []string{"tag:via"}, nil
	n.Hostinfo.RoutableIPs = []netip.Prefix{route}
	n.ApprovedRoutes = slices.Clone(n.Hostinfo.RoutableIPs)

	w.update(func(e *nodeEdit) { e.Set(6, n) })
	w.UpdateNode(3, func(node *types.Node) { node.IsOnline = new(false) })
	w.UpdateNode(3, func(node *types.Node) { node.IsOnline = new(true) })
	w.UpdateNode(4, func(node *types.Node) { node.IsOnline = new(false) })
	w.update(func(e *nodeEdit) { e.Delete(3) })

	require.Greater(
		t,
		PolicyAuditRuns(),
		runs,
		"every commit electing via routes runs the audit",
	)
	require.Zero(
		t,
		PolicyAuditFailures()-failures,
		"every incremental election must agree with a full one",
	)
	require.Equal(
		t,
		[]types.NodeID{6},
		w.snapshot().s.Get(w.primaries).via.ChangedNodes(nil),
		"the surviving router carries the route",
	)
}

func TestWorldViaElectionHistory(t *testing.T) {
	w := viaElectionWorld(t, 1, false)
	alice := &types.User{Name: "alice"}
	alice.ID = 1
	n := worldNode(6, alice, "100.64.0.6")
	n.Tags, n.UserID = []string{"tag:via"}, nil
	n.Hostinfo.RoutableIPs = []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24")}
	n.ApprovedRoutes = slices.Clone(n.Hostinfo.RoutableIPs)

	w.update(func(e *nodeEdit) { e.Set(6, n) })
	before := w.snapshot()
	w.UpdateNode(3, func(n *types.Node) { n.IsOnline = new(false) })
	first := w.snapshot()
	require.Equal(
		t,
		[]types.NodeID{3, 4},
		first.s.Get(w.primaries).via.ChangedNodes(before.s.Get(w.primaries).via),
	)
	w.UpdateNode(4, func(n *types.Node) { n.IsOnline = new(false) })
	second := w.snapshot()
	require.Equal(
		t,
		[]types.NodeID{3, 6},
		second.s.Get(w.primaries).via.ChangedNodes(before.s.Get(w.primaries).via),
	)
	// Compared end to end: the intermediate winner flipped itself, so the
	// node log names it and its viewers are woken through it; a session
	// that rendered the snapshot between is the hub's to wake again.
	change := second.Since(before)
	require.False(t, change.Global, "coalesced commits are compared end to end")
	require.Subset(
		t,
		change.Nodes,
		[]types.NodeID{3, 4},
		"the intermediate winner is named",
	)

	for i := range 601 {
		w.update(func(e *nodeEdit) {
			for _, id := range []types.NodeID{3, 6} {
				n, _ := e.Get(id)
				n = n.Clone()
				n.IsOnline = new((id == 3) == (i%2 != 0))
				e.Set(id, n)
			}
		})
	}

	current := w.snapshot()

	// Beyond the edit-log retention depth, ChangedNodes falls back to
	// comparing the retained maps.
	require.Equal(
		t,
		[]types.NodeID{4, 6},
		current.s.Get(w.primaries).via.ChangedNodes(first.s.Get(w.primaries).via),
	)
	require.Equal(
		t,
		[]types.NodeID{3, 6},
		current.s.Get(w.primaries).via.ChangedNodes(before.s.Get(w.primaries).via),
	)

	w.UpdateNode(3, func(n *types.Node) { n.IsOnline = new(true) })
	w.UpdateNode(6, func(n *types.Node) { n.IsOnline = new(false) })
	returned := w.snapshot()
	require.Empty(
		t,
		returned.s.Get(w.primaries).via.ChangedNodes(before.s.Get(w.primaries).via),
	)
	require.True(t, returned.Since(before).Global, "commits past the node log are global")

	_, err := w.SetPolicy(
		[]byte(`{"grants":[]}`),
		func(s *Snapshot) error { return s.PolicyErr() },
	)
	require.NoError(t, err)
	require.Equal(
		t,
		[]types.NodeID{3},
		w.snapshot().s.Get(w.primaries).via.ChangedNodes(returned.s.Get(w.primaries).via),
	)
}

// TestWorldViaGrantReordering pins content identity under a reorder: each
// grant's healthy incumbent keeps its route. Positional identity would
// hand each grant the other's winner, which is no candidate of its, and
// elect the lowest IDs instead.
func TestWorldViaGrantReordering(t *testing.T) {
	w := viaElectionWorld(t, 1, true)
	w.UpdateNode(1, func(n *types.Node) { n.IsOnline = new(false) })
	w.UpdateNode(3, func(n *types.Node) { n.IsOnline = new(false) })
	w.UpdateNode(
		1,
		func(n *types.Node) { n.IsOnline = new(true); n.SessionStart = time.Now() },
	)
	w.UpdateNode(
		3,
		func(n *types.Node) { n.IsOnline = new(true); n.SessionStart = time.Now() },
	)
	before := w.snapshot()
	_, err := w.SetPolicy(
		[]byte(`{"tagOwners":{"tag:via":["alice@"],"tag:target":["alice@"]},"grants":[
		{"src":["100.64.0.5"],"dst":["10.1.0.0/24"],"ip":["*"],"via":["tag:target"]},
		{"src":["100.64.0.5"],"dst":["10.2.0.0/24"],"ip":["*"],"via":["tag:via"]}]}`),
		func(s *Snapshot) error { return s.PolicyErr() },
	)
	require.NoError(t, err)

	after := w.snapshot()
	for _, snap := range []*Snapshot{before, after} {
		viewer, _ := snap.GetNode(5)
		for _, id := range []types.NodeID{1, 2, 3, 4} {
			peer, _ := snap.GetNode(id)
			included := snap.s.Get(w.primaries).via.ForPeer(viewer, peer).Include
			want := id == 2 || id == 4
			require.Equal(
				t,
				want,
				len(included) == 1,
				"snapshot %d router %d",
				snap.Rev(),
				id,
			)
		}
	}
}

// TestWorldViaUnrelatedPolicyEditKeepsIncumbent pins election identity
// across documents: an election is its via tags and route, so a policy
// edit that leaves both alone must not hand a healthy incumbent's route
// back to the lowest-ID router.
func TestWorldViaUnrelatedPolicyEditKeepsIncumbent(t *testing.T) {
	envknob.SetenvForTest(t, "HEADSCALE_DEBUG_POLICY_AUDIT", "true")

	w := viaElectionWorld(t, 1, false)
	failures := PolicyAuditFailures()
	route := netip.MustParsePrefix("10.2.0.0/24")
	via := func(snap *Snapshot) *policyv2.ViaRoutes { return snap.s.Get(w.primaries).via }
	winner := func(snap *Snapshot) types.NodeID {
		t.Helper()

		viewer, _ := snap.GetNode(5)

		for _, id := range []types.NodeID{3, 4} {
			peer, _ := snap.GetNode(id)
			if slices.Contains(via(snap).ForPeer(viewer, peer).Include, route) {
				return id
			}
		}

		return 0
	}

	w.UpdateNode(3, func(n *types.Node) { n.IsOnline = new(false) })
	w.UpdateNode(
		3,
		func(n *types.Node) { n.IsOnline = new(true); n.SessionStart = time.Now() },
	)

	before := w.snapshot()
	require.Equal(
		t,
		types.NodeID(4),
		winner(before),
		"the healthy incumbent keeps the route when 3 recovers",
	)

	_, err := w.SetPolicy(
		[]byte(`{"tagOwners":{"tag:via":["alice@"],"tag:target":["alice@"]},"grants":[
		{"src":["100.64.0.1"],"dst":["100.64.0.2"],"ip":["*"]},
		{"src":["100.64.0.5"],"dst":["10.2.0.0/24"],"ip":["*"],"via":["tag:via"]}]}`),
		func(s *Snapshot) error { return s.PolicyErr() },
	)
	require.NoError(t, err)

	after := w.snapshot()
	require.Greater(t, after.PolicyRev(), before.PolicyRev())
	assert.Equal(
		t,
		types.NodeID(4),
		winner(after),
		"an unrelated grant must not restart the via election",
	)
	assert.Empty(t, via(after).ChangedNodes(via(before)), "no winner moved")
	assert.Zero(
		t,
		PolicyAuditFailures()-failures,
		"the carried election must agree with a full one",
	)
}

func BenchmarkWorldViaElection(b *testing.B) {
	for _, affected := range []bool{false, true} {
		for _, scopes := range []int{1, 128} {
			b.Run(
				fmt.Sprintf("affected=%t/scopes=%d", affected, scopes),
				func(b *testing.B) {
					w := viaElectionWorld(b, scopes, affected)
					b.ReportAllocs()

					for b.Loop() {
						changeViaElectionHealth(w, affected)
					}
				},
			)
		}
	}
}

// BenchmarkWorldPrimaryMove measures one HA prefix's election among many
// unchanged prefixes, with the [Snapshot.Since] a consumer derives from
// it. stable touches the prefix without moving its winner; failover
// moves the winner every iteration. The cost should follow the one
// prefix, not the routes around it.
// broadHAWorld is two routers sharing count prefixes, router 2 elected,
// and step, which fails every prefix over to the other router.
func broadHAWorld(tb testing.TB, count int) (*world, func(i int)) {
	tb.Helper()

	alice := &types.User{Name: "alice"}
	alice.ID = 1

	nodes := make(types.Nodes, 0, 2)

	for _, id := range []types.NodeID{2, 3} {
		n := worldNode(id, alice, fmt.Sprintf("100.64.0.%d", id))

		for i := range count {
			prefix := netip.PrefixFrom(
				netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}),
				24,
			)
			n.Hostinfo.RoutableIPs = append(n.Hostinfo.RoutableIPs, prefix)
			n.ApprovedRoutes = append(n.ApprovedRoutes, prefix)
		}

		nodes = append(nodes, n)
	}

	w, err := newWorld(
		nodes,
		[]types.User{*alice},
		[]byte(ownUserPolicy),
		types.DNSView{},
	)
	require.NoError(tb, err)

	step := func(i int) {
		w.update(func(e *nodeEdit) {
			for _, id := range []types.NodeID{2, 3} {
				n, _ := e.Get(id)
				n = n.Clone()
				n.IsOnline = new((id == 3) == (i%2 == 0))
				e.Set(id, n)
			}
		})
	}

	return w, step
}

// TestWorldBroadFailoverMatchesFullBuild fails every prefix of one router
// over to another and back: each router's primaries must be exactly the
// sorted prefixes it won.
func TestWorldBroadFailoverMatchesFullBuild(t *testing.T) {
	const count = 300

	w, step := broadHAWorld(t, count)

	for i := range 4 {
		step(i)

		winner, loser := types.NodeID(3), types.NodeID(2)
		if i%2 == 1 {
			winner, loser = loser, winner
		}

		snap := w.snapshot()
		got := snap.PrimaryRoutesForNode(winner)
		require.Len(t, got, count, "step %d", i)
		require.True(
			t,
			slices.IsSortedFunc(got, netip.Prefix.Compare),
			"step %d: unsorted",
			i,
		)
		require.Empty(t, snap.PrimaryRoutesForNode(loser), "step %d", i)

		for _, p := range got {
			id, ok := snap.PrimaryRouteFor(p)
			require.True(t, ok)
			require.Equal(t, winner, id, "step %d: %s", i, p)
		}
	}
}

// TestPrimaryPatchWorkFollowsNodes moves all of a router's prefixes, and
// one, at two sizes: a patch allocates per node whose list it rebuilds, so
// its allocations must not grow with the prefixes moved. Editing lists
// prefix by prefix grows them, as it shifts each list once per prefix.
//
// It counts allocations, not time: a patch that presizes and shifts lists in
// place would pass. BenchmarkPrimaryPatch covers time; nothing enforces it.
func TestPrimaryPatchWorkFollowsNodes(t *testing.T) {
	allocs := func(count, moved int) float64 {
		p, after, prefixes := primaryPatchCase(count, moved)

		return testing.AllocsPerRun(5, func() { p.patch(after, prefixes, nil) })
	}

	small, large := allocs(64, 64), allocs(4096, 4096)
	assert.LessOrEqual(
		t,
		large,
		small,
		"a broad move allocates per prefix: %v at 4096 vs %v at 64",
		large,
		small,
	)
	assert.LessOrEqual(
		t,
		allocs(4096, 1),
		allocs(64, 1),
		"a one-prefix move allocates with the list it leaves",
	)

	// The moved prefixes land in order, old lists untouched.
	p, after, prefixes := primaryPatchCase(300, 120)
	held := slices.Clone(p.byNode[1])
	next := p.patch(after, prefixes, nil)
	require.Equal(t, held, p.byNode[1], "the patch edited a published list")
	require.Equal(t, prefixes, next.byNode[2])
	require.Equal(t, held[120:], next.byNode[1])
}

// TestMergePrefixesIgnoresAbsentDrops pins that a drop the list lacks is
// ignored, not a panic from the capacity hint going negative.
func TestMergePrefixesIgnoresAbsentDrops(t *testing.T) {
	has := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	drop := []netip.Prefix{
		netip.MustParsePrefix("10.0.1.0/24"),
		netip.MustParsePrefix("10.0.2.0/24"),
		netip.MustParsePrefix("10.0.3.0/24"),
	}

	require.NotPanics(t, func() {
		require.Equal(t, has, mergePrefixes(has, drop, nil))
	})
}

// BenchmarkPrimaryPatch moves k prefixes off a router holding count: the
// patch's cost must follow the prefixes moved, a one-prefix move off a large
// router included, and never their square.
func BenchmarkPrimaryPatch(b *testing.B) {
	for _, tc := range []struct{ count, moved int }{{10000, 1}, {10000, 16}, {10000, 10000}, {1000, 1000}} {
		b.Run(
			fmt.Sprintf("prefixes=%d/moved=%d", tc.count, tc.moved),
			func(b *testing.B) {
				p, after, moved := primaryPatchCase(tc.count, tc.moved)

				b.ReportAllocs()

				for b.Loop() {
					p.patch(after, moved, nil)
				}
			},
		)
	}
}

// primaryPatchCase is an election where node 1 holds count prefixes, and
// the routes after moving the first moved of them to node 2.
func primaryPatchCase(
	count, moved int,
) (primaryRoutes, map[netip.Prefix]types.NodeID, []netip.Prefix) {
	before := make(map[netip.Prefix]types.NodeID, count)
	after := make(map[netip.Prefix]types.NodeID, count)
	movedPrefixes := make([]netip.Prefix, 0, moved)

	for i := range count {
		prefix := netip.PrefixFrom(
			netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}),
			24,
		)
		before[prefix], after[prefix] = 1, 1

		if i < moved {
			after[prefix] = 2
			movedPrefixes = append(movedPrefixes, prefix)
		}
	}

	return newPrimaryRoutes(before, nil, primaryRoutes{}), after, movedPrefixes
}

// BenchmarkWorldBroadFailover moves every prefix of a router to another:
// the cost must grow with the prefixes moved, not with their square.
func BenchmarkWorldBroadFailover(b *testing.B) {
	for _, count := range []int{1024, 4096, 16384} {
		b.Run(fmt.Sprintf("prefixes=%d", count), func(b *testing.B) {
			w, step := broadHAWorld(b, count)
			step(0)

			i := 1

			b.ReportAllocs()

			for b.Loop() {
				step(i)
				i++
			}

			require.Len(b, w.snapshot().PrimaryRoutes(), count)
		})
	}
}

func BenchmarkWorldPrimaryMove(b *testing.B) {
	ha := netip.MustParsePrefix("10.255.255.0/24")

	for _, count := range []int{0, 1000, 10000} {
		for _, failover := range []bool{false, true} {
			for _, timeout := range []time.Duration{0, time.Millisecond} {
				name := fmt.Sprintf(
					"prefixes=%d/failover=%t/batchTimeout=%s",
					count,
					failover,
					timeout,
				)
				b.Run(name, func(b *testing.B) {
					alice := &types.User{Name: "alice"}
					alice.ID = 1

					// Node 1 carries the unchanged prefixes; 2 and 3 share the
					// HA prefix, 2 elected first.
					bulk := worldNode(1, alice, "100.64.0.1")

					for i := range count {
						prefix := netip.PrefixFrom(
							netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}),
							24,
						)
						bulk.Hostinfo.RoutableIPs = append(
							bulk.Hostinfo.RoutableIPs,
							prefix,
						)
						bulk.ApprovedRoutes = append(
							bulk.ApprovedRoutes,
							prefix,
						)
					}

					nodes := append(make(types.Nodes, 0, 3), bulk)

					for _, id := range []types.NodeID{2, 3} {
						n := worldNode(id, alice, fmt.Sprintf("100.64.0.%d", id))
						n.Hostinfo.RoutableIPs = []netip.Prefix{ha}
						n.ApprovedRoutes = []netip.Prefix{ha}
						nodes = append(nodes, n)
					}

					w, err := newWorld(
						nodes,
						[]types.User{*alice},
						[]byte(ownUserPolicy),
						types.DNSView{},
					)
					require.NoError(b, err)

					w.batchTimeout = timeout
					require.Len(b, w.snapshot().PrimaryRoutes(), count+1)

					step := func(i int) {
						w.update(func(e *nodeEdit) {
							if !failover {
								// The spare flaps health: the prefix is touched,
								// node 2 keeps it.
								n, _ := e.Get(3)
								n = n.Clone()
								n.Unhealthy = !n.Unhealthy
								e.Set(3, n)

								return
							}

							// One router goes offline as the other returns, so
							// every step moves the winner.
							for _, id := range []types.NodeID{2, 3} {
								n, _ := e.Get(id)
								n = n.Clone()
								n.IsOnline = new((id == 3) == (i%2 == 0))
								e.Set(id, n)
							}
						})
					}

					step(0)

					prev := w.snapshot()
					want := prev.PrimaryRoutes()[ha]
					i := 1

					b.ReportAllocs()

					for b.Loop() {
						step(i)

						next := w.snapshot()
						c := next.Since(prev)

						if failover {
							want = 5 - want
							if next.PrimaryRoutes()[ha] != want || len(c.Primaries) != 2 {
								b.Fatalf(
									"step %d: primary %d, want %d; changed %v",
									i,
									next.PrimaryRoutes()[ha],
									want,
									c.Primaries,
								)
							}
						} else if next.PrimariesRev() != prev.PrimariesRev() {
							b.Fatalf("step %d: a stable touch moved the election", i)
						}

						prev = next
						i++
					}
				})
			}
		}
	}
}

// BenchmarkWorldEndpointWrite measures one endpoint update, the most common
// write: it must not recompile the policy or rebuild peers.
func TestWorldBatchReturnsFinalMergedNode(t *testing.T) {
	user := &types.User{Name: "alice"}
	user.ID = 1
	node := worldNode(1, user, "100.64.0.1")
	node.IPv6 = new(netip.MustParseAddr("fd7a:115c:a1e0::1"))
	node.CreatedAt = time.Now().Add(-time.Hour)

	w, _ := testWorld(t, node)
	for _, stage := range []string{"first", "second"} {
		before := w.snapshot()
		old, ok := before.GetNode(1)
		require.True(t, ok)

		oldCopy := old.AsStruct()
		entered, release, heldDone := make(
			chan struct{},
		), make(
			chan struct{},
		), make(
			chan struct{},
		)

		releaseOnce := sync.OnceFunc(func() { close(release) })
		defer releaseOnce()

		go func() {
			w.UpdateNode(1, func(*types.Node) { close(entered); <-release })
			close(heldDone)
		}()

		<-entered

		type result struct {
			node types.NodeView
			ok   bool
		}

		results := make(chan result, 3)

		for _, update := range []UpdateNodeFunc{
			func(n *types.Node) { n.Hostname = stage + "-hostname" },
			func(n *types.Node) { n.GivenName = stage + "-given" },
			func(n *types.Node) { n.Tags, n.UserID = []string{"tag:" + stage}, nil },
		} {
			go func() { n, ok := w.UpdateNode(1, update); results <- result{n, ok} }()
		}

		require.Eventually(t, func() bool {
			w.writeMu.Lock()
			defer w.writeMu.Unlock()

			return len(w.writes) == 3
		}, 5*time.Second, time.Millisecond)
		releaseOnce()
		<-heldDone

		for range 3 {
			returned := <-results
			require.True(t, returned.ok)
			require.True(t, returned.node.Valid())
			assert.Equal(t, stage+"-hostname", returned.node.Hostname())
			assert.Equal(t, stage+"-given", returned.node.GivenName())
			assert.Equal(t, []string{"tag:" + stage}, returned.node.Tags().AsSlice())
			cloned := returned.node.AsStruct()
			assert.Equal(t, stage+"-hostname", cloned.Hostname)
			assert.Equal(t, stage+"-given", cloned.GivenName)
			assert.Equal(t, []string{"tag:" + stage}, []string(cloned.Tags))
			assert.Equal(t, oldCopy.IPv4, cloned.IPv4)
			assert.Equal(t, oldCopy.IPv6, cloned.IPv6)
			assert.Equal(t, oldCopy.CreatedAt, cloned.CreatedAt)
			assert.Equal(t, oldCopy.User, cloned.User)
		}

		assert.Equal(
			t,
			oldCopy,
			old.AsStruct(),
			"the previous snapshot remains immutable",
		)
	}
}

func TestWorldConcurrentPutNodeAccounting(t *testing.T) {
	for _, operations := range []int{20, 15} {
		t.Run(strconv.Itoa(operations), func(t *testing.T) {
			w, users := testWorld(t)
			results := make(chan bool, operations)

			var wg sync.WaitGroup
			for number, id := 0, types.NodeID(1); number < operations; number, id = number+1, id+1 {
				wg.Go(func() {
					node := worldNode(id, &users[0], fmt.Sprintf("100.64.0.%d", id))
					results <- w.PutNode(*node).Valid()
				})
			}

			wg.Wait()
			close(results)

			successes := 0

			for valid := range results {
				if valid {
					successes++
				}
			}

			require.Equal(
				t,
				operations,
				successes,
				"every concurrent put must return a valid node",
			)
		})
	}
}

func TestWorldSameNodeOperationAccounting(t *testing.T) {
	w, users := testWorld(t)
	node := worldNode(1, &users[0], "100.64.0.1")
	require.True(t, w.PutNode(*node).Valid())

	const goroutines, operations = 30, 10

	errors := make(chan string, goroutines*operations)

	var wg sync.WaitGroup
	for range goroutines {
		wg.Go(func() {
			for operation := range operations {
				switch operation % 3 {
				case 0:
					n, ok := w.UpdateNode(
						1,
						func(n *types.Node) { n.Hostname = "race-updated" },
					)
					if !ok || !n.Valid() {
						errors <- "update returned no node"
					}
				case 1:
					n, ok := w.snapshot().GetNode(1)
					if !ok || !n.Valid() {
						errors <- "read returned no node"
					}
				case 2:
					if !w.PutNode(*node.Clone()).Valid() {
						errors <- "put returned no node"
					}
				}
			}
		})
	}

	wg.Wait()
	close(errors)

	for message := range errors {
		t.Error(message)
	}
}

func TestWorldOperationTimeout(t *testing.T) {
	w, users := testWorld(t)

	const operations = 30

	puts, updates := make([]bool, operations), make([]bool, operations)
	done := make(chan struct{})

	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()

	go func() {
		var wg sync.WaitGroup
		for id := types.NodeID(1); id <= operations; id++ {
			wg.Go(func() {
				node := worldNode(id, &users[0], fmt.Sprintf("100.64.0.%d", id))
				puts[id-1] = w.PutNode(*node).Valid()
			})
		}

		wg.Wait()

		for id := types.NodeID(1); id <= operations; id++ {
			wg.Go(func() {
				n, ok := w.UpdateNode(
					id,
					func(n *types.Node) { n.Hostname = "timeout-updated" },
				)
				updates[id-1] = ok && n.Valid()
			})
		}

		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		for index := range operations {
			assert.True(t, puts[index], "put %d", index)
			assert.True(t, updates[index], "update %d", index)
		}
	case <-deadline.C:
		t.Fatal("30 puts and 30 updates did not finish within three seconds")
	}
}

func TestWorldOperationResourceCleanup(t *testing.T) {
	w, users := testWorld(t)
	initial := runtime.NumGoroutine()
	require.Positive(t, initial)

	for id := types.NodeID(1); id <= 100; id++ {
		node := worldNode(id, &users[0], fmt.Sprintf("100.64.0.%d", id))
		assert.True(t, w.PutNode(*node).Valid())
		w.UpdateNode(id, func(n *types.Node) { n.Hostname = "cleanup-updated" })
		n, ok := w.snapshot().GetNode(id)
		assert.True(t, ok && n.Valid())

		if id%10 == 0 {
			w.DeleteNode(id)
		}
	}

	runtime.GC()
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.LessOrEqual(
			c,
			runtime.NumGoroutine(),
			initial+2,
			"completed writes must not leak goroutines",
		)
	}, time.Second, 10*time.Millisecond)
}

func TestWorldPolicyReplacesPeerBuilderState(t *testing.T) {
	users := []types.User{{Name: "alice"}, {Name: "bob"}}
	users[0].ID, users[1].ID = 1, 2
	w, err := newWorld(
		types.Nodes{
			worldNode(1, &users[0], "100.64.0.1"),
			worldNode(2, &users[1], "100.64.0.2"),
		},
		users,
		nil,
		types.DNSView{},
	)
	require.NoError(t, err)
	assert.Equal(t, []types.NodeID{2}, w.snapshot().ListPeerIDs(1))
	assert.Equal(t, []types.NodeID{1}, w.snapshot().ListPeerIDs(2))
	changed, err := w.SetPolicy(
		[]byte(`{"grants":[]}`),
		func(*Snapshot) error { return nil },
	)
	require.NoError(t, err)
	require.True(t, changed)
	assert.Empty(t, w.snapshot().ListPeerIDs(1))
	assert.Empty(t, w.snapshot().ListPeerIDs(2))
	assert.Zero(t, w.snapshot().ListPeers(1).Len())
	assert.Zero(t, w.snapshot().ListPeers(2).Len())
	changed, err = w.SetPolicy(
		[]byte(`{"grants":[{"src":["*"],"dst":["*"],"ip":["*"]}]}`),
		func(*Snapshot) error { return nil },
	)
	require.NoError(t, err)
	require.True(t, changed)
	assert.Equal(t, []types.NodeID{2}, w.snapshot().ListPeerIDs(1))
	assert.Equal(t, []types.NodeID{1}, w.snapshot().ListPeerIDs(2))
	assert.Equal(t, 1, w.snapshot().ListPeers(1).Len())
	assert.Equal(t, 1, w.snapshot().ListPeers(2).Len())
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
	// A view's MapKey is its backing array: equal keys share the routes.
	assert.Equal(t, before.AnnouncedRoutes().MapKey(), after.AnnouncedRoutes().MapKey())
	assert.Equal(t, old.AnnouncedRoutes().MapKey(), after.AnnouncedRoutes().MapKey())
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

func TestWorldGenericMutationOwnsNestedRoutes(t *testing.T) {
	user := &types.User{Name: "alice"}
	user.ID = 1
	oldRoute := netip.MustParsePrefix("10.0.0.0/24")
	newRoute := netip.MustParsePrefix("10.1.0.0/24")
	node := worldNode(1, user, "100.64.0.1")
	node.Hostinfo = &tailcfg.Hostinfo{
		RoutableIPs: []netip.Prefix{oldRoute},
		NetInfo:     &tailcfg.NetInfo{PreferredDERP: 1},
	}
	node.ApprovedRoutes = []netip.Prefix{oldRoute}
	node.AutoApprovedRoutes = []netip.Prefix{oldRoute}
	w, err := newWorld(types.Nodes{node}, []types.User{*user}, nil, types.DNSView{})
	require.NoError(t, err)

	before := w.snapshot()
	_, ok := w.UpdateNode(1, func(n *types.Node) {
		n.Hostinfo.RoutableIPs[0] = newRoute
		n.Hostinfo.NetInfo.PreferredDERP = 2
		n.ApprovedRoutes[0] = newRoute
		n.AutoApprovedRoutes[0] = newRoute
	})
	require.True(t, ok)
	old, ok := before.GetNode(1)
	require.True(t, ok)
	assert.Equal(t, []netip.Prefix{oldRoute}, old.AnnouncedRoutes().AsSlice())
	assert.Equal(t, []netip.Prefix{oldRoute}, old.ApprovedRoutes().AsSlice())
	assert.Equal(t, []netip.Prefix{oldRoute}, old.AutoApprovedRoutes().AsSlice())
	assert.Equal(t, tailcfg.DERPRegionID(1), old.Hostinfo().NetInfo().PreferredDERP())

	after, ok := w.snapshot().GetNode(1)
	require.True(t, ok)
	assert.Equal(t, []netip.Prefix{newRoute}, after.AnnouncedRoutes().AsSlice())
	assert.Equal(t, []netip.Prefix{newRoute}, after.ApprovedRoutes().AsSlice())
	assert.Equal(t, []netip.Prefix{newRoute}, after.AutoApprovedRoutes().AsSlice())
	assert.Equal(t, tailcfg.DERPRegionID(2), after.Hostinfo().NetInfo().PreferredDERP())
}

func TestMapRequestRouteOwnership(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	initial, ok := s.GetNodeByID(id)
	require.True(t, ok)

	_, err := s.SetPolicy(
		fmt.Appendf(
			nil,
			`{"autoApprovers":{"routes":{"10.0.0.0/8":["%s@"]}}}`,
			initial.User().Name(),
		),
	)
	require.NoError(t, err)

	oldRoute := netip.MustParsePrefix("10.0.0.0/24")
	newRoute := netip.MustParsePrefix("10.1.0.0/24")
	sentinel := netip.MustParsePrefix("192.0.2.0/24")
	backing := []netip.Prefix{oldRoute, sentinel, sentinel, sentinel}
	_, ok = s.world.UpdateNode(id, func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{
			Hostname:    n.Hostname,
			RoutableIPs: []netip.Prefix{oldRoute},
		}
		n.ApprovedRoutes = []netip.Prefix{oldRoute}
		n.AutoApprovedRoutes = backing[:1]
	})
	require.True(t, ok)

	before := s.Snapshot()
	stored, ok := before.s.Get(before.w.nodes).Get(id)
	require.True(t, ok)

	oldBacking := []netip.Prefix(
		stored.AutoApprovedRoutes[:cap(stored.AutoApprovedRoutes)],
	)
	require.Equal(t, backing, oldBacking)

	request := tailcfg.MapRequest{
		NodeKey:   initial.NodeKey(),
		DiscoKey:  initial.DiscoKey(),
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1234")},
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    initial.Hostname(),
			RoutableIPs: []netip.Prefix{oldRoute, newRoute},
		},
	}
	require.NoError(t, s.UpdateNodeFromMapRequest(t.Context(), id, request))
	assert.Equal(
		t,
		[]netip.Prefix{oldRoute, sentinel, sentinel, sentinel},
		oldBacking,
		"auto-approval must not append into a published backing array",
	)

	old, ok := before.GetNode(id)
	require.True(t, ok)
	assert.Equal(t, []netip.Prefix{oldRoute}, old.AnnouncedRoutes().AsSlice())
	assert.Equal(t, []netip.Prefix{oldRoute}, old.ApprovedRoutes().AsSlice())
	assert.Equal(t, []netip.Prefix{oldRoute}, old.AutoApprovedRoutes().AsSlice())

	request.Hostinfo.RoutableIPs[0] = sentinel
	request.Endpoints[0] = netip.MustParseAddrPort("192.0.2.2:1234")
	after, ok := s.Snapshot().GetNode(id)
	require.True(t, ok)
	assert.Equal(
		t,
		[]netip.Prefix{oldRoute, newRoute},
		after.AnnouncedRoutes().AsSlice(),
	)
	assert.Equal(
		t,
		[]netip.Prefix{oldRoute, newRoute},
		after.ApprovedRoutes().AsSlice(),
	)
	assert.Equal(
		t,
		[]netip.Prefix{oldRoute, newRoute},
		after.AutoApprovedRoutes().AsSlice(),
	)
	assert.Equal(
		t,
		netip.MustParseAddrPort("192.0.2.1:1234"),
		after.Endpoints().At(0),
	)

	stable := s.Snapshot()
	stableNode, ok := stable.s.Get(stable.w.nodes).Get(id)
	require.True(t, ok)
	require.NoError(t, s.UpdateNodeFromMapRequest(t.Context(), id, tailcfg.MapRequest{
		NodeKey: initial.NodeKey(), DiscoKey: initial.DiscoKey(),
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.3:1234")},
	}))
	latest := s.Snapshot()
	latestNode, ok := latest.s.Get(latest.w.nodes).Get(id)
	require.True(t, ok)
	assert.Same(
		t,
		stableNode.Hostinfo,
		latestNode.Hostinfo,
		"endpoint-only report shares unchanged immutable Hostinfo",
	)
	assert.Same(
		t,
		&stableNode.ApprovedRoutes[0],
		&latestNode.ApprovedRoutes[0],
	)
	assert.Same(
		t,
		&stableNode.AutoApprovedRoutes[0],
		&latestNode.AutoApprovedRoutes[0],
	)
	assert.Equal(t, stable.PeersRev(), latest.PeersRev())
	assert.Same(t, stable.Policy(), latest.Policy())
}

// BenchmarkMapRequestRouteWidth includes the public State boundary and SQL.
// Endpoint reports still serialize the full row; LastSeen-only reports do no SQL.
func BenchmarkMapRequestRouteWidth(b *testing.B) {
	for _, count := range []int{0, 1000, 4096, 10000} {
		for _, endpoints := range []bool{false, true} {
			b.Run(
				fmt.Sprintf("routes=%d/endpoints=%t", count, endpoints),
				func(b *testing.B) {
					cfg := persistTestConfig(b.TempDir() + "/headscale.db")
					cfg.Database.Sqlite.WriteAheadLog = true
					cfg.Database.Sqlite.WALAutoCheckPoint = 1000
					database, err := db.NewHeadscaleDatabase(b.Context(), cfg)
					require.NoError(b, err)

					var (
						mode                     string
						synchronous, foreignKeys int
					)

					require.NoError(
						b,
						database.DB.Raw("PRAGMA journal_mode").Scan(&mode).Error,
					)
					require.Equal(b, "wal", mode)
					require.NoError(
						b,
						database.DB.Raw("PRAGMA synchronous").Scan(&synchronous).Error,
					)
					require.Equal(b, 1, synchronous)
					require.NoError(
						b,
						database.DB.Raw("PRAGMA foreign_keys").Scan(&foreignKeys).Error,
					)
					require.Equal(b, 1, foreignKeys)

					user := database.CreateUserForTest("route-benchmark")
					node := database.CreateRegisteredNodeForTest(user, "route-benchmark")
					node.Hostinfo = &tailcfg.Hostinfo{Hostname: node.Hostname}

					for i := range count {
						route := netip.PrefixFrom(
							netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}),
							24,
						)
						node.Hostinfo.RoutableIPs = append(
							node.Hostinfo.RoutableIPs,
							route,
						)
						node.ApprovedRoutes = append(
							node.ApprovedRoutes,
							route,
						)
					}

					require.NoError(
						b,
						database.DB.Select("Hostinfo", "ApprovedRoutes").
							Updates(node).
							Error,
					)
					require.NoError(
						b,
						database.Close(),
					)

					s, err := NewState(b.Context(), cfg)
					require.NoError(b, err)
					b.Cleanup(func() { _ = s.Close() })
					require.NoError(
						b,
						s.db.DB.Raw("PRAGMA journal_mode").Scan(&mode).Error,
					)
					require.Equal(b, "wal", mode)
					require.NoError(
						b,
						s.db.DB.Raw("PRAGMA synchronous").Scan(&synchronous).Error,
					)
					require.Equal(b, 1, synchronous)
					require.NoError(
						b,
						s.db.DB.Raw("PRAGMA foreign_keys").Scan(&foreignKeys).Error,
					)
					require.Equal(b, 1, foreignKeys)

					before := s.Snapshot()
					stored, ok := before.s.Get(before.w.nodes).Get(node.ID)
					require.True(b, ok)

					var writes atomic.Int64

					require.NoError(
						b,
						s.db.DB.Callback().
							Update().
							After("gorm:update").
							Register("count_map_request_updates", func(tx *gorm.DB) {
								if tx.Statement.Table == "nodes" {
									writes.Add(1)
								}
							}),
					)

					request := tailcfg.MapRequest{
						NodeKey:  node.NodeKey,
						DiscoKey: node.DiscoKey,
					}
					port := uint16(0)

					b.ReportAllocs()

					for b.Loop() {
						if endpoints {
							port++
							request.Endpoints = []netip.AddrPort{
								netip.AddrPortFrom(
									netip.MustParseAddr("192.0.2.1"),
									port,
								),
							}
						}

						err := s.UpdateNodeFromMapRequest(b.Context(), node.ID, request)
						if err != nil {
							b.Fatal(err)
						}
					}

					after := s.Snapshot()
					current, ok := after.s.Get(after.w.nodes).Get(node.ID)
					require.True(b, ok)
					require.Equal(b, stored.Hostinfo, current.Hostinfo)

					if count > 0 {
						require.Equal(b, stored.ApprovedRoutes, current.ApprovedRoutes)
					}

					require.Same(b, before.Policy(), after.Policy())
					require.Equal(b, before.PeersRev(), after.PeersRev())
					require.Equal(b, before.PrimariesRev(), after.PrimariesRev())

					wantWrites := int64(0)
					if endpoints {
						wantWrites = int64(b.N)
					}

					require.Equal(b, wantWrites, writes.Load())
					b.ReportMetric(float64(writes.Load())/float64(b.N), "sql-updates/op")
				},
			)
		}
	}
}

func BenchmarkWorldEndpointWrite(b *testing.B) {
	for _, n := range []int{500, 2000, 10000} {
		b.Run(fmt.Sprintf("nodes=%d", n), func(b *testing.B) {
			alice := &types.User{Name: "alice"}
			alice.ID = 1

			nodes := make(types.Nodes, n)
			for i := range nodes {
				nodes[i] = worldNode(
					types.NodeID(i+1),
					alice,
					netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}).String(),
				)
			}

			users := []types.User{*alice}

			w, err := newWorld(nodes, users, []byte(ownUserPolicy), types.DNSView{})
			require.NoError(b, err)

			port := uint16(0)

			b.ReportAllocs()

			for b.Loop() {
				port++

				_, ok := w.UpdateNode(1, func(n *types.Node) {
					n.Endpoints = []netip.AddrPort{
						netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), port),
					}
				})
				if !ok {
					b.Fatal("node 1 is gone")
				}
			}
		})
	}

	// batching=on configures a batch timeout outside an HA outage, where
	// writes never linger: it measures the outage tracking that batching
	// adds to every commit. The router writing its own endpoint is the case
	// whose route facts are compared: it must cost the same as a node
	// without routes.
	for _, writer := range []types.NodeID{1, 2} {
		for _, count := range []int{0, 1000, 10000} {
			for _, batching := range []bool{false, true} {
				b.Run(
					fmt.Sprintf(
						"writer=%d/prefixes=%d/batching=%t",
						writer,
						count,
						batching,
					),
					func(b *testing.B) {
						alice := &types.User{Name: "alice"}
						alice.ID = 1

						router := worldNode(2, alice, "100.64.0.2")

						for i := range count {
							prefix := netip.PrefixFrom(
								netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}),
								24,
							)
							router.Hostinfo.RoutableIPs = append(
								router.Hostinfo.RoutableIPs,
								prefix,
							)
							router.ApprovedRoutes = append(
								router.ApprovedRoutes,
								prefix,
							)
						}

						w, err := newWorld(
							types.Nodes{worldNode(1, alice, "100.64.0.1"), router},
							[]types.User{*alice},
							[]byte(ownUserPolicy),
							types.DNSView{},
						)
						require.NoError(b, err)

						if batching {
							w.batchTimeout = 50 * time.Millisecond
						}

						require.Len(b, w.snapshot().PrimaryRoutes(), count)

						port := uint16(0)
						// An outage at any point would time a lingering write, not
						// an endpoint write; checked per write, reported after.
						lingered := false

						b.ReportAllocs()

						for b.Loop() {
							port++

							_, ok := w.UpdateNode(writer, func(n *types.Node) {
								n.Endpoints = []netip.AddrPort{
									netip.AddrPortFrom(
										netip.MustParseAddr("192.0.2.1"),
										port,
									),
								}
							})
							if !ok {
								b.Fatalf("node %d is gone", writer)
							}

							lingered = lingered || w.inOutage.Load()
						}

						require.False(b, lingered, "test sanity: no write lingered")
					},
				)
			}
		}
	}
}

// BenchmarkWorldPutNode measures a registration's write, which picks a
// unique given name against every other node. Each write adds a node the
// world did not hold.
func BenchmarkWorldPutNode(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("nodes=%d", n), func(b *testing.B) {
			alice := &types.User{Name: "alice"}
			alice.ID = 1

			nodes := make(types.Nodes, n)
			for i := range nodes {
				nodes[i] = worldNode(
					types.NodeID(i+1),
					alice,
					netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}).String(),
				)
				nodes[i].GivenName = fmt.Sprintf("node-%d", i)
			}

			w, err := newWorld(
				nodes,
				[]types.User{*alice},
				[]byte(ownUserPolicy),
				types.DNSView{},
			)
			require.NoError(b, err)

			joiner := *worldNode(1<<20, alice, "100.127.0.1")
			joiner.GivenName = "node"

			b.ReportAllocs()

			// Each write registers a node the world does not hold, as a join
			// does; leaving it in would turn later ones into updates.
			for b.Loop() {
				w.PutNode(joiner)

				b.StopTimer()
				w.DeleteNode(joiner.ID)
				b.StartTimer()
			}
		})
	}
}

// BenchmarkWorldSetUsers measures a login's user refresh: one user's
// profile changes, in tailnets where every other node belongs to another
// user.
func BenchmarkWorldSetUsers(b *testing.B) {
	for _, n := range []int{100, 10000} {
		b.Run(fmt.Sprintf("nodes=%d", n), func(b *testing.B) {
			alice, bob := &types.User{Name: "alice"}, &types.User{Name: "bob"}
			alice.ID, bob.ID = 1, 2

			nodes := make(types.Nodes, 0, n+1)
			for i := range n {
				nodes = append(
					nodes,
					worldNode(
						types.NodeID(i+1),
						alice,
						netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}).String(),
					),
				)
			}

			nodes = append(nodes, worldNode(1<<20, bob, "100.127.0.1"))
			users := []types.User{*alice, *bob}

			w, err := newWorld(nodes, users, []byte(ownUserPolicy), types.DNSView{})
			require.NoError(b, err)

			flip := 0

			b.ReportAllocs()

			for b.Loop() {
				flip++
				users[1].DisplayName = strconv.Itoa(flip)

				require.NoError(b, w.SetUsers(users))
			}
		})
	}
}

// TestWorldIndexMatchesFullBuild applies random writes and checks the
// patched index, and the reused election, against building them afresh.
func TestWorldIndexMatchesFullBuild(t *testing.T) {
	alice, bob := &types.User{Name: "alice"}, &types.User{Name: "bob"}
	alice.ID, bob.ID = 1, 2

	route, second := netip.MustParsePrefix(
		"10.0.0.0/24",
	), netip.MustParsePrefix(
		"10.0.1.0/24",
	)

	// Even nodes also serve a second prefix: a winner then holds several
	// prefixes, and a move patches one out of its list.
	routesOf := func(id types.NodeID) []netip.Prefix {
		if id%2 == 0 {
			return []netip.Prefix{route, second}
		}

		return []netip.Prefix{route}
	}

	nodes := make(types.Nodes, 8)
	for i := range nodes {
		id := types.NodeID(i + 1)
		nodes[i] = worldNode(id, alice, fmt.Sprintf("100.64.0.%d", i+1))
		nodes[i].Hostinfo = &tailcfg.Hostinfo{RoutableIPs: routesOf(id)}
		nodes[i].ApprovedRoutes = routesOf(id)
	}

	w, err := newWorld(nodes, []types.User{*alice, *bob}, nil, types.DNSView{})
	require.NoError(t, err)

	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // deterministic test input
	prevSnap := w.snapshot()
	prevRoutes := prevSnap.PrimaryRoutes()

	for step := range 400 {
		id := types.NodeID(r.IntN(10) + 1) //nolint:gosec // small test IDs

		// What the published election holds before this step; no later
		// patch may change it.
		published := maps.Clone(prevSnap.s.Get(w.primaries).byNode)
		for k, v := range published {
			published[k] = slices.Clone(v)
		}

		switch r.IntN(9) {
		case 0:
			w.UpdateNode(
				id,
				func(n *types.Node) { n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1")} },
			)
		case 1:
			w.UpdateNode(id, func(n *types.Node) { n.IsOnline = new(!n.Online()) })
		case 2:
			w.UpdateNode(id, func(n *types.Node) { n.NodeKey = key.NewNode().Public() })
		case 3:
			w.UpdateNode(
				id,
				func(n *types.Node) { n.Tags = []string{"tag:x"}; n.UserID, n.User = nil, nil },
			)
		case 4:
			w.DeleteNode(id)
		case 5:
			w.PutNode(*worldNode(id, bob, fmt.Sprintf("100.64.1.%d", id)))
		case 6:
			w.UpdateNode(id, func(n *types.Node) { n.Unhealthy = !n.Unhealthy })
		case 7:
			w.UpdateNode(id, func(n *types.Node) {
				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: routesOf(id)}
				n.ApprovedRoutes = routesOf(id)
			})
		case 8:
			// Swap the one prefix served for the other: a winner's list
			// can change while keeping its length.
			w.UpdateNode(id, func(n *types.Node) {
				swapped := []netip.Prefix{second}
				if slices.Contains(n.ApprovedRoutes, second) {
					swapped = []netip.Prefix{route}
				}

				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: swapped}
				n.ApprovedRoutes = swapped
			})
		}

		require.Equal(
			t,
			published,
			prevSnap.s.Get(w.primaries).byNode,
			"step %d: a patch edited a published list",
			step,
		)

		snap := w.snapshot()
		got, want := snap.index(), updateIndex(nil, snap.nodes())

		// The sorted list is built on first read; skip reading it now and
		// then so a later read patches across unread commits.
		if r.IntN(3) != 0 {
			require.Equal(t, want.all.get(), got.all.get(), "step %d", step)
		}

		require.Equal(
			t,
			groups(want.byNodeKey),
			groups(got.byNodeKey),
			"step %d",
			step,
		)
		require.Equal(
			t,
			groups(want.byMachineKey),
			groups(got.byMachineKey),
			"step %d",
			step,
		)
		require.Equal(
			t,
			groups(want.byUser),
			groups(got.byUser),
			"step %d",
			step,
		)
		require.Equal(
			t,
			groups(want.routed),
			groups(got.routed),
			"step %d",
			step,
		)
		require.Equal(
			t,
			groups(want.approvers),
			groups(got.approvers),
			"step %d",
			step,
		)
		require.Equal(
			t,
			groups(want.byName),
			groups(got.byName),
			"step %d",
			step,
		)
		require.Equal(
			t,
			groups(want.byUserCopy),
			groups(got.byUserCopy),
			"step %d",
			step,
		)

		// Electing only the touched prefixes equals electing all of them.
		require.Equal(
			t,
			electPrimaryRoutes(snap.nodes(), prevRoutes),
			snap.PrimaryRoutes(),
			"step %d",
			step,
		)

		// The patched inversion and the change it reports equal building
		// both from the routes.
		was := newPrimaryRoutes(prevRoutes, nil, primaryRoutes{}).byNode
		is := newPrimaryRoutes(snap.PrimaryRoutes(), nil, primaryRoutes{}).byNode
		require.Equal(t, is, snap.s.Get(w.primaries).byNode, "step %d", step)

		moved := changedKeys(was, is, slices.Equal[[]netip.Prefix])
		slices.Sort(moved)
		require.Equal(t, moved, snap.Since(prevSnap).Primaries, "step %d", step)

		// The patched outages equal scanning every primary.
		full := patchOutages(
			nil,
			snap.nodes(),
			snap.index().approvers.Groups,
			snap.PrimaryRoutes(),
			snap.PrimaryRoutes(),
		)
		require.Len(t, snap.s.Get(w.primaries).outages, len(full), "step %d", step)

		for p := range full {
			require.Contains(t, snap.s.Get(w.primaries).outages, p, "step %d", step)
		}

		prevSnap, prevRoutes = snap, snap.PrimaryRoutes()

		for prefix, primary := range snap.PrimaryRoutes() {
			n, ok := snap.GetNode(primary)
			require.True(t, ok)
			require.Contains(
				t,
				n.ApprovedRoutes().AsSlice(),
				prefix,
				"step %d: fallback must remain approved",
				step,
			)

			if !n.Online() || n.Unhealthy() {
				candidates, _ := snap.index().approvers.Groups.Get(prefix)
				for _, id := range candidates {
					candidate, _ := snap.GetNode(id)
					require.False(
						t,
						candidate.Online() && !candidate.Unhealthy(),
						"step %d: unavailable primary while candidate %d is available",
						step,
						id,
					)
				}
			}
		}
	}
}

// TestWorldBatchTimeoutElectsTogether lets two HA routers come back during
// an outage, the healthy-incumbent case: they must land in one commit, so
// the election sees both and keeps the incumbent. The batch ends when both
// are queued, not on a timer, so a slow scheduler cannot split it.
func TestWorldBatchTimeoutElectsTogether(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	route := netip.MustParsePrefix("10.0.0.0/24")
	router := func(id types.NodeID, ip string) *types.Node {
		n := worldNode(id, alice, ip)
		n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
		n.ApprovedRoutes = []netip.Prefix{route}

		return n
	}

	w, _ := testWorld(t, router(1, "100.64.0.1"), router(2, "100.64.0.2"))
	w.batchTimeout, w.batchSize = time.Hour, 1

	// Move the route to 2, then lose both: the all-unhealthy rule keeps 2.
	w.UpdateNode(1, func(n *types.Node) { n.IsOnline = new(false) })
	w.UpdateNode(
		1,
		func(n *types.Node) { n.IsOnline = new(true); n.SessionStart = time.Now() },
	)
	w.UpdateNodes(map[types.NodeID]UpdateNodeFunc{
		1: func(n *types.Node) { n.Unhealthy = true },
		2: func(n *types.Node) { n.Unhealthy = true },
	})

	primary, _ := w.snapshot().PrimaryRouteFor(route)
	require.Equal(t, types.NodeID(2), primary)

	w.batchTimeout, w.batchSize = time.Hour, 2
	before := w.snapshot().Rev()

	var wg sync.WaitGroup

	for _, id := range []types.NodeID{1, 2} {
		wg.Go(func() { w.UpdateNode(id, func(n *types.Node) { n.Unhealthy = false }) })
	}

	wg.Wait()

	assert.Equal(t, before+1, w.snapshot().Rev(), "both recoveries commit together")

	primary, _ = w.snapshot().PrimaryRouteFor(route)
	assert.Equal(t, types.NodeID(2), primary, "the incumbent keeps the route")
}

func TestWorldOutageTracksHealthWhenBatchingEnabled(t *testing.T) {
	for _, timeout := range []time.Duration{0, time.Hour} {
		t.Run(timeout.String(), func(t *testing.T) {
			alice := &types.User{Name: "alice"}
			alice.ID = 1
			route := netip.MustParsePrefix("10.0.0.0/24")
			router := func(id types.NodeID, ip string) *types.Node {
				n := worldNode(id, alice, ip)
				n.Hostinfo.RoutableIPs = []netip.Prefix{route}
				n.ApprovedRoutes = []netip.Prefix{route}

				return n
			}

			w, _ := testWorld(t, router(1, "100.64.0.1"), router(2, "100.64.0.2"))
			w.batchTimeout, w.batchSize = timeout, 1
			before := w.snapshot()

			w.UpdateNode(2, func(n *types.Node) { n.Unhealthy = true })
			require.False(t, w.inOutage.Load(), "the incumbent is still healthy")
			w.UpdateNode(1, func(n *types.Node) { n.Unhealthy = true })

			after := w.snapshot()
			primary, ok := after.PrimaryRouteFor(route)
			require.True(t, ok)
			require.Equal(
				t,
				types.NodeID(1),
				primary,
				"an unhealthy incumbent keeps the route without a healthy backup",
			)
			require.Equal(
				t,
				before.PrimariesRev(),
				after.PrimariesRev(),
				"health changed without changing the primary",
			)
			assert.Equal(
				t,
				timeout > 0,
				w.inOutage.Load(),
				"only enabled batching needs outage tracking",
			)

			w.UpdateNode(1, func(n *types.Node) {
				n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641")}
			})
			assert.Equal(
				t,
				timeout > 0,
				w.inOutage.Load(),
				"an endpoint write preserves the outage",
			)

			w.UpdateNode(1, func(n *types.Node) { n.Unhealthy = false })
			after = w.snapshot()
			primary, ok = after.PrimaryRouteFor(route)
			assert.True(t, ok)
			assert.Equal(t, types.NodeID(1), primary)
			assert.Equal(t, before.PrimariesRev(), after.PrimariesRev())
			assert.False(t, w.inOutage.Load(), "the healthy incumbent ends the outage")
		})
	}
}

// groups returns an index's groups as a native map, for comparing.
func groups[G comparable](
	g graph.Grouped[types.NodeID, *types.Node, G],
) map[G][]types.NodeID {
	out := maps.Collect(g.Groups.All())

	return out
}

// TestWorldSetUsersUnchangedDoesNotWait pins that a refresh with the same
// users, one per registration, does not wait for a commit: every join
// would otherwise queue behind the commit in flight.
func TestWorldSetUsersUnchangedDoesNotWait(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w, users := testWorld(t, worldNode(1, alice, "100.64.0.1"))

	// Hold a commit open; an unchanged refresh must not wait for it.
	inCommit, release := make(chan struct{}), make(chan struct{})

	go func() {
		_, _ = w.g.Update(func(*graph.Tx) error {
			close(inCommit)
			<-release

			return nil
		})
	}()

	<-inCommit

	defer close(release)

	done := make(chan struct{})

	go func() {
		assert.NoError(t, w.SetUsers(slices.Clone(users)))
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("an unchanged user refresh waited for a commit")
	}
}

// TestWorldIdleWriteCommitsAtOnce sets an hour-long batch timeout and
// checks a write outside an HA outage does not wait for it.
func TestWorldIdleWriteCommitsAtOnce(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w, _ := testWorld(t, worldNode(1, alice, "100.64.0.1"))
	w.batchTimeout = time.Hour

	done := make(chan struct{})

	go func() {
		w.UpdateNode(1, func(n *types.Node) { n.Hostname = "renamed" })
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a write outside an outage waited for the batch timeout")
	}
}

// TestNewWorldRejectsInvalidPolicy starts a world on policies that do not
// compile: it must return the error, not panic in a cell reading the
// policy the first compile never produced.
func TestNewWorldRejectsInvalidPolicy(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	for name, pol := range map[string]string{
		"malformed":         `{"acls": [`,
		"invalid reference": `{"acls":[{"action":"accept","src":["nobody@"],"dst":["*:*"]}],"nodeAttrs":[{"target":["group:missing"],"attr":["custom:x"]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newWorld(
				[]*types.Node{worldNode(1, alice, "100.64.0.1")},
				[]types.User{*alice},
				[]byte(pol),
				types.DNSView{},
			)
			require.Error(t, err)
		})
	}
}

// TestWorldWritePanicFailsOnlyItsWriter batches a panicking write with a
// good one: the panic reaches only its own writer, the good write commits,
// and later writes still commit.
func TestWorldWritePanicFailsOnlyItsWriter(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w, _ := testWorld(
		t,
		worldNode(1, alice, "100.64.0.1"),
		worldNode(2, alice, "100.64.0.2"),
	)

	inCommit, release := make(chan struct{}), make(chan struct{})

	go w.update(func(*nodeEdit) {
		close(inCommit)
		<-release
	})

	<-inCommit

	var (
		wg       sync.WaitGroup
		panicked any
		good     types.NodeView
	)

	wg.Go(func() {
		defer func() { panicked = recover() }()

		w.UpdateNode(1, func(*types.Node) { panic("boom") })
	})
	wg.Go(func() {
		good, _ = w.UpdateNode(2, func(n *types.Node) { n.Hostname = "good" })
	})

	require.Eventually(t, func() bool {
		w.writeMu.Lock()
		defer w.writeMu.Unlock()

		return len(w.writes) == 2
	}, time.Second, time.Millisecond, "both writes must queue into one batch")

	close(release)
	wg.Wait()

	assert.Equal(t, "boom", panicked, "the panic reaches its own writer")
	assert.Equal(t, "good", good.Hostname(), "the write batched with it commits")

	done := make(chan types.NodeView)

	go func() {
		n, _ := w.UpdateNode(1, func(n *types.Node) { n.Hostname = "after" })
		done <- n
	}()

	select {
	case n := <-done:
		assert.Equal(t, "after", n.Hostname())
	case <-time.After(5 * time.Second):
		t.Fatal("a write after a panic must still commit")
	}
}

// TestWorldConcurrentWritesDeletesAndUserRenames races node updates, joins
// and deletes, which share group commits and their hand-off, against user
// renames, which commit on their own: no snapshot may show a user's nodes
// with different revisions of the user, no write may be lost and no
// deleted node may come back.
func TestWorldConcurrentWritesDeletesAndUserRenames(t *testing.T) {
	alice, bob := &types.User{Name: "alice"}, &types.User{Name: "bob"}
	alice.ID, bob.ID = 1, 2

	const n, rounds = 40, 100

	nodes := make(types.Nodes, n)
	for i := range nodes {
		owner := alice
		if i%2 == 1 {
			owner = bob
		}

		//nolint:gosec // small test IDs
		nodes[i] = worldNode(types.NodeID(i+1), owner, fmt.Sprintf("100.64.0.%d", i+1))
	}

	users := []types.User{*alice, *bob}

	w, err := newWorld(nodes, users, nil, types.DNSView{})
	require.NoError(t, err)

	deleted := func(id types.NodeID) bool { return id <= n && id%4 == 1 }

	var (
		writers sync.WaitGroup
		readers sync.WaitGroup
		stop    = make(chan struct{})
		mixed   atomic.Value
	)

	readers.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}

			snap := w.snapshot()
			seen := map[string]types.NodeID{}

			for _, nv := range snap.ListNodes().All() {
				if nv.User().ID() == alice.ID {
					seen[nv.User().DisplayName()] = nv.ID()
				}
			}

			if len(seen) > 1 {
				mixed.Store(
					fmt.Sprintf("rev %d: alice's nodes carry %v", snap.Rev(), seen),
				)

				return
			}
		}
	})

	for g := range 4 {
		writers.Go(func() {
			for r := range rounds {
				id := types.NodeID(1 + (g*rounds+r)%n) //nolint:gosec // small test IDs
				w.UpdateNode(
					id,
					func(nd *types.Node) { nd.Hostname = fmt.Sprintf("h%d", r) },
				)
			}
		})
	}

	writers.Go(func() {
		for id := types.NodeID(1); id <= n; id++ {
			if deleted(id) {
				w.DeleteNode(id)
			}
		}
	})

	writers.Go(func() {
		for i := range n / 2 {
			//nolint:gosec // small test IDs
			w.PutNode(
				*worldNode(types.NodeID(n+1+i), bob, fmt.Sprintf("100.64.1.%d", i+1)),
			)
		}
	})

	writers.Go(func() {
		for r := range rounds {
			renamed := slices.Clone(users)
			renamed[0].DisplayName = fmt.Sprintf("Alice %d", r)
			assert.NoError(t, w.SetUsers(renamed))
		}
	})

	writers.Wait()
	close(stop)
	readers.Wait()

	if m := mixed.Load(); m != nil {
		t.Fatal(m)
	}

	w.writeMu.Lock()
	assert.False(t, w.committing, "the commit loop did not end")
	assert.Empty(t, w.writes, "writes left queued")
	w.writeMu.Unlock()

	snap := w.snapshot()
	last := fmt.Sprintf("Alice %d", rounds-1)

	for id := types.NodeID(1); id <= n+n/2; id++ {
		nv, ok := snap.GetNode(id)
		if deleted(id) {
			assert.False(t, ok, "deleted node %d is back", id)

			continue
		}

		if !assert.True(t, ok, "node %d lost", id) {
			continue
		}

		if nv.User().ID() == alice.ID {
			assert.Equal(t, last, nv.User().DisplayName(), "node %d", id)
		}
	}

	checkPeersMatchFullBuild(t, snap)
}

// TestWorldSetUsersStoresProfileChanges renames a user's display name: the
// snapshot must carry it, the policy must not recompile for it, and a
// later unchanged refresh must commit nothing. A login bumping only
// UpdatedAt rewrites none of the user's nodes.
func TestWorldSetUsersStoresProfileChanges(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w, users := testWorld(t, worldNode(1, alice, "100.64.0.1"))
	policyRev := w.snapshot().PolicyRev()

	renamed := slices.Clone(users)
	renamed[0].DisplayName = "Alice A."
	require.NoError(t, w.SetUsers(renamed))

	snap := w.snapshot()
	assert.Equal(
		t,
		"Alice A.",
		snap.Users()[0].DisplayName,
		"the snapshot carries the new display name",
	)
	assert.Equal(
		t,
		policyRev,
		snap.PolicyRev(),
		"a display name does not recompile the policy",
	)

	node, ok := snap.GetNode(1)
	require.True(t, ok)
	assert.Equal(
		t,
		"Alice A.",
		node.User().DisplayName(),
		"the node renders the new display name",
	)

	rev := snap.Rev()

	require.NoError(t, w.SetUsers(slices.Clone(renamed)))
	assert.Equal(t, rev, w.snapshot().Rev(), "an unchanged refresh commits nothing")

	bumped := slices.Clone(renamed)
	bumped[0].UpdatedAt = time.Now()

	require.NoError(t, w.SetUsers(bumped))

	after, ok := w.snapshot().GetNode(1)
	require.True(t, ok)
	assert.True(
		t,
		node.SameRender(after),
		"a timestamp-only user change leaves the node as it was",
	)
}

// TestWorldOutageBatchesWritesQueuedDuringACommit holds a commit open
// during an outage, queues one router's recovery behind it, and sends the
// other's just after it ends: the commit that picks up the queued write
// must wait for the batch too, so both recoveries are elected together
// and the incumbent keeps the route.
func TestWorldOutageBatchesWritesQueuedDuringACommit(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	route := netip.MustParsePrefix("10.0.0.0/24")
	router := func(id types.NodeID, ip string) *types.Node {
		n := worldNode(id, alice, ip)
		n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
		n.ApprovedRoutes = []netip.Prefix{route}

		return n
	}

	w, _ := testWorld(t, router(1, "100.64.0.1"), router(2, "100.64.0.2"))
	w.batchTimeout = 500 * time.Millisecond

	// Move the route to 2, then lose both: the all-unhealthy rule keeps 2.
	w.UpdateNode(1, func(n *types.Node) { n.IsOnline = new(false) })
	w.UpdateNode(
		1,
		func(n *types.Node) { n.IsOnline = new(true); n.SessionStart = time.Now() },
	)
	w.UpdateNodes(map[types.NodeID]UpdateNodeFunc{
		1: func(n *types.Node) { n.Unhealthy = true },
		2: func(n *types.Node) { n.Unhealthy = true },
	})
	require.True(t, w.inOutage.Load(), "test sanity: the prefix is in an outage")

	inCommit, release, held := make(
		chan struct{},
	), make(
		chan struct{},
	), make(
		chan struct{},
	)

	go func() {
		w.update(func(*nodeEdit) {
			close(inCommit)
			<-release
		})
		close(held)
	}()

	<-inCommit

	var wg sync.WaitGroup

	recoverRouter := func(id types.NodeID) {
		wg.Go(func() { w.UpdateNode(id, func(n *types.Node) { n.Unhealthy = false }) })
	}

	queued := func() int {
		w.writeMu.Lock()
		defer w.writeMu.Unlock()

		return len(w.writes)
	}

	recoverRouter(1)
	require.Eventually(
		t,
		func() bool { return queued() == 1 },
		time.Second,
		time.Millisecond,
		"the first recovery queues behind the held commit",
	)

	close(release)
	<-held

	// The commit for the queued recovery waits for the batch, so the write
	// stays queued; one that commits at once would take it straight away.
	assert.Never(
		t,
		func() bool { return queued() == 0 },
		100*time.Millisecond,
		time.Millisecond,
		"the commit after the held one must wait for the batch during an outage",
	)

	recoverRouter(2)
	wg.Wait()

	primary, _ := w.snapshot().PrimaryRouteFor(route)
	assert.Equal(t, types.NodeID(2), primary, "the incumbent keeps the route")
}

// TestWorldWritePanicCountsOnce panics in a lone write and in a write
// batched with a good one: each commit reports one panic, and a lone
// write is not run a second time.
func TestWorldWritePanicCountsOnce(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w, _ := testWorld(
		t,
		worldNode(1, alice, "100.64.0.1"),
		worldNode(2, alice, "100.64.0.2"),
	)

	before := float64(worldCommitPanics.Load())
	runs := 0

	func() {
		defer func() { _ = recover() }()

		w.UpdateNode(1, func(*types.Node) {
			runs++

			panic("lone")
		})
	}()

	assert.Equal(t, 1, runs, "a lone panicking write runs once")
	assert.InDelta(
		t,
		before+1,
		float64(worldCommitPanics.Load()),
		0,
		"and counts one panic",
	)

	inCommit, release := make(chan struct{}), make(chan struct{})

	go w.update(func(*nodeEdit) {
		close(inCommit)
		<-release
	})

	<-inCommit

	var wg sync.WaitGroup

	wg.Go(func() {
		defer func() { _ = recover() }()

		w.UpdateNode(1, func(*types.Node) { panic("batched") })
	})
	wg.Go(func() { w.UpdateNode(2, func(n *types.Node) { n.Hostname = "good" }) })

	require.Eventually(t, func() bool {
		w.writeMu.Lock()
		defer w.writeMu.Unlock()

		return len(w.writes) == 2
	}, time.Second, time.Millisecond)

	close(release)
	wg.Wait()

	assert.InDelta(
		t,
		before+2,
		float64(worldCommitPanics.Load()),
		0,
		"the batch counts one panic, not one per retry",
	)
}

// TestWorldRetriedWritesResetTheirResults panics a batch whose retry runs
// each write on state its first run did not see: a name taken in the
// batch is free in the retry, so the rename must report the retry's
// success, not the first run's refusal.
func TestWorldRetriedWritesResetTheirResults(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w, _ := testWorld(
		t,
		worldNode(1, alice, "100.64.0.1"),
		worldNode(2, alice, "100.64.0.2"),
	)
	w.UpdateNode(1, func(n *types.Node) { n.GivenName = "one" })
	w.UpdateNode(2, func(n *types.Node) { n.GivenName = "two" })

	inCommit, release := make(chan struct{}), make(chan struct{})

	go w.update(func(*nodeEdit) {
		close(inCommit)
		<-release
	})

	<-inCommit

	queued := func(n int) {
		require.Eventually(t, func() bool {
			w.writeMu.Lock()
			defer w.writeMu.Unlock()

			return len(w.writes) == n
		}, time.Second, time.Millisecond)
	}

	var (
		wg        sync.WaitGroup
		renamed   types.NodeView
		renameErr error
	)

	// Holds the name only in the batch: a retry runs it on fresh state,
	// as a write whose commit panics a cell drops out of the retry.
	first := true

	wg.Go(func() {
		w.UpdateNode(1, func(n *types.Node) {
			if first {
				n.GivenName = "taken"
			}

			first = false
		})
	})
	queued(1)
	wg.Go(func() { renamed, renameErr = w.SetGivenName(2, "taken") })
	queued(2)
	wg.Go(func() {
		defer func() { _ = recover() }()

		w.UpdateNode(1, func(*types.Node) { panic("boom") })
	})
	queued(3)

	close(release)
	wg.Wait()

	stored, ok := w.snapshot().GetNode(2)
	require.True(t, ok)
	require.Equal(
		t,
		"taken",
		stored.GivenName(),
		"test sanity: the retried rename committed",
	)
	require.NoError(t, renameErr, "the rename reports its committed run")
	assert.Equal(t, "taken", renamed.GivenName())
}

func TestRegistrationRollbackRestoresExpiryOnlineInvariant(t *testing.T) {
	for name, reauthWith := range reauthEntryPoints {
		t.Run(name, func(t *testing.T) {
			_, s, id := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			node, ok := s.GetNodeByID(id)
			require.True(t, ok)

			prefix := netip.MustParsePrefix("10.0.0.0/24")
			require.NoError(
				t,
				s.UpdateNodeFromMapRequest(t.Context(), id, tailcfg.MapRequest{
					NodeKey: node.NodeKey(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname:    node.Hostname(),
						RoutableIPs: []netip.Prefix{prefix},
					},
				}),
			)
			_, err := s.SetApprovedRoutes(id, []netip.Prefix{prefix})
			require.NoError(t, err)
			node, err = s.SetNodeExpiry(id, new(time.Now().Add(-time.Hour)))
			require.NoError(t, err)
			// A healthy alternate distinguishes forbidden revival from main's
			// legitimate all-unavailable global fallback.
			owner := node.User().AsStruct()
			backup := s.CreateRegisteredNodeForTest(owner, "healthy-backup")
			backup.User = owner
			s.PutNodeInStoreForTest(*backup)
			require.NoError(
				t,
				s.UpdateNodeFromMapRequest(t.Context(), backup.ID, tailcfg.MapRequest{
					NodeKey:  backup.NodeKey,
					Hostinfo: &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{prefix}},
				}),
			)
			_, err = s.SetApprovedRoutes(backup.ID, []netip.Prefix{prefix})
			require.NoError(t, err)
			require.NotZero(t, s.Connect(backup.ID))
			primary, elected := s.Snapshot().PrimaryRouteFor(prefix)
			require.True(t, elected)
			require.Equal(t, backup.ID, primary)
			run := reauthWith(t, s, node)

			// Connect while the real reauth transaction is in flight, then fail it.
			// The candidate must never let this expired router become online or primary.
			require.NoError(
				t,
				s.db.DB.Callback().
					Update().
					Before("gorm:update").
					Register("connect_then_fail", func(tx *gorm.DB) {
						if tx.Statement.Table != "nodes" {
							return
						}

						var session uint64

						lockorder.Elsewhere(func() { session = s.Connect(id) })
						require.NotZero(t, session)

						live, found := s.GetNodeByID(id)
						require.True(t, found)
						assert.True(t, live.IsExpired())
						assert.False(
							t,
							live.Online(),
							"uncommitted auth must not revive the expired session",
						)

						primary, elected := s.Snapshot().PrimaryRouteFor(prefix)
						assert.True(t, elected)
						assert.Equal(
							t,
							backup.ID,
							primary,
							"uncommitted auth must not displace the healthy backup with the expired router",
						)

						_ = tx.AddError(errInjectedNodeUpdate)
					}),
			)
			t.Cleanup(
				func() { _ = s.db.DB.Callback().Update().Remove("connect_then_fail") },
			)

			require.ErrorIs(t, run(), errInjectedNodeUpdate)
			s.ExpireExpiredNodes(time.Now().Add(-time.Minute))
			live, ok := s.GetNodeByID(id)
			require.True(t, ok)
			require.True(t, live.IsExpired())
			assert.Equal(
				t,
				1,
				live.ActiveSessions(),
				"failed auth must keep the concurrent session",
			)
			assert.False(
				t,
				live.Online(),
				"failed auth must leave the expired node offline",
			)

			primary, elected = s.Snapshot().PrimaryRouteFor(prefix)
			assert.True(t, elected)
			assert.Equal(
				t,
				backup.ID,
				primary,
				"the healthy backup stays primary after failed auth",
			)
		})
	}
}

// TestDuplicateUserNameKeepsNodeChangesCompiling pins that a second user with
// a name the policy lists, which an OIDC login from another issuer can create,
// neither freezes the policy nor fails the user change: the ambiguous name
// grants nothing, every other reference keeps working, node changes keep
// revoking access, and removing the duplicate restores the name.
func TestDuplicateUserNameKeepsNodeChangesCompiling(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1
	bob := &types.User{Name: "bob"}
	bob.ID = 2

	pol := `{"groups":{"group:admins":["alice@","bob@"]},
	  "tagOwners":{"tag:dev":["group:admins"],"tag:prod":["group:admins"],"tag:quarantine":["group:admins"]},
	  "acls":[
	    {"action":"accept","src":["tag:dev"],"dst":["tag:prod:*"]},
	    {"action":"accept","src":["group:admins"],"dst":["tag:prod:*"]}]}`

	dev := worldNode(2, alice, "100.64.0.2")
	dev.Tags, dev.UserID = []string{"tag:dev"}, nil
	prod := worldNode(3, alice, "100.64.0.3")
	prod.Tags, prod.UserID = []string{"tag:prod"}, nil
	aliceLaptop := worldNode(4, alice, "100.64.0.4")
	bobLaptop := worldNode(5, bob, "100.64.0.5")

	users := []types.User{*alice, *bob}
	w, err := newWorld(
		types.Nodes{dev, prod, aliceLaptop, bobLaptop},
		users,
		[]byte(pol),
		types.DNSView{},
	)
	require.NoError(t, err)

	allows := func(src string) bool {
		t.Helper()

		nv, _ := w.snapshot().GetNode(3)
		pm, ok := w.snapshot().Policy().(*policyv2.PolicyManager)
		require.True(t, ok, "test sanity: a v2 policy")

		rules, err := pm.FilterForNode(nv)
		require.NoError(t, err)

		return slices.ContainsFunc(rules, func(r tailcfg.FilterRule) bool {
			return slices.ContainsFunc(r.SrcIPs, func(s string) bool {
				set, err := util.ParseIPSet(s, nil)
				require.NoError(t, err)

				return set.Contains(netip.MustParseAddr(src))
			})
		})
	}
	require.True(t, allows("100.64.0.2"), "precondition: tag:dev reaches tag:prod")
	require.True(t, allows("100.64.0.4"), "precondition: alice@ reaches tag:prod")
	require.True(t, allows("100.64.0.5"), "precondition: bob@ reaches tag:prod")

	dup := types.User{
		ID:   7,
		Name: "alice",
		ProviderIdentifier: sql.NullString{
			String: "https://idp.example|sub",
			Valid:  true,
		},
	}
	require.NoError(
		t,
		w.SetUsers(append(slices.Clone(users), dup)),
		"a user change never fails the policy",
	)
	require.NoError(
		t,
		w.snapshot().PolicyErr(),
	)

	assert.False(t, allows("100.64.0.4"), "an ambiguous name grants nothing")
	assert.True(t, allows("100.64.0.5"), "an unambiguous name keeps working")
	assert.True(t, allows("100.64.0.2"), "a tag keeps working")

	w.UpdateNode(
		2,
		func(n *types.Node) { n.Tags, n.UserID = []string{"tag:quarantine"}, nil },
	)
	assert.False(
		t,
		allows("100.64.0.2"),
		"a re-tag revokes access while the duplicate exists",
	)
	assert.NotContains(t, w.snapshot().ListPeerIDs(3), types.NodeID(2))

	w.DeleteNode(5)
	assert.False(
		t,
		allows("100.64.0.5"),
		"a delete revokes access while the duplicate exists",
	)

	require.NoError(t, w.SetUsers(users))
	assert.True(t, allows("100.64.0.4"), "removing the duplicate restores the name")
}

// TestWorldNodeCapsForgetDeletedNodes deletes a node the policy gives
// capabilities: its entry must go with it, or every node ever granted a
// capability stays in the caps map.
func TestWorldNodeCapsForgetDeletedNodes(t *testing.T) {
	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w, err := newWorld(
		types.Nodes{worldNode(1, alice, "100.64.0.1"), worldNode(2, alice, "100.64.0.2")},
		[]types.User{*alice},
		[]byte(
			`{"acls":[{"action":"accept","src":["alice@"],"dst":["alice@:*"]}],"nodeAttrs":[{"target":["alice@"],"attr":["custom:probe"]}]}`,
		),
		types.DNSView{},
	)
	require.NoError(t, err)

	caps := func() *capsMap { s := w.snapshot(); return s.s.Get(s.w.nodeCaps) }

	_, ok := caps().Get(2)
	require.True(t, ok, "test sanity: the policy gives node 2 caps")

	before := w.snapshot().CapsVersion()

	w.DeleteNode(2)

	_, ok = caps().Get(2)
	assert.False(t, ok, "a deleted node keeps its caps entry")
	assert.Contains(
		t,
		w.snapshot().CapsChangedSince(before),
		types.NodeID(2),
		"the deletion is a caps change",
	)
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
	for _, n := range nodes {
		n.IPv4, n.UserID = new(
			netip.MustParseAddr(fmt.Sprintf("100.64.0.%d", n.ID)),
		), new(
			uint(1),
		)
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
	require.True(
		t,
		isAutoDerivedGivenName(got[10], long),
		"a cut label still follows its hostname",
	)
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
		{
			name:     "sanitised hostname",
			given:    "laptop",
			hostname: "laptop",
			want:     true,
		},
		{
			name:     "short bump",
			given:    "laptop-1",
			hostname: "laptop",
			want:     true,
		},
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
		{
			name:     "admin rename",
			given:    "workstation",
			hostname: "laptop",
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, isAutoDerivedGivenName(tt.given, tt.hostname))
		})
	}
}

func newTestWorldFromPointers(t *testing.T, nodes types.Nodes) *world {
	t.Helper()
	RequireAuditClean(t)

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
	"AskRefused":         "relation",
	"ApprovedRoutes":     "relation",
	"Hostinfo":           "relation",
	"Approved":           "relation",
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
	"KeyLosses":          "payload",
	"SessionStart":       "election",
	"OfflineSince":       "payload",
	"ExpiryApplied":      "payload",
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
			name:         "refused ask",
			mutate:       func(n *types.Node) { n.AskRefused = true },
			wantRelation: true,
			wantElection: true,
		},
		{
			name:         "user",
			mutate:       func(n *types.Node) { n.UserID = new(uint(99)) },
			wantRelation: true,
			wantElection: true,
		},
		{
			name: "approved route",
			mutate: func(n *types.Node) {
				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{pfx}}
				n.ApprovedRoutes = []netip.Prefix{pfx}
			},
			wantRelation: true,
			wantElection: true,
		},
		{
			// Policy reads served routes; a later approval triggers its own rebuild.
			name: "announced but not approved route",
			mutate: func(n *types.Node) {
				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{pfx}}
			},
		},
		{
			name:         "unapproved",
			mutate:       func(n *types.Node) { n.Approved = false },
			wantRelation: true,
			wantElection: true,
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
		{
			name:   "lastseen",
			mutate: func(n *types.Node) { n.LastSeen = new(time.Now()) },
		},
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

// A user write hands its nodes the user's new copy, which writes the nodes
// it owns and so applies their due keys, as every write does; a key's copy
// moving writes nothing a map shows and applies none.
func TestUserWriteAppliesItsOwnNodesDueKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		alice, bob := types.User{Name: "alice"}, types.User{Name: "bob"}
		alice.ID, bob.ID = 1, 2

		due := time.Now().Add(time.Second)

		owned := worldNode(1, alice.Clone(), "100.64.0.1")
		owned.Expiry = &due

		tagged := worldNode(2, bob.Clone(), "100.64.0.2")
		tagged.UserID, tagged.User, tagged.Tags = nil, nil, []string{"tag:a"}
		tagged.AuthKey = &types.JoinKey{ID: 1, UserID: new(bob.ID)}
		tagged.AuthKeyID = &tagged.AuthKey.ID
		tagged.Expiry = &due

		w, err := newWorld(
			types.Nodes{owned, tagged},
			[]types.User{alice, bob},
			nil,
			types.DNSView{},
		)
		require.NoError(t, err)

		time.Sleep(2 * time.Second) //nolint:forbidigo // synctest fake clock

		alice.Name, bob.Name = "alicia", "robert"
		require.NoError(t, w.SetUsers([]types.User{alice, bob}))

		n, _ := w.snapshot().GetNode(1)
		assert.True(t, n.ExpiryApplied(), "the owner's write applies the due key")
		assert.False(t, n.Online(), "and takes the node offline")

		n, _ = w.snapshot().GetNode(2)
		assert.False(t, n.ExpiryApplied(), "the key's copy is no write of the node")
		assert.True(t, n.Online(), "the sweep takes it offline")
	})
}

// TestRenameWithDeleteInOneCommit: a rename whose node a delete takes in the
// same commit says that the node is gone.
func TestRenameWithDeleteInOneCommit(t *testing.T) {
	w := newTestWorld(t, createTestNode(1, 1, "user1", "node1"))

	entered, release := make(chan struct{}), make(chan struct{})

	go w.update(func(*nodeEdit) {
		close(entered)
		<-release
	})

	<-entered

	renamed, deleted := make(chan error, 1), make(chan struct{})

	go func() {
		_, err := w.SetGivenName(1, "other")
		renamed <- err
	}()

	waitParkedOnWriter(t, "SetGivenName")

	go func() {
		w.DeleteNode(1)
		close(deleted)
	}()

	waitParkedOnWriter(t, "DeleteNode")
	close(release)

	require.ErrorIs(t, <-renamed, ErrNodeNotFound)
	<-deleted
}
