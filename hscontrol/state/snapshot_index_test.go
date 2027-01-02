package state

import (
	"net/netip"
	"runtime"
	"testing"
	"time"
	"weak"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

func TestSnapshotReadsOneMoment(t *testing.T) {
	route := netip.MustParsePrefix("10.0.0.0/8")

	nodes := make(types.Nodes, 0, 3)

	for _, id := range []types.NodeID{3, 1, 2} {
		n := createTestNode(id, 1, "alice", "n"+id.String())
		n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
		n.ApprovedRoutes = []netip.Prefix{route}
		n.IsOnline = new(true)
		nodes = append(nodes, &n)
	}

	store := newTestWorldFromPointers(t, nodes)

	idx := store.snapshot().Index()
	snap := idx.Snapshot

	ids := func(nvs []types.NodeView) []types.NodeID {
		out := make([]types.NodeID, 0, len(nvs))
		for _, nv := range nvs {
			out = append(out, nv.ID())
		}

		return out
	}

	require.Equal(t, []types.NodeID{1, 2, 3}, ids(idx.NodesAfter(0)))
	require.Equal(t, []types.NodeID{2, 3}, ids(idx.NodesAfter(1)))
	require.Empty(t, idx.NodesAfter(3))
	require.Empty(t, idx.NodesAfter(^types.NodeID(0)))
	require.Same(t, idx, store.snapshot().Index(), "one snapshot, one index")

	primary, ok := store.snapshot().PrimaryRouteFor(route)
	require.True(t, ok)
	require.Equal(t, []netip.Prefix{route}, snap.PrimaryRoutesForNode(primary))

	store.UpdateNode(primary, func(n *types.Node) { n.IsOnline = new(false) })
	store.UpdateNode(1, func(n *types.Node) { n.GivenName = "renamed" })

	require.NotEqual(
		t,
		primary,
		func() types.NodeID { id, _ := store.snapshot().PrimaryRouteFor(route); return id }(),
		"the primary moved",
	)
	require.Equal(
		t,
		[]netip.Prefix{route},
		snap.PrimaryRoutesForNode(primary),
		"the old snapshot keeps its primary",
	)

	old, ok := snap.Node(1)
	require.True(t, ok)
	require.Equal(t, "n1", old.GivenName())

	require.NotSame(t, idx, store.snapshot().Index(), "a new snapshot, a new index")
	require.Equal(
		t,
		"n1",
		idx.NodesAfter(0)[0].GivenName(),
		"the old index keeps its moment",
	)

	store.UpdateNode(
		2,
		func(n *types.Node) { n.Tags, n.UserID = []string{"tag:b", "tag:a"}, nil },
	)
	store.UpdateNode(3, func(n *types.Node) { n.Tags, n.UserID = []string{"tag:a"}, nil })

	idx = store.snapshot().Index()
	require.Equal(t, []string{"tag:a", "tag:b"}, idx.Tags())
	require.Equal(t, []types.NodeID{2, 3}, ids(idx.NodesWithTag("tag:a")))
}

// TestIndexDoesNotPinOldSnapshot: once a list's snapshot is replaced and
// nobody reads it, it and its index can be collected; the store keeps no
// index of a snapshot that is not current.
func TestIndexDoesNotPinOldSnapshot(t *testing.T) {
	a := createTestNode(1, 1, "alice", "a")
	store := newTestWorld(t, a)

	old := weak.Make(store.snapshot().Index().Snapshot)

	store.UpdateNode(1, func(n *types.Node) { n.GivenName = "renamed" })

	require.Eventually(t, func() bool {
		runtime.GC()

		return old.Value() == nil
	}, 5*time.Second, 10*time.Millisecond)
}
