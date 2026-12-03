// The expander over the SaaS captures: for every policy headscale
// compiles and every node of its topology, templates and postings
// expanded must give exactly what the compile gives (check E), and for
// every captured node what SaaS sent, as the compat tests compare it
// (check A′ on the expander's output). The cap form cut for a captured
// node also expands to the same filter with its holders read from the
// captured netmap, its nodes stamped with the caps their role sets hold.

package v2

import (
	"slices"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
)

func lookupIn(nodes *NodeMap) func(types.NodeID) (types.NodeView, bool) {
	return func(id types.NodeID) (types.NodeView, bool) {
		n, ok := nodes.Get(id)
		if !ok {
			return types.NodeView{}, false
		}

		return n.View(), true
	}
}

// requireSortedByID requires the list a compile is fed to be sorted by ID,
// as the world keeps it: the compile lists an owner's nodes in list order,
// the postings in ID order.
func requireSortedByID(t *testing.T, nodes types.Nodes) {
	t.Helper()

	ids := make([]types.NodeID, 0, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.ID)
	}

	require.True(t, slices.IsSorted(ids), "the node list is not sorted by ID")
}
