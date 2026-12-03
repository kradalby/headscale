package v2

import (
	"github.com/juanfont/headscale/hscontrol/graph"
	"github.com/juanfont/headscale/hscontrol/types"
)

func nodeMapOf(nodes types.Nodes) *NodeMap {
	byID := make(map[types.NodeID]*types.Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}

	return graph.NewMap(graph.Same[*types.Node], byID)
}
