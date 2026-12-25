package state

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"tailscale.com/types/key"
)

// orderSharedNodeKeys sets [types.Node.KeyOrder] of the loaded nodes that share a
// node key with another. The machine that had the key first, by its lowest node ID,
// comes before one that copied it, as peers know every node key and only an older
// version let a second machine take one. Of one machine's nodes, the one seen last
// holds it: its user logged in last.
func orderSharedNodeKeys(nodes map[types.NodeID]*types.Node) {
	byKey := make(map[key.NodePublic]types.NodeID, len(nodes))
	shared := make(map[key.NodePublic][]*types.Node)

	for id, n := range nodes {
		if n.NodeKey.IsZero() {
			continue
		}

		if other, ok := byKey[n.NodeKey]; ok {
			if shared[n.NodeKey] == nil {
				shared[n.NodeKey] = []*types.Node{nodes[other]}
			}

			shared[n.NodeKey] = append(shared[n.NodeKey], n)
		}

		byKey[n.NodeKey] = id
	}

	for group := range maps.Values(shared) {
		first := make(map[key.MachinePublic]types.NodeID)
		for _, n := range group {
			if id, ok := first[n.MachineKey]; !ok || n.ID < id {
				first[n.MachineKey] = n.ID
			}
		}

		slices.SortFunc(group, func(a, b *types.Node) int {
			return cmp.Or(
				cmp.Compare(first[b.MachineKey], first[a.MachineKey]),
				lastSeen(a).Compare(lastSeen(b)),
				cmp.Compare(a.ID, b.ID),
			)
		})

		for i, n := range group {
			n = n.Clone()
			n.KeyOrder = uint64(i) + 1
			nodes[n.ID] = n
		}
	}
}

func lastSeen(n *types.Node) time.Time {
	if n.LastSeen == nil {
		return time.Time{}
	}

	return *n.LastSeen
}

// takeNodeKey puts n, which a login gave its node key, above the other nodes on the
// key. The caller has set when n was last seen.
func (e *nodeEdit) takeNodeKey(n *types.Node) {
	if n.NodeKey.IsZero() {
		return
	}

	ids, _ := e.nodeKeys.Groups.Get(n.NodeKey)
	for _, id := range ids {
		if other, ok := e.Get(id); ok && id != n.ID && other.NodeKey == n.NodeKey {
			n.KeyOrder = max(n.KeyOrder, other.KeyOrder+1)
		}
	}
}

// keyHolder is the node of ids, which share one node key, that the client with
// that key speaks for.
func (i *nodeIndex) keyHolder(ids []types.NodeID) *types.Node {
	var holder *types.Node

	for _, id := range ids {
		if n, ok := i.from.Get(
			id,
		); ok &&
			(holder == nil || n.KeyOrder >= holder.KeyOrder) {
			holder = n
		}
	}

	return holder
}

// shadowed reports whether another node of n's machine holds n's node key: no
// client speaks for n, and one given two peers with one node key may use either
// one's addresses.
func (i *nodeIndex) shadowed(n *types.Node) bool {
	ids := i.onNodeKey(n.NodeKey)
	if len(ids) < 2 {
		return false
	}

	holder := i.keyHolder(ids)

	return holder.ID != n.ID && holder.MachineKey == n.MachineKey
}

// onNodeKey is the nodes on nodeKey, by ID. Nodes without a node key are on
// none, so they do not hide each other.
func (i *nodeIndex) onNodeKey(nodeKey key.NodePublic) []types.NodeID {
	if nodeKey.IsZero() {
		return nil
	}

	ids, _ := i.byNodeKey.Groups.Get(nodeKey)

	return ids
}

// warnShadowed logs the nodes that no client can use.
func (s *Snapshot) warnShadowed() {
	idx := s.index()

	for _, n := range idx.from.All() {
		if n.KeyOrder == 0 || !idx.shadowed(n) {
			continue
		}

		log.Warn().
			Uint64(zf.NodeID, n.ID.Uint64()).
			Uint64(zf.ExistingNodeID, idx.keyHolder(idx.onNodeKey(n.NodeKey)).ID.Uint64()).
			Str(zf.NodeKey, n.NodeKey.ShortString()).
			Msg("node shares its node key with another node, which is in use; delete this one")
	}
}
