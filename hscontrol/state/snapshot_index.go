package state

import (
	"maps"
	"slices"
	"sort"
	"weak"

	"github.com/juanfont/headscale/hscontrol/types"
)

// SnapshotIndex is a snapshot with its nodes in ID order and by tag. The
// first list of a snapshot builds it and later lists of that snapshot share
// it, so neither the snapshot build nor each page of a walk pays for it. It
// is read-only, its slices too.
type SnapshotIndex struct {
	*Snapshot
	*nodePages
}

type nodePages struct {
	byID  []types.NodeView
	byTag map[string][]types.NodeView
	tags  []string
}

// Index is the newest snapshot with its index.
func (snap *Snapshot) Index() *SnapshotIndex {
	cache := &snap.w.pages
	if prior := cache.Load(); prior != nil {
		if idx := prior.Value(); idx != nil && idx.s == snap.s {
			return idx
		}
	}

	nodes := snap.index().all

	pages := nodes.pages.Load()
	if pages == nil {
		pages = &nodePages{byID: nodes.get(), byTag: map[string][]types.NodeView{}}
		for _, nv := range pages.byID {
			for _, t := range nv.Tags().All() {
				pages.byTag[t] = append(pages.byTag[t], nv)
			}
		}

		pages.tags = slices.Sorted(maps.Keys(pages.byTag))
		nodes.pages.Store(pages)
	}

	idx := &SnapshotIndex{Snapshot: snap, nodePages: pages}

	// Two lists that race build it twice; either result is right.
	cache.Store(new(weak.Make(idx)))

	return idx
}

// NodesAfter is the nodes with an ID above after, in ID order.
func (idx *SnapshotIndex) NodesAfter(after types.NodeID) []types.NodeView {
	i := sort.Search(
		len(idx.byID),
		func(i int) bool { return idx.byID[i].ID() > after },
	)

	return idx.byID[i:]
}

// NodesWithTag is the nodes that have tag, in ID order.
func (idx *SnapshotIndex) NodesWithTag(tag string) []types.NodeView {
	return idx.byTag[tag]
}

// Tags is every tag a node of the snapshot has, sorted.
func (idx *SnapshotIndex) Tags() []string {
	return idx.tags
}

// Node returns the node as it stood in this snapshot.
func (snap *Snapshot) Node(
	id types.NodeID,
) (types.NodeView, bool) {
	return snap.GetNode(id)
}
