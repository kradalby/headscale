package v2

import (
	"net/netip"
	"slices"
	"sync/atomic"

	"github.com/juanfont/headscale/hscontrol/graph"
	"github.com/juanfont/headscale/hscontrol/types"
	"go4.org/netipx"
)

// dstCount is the destination entries of the rules filters are cut from,
// kept by part so the next filters count again only what moved.
type dstCount struct {
	// addrs holds each identity selector's member addresses, which a port
	// rule writes one entry each.
	addrs *graph.Map[SelectorID, int64]
	// prefs holds the prefixes of the identity selectors a capability
	// names, counted when first asked for.
	prefs *graph.Map[SelectorID, int64]
	// self holds each owner's autogroup:self entries.
	self      *graph.Map[uint, int64]
	selfTotal int64
	via       int64
	total     int64
}

// dstBase is what the next filters count from: the count of the filters
// they follow, those filters for the nodes as they were, and what moved.
type dstBase struct {
	of    *dstCount
	prev  *Filters
	moved []types.NodeID
}

// dstFullCounts counts the counts made from every selector and owner
// rather than followed.
var dstFullCounts atomic.Uint64

// DstFullCountsForTest returns, for tests outside the package, how many
// [Filters.DstEntries] counts were made in full.
func DstFullCountsForTest() uint64 { return dstFullCounts.Load() }

// PastResolvedLimit reports whether the destination entries crossed the
// limit a policy write may set, going from was to is: a tailnet outgrowing
// a policy in force, which keeps applying, is told once per crossing.
func PastResolvedLimit(was, is int64) bool {
	return was <= maxResolvedDstPorts && is > maxResolvedDstPorts
}

// MaxResolvedDstPorts is the limit [PastResolvedLimit] compares with.
func MaxResolvedDstPorts() int64 { return maxResolvedDstPorts }

// DstEntries counts the destination entries of the rules every node's filter
// is cut from, as [Policy.checkResolvedDstPorts] counts them for a write: an
// address or prefix per port range, a capability's destinations, each via
// router's routes, and each owner's autogroup:self rules. Following filters
// that counted, it counts again only the selectors, owners and routers of
// the nodes that moved, and builds no filter.
func (f *Filters) DstEntries() (int64, error) {
	f.dstOnce.Do(func() {
		var c *dstCount

		c, f.dstErr = f.countDsts()
		if f.dstErr == nil {
			f.dst = c.total
			f.dstCounted.Store(c)
		}

		// Counted or not, the filters followed are no longer needed.
		f.dstFrom = nil
	})

	return f.dst, f.dstErr
}

// followDsts gives f prev's count to count from, with the nodes that moved.
func (f *Filters) followDsts(prev *Filters, moved []types.NodeID) {
	if c := prev.dstCounted.Load(); c != nil && prev.t == f.t {
		f.dstFrom = &dstBase{of: c, prev: prev, moved: moved}
	}
}

func (f *Filters) countDsts() (*dstCount, error) {
	x, err := f.expansion()
	if err != nil {
		return nil, err
	}

	c := &dstCount{}

	var dirtyOwners map[uint]bool

	if b := f.dstFrom; b != nil {
		c.selfTotal = b.of.selfTotal
		addrs, self, prefs := b.of.addrs.Edit(), b.of.self.Edit(), b.of.prefs.Edit()
		dirtyOwners = map[uint]bool{}
		viaMoved := false

		for _, id := range b.moved {
			for _, side := range [2]struct {
				f    *Filters
				sign int64
			}{{b.prev, -1}, {f, 1}} {
				n, ok := side.f.node(id)
				if !ok {
					continue
				}

				ips := int64(len(n.IPs()))
				rs, _ := side.f.posts.byRole.In.Get(id)

				for r := range rs.All() {
					if uid, ok := r.Owner(); ok {
						dirtyOwners[uid] = true

						continue
					}

					sel, ok := r.Selector()
					if !ok {
						continue
					}

					was, _ := addrs.Get(sel)
					addrs.Set(sel, was+side.sign*ips)
					prefs.Delete(sel)

					viaMoved = viaMoved || f.viaSelector(sel)
				}
			}
		}

		for uid := range dirtyOwners {
			was, _ := self.Get(uid)
			is := x.selfDsts(uid)
			c.selfTotal += is - was

			if is == 0 {
				self.Delete(uid)
			} else {
				self.Set(uid, is)
			}
		}

		c.addrs, c.self, c.prefs = addrs.Done(), self.Done(), prefs.Done()

		c.via = b.of.via
		if viaMoved {
			c.via = x.viaDsts(c.addrs)
		}
	} else {
		dstFullCounts.Add(1)

		c.addrs = x.selectorAddrs()

		owners := map[uint]int64{}

		for _, uid := range x.ownerIDs() {
			if n := x.selfDsts(uid); n > 0 {
				owners[uid] = n
				c.selfTotal += n
			}
		}

		c.self = graph.NewMap(graph.Same[int64], owners)
		c.prefs = graph.NewMap[SelectorID](graph.Same[int64], nil)
		c.via = x.viaDsts(c.addrs)
	}

	var grants int64

	grants, c.prefs = x.grantDsts(c.addrs, c.prefs)
	c.total = grants + c.selfTotal + c.via

	return c, nil
}

// viaSelector reports whether sel is a via grant's source, destination or
// router tag, whose members move the via count.
func (f *Filters) viaSelector(sel SelectorID) bool {
	for _, gt := range f.t.grants {
		if gt.kind != grantVia {
			continue
		}

		if slices.Contains(gt.srcs, sel) || slices.Contains(gt.dsts, sel) {
			return true
		}

		name := f.t.table().Selector(sel).Name
		if slices.ContainsFunc(gt.via, func(t Tag) bool { return string(t) == name }) {
			return true
		}
	}

	return false
}

// selectorAddrs counts every identity selector's member addresses.
func (x *Expansion) selectorAddrs() *graph.Map[SelectorID, int64] {
	out := map[SelectorID]int64{}

	for _, s := range x.table.Selectors() {
		if !s.Kind.HoldsNodes() {
			continue
		}

		var n int64

		for _, id := range x.posts.Nodes(SelectorRole(s.ID)) {
			if node, ok := x.node(id); ok {
				n += int64(len(node.IPs()))
			}
		}

		if n > 0 {
			out[s.ID] = n
		}
	}

	return graph.NewMap(graph.Same[int64], out)
}

// ports counts gt's port ranges over every ip entry.
func (gt *GrantTemplate) portCount() int64 {
	var n int64
	for _, ipr := range gt.ip {
		n += int64(len(ipr.ports))
	}

	return n
}

// companions counts the companion capabilities gt's app names.
func (gt *GrantTemplate) companions() int64 {
	var n int64

	for _, pair := range companionCaps {
		if _, ok := gt.app[pair.original]; ok {
			n++
		}
	}

	return n
}

// addressed reports whether a source of gt names an address: without one
// a grant compiles no port rule.
func (x *Expansion) addressed(
	gt *GrantTemplate,
	addrs *graph.Map[SelectorID, int64],
) bool {
	if gt.wildcard {
		return true
	}

	return slices.ContainsFunc(gt.srcs, func(id SelectorID) bool {
		if x.table.Selector(id).Kind.HoldsNodes() {
			n, _ := addrs.Get(id)

			return n > 0
		}

		return len(x.t.literals[id].entries) > 0
	})
}

// prefixes counts the prefixes selector id resolves to: what a capability
// names as its destinations.
func (x *Expansion) prefixes(id SelectorID) int64 {
	if x.table.Selector(id).Kind == SelectorWildcard {
		// The graph writes an app grant to * as 0.0.0.0/0 and ::/0
		// (DECISIONS.md, unreduced app grants to *).
		return 2
	}

	res, _ := x.resolve(id)
	if res == nil {
		return 0
	}

	return int64(len(res.Prefixes()))
}

// grantDsts counts the entries of every grant's rules but the self and via
// rules: an identity selector's addresses per port range, a literal's
// entries per port range, a capability's destinations and companions.
func (x *Expansion) grantDsts(
	addrs, prefs *graph.Map[SelectorID, int64],
) (int64, *graph.Map[SelectorID, int64]) {
	// The allow-all of a policy with neither ACLs nor grants counts
	// nothing, as a write counts it.
	if pol := x.t.sel.pol; pol == nil || (pol.ACLs == nil && pol.Grants == nil) {
		return 0, prefs
	}

	var total int64

	var e *graph.MapEdit[SelectorID, int64]

	prefixes := func(id SelectorID) int64 {
		if !x.table.Selector(id).Kind.HoldsNodes() {
			return x.prefixes(id)
		}

		if e == nil {
			e = prefs.Edit()
		}

		if n, ok := e.Get(id); ok {
			return n
		}

		n := x.prefixes(id)
		e.Set(id, n)

		return n
	}

	for _, gt := range x.t.grants {
		if gt.none || gt.kind == grantVia {
			continue
		}

		var ports int64
		if x.addressed(gt, addrs) {
			ports = gt.portCount()
		}

		for _, id := range gt.dsts {
			switch s := x.table.Selector(id); {
			case s.Kind == SelectorWildcard:
				total += ports
			case s.Kind.HoldsNodes():
				n, _ := addrs.Get(id)
				total += n * ports
			default:
				total += int64(len(x.t.literals[id].entries)) * ports
			}
		}

		if gt.app == nil {
			continue
		}

		for _, id := range gt.appDsts {
			total += prefixes(id)
		}

		if comp := gt.companions(); comp > 0 && len(gt.appDsts) > 0 {
			for _, id := range gt.srcs {
				// A source * is every address it resolves to, not the
				// two prefixes a destination * is written as.
				if x.table.Selector(id).Kind == SelectorWildcard {
					if res := x.t.literals[id].res; res != nil {
						total += comp * int64(len(res.Prefixes()))
					}

					continue
				}

				total += comp * prefixes(id)
			}
		}
	}

	if e != nil {
		prefs = e.Done()
	}

	return total, prefs
}

// selfDsts counts uid's autogroup:self entries: its nodes' addresses per
// port range for each source naming one of them, and for a capability
// those addresses and the companions over the named ones.
func (x *Expansion) selfDsts(uid uint) int64 {
	ids := x.posts.Nodes(OwnerRole(uid))
	nodes := make([]types.NodeView, 0, len(ids))

	for _, id := range ids {
		if n, ok := x.node(id); ok {
			nodes = append(nodes, n)
		}
	}

	if len(nodes) == 0 {
		return 0
	}

	var addresses int64
	for _, n := range nodes {
		addresses += int64(len(n.IPs()))
	}

	var total int64

	for _, gt := range x.t.grants {
		if gt.none || gt.kind != grantSelf {
			continue
		}

		var (
			named int64
			union netipx.IPSetBuilder
		)

		// Only companion rules read the named nodes' addresses; without
		// them a source is counted at the first owner node it names.
		var comp int64
		if gt.app != nil {
			comp = gt.companions()
		}

		names := func(n types.NodeView, id SelectorID) bool {
			if x.table.Selector(id).Kind.HoldsNodes() {
				rs, _ := x.posts.byRole.In.Get(n.ID())
				for r := range rs.All() {
					if r == SelectorRole(id) {
						return true
					}
				}

				return false
			}

			res := x.t.literals[id].res

			return res != nil && slices.ContainsFunc(n.IPs(), res.Contains)
		}

		name := func(names func(types.NodeView) bool) {
			some := false

			for _, n := range nodes {
				if !names(n) {
					continue
				}

				some = true

				if comp == 0 {
					break
				}

				n.AppendToIPSet(&union)
			}

			if some {
				named++
			}
		}

		for _, src := range gt.srcs {
			name(func(n types.NodeView) bool { return names(n, src) })
		}

		if named == 0 {
			continue
		}

		total += addresses * gt.portCount() * named

		if gt.app != nil {
			total += addresses
		}

		if comp > 0 {
			set, _ := union.IPSet()
			total += comp * int64(len(set.Prefixes()))
		}
	}

	return total
}

// viaDsts counts each via grant's rules on every router: the destinations
// its approved routes overlap, and the internet on an exit node, per port
// range.
func (x *Expansion) viaDsts(addrs *graph.Map[SelectorID, int64]) int64 {
	var total int64

	for _, gt := range x.t.grants {
		if gt.none || gt.kind != grantVia || !x.addressed(gt, addrs) {
			continue
		}

		ports := gt.portCount()
		if ports == 0 {
			continue
		}

		var dsts []netip.Prefix

		for _, id := range gt.dsts {
			res, err := x.resolve(id)
			if err == nil && res != nil {
				dsts = append(dsts, res.Prefixes()...)
			}
		}

		routers := map[types.NodeID]bool{}

		for _, tag := range gt.via {
			if s, ok := x.table.Lookup(string(tag)); ok {
				for _, id := range x.posts.Nodes(SelectorRole(s.ID)) {
					routers[id] = true
				}
			}
		}

		for id := range routers {
			n, ok := x.node(id)
			if !ok {
				continue
			}

			subnets, exits := n.SubnetRoutes(), n.ExitRoutes()

			var reached int64

			for _, p := range dsts {
				if slices.ContainsFunc(subnets, p.Overlaps) ||
					slices.ContainsFunc(exits, p.Overlaps) {
					reached++
				}
			}

			if gt.viaInternet && n.IsExitNode() {
				reached += int64(len(internetEntries()))
			}

			total += reached * ports
		}
	}

	return total
}
