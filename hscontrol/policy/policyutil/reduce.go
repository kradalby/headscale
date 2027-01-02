package policyutil

import (
	"net/netip"
	"slices"
	"sync"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"go4.org/netipx"
	"tailscale.com/tailcfg"
)

// DstCache is [ReduceFilterRules] for rules reduced for many nodes. Rules
// primed with [DstCache.Prime], which nodes share, are found by the array
// holding their destinations; any other rule, such as one merged for a
// single node, has its destinations parsed by text, so the cache holds one
// entry per distinct destination, not one array per node.
type DstCache struct {
	rules sync.Map // dstKey -> []parsedDst
	text  sync.Map // string -> parsedDst
}

type dstKey struct {
	first *tailcfg.NetPortRange
	n     int
}

// Prime parses the destinations of rules nodes share. They must not change.
func (c *DstCache) Prime(rules []tailcfg.FilterRule) {
	for _, rule := range rules {
		if len(rule.DstPorts) == 0 {
			continue
		}

		key := dstKey{first: &rule.DstPorts[0], n: len(rule.DstPorts)}
		if _, ok := c.rules.Load(key); ok {
			continue
		}

		p := make([]parsedDst, len(rule.DstPorts))
		for j, d := range rule.DstPorts {
			p[j] = parseDst(d.IP)
		}

		c.rules.Store(key, p)
	}
}

func (c *DstCache) parse(ip string) parsedDst {
	if v, ok := c.text.Load(ip); ok {
		return v.(parsedDst) //nolint:forcetypeassert // only parsed destinations stored
	}

	p := parseDst(ip)
	c.text.Store(ip, p)

	return p
}

// Reduce is [ReduceFilterRules].
func (c *DstCache) Reduce(
	node types.NodeView,
	rules []tailcfg.FilterRule,
) []tailcfg.FilterRule {
	parsed := make([][]parsedDst, len(rules))

	for i, rule := range rules {
		if len(rule.DstPorts) == 0 {
			continue
		}

		if v, ok := c.rules.Load(
			dstKey{first: &rule.DstPorts[0], n: len(rule.DstPorts)},
		); ok {
			//nolint:forcetypeassert // only parsed destinations stored
			parsed[i] = v.([]parsedDst)
		}
	}

	return reduceRules(
		node,
		rules,
		node.SubnetRoutes(),
		node.ExitRoutes(),
		func(i, j int) parsedDst {
			if parsed[i] != nil {
				return parsed[i][j]
			}

			return c.parse(rules[i].DstPorts[j].IP)
		},
	)
}

// ReduceFilterRules takes a node and a set of global filter rules and removes all rules
// and destinations that are not relevant to that particular node.
//
// IMPORTANT: This function is designed for global filters only. Per-node filters
// (from autogroup:self policies) are already node-specific and should not be passed
// to this function. Use [policy.PolicyManager.FilterForNode] instead, which handles
// both cases.
func ReduceFilterRules(
	node types.NodeView,
	rules []tailcfg.FilterRule,
) []tailcfg.FilterRule {
	// One node: parse as we go rather than build an index to read once.
	return reduceRules(
		node,
		rules,
		node.SubnetRoutes(),
		node.ExitRoutes(),
		func(i, j int) parsedDst {
			return parseDst(rules[i].DstPorts[j].IP)
		},
	)
}

// Reducer reduces one set of filter rules for many nodes. It parses every
// destination once: every node reduces every rule on every policy compile,
// and parsing the same strings for each node was most of that work. Tag and
// user destinations expand to one address per node, so it also indexes
// single-address destinations: a node without routes looks its addresses
// up instead of scanning every destination.
type Reducer struct {
	rules []tailcfg.FilterRule
	dsts  [][]parsedDst // per rule, per DstPorts entry

	// byAddr holds the single-address destinations, wide the rest that can
	// reach a node through its addresses ("*", ranges, prefixes), and caps
	// the CapGrant rules; all in rule then entry order.
	byAddr map[netip.Addr][]dstRef
	wide   []dstRef
	caps   []int
}

// dstRef names DstPorts entry dst of rule rule.
type dstRef struct{ rule, dst int }

// parsedDst is a DstPorts entry's IP as a range. "*" spans both families,
// so it is the one form that is not a range; unparseable entries match
// nothing (fail closed).
type parsedDst struct {
	any, valid bool
	r          netipx.IPRange
}

// NewReducer parses rules for [Reducer.Reduce]. rules must not change
// afterwards.
func NewReducer(rules []tailcfg.FilterRule) *Reducer {
	red := &Reducer{
		rules:  rules,
		dsts:   make([][]parsedDst, len(rules)),
		byAddr: make(map[netip.Addr][]dstRef),
	}

	for i, rule := range rules {
		if len(rule.CapGrant) > 0 {
			red.caps = append(red.caps, i)

			continue
		}

		dsts := make([]parsedDst, len(rule.DstPorts))
		for j, dest := range rule.DstPorts {
			ref := dstRef{rule: i, dst: j}

			d := parseDst(dest.IP)
			dsts[j] = d

			switch {
			case !d.valid:
			case !d.any && d.r.From() == d.r.To():
				red.byAddr[d.r.From()] = append(red.byAddr[d.r.From()], ref)
			default:
				red.wide = append(red.wide, ref)
			}
		}

		red.dsts[i] = dsts
	}

	return red
}

// Reduce returns the rules and destinations relevant to node.
func (red *Reducer) Reduce(node types.NodeView) []tailcfg.FilterRule {
	nodeIPs := node.IPs()
	subnetRoutes := node.SubnetRoutes()
	exitRoutes := node.ExitRoutes()

	// A route can overlap any destination, so routers scan them all.
	if len(subnetRoutes) > 0 || len(exitRoutes) > 0 {
		return reduceRules(
			node,
			red.rules,
			subnetRoutes,
			exitRoutes,
			func(i, j int) parsedDst { return red.dsts[i][j] },
		)
	}

	var refs []dstRef

	for _, ip := range nodeIPs {
		refs = append(refs, red.byAddr[ip]...)
	}

	for _, ref := range red.wide {
		if red.dsts[ref.rule][ref.dst].reaches(nodeIPs, nil, false) {
			refs = append(refs, ref)
		}
	}

	for _, rule := range red.caps {
		refs = append(refs, dstRef{rule: rule, dst: -1})
	}

	slices.SortFunc(refs, func(a, b dstRef) int {
		if a.rule != b.rule {
			return a.rule - b.rule
		}

		return a.dst - b.dst
	})
	refs = slices.Compact(refs)

	ret := []tailcfg.FilterRule{}

	for i := 0; i < len(refs); {
		ruleIdx := refs[i].rule
		rule := red.rules[ruleIdx]

		// Handle CapGrant rules separately — they use CapGrant[].Dsts
		// instead of DstPorts for destination matching.
		if refs[i].dst < 0 {
			if reduced := reduceCapGrantRule(node, rule); reduced != nil {
				ret = append(ret, *reduced)
			}

			i++

			continue
		}

		var dests []tailcfg.NetPortRange
		for ; i < len(refs) && refs[i].rule == ruleIdx; i++ {
			dests = append(dests, rule.DstPorts[refs[i].dst])
		}

		// Struct-copy preserves any unknown future FilterRule fields.
		out := rule
		out.DstPorts = dests
		ret = append(ret, out)
	}

	return ret
}

// reduceRules keeps the rules and destinations that reach node, reading
// each destination through dst.
func reduceRules(
	node types.NodeView,
	rules []tailcfg.FilterRule,
	subnetRoutes, exitRoutes []netip.Prefix,
	dst func(rule, entry int) parsedDst,
) []tailcfg.FilterRule {
	ret := []tailcfg.FilterRule{}
	nodeIPs := node.IPs()
	hasRoutes := len(subnetRoutes) > 0 || len(exitRoutes) > 0

	var routes []netipx.IPRange

	if hasRoutes {
		routes = make([]netipx.IPRange, 0, len(subnetRoutes)+len(exitRoutes))
		for _, prefixes := range [2][]netip.Prefix{subnetRoutes, exitRoutes} {
			for _, prefix := range prefixes {
				if r := netipx.RangeOfPrefix(prefix); r.IsValid() {
					routes = append(routes, r)
				}
			}
		}

		slices.SortFunc(
			routes,
			func(a, b netipx.IPRange) int { return a.From().Compare(b.From()) },
		)

		// Merge in place: overlapping prefixes otherwise have unordered ends.
		merged := routes[:0]
		for _, r := range routes {
			last := len(merged) - 1
			if last < 0 || !merged[last].Overlaps(r) {
				merged = append(merged, r)
			} else if r.To().Compare(merged[last].To()) > 0 {
				merged[last] = netipx.IPRangeFrom(merged[last].From(), r.To())
			}
		}

		routes = merged
	}

	for i, rule := range rules {
		// Handle CapGrant rules separately — they use CapGrant[].Dsts
		// instead of DstPorts for destination matching.
		if len(rule.CapGrant) > 0 {
			if reduced := reduceCapGrantRule(node, rule); reduced != nil {
				ret = append(ret, *reduced)
			}

			continue
		}

		var dests []tailcfg.NetPortRange

		for j, dest := range rule.DstPorts {
			if dst(i, j).reaches(nodeIPs, routes, hasRoutes) {
				dests = append(dests, dest)
			}
		}

		if len(dests) > 0 {
			// Struct-copy preserves any unknown future FilterRule fields.
			out := rule
			out.DstPorts = dests
			ret = append(ret, out)
		}
	}

	return ret
}

// parseDst parses a DstPorts entry's IP.
func parseDst(ip string) parsedDst {
	if ip == "*" {
		return parsedDst{any: true, valid: true}
	}

	r, err := util.ParseIPRange(ip)

	return parsedDst{r: r, valid: err == nil}
}

// reaches reports whether the destination targets the node: one of its
// addresses, or a route it serves.
func (d parsedDst) reaches(
	nodeIPs []netip.Addr,
	routes []netipx.IPRange,
	hasRoutes bool,
) bool {
	if !d.valid {
		return false
	}

	if d.any {
		return len(nodeIPs) > 0 || hasRoutes
	}

	// [types.NodeView.SubnetRoutes] holds only approved, non-exit routes:
	// Tailscale SaaS generates no rules for advertised-but-unapproved
	// routes. Approved exit routes count like subnet routes. They contain
	// every destination, so SaaS sends an exit node every rule, not only
	// internet ones.
	if slices.ContainsFunc(nodeIPs, d.r.Contains) {
		return true
	}

	// Sorted, disjoint ranges have increasing endpoints, including across families.
	i, _ := slices.BinarySearchFunc(
		routes,
		d.r.From(),
		func(r netipx.IPRange, ip netip.Addr) int {
			return r.To().Compare(ip)
		},
	)

	return i < len(routes) && routes[i].Overlaps(d.r)
}

// reduceCapGrantRule filters a [tailcfg.CapGrant] rule to only include
// [tailcfg.CapGrant] entries whose Dsts match the given node's IPs. When a
// broad prefix (e.g. 100.64.0.0/10 from dst:*) contains a node's IP, it is
// narrowed to the node's specific /32 or /128 prefix. Returns nil if
// no [tailcfg.CapGrant] entries are relevant to this node.
func reduceCapGrantRule(
	node types.NodeView,
	rule tailcfg.FilterRule,
) *tailcfg.FilterRule {
	var capGrants []tailcfg.CapGrant

	nodeIPs := node.IPs()

	for _, cg := range rule.CapGrant {
		// Collect the node's IPs that fall within any of this
		// CapGrant's Dsts. Broad prefixes are narrowed to specific
		// /32 and /128 entries for the node.
		var matchingDsts []netip.Prefix

		for _, dst := range cg.Dsts {
			if dst.IsSingleIP() {
				// Already a specific IP — keep it if it matches
				// any of the node's IPs.
				if slices.Contains(nodeIPs, dst.Addr()) {
					matchingDsts = append(matchingDsts, dst)
				}
			} else {
				// Broad prefix — narrow to node's specific IPs.
				for _, ip := range nodeIPs {
					if dst.Contains(ip) {
						matchingDsts = append(
							matchingDsts,
							netip.PrefixFrom(ip, ip.BitLen()),
						)
					}
				}
			}
		}

		if len(matchingDsts) > 0 {
			// Several Dsts can narrow to the same node IP. Sort + Compact
			// dedups; [netip.Prefix] is comparable so Compact works with ==.
			slices.SortFunc(matchingDsts, netip.Prefix.Compare)
			matchingDsts = slices.Compact(matchingDsts)

			capGrants = append(capGrants, tailcfg.CapGrant{
				Dsts:   matchingDsts,
				CapMap: cg.CapMap,
			})
		}
	}

	if len(capGrants) == 0 {
		return nil
	}

	return &tailcfg.FilterRule{
		SrcIPs:   rule.SrcIPs,
		CapGrant: capGrants,
	}
}
