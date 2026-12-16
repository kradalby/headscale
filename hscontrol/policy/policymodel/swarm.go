package policymodel

import (
	"slices"

	"pgregory.net/rapid"
)

// feature is a generator choice a case's [swarm] weighs.
type feature int

const (
	featGrant   feature = iota // a rule is a grant
	featVia                    // a grant steers via tags
	featReuse                  // a rule takes an atom an earlier one names
	featRoutes                 // a node routes, mostly what the policy names
	featTagged                 // a node is tagged
	featStandby                // a router takes a route an earlier one serves
	featLong                   // a policy holds many rules
	featSelf                   // a rule is an autogroup:self rule
	featApp                    // a grant grants capabilities
	featScript                 // a world script rewrites the drawn world
	featSSH                    // a policy has SSH rules, and they check
	featPending                // a device waits for approval
	numFeatures
)

// swarm weighs one case's features: each as usual, often or rarely
// (swarm testing). A flat distribution meets a combination of rare
// features once in thousands of cases; a case that draws them all often
// meets it in a few dozen, and the cases that draw them rarely leave room
// for the rest. Every level is the usual one when shrunk.
type swarm [numFeatures]int

const (
	swarmUsual = iota
	swarmOften
	swarmRarely
	swarmLevels
)

func drawSwarm(t *rapid.T) swarm {
	var s swarm
	for f := range s {
		s[f] = index(t, swarmLevels, "swarm")
	}

	// What a feature needs comes with it, and what excludes it goes, as
	// swarm testing's feature models have it: only grants to addresses
	// steer, never to autogroup:self; they steer routes the policy names
	// to tagged routers; the grants steering one route are copies of one
	// another; and a script would replace them.
	if s[featVia] == swarmOften {
		for _, f := range []feature{featGrant, featTagged, featRoutes, featReuse, featLong} {
			s[f] = swarmOften
		}

		for _, f := range []feature{featSelf, featApp, featScript} {
			s[f] = swarmRarely
		}
	}

	return s
}

// chance is [chance] with k weighed by s's level for f: often is three
// times as likely, but at most five in six; rarely a third as likely. The
// level only moves the threshold of one draw, which is false when shrunk
// at every level, so the shrinker can move a level back to usual without
// moving any later draw.
func (s swarm) chance(t *rapid.T, f feature, k int, label string) bool {
	r := 6 * k
	v := rapid.IntRange(0, r-1).Draw(t, label)

	switch s[f] {
	case swarmOften:
		return v >= r-min(18, 5*k)
	case swarmRarely:
		return v >= r-2
	}

	return v >= r-6
}

// namedPrefixes are the rule prefixes p routes to, sorted: its prefix and
// host destinations, and the routes its auto-approvers approve.
func (p Policy) namedPrefixes() []int {
	var out []int

	add := func(sels ...Sel) {
		for _, s := range sels {
			switch s.Kind { //nolint:exhaustive // only these kinds name a prefix
			case SelPrefix:
				if s.I < numRulePrefixes {
					out = append(out, s.I)
				}
			case SelHost:
				out = append(out, p.HostPrefix(s.I))
			}
		}
	}

	for _, r := range slices.Concat(p.ACLs, p.Grants) {
		for _, d := range r.Dst {
			add(d.Sel)
		}
	}

	for _, ra := range p.AutoApprovers.Routes {
		out = append(out, ra.Route)
	}

	slices.Sort(out)

	return slices.Compact(out)
}

// atoms are what a topology drawn for a policy reuses of it, and routed
// the rule prefixes the nodes drawn so far route.
type atoms struct {
	prefixes, tags, routed []int
	// rules are the rules that route somewhere, each as the tags and the
	// prefixes it names: a router for a rule carries one and routes the
	// other.
	rules []ruleAtoms
}

type ruleAtoms struct{ tags, prefixes []int }

func routedOf(nodes []Node) []int {
	var out []int

	for _, n := range nodes {
		for _, q := range n.Announced {
			if q < numRulePrefixes {
				out = append(out, q)
			}
		}
	}

	slices.Sort(out)

	return slices.Compact(out)
}

func (p Policy) atoms() atoms {
	var a atoms

	a.prefixes = p.namedPrefixes()

	ns := p.referenced()
	for i, named := range ns.tags {
		if named {
			a.tags = append(a.tags, i)
		}
	}

	for _, r := range slices.Concat(p.ACLs, p.Grants) {
		var ra ruleAtoms

		ra.tags = slices.Clone(r.Via)

		for _, sel := range slices.Concat(r.Src, dstSels(r)) {
			if sel.Kind == SelTag {
				ra.tags = append(ra.tags, sel.I)
			}
		}

		for _, sel := range dstSels(r) {
			switch sel.Kind { //nolint:exhaustive // only these kinds name a prefix
			case SelPrefix:
				if sel.I < numRulePrefixes {
					ra.prefixes = append(ra.prefixes, sel.I)
				}
			case SelHost:
				ra.prefixes = append(ra.prefixes, p.HostPrefix(sel.I))
			}
		}

		if len(ra.prefixes) > 0 {
			a.rules = append(a.rules, ra)
		}
	}

	return a
}

// namedTags are the tags p names anywhere, defines or gives owners, sorted.
func (p Policy) namedTags() []int {
	var out []int

	for i := range numTags {
		if p.DefinesTag(i) {
			out = append(out, i)
		}
	}

	return out
}

// reuseAt is the from'th of atoms, cyclically, and whether there is one.
func reuseAt[E any](atoms []E, from int) (E, bool) {
	if len(atoms) == 0 {
		var zero E

		return zero, false
	}

	return atoms[from%len(atoms)], true
}
