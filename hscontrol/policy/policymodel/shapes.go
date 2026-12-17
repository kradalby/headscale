package policymodel

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"github.com/juanfont/headscale/hscontrol/types"
	"go4.org/netipx"
)

// Shape is a named shape a case can contain, computed from the case
// itself and meaning exactly what its name says of the plan. A shape only
// headscale can count (where a merged rule lands, which routers' cover
// moved) is counted in policy/v2 from headscale's own counters, not here.
// A shape is one of three kinds: World holds of some world of the
// scenario, Step of some step (with the worlds either side of it), Seq of
// the whole sequence.
type Shape struct {
	Name string
	// Why is what the shape exercises.
	Why string
	// Min is the least share of drawn scenarios, at the step count
	// builders run, that must contain the shape.
	Min float64

	World func(v *View) bool
	Step  func(before, after *View, st Step) bool
	Seq   func(vs []*View, steps []Step) bool
}

// Classify returns the names of the shapes s contains, in table order.
func Classify(s Scenario, shapes []Shape) []string {
	vs := make([]*View, 0, len(s.Steps)+1)
	for _, w := range s.Worlds() {
		vs = append(vs, NewView(w))
	}

	var out []string

	for _, sh := range shapes {
		if sh.contains(vs, s.Steps) {
			out = append(out, sh.Name)
		}
	}

	return out
}

func (sh Shape) contains(vs []*View, steps []Step) bool {
	switch {
	case sh.World != nil:
		return slices.ContainsFunc(vs, sh.World)
	case sh.Step != nil:
		for i, st := range steps {
			if sh.Step(vs[i], vs[i+1], st) {
				return true
			}
		}

		return false
	case sh.Seq != nil:
		return sh.Seq(vs, steps)
	}

	return false
}

// routersOf is the nodes serving route that carry one of tags, or every
// node serving it for no tags.
func (v *View) routersOf(route int, tags []int) []Node {
	var out []Node

	for _, n := range v.nodes {
		if slices.Contains(served(n), route) &&
			(len(tags) == 0 || slices.ContainsFunc(tags, func(t int) bool { return slices.Contains(n.Tags, t) })) {
			out = append(out, n)
		}
	}

	return out
}

// served is n's announced and approved routes.
func served(n Node) []int {
	var out []int

	for _, r := range n.Approved {
		if slices.Contains(n.Announced, r) {
			out = append(out, r)
		}
	}

	return out
}

func (v *View) anyRule(f func(r Rule, grant bool) bool) bool {
	for _, ref := range v.World.Policy.Refs() {
		if f(v.World.Policy.Rule(ref), ref.Grant) {
			return true
		}
	}

	return false
}

func (v *View) anyNode(f func(Node) bool) bool { return slices.ContainsFunc(v.nodes, f) }

func (v *View) exitPresent() bool { return v.anyNode(Node.Exit) }

// protos is the protocols of the filter rules r compiles to: an ACL's
// one, a grant's one per ip entry.
func protos(r Rule, grant bool) []int {
	if !grant {
		return []int{r.Proto}
	}

	out := make([]int, len(r.IP))
	for i, ip := range r.IP {
		out[i] = ip.Proto
	}

	return out
}

// sameSourcesAndProtocol reports whether a and b, neither a self rule,
// name the same sources and share a protocol: their filter rules have one
// merge key wherever both reach a node.
func sameSourcesAndProtocol(a Rule, ag bool, b Rule, bg bool) bool {
	return !a.selfRule() && !b.selfRule() && slices.Equal(a.Src, b.Src) &&
		slices.ContainsFunc(
			protos(a, ag),
			func(p int) bool { return slices.Contains(protos(b, bg), p) },
		)
}

func hasProto(r Rule, grant bool, names ...string) bool {
	return slices.ContainsFunc(
		protos(r, grant),
		func(p int) bool { return slices.Contains(names, Protos[p]) },
	)
}

func hasPorts(r Rule, grant bool, names ...string) bool {
	if grant {
		return slices.ContainsFunc(
			r.IP,
			func(ip IP) bool { return slices.Contains(names, Ports[ip.Ports]) },
		)
	}

	return slices.ContainsFunc(
		r.Dst,
		func(d Dest) bool { return slices.Contains(names, Ports[d.Ports]) },
	)
}

var private = func() *netipx.IPSet {
	var b netipx.IPSetBuilder

	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10"} {
		b.AddPrefix(netip.MustParsePrefix(p))
	}

	s, _ := b.IPSet()

	return s
}()

// public reports whether p reaches beyond private and tailnet space.
func public(p netip.Prefix) bool { return !private.ContainsPrefix(p) }

// reachesInternet reports whether a destination names public space. No
// node holds a public address, so an identity never does.
func (v *View) reachesInternet(d Sel) bool {
	switch d.Kind { //nolint:exhaustive // the rest name nodes or the tailnet's ranges
	case SelHost, SelPrefix:
		return public(v.selPrefix(d))
	case SelInternet:
		return true
	}

	return false
}

// touches reports whether a and b do not overlap and one begins where
// the other ends.
func touches(a, b netip.Prefix) bool {
	if a.Overlaps(b) || a.Addr().Is4() != b.Addr().Is4() {
		return false
	}

	return netipx.PrefixLastIP(a).Next() == b.Masked().Addr() ||
		netipx.PrefixLastIP(b).Next() == a.Masked().Addr()
}

func onlyPolicy(st Step) bool {
	for _, e := range st.Edits {
		switch e.(type) {
		case SetPorts,
			SetProto,
			SetIP,
			SetApp,
			SetVia,
			SwapRules,
			SetSel,
			AddSel,
			RemoveSel,
			SetGroup,
			SetHost,
			SetTagOwners,
			AddRule,
			RemoveRule,
			AllowAll,
			SetRules,
			ReplaceUserRefs,
			SetSSH,
			SetNodeAttrs,
			SetAutoApprovers:
		default:
			return false
		}
	}

	return len(st.Edits) > 0
}

func edits[E Edit](st Step) []E {
	var out []E

	for _, e := range st.Edits {
		if x, ok := e.(E); ok {
			out = append(out, x)
		}
	}

	return out
}

func sameSet(a, b []Sel) bool {
	return !slices.ContainsFunc(a, func(s Sel) bool { return !slices.Contains(b, s) }) &&
		!slices.ContainsFunc(b, func(s Sel) bool { return !slices.Contains(a, s) })
}

func samePolicy(b, a *View) bool {
	return reflect.DeepEqual(b.World.Policy, a.World.Policy) ||
		string(b.World.Policy.HuJSON()) == string(a.World.Policy.HuJSON())
}

// ruleChanged reports whether the rule ref names changed across st, which
// left it at its index ([kept]): a same-length reorder makes the index
// another rule.
func ruleChanged(b, a *View, st Step, ref RuleRef) bool {
	bl, al := b.World.Policy.List(ref.Grant), a.World.Policy.List(ref.Grant)

	return kept(st, ref) && len(bl) == len(al) && ref.I < len(bl) &&
		!reflect.DeepEqual(bl[ref.I], al[ref.I])
}

// kept reports whether the rule ref names before st is at the same index
// after it: no edit of st removed it or moved it in its list.
func kept(st Step, ref RuleRef) bool {
	at := ref

	for _, e := range st.Edits {
		switch e := e.(type) {
		case SwapRules:
			switch {
			case e.Grant != at.Grant:
			case at.I == e.I:
				at.I = e.J
			case at.I == e.J:
				at.I = e.I
			}
		case AddRule:
			if e.Ref.Grant == at.Grant && at.I >= e.Ref.I {
				at.I++
			}
		case RemoveRule:
			if e.Ref.Grant == at.Grant && at.I == e.Ref.I {
				return false
			}

			if e.Ref.Grant == at.Grant && at.I > e.Ref.I {
				at.I--
			}
		case SetRules, AllowAll:
			return false
		}
	}

	return at == ref
}

// sameLen reports whether ref's list kept its length across the step.
func sameLen(b, a *View, ref RuleRef) bool {
	return len(b.World.Policy.List(ref.Grant)) == len(a.World.Policy.List(ref.Grant))
}

// nodeMoved reports whether node id kept across the step changed by f.
func nodeMoved(b, a *View, id types.NodeID, f func(was, is Node) bool) bool {
	was, okb := b.World.Topology.Node(id)
	is, oka := a.World.Topology.Node(id)

	return okb && oka && f(was, is)
}

// addrMoves reports, for family, whether some node kept across the step
// gained, lost or changed its address.
func addrMoves(
	before, after *View,
	family int,
	moved func(was, is netip.Addr) bool,
) bool {
	for _, n := range after.nodes {
		if o, ok := before.World.Topology.Node(
			n.ID,
		); ok &&
			moved(o.Addr(family), n.Addr(family)) {
			return true
		}
	}

	return false
}

func gained(was, is netip.Addr) bool { return !was.IsValid() && is.IsValid() }
func lost(was, is netip.Addr) bool   { return was.IsValid() && !is.IsValid() }
func moved(was, is netip.Addr) bool  { return was.IsValid() && is.IsValid() && was != is }

// compiledRefs is every rule in the order the compile lists them, which
// is where merged rules sit: grants, then ACLs.
func compiledRefs(p Policy) []RuleRef {
	refs := p.Refs()

	return slices.Concat(refs[len(p.ACLs):], refs[:len(p.ACLs)])
}

// dstMembers is the nodes r's destinations name.
func (v *View) dstMembers(r Rule) []Node {
	sels := make([]Sel, len(r.Dst))
	for i, d := range r.Dst {
		sels[i] = d.Sel
	}

	return v.MembersOf(sels...)
}

// sourcesResolve reports whether sels resolve to some address: one names
// addresses, or a member holding one.
func (v *View) sourcesResolve(sels []Sel) bool {
	return slices.ContainsFunc(sels, func(s Sel) bool {
		//nolint:exhaustive // identities resolve through their members, below
		switch s.Kind {
		case SelAll, SelDangerAll, SelHost, SelPrefix:
			return true
		}

		return slices.ContainsFunc(
			v.MembersOf(s),
			func(n Node) bool { return len(n.Addrs()) > 0 },
		)
	})
}

// anchor is a merged rule placed by an earlier rule of its key: first and
// then share a merge key; first reaches some node but not recv; recv
// receives then, and between, a rule of another key that sits between
// the two. In address form recv's merged rule sits at first's place,
// before between's.
type anchor struct {
	first, between, then RuleRef
	recv                 types.NodeID
}

// anchors returns every anchor of v's document.
func (v *View) anchors() []anchor {
	p := v.World.Policy
	refs := compiledRefs(p)

	plain := func(r Rule) bool { return !r.selfRule() && len(r.Via) == 0 }

	var out []anchor

	for i, fr := range refs {
		first := p.Rule(fr)

		reached := v.dstMembers(first)
		if !plain(first) || len(reached) == 0 || !v.sourcesResolve(first.Src) {
			continue
		}

		for j := i + 2; j < len(refs); j++ {
			then := p.Rule(refs[j])
			if !plain(then) ||
				!sameSourcesAndProtocol(first, fr.Grant, then, refs[j].Grant) {
				continue
			}

			for _, n := range v.dstMembers(then) {
				if slices.ContainsFunc(
					reached,
					func(m Node) bool { return m.ID == n.ID },
				) {
					continue
				}

				for _, br := range refs[i+1 : j] {
					b := p.Rule(br)
					if !sameSourcesAndProtocol(first, fr.Grant, b, br.Grant) &&
						v.sourcesResolve(b.Src) &&
						slices.ContainsFunc(
							v.dstMembers(b),
							func(m Node) bool { return m.ID == n.ID },
						) {
						out = append(out, anchor{fr, br, refs[j], n.ID})
					}
				}
			}
		}
	}

	return out
}

// anchorMoved reports whether a policy-only step keeping the selector
// table moved the key of an anchor's first rule, and nothing else of it,
// with its receiver reading in address form after.
func anchorMoved(b, a *View, st Step) bool {
	if !onlyPolicy(st) ||
		!sameSet(b.World.Policy.Selectors(), a.World.Policy.Selectors()) {
		return false
	}

	return slices.ContainsFunc(b.anchors(), func(an anchor) bool {
		n, ok := a.World.Topology.Node(an.recv)
		if !ok || a.Eligible(n) || !slices.Contains(st.Reads, an.recv) {
			return false
		}

		// A list that changed length moves every ref past the cut, so no
		// ref names the same rule on both sides.
		if !sameLen(b, a, an.between) || !sameLen(b, a, an.then) {
			return false
		}

		if !kept(st, an.between) || !kept(st, an.then) ||
			!ruleChanged(
				b,
				a,
				st,
				an.first,
			) || ruleChanged(b, a, st, an.between) || ruleChanged(b, a, st, an.then) {
			return false
		}

		p := a.World.Policy

		return !sameSourcesAndProtocol(
			p.Rule(an.first),
			an.first.Grant,
			p.Rule(an.then),
			an.then.Grant,
		)
	})
}

// identitySourceAddrs is, sorted, the addresses of the members of the
// identity sources of the rules whose destinations name n: what n's
// address form names that its capability form does not.
func (v *View) identitySourceAddrs(n Node) []netip.Addr {
	var out []netip.Addr

	for _, ref := range v.World.Policy.Refs() {
		r := v.World.Policy.Rule(ref)
		if !slices.ContainsFunc(r.Dst, func(d Dest) bool { return v.names(d.Sel, n) }) {
			continue
		}

		for _, s := range r.Src {
			switch s.Kind { //nolint:exhaustive // the other kinds name addresses
			case SelUser, SelGroup, SelTag, SelMember, SelTagged:
				for _, m := range v.MembersOf(s) {
					out = append(out, m.Addrs()...)
				}
			}
		}
	}

	slices.SortFunc(out, netip.Addr.Compare)

	return slices.Compact(out)
}

// flipSourceMovesFlipBack reports whether a node's session read in
// address form, then, with it not reading, the node turned eligible, a
// source of its rules gained or lost an address while the node itself
// stayed as it was, and it turned back; and then it read: its address
// form was carried across a change only that form sees.
func flipSourceMovesFlipBack(vs []*View, steps []Step) bool {
	for _, n := range vs[0].nodes {
		stage := 0

		for i := range vs {
			is, ok := vs[i].World.Topology.Node(n.ID)
			if !ok {
				break
			}

			elig, read := vs[i].Eligible(is), readAt(steps, i, n.ID)

			if i == 0 {
				if !elig {
					stage = 1
				}

				continue
			}

			was, _ := vs[i-1].World.Topology.Node(n.ID)
			flip := vs[i-1].Eligible(was) != elig
			source := !flip && reflect.DeepEqual(was, is) &&
				!slices.Equal(
					vs[i-1].identitySourceAddrs(was),
					vs[i].identitySourceAddrs(is),
				)

			switch {
			case stage == 1 && flip && !read:
				stage = 2
			case stage == 2 && source && !read:
				stage = 3
			case stage == 3 && flip && read:
				return true
			case stage == 3 && flip:
				stage = 4
			case stage == 4 && read && !elig:
				return true
			case read || flip:
				stage = 0
				if read && !elig {
					stage = 1
				}
			}
		}
	}

	return false
}

// readAt reports whether node id's session reads after step i (0 is the
// start, which every session reads).
func readAt(steps []Step, i int, id types.NodeID) bool {
	return i == 0 || slices.Contains(steps[i-1].Reads, id)
}

// Required is the shapes the generators must reach; a builder adds a row
// for each shape its properties need. A floor fails a sample drawn afresh
// no more often than a count five standard deviations short would, at the
// rate the generators reach at the step count builders run, so it catches
// a generator that stops reaching a shape, not noise; a shape too rare for
// that at the coverage sample's size has none.
var Required = append([]Shape{
	// Topology.
	{
		Name: "single-family",
		Why:  "rules that reach a node in one family only",
		Min:  0.3,
		World: func(v *View) bool {
			return v.anyNode(func(n Node) bool { return len(n.Addrs()) == 1 })
		},
	},
	{
		Name: "user-without-nodes",
		Why:  "a user a token names who owns nothing",
		Min:  0.3,
		World: func(v *View) bool {
			return slices.ContainsFunc(v.users, func(u User) bool {
				return !v.anyNode(func(n Node) bool { return n.User == u.ID })
			})
		},
	},
	{
		Name: "oidc-user",
		Why:  "a user named by the identity provider",
		Min:  0.25,
		World: func(v *View) bool {
			return slices.ContainsFunc(v.users, User.OIDC)
		},
	},
	{
		Name: "shared-user-name",
		Why:  "two users with one name, at most one of them an API user",
		Min:  0.1,
		World: func(v *View) bool {
			for i, u := range v.users {
				if slices.ContainsFunc(
					v.users[i+1:],
					func(o User) bool { return o.Name == u.Name },
				) {
					return true
				}
			}

			return false
		},
	},
	{
		Name: "ambiguous-user",
		Why:  "a token the document holds that two users answer to",
		Min:  0.05,
		World: func(v *View) bool {
			return len(v.AmbiguousRefs()) > 0
		},
	},
	{
		Name: "route-over-node",
		Why:  "a router is on the side of the nodes its routes cover",
		Min:  0.15,
		World: func(v *View) bool {
			return v.anyNode(func(r Node) bool {
				return slices.ContainsFunc(r.Approved, func(rt int) bool {
					return rt < numRulePrefixes && v.anyNode(func(n Node) bool {
						return n.ID != r.ID &&
							slices.ContainsFunc(n.Addrs(), Prefixes[rt].Contains)
					})
				})
			})
		},
	},
	{
		Name: "route-touching-destination",
		Why:  "a served route that begins where a rule's destination ends",
		Min:  0.02,
		World: func(v *View) bool {
			return v.anyNode(func(n Node) bool {
				return slices.ContainsFunc(served(n), func(rt int) bool {
					return v.anyRule(func(r Rule, _ bool) bool {
						return slices.ContainsFunc(r.Dst, func(d Dest) bool {
							return (d.Sel.Kind == SelHost || d.Sel.Kind == SelPrefix) &&
								touches(v.selPrefix(d.Sel), Prefixes[rt])
						})
					})
				})
			})
		},
	},
	{
		Name:  "exit-node",
		Why:   "exits see what reaches the internet",
		Min:   0.1,
		World: (*View).exitPresent,
	},
	{
		Name: "exit-one-family",
		Why:  "an exit route in one family leaves own rules reaching nothing",
		Min:  0.04,
		World: func(v *View) bool {
			return v.anyNode(func(n Node) bool {
				return n.Exit() &&
					len(
						slices.DeleteFunc(
							served(n),
							func(r int) bool { return r < exit4 },
						),
					) == 1
			})
		},
	},
	{
		Name: "approved-unannounced",
		Why:  "approved routes count for * sources, announced or not",
		Min:  0.15,
		World: func(v *View) bool {
			return v.anyNode(
				func(n Node) bool { return len(dropRoutes(n.Approved, n.Announced)) > 0 },
			)
		},
	},
	{
		Name: "announced-unapproved",
		Why:  "local nets follow announced routes",
		Min:  0.25,
		World: func(v *View) bool {
			return v.anyNode(
				func(n Node) bool { return len(dropRoutes(n.Announced, n.Approved)) > 0 },
			)
		},
	},
	{
		Name: "auto-approved",
		Why:  "a route the auto-approvers approved",
		Min:  0.045,
		World: func(v *View) bool {
			return v.anyNode(func(n Node) bool { return len(n.AutoApproved) > 0 })
		},
	},
	{
		Name:  "service-host",
		Why:   "a service host's filter goes as addresses",
		Min:   0.055,
		World: func(v *View) bool { return len(v.ServiceHosts()) > 0 },
	},
	{
		Name: "app-connector",
		Why:  "an app connector's filter goes as addresses",
		Min:  0.1,
		World: func(v *View) bool {
			return v.anyNode(func(n Node) bool { return n.Client == AppConnector })
		},
	},
	{
		Name: "unofficial-client",
		Why:  "a client that looks no capability up",
		Min:  0.2,
		World: func(v *View) bool {
			return v.anyNode(
				func(n Node) bool { return n.Client == Unknown || n.Client == TailscaleRS },
			)
		},
	},
	{
		Name:  "expired-node",
		Why:   "expiry",
		Min:   0.15,
		World: func(v *View) bool { return v.anyNode(func(n Node) bool { return n.Expired }) },
	},
	{
		Name:  "offline-node",
		Why:   "online state",
		Min:   0.2,
		World: func(v *View) bool { return v.anyNode(func(n Node) bool { return n.Offline }) },
	},

	// Policy.
	{
		Name:  "allow-all",
		Why:   "no rule section at all, which allows everything",
		Min:   0.041,
		World: func(v *View) bool { return v.World.Policy.AllowAll },
	},
	{
		Name: "named-by-address-only",
		Why:  "a node a rule names through a host or prefix",
		Min:  0.1,
		World: func(v *View) bool {
			return v.anyRule(func(r Rule, _ bool) bool {
				for _, d := range r.Dst {
					if (d.Sel.Kind == SelHost || d.Sel.Kind == SelPrefix) &&
						len(v.MembersOf(d.Sel)) > 0 {
						return true
					}
				}

				return slices.ContainsFunc(
					r.Src,
					func(s Sel) bool { return (s.Kind == SelHost || s.Kind == SelPrefix) && len(v.MembersOf(s)) > 0 },
				)
			})
		},
	},
	{
		Name: "self-rule",
		Why:  "owner rules, cut per owner",
		Min:  0.2,
		World: func(v *View) bool {
			return v.anyRule(func(r Rule, _ bool) bool { return r.selfRule() })
		},
	},
	{
		Name: "self-and-shared-rule",
		Why:  "one ACL with a self and another destination",
		Min:  0.064,
		World: func(v *View) bool {
			return v.anyRule(
				func(r Rule, _ bool) bool { return r.selfRule() && len(r.Dst) > 1 },
			)
		},
	},
	{
		Name:  "via-grant",
		Why:   "via steering",
		Min:   0.09,
		World: func(v *View) bool { return v.anyRule(func(r Rule, _ bool) bool { return len(r.Via) > 0 }) },
	},
	{
		Name: "via-exit-route",
		Why:  "a via grant to a public prefix served by an exit route alone",
		Min:  0.01,
		World: func(v *View) bool {
			return v.anyRule(func(r Rule, _ bool) bool {
				return len(r.Via) > 0 && slices.ContainsFunc(r.Dst, func(d Dest) bool {
					if d.Sel.Kind != SelPrefix && d.Sel.Kind != SelHost ||
						!public(v.selPrefix(d.Sel)) {
						return false
					}

					return v.anyNode(func(n Node) bool {
						return n.Exit() && carries(n, r.Via) &&
							!slices.ContainsFunc(served(n), func(rt int) bool {
								return rt < exit4 &&
									Prefixes[rt].Overlaps(v.selPrefix(d.Sel))
							})
					})
				})
			})
		},
	},
	{
		Name: "via-routers-of-one-route",
		Why:  "the via election choosing between two routers",
		Min:  0.035,
		World: func(v *View) bool {
			return v.anyRule(func(r Rule, _ bool) bool {
				for route := range numRulePrefixes {
					if len(r.Via) > 0 && len(v.routersOf(route, r.Via)) > 1 {
						return true
					}
				}

				return false
			})
		},
	},
	{
		Name:  "via-grants-of-one-route",
		Why:   "via grants of different tags electing one route's router over their union",
		Min:   0.006,
		World: viaGrantsOfOneRoute,
	},
	{
		Name: "via-router-among-sources",
		Why:  "a via router that is also a source",
		Min:  0.015,
		World: func(v *View) bool {
			return v.anyRule(func(r Rule, _ bool) bool {
				for _, tag := range r.Via {
					for _, n := range v.MembersOf(r.Src...) {
						if slices.Contains(n.Tags, tag) {
							return true
						}
					}
				}

				return false
			})
		},
	},
	{
		Name:  "app-grant",
		Why:   "capability rules, sent by address",
		Min:   0.15,
		World: func(v *View) bool { return v.anyRule(func(r Rule, _ bool) bool { return len(r.App) > 0 }) },
	},
	{
		Name: "app-companion",
		Why:  "capabilities the compile adds a reverse rule for",
		Min:  0.1,
		World: func(v *View) bool {
			return v.anyRule(func(r Rule, _ bool) bool {
				return slices.ContainsFunc(
					r.App,
					func(a App) bool { return strings.HasPrefix(Apps[a.Cap], "tailscale.com/") },
				)
			})
		},
	},
	{
		Name: "icmp-rule",
		Why:  "ICMP, matched apart from ports",
		Min:  0.095,
		World: func(v *View) bool {
			return v.anyRule(
				func(r Rule, g bool) bool { return hasProto(r, g, "icmp", "ipv6-icmp") },
			)
		},
	},
	{
		Name:  "sctp-rule",
		Why:   "the third ported protocol",
		Min:   0.06,
		World: func(v *View) bool { return v.anyRule(func(r Rule, g bool) bool { return hasProto(r, g, "sctp") }) },
	},
	{
		Name:  "portless-rule",
		Why:   "protocols the client matches by address only",
		Min:   0.05,
		World: func(v *View) bool { return v.anyRule(func(r Rule, g bool) bool { return hasProto(r, g, "gre") }) },
	},
	{
		Name: "port-range",
		Why:  "port ranges and lists",
		Min:  0.15,
		World: func(v *View) bool {
			return v.anyRule(
				func(r Rule, g bool) bool { return hasPorts(r, g, "80-443", "22,443") },
			)
		},
	},
	{
		Name: "port-boundary",
		Why:  "ports at the edges of the range",
		Min:  0.2,
		World: func(v *View) bool {
			return v.anyRule(
				func(r Rule, g bool) bool { return hasPorts(r, g, "1", "65535") },
			)
		},
	},
	{
		Name: "internet-dst",
		Why:  "autogroup:internet",
		Min:  0.1,
		World: func(v *View) bool {
			return v.anyRule(func(r Rule, _ bool) bool {
				return slices.ContainsFunc(
					r.Dst,
					func(d Dest) bool { return d.Sel.Kind == SelInternet },
				)
			})
		},
	},
	{
		Name: "danger-all-src",
		Why:  "a literal source of everything",
		Min:  0.06,
		World: func(v *View) bool {
			return v.anyRule(func(r Rule, _ bool) bool {
				return slices.ContainsFunc(
					r.Src,
					func(s Sel) bool { return s.Kind == SelDangerAll },
				)
			})
		},
	},
	{
		Name: "same-sources-and-protocol",
		Why:  "two rules whose filter rules share a merge key",
		Min:  0.06,
		World: func(v *View) bool {
			refs := v.World.Policy.Refs()
			for i, a := range refs {
				for _, b := range refs[i+1:] {
					if sameSourcesAndProtocol(
						v.World.Policy.Rule(a),
						a.Grant,
						v.World.Policy.Rule(b),
						b.Grant,
					) {
						return true
					}
				}
			}

			return false
		},
	},
	{
		Name: "merge-anchor",
		Why:  "a merged rule placed by an earlier rule of its key that its receiver does not hold",
		Min:  0.03,
		World: func(v *View) bool {
			return len(v.anchors()) > 0
		},
	},
	{
		Name: "provider-token",
		Why:  "a token naming a user by provider identifier",
		Min:  0.15,
		World: func(v *View) bool {
			return slices.Contains(v.World.Policy.userRefs(), providerRef) &&
				len(v.RefUsers(providerRef)) > 0
		},
	},
	{
		Name: "group-member-names-nobody",
		Why:  "a group member that adds no one",
		Min:  0.35,
		World: func(v *View) bool {
			for _, g := range v.World.Policy.Groups {
				if slices.ContainsFunc(
					g,
					func(ref int) bool { return len(v.RefUsers(ref)) == 0 },
				) {
					return true
				}
			}

			return false
		},
	},
	{
		Name:  "ssh-rule",
		Why:   "SSH, which makes no peers",
		Min:   0.15,
		World: func(v *View) bool { return len(v.World.Policy.SSH) > 0 },
	},
	{
		Name: "ssh-check",
		Why:  "check actions",
		Min:  0.032,
		World: func(v *View) bool {
			return slices.ContainsFunc(
				v.World.Policy.SSH,
				func(r SSHRule) bool { return r.Check },
			)
		},
	},
	{
		Name: "ssh-check-default",
		Why:  "a check rule without checkPeriod",
		Min:  0.01,
		World: func(v *View) bool {
			return slices.ContainsFunc(
				v.World.Policy.SSH,
				func(r SSHRule) bool { return r.Check && r.Period == 0 },
			)
		},
	},
	{
		Name: "ssh-check-period",
		Why:  "a check rule with checkPeriod",
		Min:  0.01,
		World: func(v *View) bool {
			return slices.ContainsFunc(
				v.World.Policy.SSH,
				func(r SSHRule) bool { return r.Check && r.Period != 0 },
			)
		},
	},
	{
		Name: "auto-approvers",
		Why:  "route auto-approval",
		Min:  0.15,
		World: func(v *View) bool {
			aa := v.World.Policy.AutoApprovers

			return len(aa.Routes) > 0 || len(aa.Exit) > 0
		},
	},

	// Pairs.
	{
		Name: "cap-to-internet-with-exit",
		Why:  "the inputs of one-way visibility: a member's app grant to public space, and an exit",
		Min:  0.015,
		World: func(v *View) bool {
			return v.exitPresent() &&
				slices.ContainsFunc(v.World.Policy.Grants, func(r Rule) bool {
					return len(r.App) > 0 && len(v.MembersOf(r.Src...)) > 0 &&
						slices.ContainsFunc(
							r.Dst,
							func(d Dest) bool { return v.reachesInternet(d.Sel) },
						)
				})
		},
	},
	{
		Name: "portless-to-cap-receiver",
		Why:  "a portless rule to a receiver sent capabilities",
		Min:  0.02,
		World: func(v *View) bool {
			return v.anyRule(func(r Rule, g bool) bool {
				if !hasProto(r, g, "gre") {
					return false
				}

				for _, d := range r.Dst {
					if slices.ContainsFunc(v.MembersOf(d.Sel), v.Eligible) {
						return true
					}
				}

				return false
			})
		},
	},

	// Steps.
	{
		Name: "policy-edit-keeps-selectors",
		Why:  "an edit that keeps the selector table",
		Min:  0.15,
		Step: func(b, a *View, st Step) bool {
			return onlyPolicy(st) && !samePolicy(b, a) &&
				sameSet(b.World.Policy.Selectors(), a.World.Policy.Selectors())
		},
	},
	{
		Name: "policy-edit-changes-selectors",
		Why:  "an edit that mints a new selector table",
		Min:  0.15,
		Step: func(b, a *View, st Step) bool {
			return onlyPolicy(st) &&
				!sameSet(b.World.Policy.Selectors(), a.World.Policy.Selectors())
		},
	},
	{
		Name: "rule-side-moved",
		Why:  "a rule's source or destination moves",
		Min:  0.045,
		Step: func(b, a *View, st Step) bool {
			return slices.ContainsFunc(
				edits[SetSel](st),
				func(e SetSel) bool { return ruleChanged(b, a, st, e.Rule) },
			)
		},
	},
	{
		Name: "selector-list-length-changed",
		Why:  "a rule gains or loses a source or destination",
		Min:  0.06,
		Step: func(b, a *View, st Step) bool {
			return len(edits[AddSel](st)) > 0 ||
				slices.ContainsFunc(
					edits[RemoveSel](st),
					func(e RemoveSel) bool { return ruleChanged(b, a, st, e.Rule) },
				)
		},
	},
	{
		Name: "app-destination-moved",
		Why:  "one of a grant's two app destinations moves, one CapGrant entry of its rule unchanged",
		Min:  0.35,
		Step: func(b, a *View, st Step) bool {
			return slices.ContainsFunc(edits[SetSel](st), func(e SetSel) bool {
				if !e.Dst {
					return false
				}

				bl, al := b.World.Policy.List(
					e.Rule.Grant,
				), a.World.Policy.List(
					e.Rule.Grant,
				)

				if len(bl) != len(al) || e.Rule.I >= len(bl) {
					return false
				}

				r := bl[e.Rule.I]

				return len(r.App) > 0 && len(r.Dst) == 2
			})
		},
	},
	{
		Name: "ip-list-changed",
		Why:  "a grant's protocols and ports move in place",
		Min:  0.02,
		Step: func(b, a *View, st Step) bool {
			return slices.ContainsFunc(
				edits[SetIP](st),
				func(e SetIP) bool { return ruleChanged(b, a, st, e.Rule) },
			)
		},
	},
	{
		Name: "app-capabilities-changed",
		Why:  "only a grant's capabilities or their values move",
		Min:  0.025,
		Step: func(b, a *View, st Step) bool {
			return slices.ContainsFunc(
				edits[SetApp](st),
				func(e SetApp) bool { return ruleChanged(b, a, st, e.Rule) },
			)
		},
	},
	{
		Name: "via-changed",
		Why:  "a grant's via tags move",
		Min:  0.004,
		Step: func(b, a *View, st Step) bool {
			return slices.ContainsFunc(
				edits[SetVia](st),
				func(e SetVia) bool { return ruleChanged(b, a, st, e.Rule) },
			)
		},
	},
	{
		Name: "allow-all-to-rules",
		Why:  "the first rule after allowing everything",
		Min:  0.016,
		Step: func(b, a *View, _ Step) bool {
			return b.World.Policy.AllowAll && !a.World.Policy.AllowAll
		},
	},
	{
		Name: "rules-to-allow-all",
		Why:  "every rule gone, allowing everything",
		Min:  0.013,
		Step: func(b, a *View, _ Step) bool {
			return !b.World.Policy.AllowAll && a.World.Policy.AllowAll
		},
	},
	{
		Name: "host-edit-named",
		Why:  "a host's prefix edited while rules keep naming it",
		Min:  0.001,
		Step: func(b, a *View, st Step) bool {
			return slices.ContainsFunc(edits[SetHost](st), func(e SetHost) bool {
				return b.World.Policy.referenced().hosts[e.Host] &&
					b.World.Policy.Hosts[e.Host] != a.World.Policy.Hosts[e.Host]
			})
		},
	},
	{
		Name: "service-host-flip-by-policy",
		Why:  "a receiver fact flipped by the policy alone",
		Min:  0.004,
		Step: func(b, a *View, st Step) bool {
			return onlyPolicy(st) && !slices.Equal(b.ServiceHosts(), a.ServiceHosts())
		},
	},
	{
		Name: "user-refs-replaced",
		Why:  "the write that fixes a token users made ambiguous",
		Min:  0.021,
		Step: func(_, _ *View, st Step) bool {
			return len(edits[ReplaceUserRefs](st)) > 0
		},
	},
	{
		Name: "user-edit-makes-token-ambiguous",
		Why:  "an accepted document whose token users then make ambiguous",
		Min:  0.05,
		Step: func(b, a *View, _ Step) bool {
			return len(b.AmbiguousRefs()) == 0 && len(a.AmbiguousRefs()) > 0
		},
	},
	{
		Name: "announce-approve-served-route",
		Why:  "one write announces and approves a route another node serves",
		Min:  0.05,
		Step: func(b, _ *View, st Step) bool {
			for _, an := range edits[Announce](st) {
				if !slices.ContainsFunc(
					edits[Approve](st),
					func(ap Approve) bool { return ap.ID == an.ID },
				) {
					continue
				}

				if b.anyNode(func(n Node) bool {
					return n.ID != an.ID &&
						slices.ContainsFunc(served(n), func(r int) bool {
							return slices.ContainsFunc(
								an.Routes,
								func(x int) bool { return Prefixes[x].Overlaps(Prefixes[r]) },
							)
						})
				}) {
					return true
				}
			}

			return false
		},
	},
	{
		Name: "announce-auto-approved",
		Why:  "an announcement the auto-approvers approve at once",
		Min:  0.01,
		Step: func(b, a *View, st Step) bool {
			return slices.ContainsFunc(edits[Announce](st), func(e Announce) bool {
				return nodeMoved(
					b,
					a,
					e.ID,
					func(was, is Node) bool { return len(is.AutoApproved) > len(was.AutoApproved) },
				)
			})
		},
	},
	{
		Name: "withdraw-drops-auto-approval",
		Why:  "a withdrawn route's auto-approval goes",
		Min:  0.007,
		Step: func(b, a *View, st Step) bool {
			return slices.ContainsFunc(edits[Withdraw](st), func(e Withdraw) bool {
				return nodeMoved(
					b,
					a,
					e.ID,
					func(was, is Node) bool { return len(is.Approved) < len(was.Approved) },
				)
			})
		},
	},
	{
		Name: "address-gained-v4",
		Why:  "a node gains an IPv4 address",
		Min:  0.022,
		Step: func(b, a *View, _ Step) bool { return addrMoves(b, a, 4, gained) },
	},
	{
		Name: "address-gained-v6",
		Why:  "a node gains an IPv6 address",
		Min:  0.01,
		Step: func(b, a *View, _ Step) bool { return addrMoves(b, a, 6, gained) },
	},
	{
		Name: "address-lost-v4",
		Why:  "a node loses its IPv4 address",
		Min:  0.02,
		Step: func(b, a *View, _ Step) bool { return addrMoves(b, a, 4, lost) },
	},
	{
		Name: "address-lost-v6",
		Why:  "a node loses its IPv6 address",
		Min:  0.02,
		Step: func(b, a *View, _ Step) bool { return addrMoves(b, a, 6, lost) },
	},
	{
		Name: "address-moved-v4",
		Why:  "a node moves to another IPv4 address",
		Min:  0.07,
		Step: func(b, a *View, _ Step) bool { return addrMoves(b, a, 4, moved) },
	},
	{
		Name: "address-moved-v6",
		Why:  "a node moves to another IPv6 address",
		Min:  0.03,
		Step: func(b, a *View, _ Step) bool { return addrMoves(b, a, 6, moved) },
	},
	{
		Name: "delete-and-reuse-address",
		Why:  "an address freed and handed out again in one commit",
		Min:  0.1,
		Step: func(b, _ *View, st Step) bool {
			for _, l := range edits[Leave](st) {
				gone, _ := b.World.Topology.Node(l.ID)

				if slices.ContainsFunc(edits[Join](st), func(j Join) bool {
					return slices.ContainsFunc(
						gone.Addrs(),
						func(x netip.Addr) bool { return slices.Contains(j.Node.Addrs(), x) },
					)
				}) {
					return true
				}
			}

			return false
		},
	},
	{
		Name: "primary-down",
		Why:  "an election moving a route to another router",
		Min:  0.015,
		Step: func(b, _ *View, st Step) bool {
			for _, e := range edits[SetOnline](st) {
				for route := range numRulePrefixes {
					routers := b.routersOf(route, nil)
					i := slices.IndexFunc(
						routers,
						func(n Node) bool { return !n.Offline && !n.Expired && !n.Pending },
					)

					if !e.Online && len(routers) > 1 && i >= 0 && routers[i].ID == e.ID {
						return true
					}
				}
			}

			return false
		},
	},
	{
		Name: "several-edits-in-a-step",
		Why:  "edits committed together",
		Min:  0.25,
		Step: func(_, _ *View, st Step) bool { return len(st.Edits) > 1 },
	},
	{
		Name: "retag",
		Why:  "a node's tags change",
		Min:  0.07,
		Step: func(b, a *View, st Step) bool {
			return slices.ContainsFunc(edits[Retag](st), func(e Retag) bool {
				return len(e.Tags) > 0 &&
					nodeMoved(
						b,
						a,
						e.ID,
						func(was, is Node) bool { return !slices.Equal(was.Tags, is.Tags) },
					)
			})
		},
	},
	{
		Name: "untag",
		Why:  "a tagged node logs in as a user",
		Min:  0.01,
		Step: func(b, a *View, st Step) bool {
			return slices.ContainsFunc(edits[Retag](st), func(e Retag) bool {
				return len(e.Tags) == 0 &&
					nodeMoved(
						b,
						a,
						e.ID,
						func(was, is Node) bool { return was.Tagged() && !is.Tagged() },
					)
			})
		},
	},
	{
		Name: "user-added",
		Why:  "user churn",
		Min:  0.15,
		Step: func(_, _ *View, st Step) bool { return len(edits[AddUser](st)) > 0 },
	},
	{
		Name: "user-deleted",
		Why:  "user churn",
		Min:  0.055,
		Step: func(_, _ *View, st Step) bool { return len(edits[DeleteUser](st)) > 0 },
	},
	{
		Name: "user-renamed",
		Why:  "token resolution follows names",
		Min:  0.08,
		Step: func(_, _ *View, st Step) bool { return len(edits[RenameUser](st)) > 0 },
	},
	{
		Name: "user-email-changed",
		Why:  "token resolution follows e-mails",
		Min:  0.035,
		Step: func(_, _ *View, st Step) bool { return len(edits[SetEmail](st)) > 0 },
	},
	{
		Name: "user-display-name-changed",
		Why:  "profiles follow display names",
		Min:  0.04,
		Step: func(_, _ *View, st Step) bool { return len(edits[SetDisplayName](st)) > 0 },
	},
	{
		Name: "routes-replaced",
		Why:  "a report trades announced routes for others",
		Min:  0.02,
		Step: func(_, _ *View, st Step) bool {
			return slices.ContainsFunc(
				edits[Announce](st),
				func(e Announce) bool { return len(e.Withdrawn) > 0 },
			)
		},
	},
	{
		Name: "receiver-flip",
		Why:  "a node's capability form flips",
		Min:  0.15,
		Step: func(b, a *View, _ Step) bool {
			for _, n := range a.nodes {
				if o, ok := b.World.Topology.Node(
					n.ID,
				); ok &&
					b.Eligible(o) != a.Eligible(n) {
					return true
				}
			}

			return false
		},
	},
	{
		Name: "merge-anchor-moved",
		Why:  "an anchor's key moves while an address-form receiver of its merged rule reads",
		Min:  0.013,
		Step: anchorMoved,
	},
	{
		Name: "partial-read",
		Why:  "some sessions read a commit, others do not",
		Min:  0.25,
		Step: func(_, a *View, st Step) bool {
			return len(st.Reads) > 0 && len(st.Reads) < len(a.nodes)
		},
	},
	{
		Name: "long-unread",
		Why:  "a session reads after three commits it did not",
		Min:  0.1,
		Seq:  longUnread,
	},
	{
		Name: "flip-move-flip-back",
		Why:  "a filter carried across a form flip, a move and a flip back",
		Min:  0.04,
		Seq:  flipMoveFlipBack,
	},
	{
		Name: "flip-source-moves-flip-back",
		Why:  "an address form carried across a flip, a source moving only it sees, and a flip back",
		Min:  0.01,
		Seq:  flipSourceMovesFlipBack,
	},
}, slices.Concat(scaleShapes, proneShapes)...)

// longUnread reports whether some node's session reads after three or
// more steps it did not read.
func longUnread(vs []*View, steps []Step) bool {
	for _, n := range vs[0].nodes {
		unread := 0

		for i := 1; i < len(vs); i++ {
			if _, ok := vs[i].World.Topology.Node(n.ID); !ok {
				break
			}

			if !readAt(steps, i, n.ID) {
				unread++

				continue
			}

			if unread >= 3 {
				return true
			}

			unread = 0
		}
	}

	return false
}

// flipMoveFlipBack reports whether a node's session read, then, with it
// not reading, the node's eligibility flipped, its address alone moved,
// its eligibility flipped back; and then it read: the filter it holds was
// carried across all three.
func flipMoveFlipBack(vs []*View, steps []Step) bool {
	for _, n := range vs[0].nodes {
		stage := 0

		for i := 1; i < len(vs); i++ {
			was, okb := vs[i-1].World.Topology.Node(n.ID)
			is, oka := vs[i].World.Topology.Node(n.ID)

			if !okb || !oka {
				break
			}

			flip := vs[i-1].Eligible(was) != vs[i].Eligible(is)
			move := was.V4 != is.V4 || was.V6 != is.V6
			read := readAt(steps, i, n.ID)

			switch {
			case stage == 0 && flip && !read:
				stage = 1
			case stage == 1 && move && !flip && !read:
				stage = 2
			case stage == 2 && flip:
				if read {
					return true
				}

				stage = 3
			case stage == 3 && read:
				return true
			case read:
				stage = 0
			}
		}
	}

	return false
}

// viaGrantsOfOneRoute reports whether a node is a source of two via grants
// with different tags steering one route that a router of one of them
// serves without the other's tags: its election over their union differs
// from the other grant's alone.
func viaGrantsOfOneRoute(v *View) bool {
	grants := v.World.Policy.Grants

	steers := func(r Rule, route int) bool {
		return slices.ContainsFunc(r.Dst, func(d Dest) bool {
			return (d.Sel.Kind == SelPrefix || d.Sel.Kind == SelHost) &&
				v.selPrefix(d.Sel).Overlaps(Prefixes[route])
		})
	}

	for i, a := range grants {
		for _, b := range grants[i+1:] {
			if len(a.Via) == 0 || len(b.Via) == 0 || slices.Equal(a.Via, b.Via) {
				continue
			}

			if !slices.ContainsFunc(v.MembersOf(a.Src...), func(n Node) bool {
				return slices.ContainsFunc(
					v.MembersOf(b.Src...),
					func(m Node) bool { return m.ID == n.ID },
				)
			}) {
				continue
			}

			for route := range exit4 {
				if steers(a, route) && steers(b, route) &&
					slices.ContainsFunc(
						v.routersOf(route, a.Via),
						func(n Node) bool { return !carries(n, b.Via) },
					) &&
					len(v.routersOf(route, b.Via)) > 0 {
					return true
				}
			}
		}
	}

	return false
}
