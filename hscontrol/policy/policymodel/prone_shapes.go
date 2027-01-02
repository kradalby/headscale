package policymodel

import (
	"slices"

	"github.com/juanfont/headscale/hscontrol/types"
)

// proneShapes are the neighbourhoods findings came from (see prone.go):
// via grants to autogroup:internet at exit nodes and public routes, routes
// announced unapproved inside a destination, and nodes moving onto an
// identity that auto-approves a route they announce.
var proneShapes = []Shape{
	{
		Name: "via-exit-router-among-sources",
		Why:  "a via exit node among the sources of its grant to autogroup:internet",
		Min:  0.028,
		World: func(v *View) bool {
			return len(v.viaExitSources()) > 0
		},
	},
	{
		Name: "via-exit-source-public-peer",
		Why:  "such a router beside another node serving a public subnet route",
		Min:  0.027,
		World: func(v *View) bool {
			return slices.ContainsFunc(v.viaExitSources(), func(r Node) bool {
				return v.anyNode(
					func(n Node) bool { return n.ID != r.ID && slices.ContainsFunc(served(n), publicRoute) },
				)
			})
		},
	},
	{
		Name: "public-route-mixed-tag-routers",
		Why:  "a public route served by a via router of a grant and by a node without its tags",
		Min:  0.01,
		World: func(v *View) bool {
			return v.anyRule(func(r Rule, _ bool) bool {
				if len(r.Via) == 0 {
					return false
				}

				for route := range numRulePrefixes {
					if routers := v.routersOf(
						route,
						nil,
					); publicRoute(route) &&
						len(routers) > 1 &&
						slices.ContainsFunc(
							routers,
							func(n Node) bool { return carries(n, r.Via) },
						) &&
						slices.ContainsFunc(
							routers,
							func(n Node) bool { return !carries(n, r.Via) },
						) {
						return true
					}
				}

				return false
			})
		},
	},
	{
		Name: "via-exit-one-family",
		Why:  "a via exit node of one family under a grant to autogroup:internet",
		Min:  0.022,
		World: func(v *View) bool {
			return slices.ContainsFunc(v.viaExits(), oneFamily)
		},
	},
	{
		Name: "via-exit-public-other-family",
		Why:  "a via exit node of one family serving a public route of the other",
		Min:  0.009,
		World: func(v *View) bool {
			return slices.ContainsFunc(v.viaExits(), func(n Node) bool {
				return oneFamily(n) && slices.ContainsFunc(served(n), func(r int) bool {
					return publicRoute(r) &&
						Prefixes[r].Addr().Is4() != slices.Contains(served(n), exit4)
				})
			})
		},
	},
	{
		Name: "via-router-unavailable",
		Why:  "a via router offline or expired",
		Min:  0.025,
		World: func(v *View) bool {
			return v.anyRule(func(r Rule, _ bool) bool {
				return len(r.Via) > 0 &&
					v.anyNode(
						func(n Node) bool { return (n.Offline || n.Expired) && v.viaRouterOf(r, n) },
					)
			})
		},
	},
	{
		Name: "unapproved-inside-via-destination",
		Why:  "a via router announcing unapproved a route inside a destination it routes part of",
		Min:  0.013,
		World: func(v *View) bool {
			return v.anyRule(func(r Rule, _ bool) bool {
				return len(r.Via) > 0 && slices.ContainsFunc(r.Dst, func(d Dest) bool {
					return v.anyNode(
						func(n Node) bool { return carries(n, r.Via) && unapprovedInside(v, d.Sel, n) },
					)
				})
			})
		},
	},
	{
		Name: "unapproved-inside-destination-at-exit",
		Why:  "an exit node announcing unapproved a route inside a destination it routes part of",
		Min:  0.013,
		World: func(v *View) bool {
			return v.anyRule(func(r Rule, _ bool) bool {
				return slices.ContainsFunc(r.Dst, func(d Dest) bool {
					return v.anyNode(
						func(n Node) bool { return n.Exit() && unapprovedInside(v, d.Sel, n) },
					)
				})
			})
		},
	},
	{
		Name: "via-route-over-node",
		Why:  "a via router's route holding another node's address",
		Min:  0.017,
		World: func(v *View) bool {
			return v.anyRule(func(r Rule, _ bool) bool {
				return len(r.Via) > 0 && v.anyNode(func(n Node) bool {
					return v.viaRouterOf(r, n) &&
						slices.ContainsFunc(served(n), func(rt int) bool {
							return rt < numRulePrefixes &&
								v.anyNode(
									func(m Node) bool { return m.ID != n.ID && slices.ContainsFunc(m.Addrs(), Prefixes[rt].Contains) },
								)
						})
				})
			})
		},
	},
	{
		Name: "retag-onto-approver",
		Why:  "a retag onto a tag that auto-approves a route the node announces",
		Min:  0.008,
		Step: func(b, a *View, st Step) bool {
			return slices.ContainsFunc(edits[Retag](st), func(e Retag) bool {
				return len(e.Tags) > 0 &&
					nodeMoved(
						b,
						a,
						e.ID,
						func(was, is Node) bool { return len(dropRoutes(is.Approved, was.Approved)) > 0 },
					)
			})
		},
	},
	{
		Name: "retag-off-approver",
		Why:  "an owner move off the only identity that auto-approved an announced route",
		Min:  0.004,
		Step: func(b, a *View, st Step) bool {
			return ownerMovedRoute(b, a, st, func(was, is Node, r int) bool {
				return b.Approvable(was, r) && slices.Contains(was.AutoApproved, r) &&
					!slices.Contains(is.Approved, r)
			})
		},
	},
	{
		Name: "move-between-approvers",
		Why:  "an owner move of an auto-approved route onto an identity that has it auto-approved too",
		Min:  0.004,
		Step: func(b, a *View, st Step) bool {
			return ownerMovedRoute(b, a, st, func(was, is Node, r int) bool {
				return slices.Contains(was.AutoApproved, r) &&
					slices.Contains(is.AutoApproved, r)
			})
		},
	},
	{
		Name: "move-off-lost-approver",
		Why:  "an owner move after the auto-approvers stopped approving an announced route",
		Min:  0.002,
		Step: func(b, a *View, st Step) bool {
			return ownerMovedRoute(b, a, st, func(was, is Node, r int) bool {
				return (!b.Approvable(was, r) || !a.Approvable(was, r)) &&
					slices.Contains(was.AutoApproved, r) &&
					!slices.Contains(is.Approved, r)
			})
		},
	},
	{
		Name: "same-tags-lost-approver",
		Why:  "the same tags again, after the auto-approvers stopped approving a route",
		Min:  0.002,
		Step: func(b, a *View, st Step) bool {
			return slices.ContainsFunc(edits[Retag](st), func(e Retag) bool {
				return nodeMoved(b, a, e.ID, func(was, is Node) bool {
					return was.Tagged() && is.ownedAs(was) &&
						slices.ContainsFunc(is.AutoApproved, func(r int) bool {
							return !a.Approvable(is, r)
						})
				})
			})
		},
	},
	{
		Name: "announce-off-lost-approver",
		Why:  "a route more or less, after the auto-approvers stopped approving another",
		Min:  0.002,
		Step: func(b, a *View, st Step) bool {
			ids := make([]types.NodeID, 0, len(st.Edits))
			for _, e := range edits[Announce](st) {
				ids = append(ids, e.ID)
			}

			for _, e := range edits[Withdraw](st) {
				ids = append(ids, e.ID)
			}

			return slices.ContainsFunc(ids, func(id types.NodeID) bool {
				return nodeMoved(b, a, id, func(was, is Node) bool {
					return is.ownedAs(was) &&
						slices.ContainsFunc(is.Announced, func(r int) bool {
							return slices.Contains(was.AutoApproved, r) &&
								!slices.Contains(is.Approved, r)
						})
				})
			})
		},
	},
	{
		Name: "approvers-leave-route",
		Why:  "the auto-approvers stop approving a route they approved, and its node stays as it is",
		Min:  0.002,
		Step: func(b, a *View, st Step) bool {
			return len(edits[SetAutoApprovers](st)) > 0 &&
				b.anyNode(func(was Node) bool {
					is, ok := a.World.Topology.Node(was.ID)

					return ok && is.ownedAs(was) && slices.ContainsFunc(
						is.AutoApproved,
						func(r int) bool { return b.Approvable(was, r) && !a.Approvable(is, r) },
					)
				})
		},
	},
	{
		Name: "move-keeps-route-admin-took",
		Why:  "an owner move off the auto-approver of a route that an admin approved as well",
		Min:  0.002,
		Step: func(b, a *View, st Step) bool {
			return ownerMovedRoute(b, a, st, func(was, is Node, r int) bool {
				return slices.ContainsFunc(edits[Approve](st), func(e Approve) bool {
					return e.ID == is.ID && slices.Contains(e.Routes, r)
				}) && slices.Contains(was.AutoApproved, r) &&
					slices.Contains(is.Approved, r) && !a.Approvable(is, r)
			})
		},
	},
	{
		Name: "move-keeps-admin-route",
		Why:  "an owner move with an admin's route that nobody auto-approves for the new owner",
		Min:  0.004,
		Step: func(b, a *View, st Step) bool {
			return ownerMovedRoute(b, a, st, func(was, is Node, r int) bool {
				return slices.Contains(was.Approved, r) &&
					!slices.Contains(was.AutoApproved, r) &&
					!a.Approvable(is, r)
			})
		},
	},
	{
		Name: "login-onto-approver",
		Why:  "a tagged node logging in as a user who auto-approves a route it announces",
		Min:  0.003,
		Step: func(b, a *View, st Step) bool {
			return slices.ContainsFunc(edits[Retag](st), func(e Retag) bool {
				return len(e.Tags) == 0 &&
					nodeMoved(
						b,
						a,
						e.ID,
						func(was, is Node) bool { return was.Tagged() && len(dropRoutes(is.Approved, was.Approved)) > 0 },
					)
			})
		},
	},
	{
		Name: "approvers-moved-under-announced",
		Why:  "the auto-approvers come to approve a route a node announces, which nothing approves yet",
		Min:  0.007,
		Step: func(b, a *View, st Step) bool {
			return len(edits[SetAutoApprovers](st)) > 0 && a.anyNode(func(n Node) bool {
				return slices.ContainsFunc(
					dropRoutes(n.Announced, n.Approved),
					func(r int) bool {
						was, ok := b.World.Topology.Node(n.ID)

						return ok && !b.Approvable(was, r) && a.Approvable(n, r)
					},
				)
			})
		},
	},
	{
		Name: "approved-after-approvers-moved",
		Why:  "a route approved by a later write once the auto-approvers moved under it",
		Min:  0.005,
		Seq:  approvedAfterApproversMoved,
	},
}

func publicRoute(r int) bool { return r < numRulePrefixes && public(Prefixes[r]) }

func carries(n Node, tags []int) bool {
	return slices.ContainsFunc(
		tags,
		func(t int) bool { return slices.Contains(n.Tags, t) },
	)
}

func oneFamily(n Node) bool {
	return len(slices.DeleteFunc(served(n), func(r int) bool { return r < exit4 })) == 1
}

// viaExits are the exit nodes carrying a via tag of a grant to
// autogroup:internet.
func (v *View) viaExits() []Node {
	var out []Node

	for _, n := range v.nodes {
		if n.Exit() &&
			slices.ContainsFunc(
				v.World.Policy.Grants,
				func(r Rule) bool { return internetVia(r) && carries(n, r.Via) },
			) {
			out = append(out, n)
		}
	}

	return out
}

// viaExitSources are the via exit nodes among their grant's sources.
func (v *View) viaExitSources() []Node {
	var out []Node

	for _, n := range v.nodes {
		if n.Exit() && slices.ContainsFunc(v.World.Policy.Grants, func(r Rule) bool {
			return internetVia(r) && carries(n, r.Via) &&
				slices.ContainsFunc(
					v.MembersOf(r.Src...),
					func(m Node) bool { return m.ID == n.ID },
				)
		}) {
			out = append(out, n)
		}
	}

	return out
}

func internetVia(r Rule) bool {
	return len(r.Via) > 0 &&
		slices.ContainsFunc(r.Dst, func(d Dest) bool { return d.Sel.Kind == SelInternet })
}

// viaRouterOf reports whether n is one of via rule r's routers: it carries
// a via tag and serves a route a destination prefix overlaps, or an exit
// route under autogroup:internet.
func (v *View) viaRouterOf(r Rule, n Node) bool {
	if !carries(n, r.Via) {
		return false
	}

	if n.Exit() && internetVia(r) {
		return true
	}

	return slices.ContainsFunc(r.Dst, func(d Dest) bool {
		return (d.Sel.Kind == SelPrefix || d.Sel.Kind == SelHost) &&
			slices.ContainsFunc(served(n), func(rt int) bool {
				return rt < numRulePrefixes && Prefixes[rt].Overlaps(v.selPrefix(d.Sel))
			})
	})
}

// unapprovedInside reports whether n serves a subnet route overlapping
// destination d and announces unapproved a route inside it.
func unapprovedInside(v *View, d Sel, n Node) bool {
	if d.Kind != SelPrefix && d.Kind != SelHost {
		return false
	}

	p := v.selPrefix(d)

	return slices.ContainsFunc(
		served(n),
		func(r int) bool { return r < numRulePrefixes && Prefixes[r].Overlaps(p) },
	) &&
		slices.ContainsFunc(dropRoutes(n.Announced, n.Approved), func(r int) bool {
			return r < numRulePrefixes && p.Bits() <= Prefixes[r].Bits() &&
				p.Contains(Prefixes[r].Addr())
		})
}

// ownerMovedRoute reports whether st gave a node of b another owner, with
// a route it announces that holds.
func ownerMovedRoute(b, a *View, st Step, holds func(was, is Node, r int) bool) bool {
	return slices.ContainsFunc(edits[Retag](st), func(e Retag) bool {
		return nodeMoved(b, a, e.ID, func(was, is Node) bool {
			return !is.ownedAs(was) && slices.ContainsFunc(
				is.Announced,
				func(r int) bool { return holds(was, is, r) },
			)
		})
	})
}

// approvedAfterApproversMoved reports whether a step's auto-approvers
// came to approve a route a node announced unapproved, and a later step
// approved it.
func approvedAfterApproversMoved(vs []*View, steps []Step) bool {
	for i, st := range steps {
		if len(edits[SetAutoApprovers](st)) == 0 {
			continue
		}

		for _, n := range vs[i+1].nodes {
			for _, r := range dropRoutes(n.Announced, n.Approved) {
				was, ok := vs[i].World.Topology.Node(n.ID)
				if !ok || vs[i].Approvable(was, r) || !vs[i+1].Approvable(n, r) {
					continue
				}

				for j := i + 2; j < len(vs); j++ {
					if later, ok := vs[j].World.Topology.Node(
						n.ID,
					); ok &&
						slices.Contains(later.AutoApproved, r) {
						return true
					}
				}
			}
		}
	}

	return false
}
