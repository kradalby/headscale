package policymodel

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/juanfont/headscale/hscontrol/types"
)

// View answers, for one world, what headscale's documentation says its
// selectors and user tokens name, which nodes nodeAttrs makes service
// hosts, which routes the auto-approvers approve, and which nodes can be
// sent capability sources. The model applies edits with it and the
// classifier names shapes with it. TestRapidModelMatchesProduction in
// policy/v2 holds its user tokens, their ambiguity, service hosts,
// auto-approval and eligibility to headscale's own on every generated
// world; membership of the other selectors nothing checks.
type View struct {
	World World

	users []User
	nodes []Node

	hosts []types.NodeID
	built bool
}

// NewView indexes w.
func NewView(w World) *View {
	return &View{World: w, users: w.Topology.Users, nodes: w.Topology.Nodes}
}

// chromeOSVM is cut from what * resolves to.
var chromeOSVM = netip.MustParsePrefix("100.115.92.0/23")

// resolves reports whether s, resolved to addresses as a compile resolves
// aliases, holds ip.
func (v *View) resolves(s Sel, ip netip.Addr) bool {
	switch s.Kind { //nolint:exhaustive // identities resolve to their members, below
	case SelAll:
		return (tailnetV4.Contains(ip) || tailnetV6.Contains(ip)) &&
			!chromeOSVM.Contains(ip)
	case SelDangerAll:
		return true
	case SelHost, SelPrefix:
		return v.selPrefix(s).Contains(ip)
	case SelSelf, SelInternet:
		return false
	}

	return slices.ContainsFunc(
		v.MembersOf(s),
		func(n Node) bool { return slices.Contains(n.Addrs(), ip) },
	)
}

// holds reports whether one of sels, resolved to addresses, holds an
// address of n.
func (v *View) holds(sels []Sel, n Node) bool {
	return slices.ContainsFunc(n.Addrs(), func(ip netip.Addr) bool {
		return slices.ContainsFunc(sels, func(s Sel) bool { return v.resolves(s, ip) })
	})
}

// RefUsers returns the users UserRefs[ref] names: for a domain every user
// with an e-mail there; else the user with that provider identifier, or
// the one user with that e-mail, or failing that the one with that name.
// Two candidates at a step name nobody.
func (v *View) RefUsers(ref int) []uint {
	ids, _ := v.resolveRef(ref)

	return ids
}

// Ambiguous reports whether UserRefs[ref] matches several users at the
// step that decides it, which a policy write refuses.
func (v *View) Ambiguous(ref int) bool {
	_, ambiguous := v.resolveRef(ref)

	return ambiguous
}

func (v *View) resolveRef(ref int) ([]uint, bool) {
	token := UserRefs[ref]

	if domain, ok := strings.CutPrefix(token, "user:*@"); ok {
		var out []uint

		for _, u := range v.users {
			if _, d, ok := strings.CutLast(
				u.Email,
				"@",
			); ok &&
				strings.EqualFold(d, domain) {
				out = append(out, u.ID)
			}
		}

		return out, false
	}

	token = strings.TrimSuffix(token, "@")

	if i := slices.IndexFunc(
		v.users,
		func(u User) bool { return u.OIDC() && u.Provider == token },
	); i >= 0 {
		return []uint{v.users[i].ID}, false
	}

	for _, match := range []func(User) bool{
		func(u User) bool { return u.Email == token },
		func(u User) bool { return u.Name == token },
	} {
		var ids []uint

		for _, u := range v.users {
			if match(u) {
				ids = append(ids, u.ID)
			}
		}

		if len(ids) == 1 {
			return ids, false
		}

		if len(ids) > 1 {
			return nil, true
		}
	}

	return nil, false
}

// AmbiguousRefs returns the user tokens the document holds that several
// users answer to: what a policy write refuses.
func (v *View) AmbiguousRefs() []int {
	var out []int

	if len(v.users) == 0 {
		return nil
	}

	for _, ref := range v.World.Policy.userRefs() {
		if v.Ambiguous(ref) {
			out = append(out, ref)
		}
	}

	return out
}

// MembersOf returns the nodes any of sels names: by identity, or by
// address for hosts and prefixes.
func (v *View) MembersOf(sels ...Sel) []Node {
	var out []Node

	for _, n := range v.nodes {
		if slices.ContainsFunc(sels, func(s Sel) bool { return v.names(s, n) }) {
			out = append(out, n)
		}
	}

	return out
}

// UserOwnsTag reports whether user u may give a device tag t: its owners
// name u, directly, through a group or as a member (docs/ref/policy.md,
// "Autogroups"; tag-member capture).
func (v *View) UserOwnsTag(u uint, t int) bool {
	named := func(r int) bool { return slices.Contains(v.RefUsers(r), u) }

	return slices.ContainsFunc(v.World.Policy.TagOwners[t], func(o Sel) bool {
		return o.Kind == SelMember ||
			o.Kind == SelUser && named(o.I) ||
			o.Kind == SelGroup && slices.ContainsFunc(v.World.Policy.Groups[o.I], named)
	})
}

// TagsOwnTag reports whether a credential holding tags held may give tag t:
// it holds t, or a tag among t's owners, one step and no further, or any
// tag where autogroup:tagged is an owner (docs/ref/policy.md; tag-owner-chain
// and tag-tagged captures).
func (v *View) TagsOwnTag(held []int, t int) bool {
	return slices.Contains(held, t) || v.tagsMayGive(held, t)
}

// tagsMayGive reports whether the policy names one of held, or autogroup:tagged, as
// an owner of t: one of held does not own itself unless the policy says so.
func (v *View) tagsMayGive(held []int, t int) bool {
	return slices.ContainsFunc(v.World.Policy.TagOwners[t], func(o Sel) bool {
		return o.Kind == SelTagged && len(held) > 0 ||
			o.Kind == SelTag && slices.Contains(held, o.I)
	})
}

// MayNotGive returns the tags of asked that a holder of the tags held may not give, nil
// when it may give them all: every tag it holds and no other, in any order, or tags that
// each have one of its own among their owners, one step and no further (tag-part and
// tag-part-again captures). So it may not give a part of its tags, nor one of them beside
// a tag they own. A tag asked for twice is no tag it holds once. The holder is an OAuth
// client or its token, a tagged auth key, or a tagged device.
func (v *View) MayNotGive(held, asked []int) []int {
	whole := len(asked) == len(held)

	for _, t := range held {
		whole = whole && slices.Contains(asked, t)
	}

	if whole {
		return nil
	}

	var not []int

	for _, t := range asked {
		if !v.tagsMayGive(held, t) {
			not = append(not, t)
		}
	}

	return not
}

// MayNotTake returns the tags of has, those of a device, that a holder of the tags held may
// not take from it, nil when it may take them all. Those that the policy defines are judged
// alone first: a tag that the policy has lost is named only when they are no reason
// (node-tags-gone capture).
func (v *View) MayNotTake(held, has []int) []int {
	defined := slices.DeleteFunc(
		slices.Clone(has), func(t int) bool { return !v.World.Policy.DefinesTag(t) },
	)

	if not := v.MayNotGive(held, defined); len(defined) < len(has) && len(not) > 0 {
		return not
	}

	return v.MayNotGive(held, has)
}

// DeviceOwnsTag reports whether device n may take tag t on its own account: a
// user's as its user, a tagged one by the tags it has.
func (v *View) DeviceOwnsTag(n Node, t int) bool {
	if !n.Tagged() {
		return v.UserOwnsTag(n.User, t)
	}

	return v.tagsMayGive(n.Tags, t)
}

// Asked is what a map request of n does that asks for the tags now, where its
// client's last request asked for was.
type Asked struct {
	// Tags are the tags the device gets, nil when it keeps what it has.
	Tags []int
	// Expires: its key expires at once, also one that has no expiry.
	Expires bool
	// Refused: the policy takes the device, a user's, for nobody's from now on, or
	// still.
	Refused bool
}

// Asks is what happens to n (node-tags-ask captures). Only another set than the last
// one counts, and one that n has does nothing. A tagged device's own tags must own
// every tag it asks for, those it keeps too, one step and no further; a user must be
// allowed to give each. Else the key expires, also where a tagged device asks for
// none; a user's device that asks for none gets nothing for it. A user's device whose
// ask is refused stays so for as long as the ask does, whatever its user may give by
// then (node-policy-ask captures).
func (v *View) Asks(n Node, was, now []int) Asked {
	set := func(ts []int) []int { return slices.Compact(slices.Sorted(slices.Values(ts))) }
	was, now = set(was), set(now)

	switch {
	case slices.Equal(was, now):
		return Asked{Refused: n.Refused}
	case slices.Equal(now, set(n.Tags)):
		return Asked{}
	}

	switch {
	case len(now) == 0:
		return Asked{Expires: n.Tagged()}
	case !slices.ContainsFunc(now, func(t int) bool { return !v.DeviceOwnsTag(n, t) }):
		return Asked{Tags: now}
	}

	return Asked{Expires: true, Refused: !n.Tagged()}
}

func (v *View) names(s Sel, n Node) bool {
	owned := func(refs ...int) bool {
		if n.Tagged() || n.Refused {
			return false
		}

		for _, r := range refs {
			if slices.Contains(v.RefUsers(r), n.User) {
				return true
			}
		}

		return false
	}

	switch s.Kind {
	case SelAll, SelDangerAll:
		return true
	case SelUser:
		return owned(s.I)
	case SelGroup:
		return owned(v.World.Policy.Groups[s.I]...)
	case SelTag:
		return slices.Contains(n.Tags, s.I)
	case SelMember:
		return !n.Tagged() && !n.Refused
	case SelTagged:
		return n.Tagged()
	case SelHost, SelPrefix:
		p := v.selPrefix(s)

		return slices.ContainsFunc(n.Addrs(), p.Contains)
	case SelSelf, SelInternet:
	}

	return false
}

func (v *View) selPrefix(s Sel) netip.Prefix {
	if s.Kind == SelHost {
		return Prefixes[v.World.Policy.HostPrefix(s.I)]
	}

	return Prefixes[s.I]
}

// ServiceHosts is the nodes nodeAttrs makes service hosts: those holding
// an address a target resolves to. Every node holds an address no other
// does, so a target naming an identity grants its members alone.
func (v *View) ServiceHosts() []types.NodeID {
	if !v.built {
		v.built = true

		for _, n := range v.nodes {
			if slices.ContainsFunc(v.World.Policy.NodeAttrs, func(a NodeAttr) bool {
				return slices.Contains(a.Attrs, attrServiceHost) && v.holds(a.Targets, n)
			}) {
				v.hosts = append(v.hosts, n.ID)
			}
		}
	}

	return v.hosts
}

// Eligible reports whether n can be sent capability sources: an official
// client handling only its own addresses.
func (v *View) Eligible(n Node) bool {
	return n.Client == Official && len(n.Announced) == 0 &&
		!slices.Contains(v.ServiceHosts(), n.ID)
}

// Approvable reports whether the auto-approvers approve route r for n: an
// exit route if an exit approver holds one of n's addresses, any other if
// an approver of a prefix holding it does. A device whose tags are refused serves
// the routes of its user still.
func (v *View) Approvable(n Node, r int) bool {
	if n.Refused {
		n.Refused = false

		return NewView(v.World.Apply(SetRefused{ID: n.ID})).Approvable(n, r)
	}

	aa := v.World.Policy.AutoApprovers
	if r == exit4 || r == exit6 {
		return v.holds(aa.Exit, n)
	}

	return slices.ContainsFunc(aa.Routes, func(ra RouteApproval) bool {
		p := Prefixes[ra.Route]

		return p.Bits() <= Prefixes[r].Bits() && p.Overlaps(Prefixes[r]) &&
			v.holds(ra.By, n)
	})
}
