package policymodel

import (
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"pgregory.net/rapid"
)

// Every draw is shaped so that shrinking it towards zero gives the plain
// case: the first alternative, false flags, the smallest counts, a node
// on its own addresses. A rare shape sits behind a [chance], which is
// false at zero, and both sides of a chance make the same draws, so that
// lowering it is all rapid needs to take the rare shape out. Lists are
// rapid lists of whole elements, which the shrinker deletes one by one.
//
// What is drawn is what headscale's own writes produce, with two
// exceptions it reaches only through its database: addresses outside the
// tailnet, or changed after registration. They stay, rarely, because
// headscale starts on them. A node without addresses, or two holding one,
// it refuses at startup, so neither is drawn.

// Policies draws a policy: at least one rule, or rarely none, allowing
// everything.
func Policies() *rapid.Generator[Policy] { return policies }

// Topologies draws users and nodes: at least one of each, the first user
// always alice.
func Topologies() *rapid.Generator[Topology] { return topologies }

// Worlds draws a policy and a topology, as headscale holds them once its
// users are created, its policy is written and its nodes registered: the
// policy names no token two users answer to and defines every tag a node
// carries, and registration auto-approved what nodes announce.
func Worlds() *rapid.Generator[World] { return worlds }

// Scenarios draws a world and steps from it: up to maxSteps, and in one
// scenario in longScenarios up to longScenarioTimes as many; rarely none.
// Each step is drawn against the world the earlier ones produce, so every
// edit is a write headscale accepts where it lands.
func Scenarios(maxSteps int) *rapid.Generator[Scenario] { return scenarios(maxSteps, time.Time{}) }

// ClockScenarios is Scenarios with the clock as an input, starting at
// start: before a step, keys are armed to expire, the clock passes with
// nothing written, and the expiry sweep commits, each a step of its own;
// and a key's deadline may be set in the step's own commit, mostly on a
// node the step writes, as a re-registration renews a key with whatever
// else it writes. A level running these must move its clock to each
// world's Now before committing it.
func ClockScenarios(maxSteps int, start time.Time) *rapid.Generator[Scenario] {
	return scenarios(maxSteps, start)
}

func scenarios(maxSteps int, start time.Time) *rapid.Generator[Scenario] {
	clock := !start.IsZero()

	return rapid.Custom(func(t *rapid.T) Scenario {
		// Scripts begin some scenarios with sequences no run of single
		// draws reaches: an anchor's key moving, where the start holds
		// one; a node's form flipping, its address moving and its form
		// flipping back, unread until the end; and the same with a source
		// of its rules moving instead; and, last, a node moving onto an
		// identity that auto-approves a route it announces.
		move := chance(t, 2, "anchor-move")
		script := chance(t, 8, "flip-script")
		elsewhere := chance(t, 8, "flip-elsewhere")
		down := chance(t, 4, "primary-down")
		who := rapid.IntRange(0, anyOf).Draw(t, "flipper")
		tour := chance(t, 3, "form-tour")
		stops := tourStops.Draw(t, "tour-stops")
		approver := chance(t, approverScripts, "approver-script")
		way := index(t, numApproverWays, "approver-way")
		// Drawn after the other scripts' draws, so it moves none of them.
		twice := chance(t, doubleGrants, "double-grant")

		// After the scripts' chances, as in [worlds].
		s := Scenario{Start: worlds.Draw(t, "start")}
		s.Start.Now = start

		var scripted []Step

		w := s.Start

		if move {
			scripted = anchorMove(w)
		}

		for _, st := range scripted {
			w = w.Apply(st.Edits...)
			s.Steps = append(s.Steps, st)
		}

		if script {
			for _, st := range flipScript(w, who) {
				w = w.Apply(st.Edits...)
				s.Steps = append(s.Steps, st)
			}
		}

		if elsewhere {
			for _, st := range flipElsewhereScript(w, who+1) {
				w = w.Apply(st.Edits...)
				s.Steps = append(s.Steps, st)
			}
		}

		if tour {
			for _, st := range formTour(w, who, stops) {
				w = w.Apply(st.Edits...)
				s.Steps = append(s.Steps, st)
			}
		}

		if twice {
			for _, st := range doubleGrant(w, who) {
				w = w.Apply(st.Edits...)
				s.Steps = append(s.Steps, st)
			}
		}

		bounds, total := stepRuns(t, maxSteps, w)

		// Steps come in runs of a few, each run keeping to a focus, and
		// each step and each run is a group the shrinker can delete whole.
		// A drawn step carries the clock's steps before it, so the shrinker
		// deletes them with it.
		run := rapid.Custom(func(t *rapid.T) [][]Step {
			f := drawFocus(t)

			return rapid.SliceOfN(rapid.Custom(func(t *rapid.T) []Step {
				var out []Step
				if clock {
					out = drawClockSteps(t, w)
					for _, st := range out {
						w = w.Apply(st.Edits...)
					}
				}

				st := drawStep(t, w, f)
				if clock {
					st.Edits = append(st.Edits, drawJoinedDeadline(t, w, st)...)
				}

				w = w.Apply(st.Edits...)

				return append(out, st)
			}), 1, bounds.each).Draw(t, "run")
		})

		var drawn [][]Step
		for _, r := range rapid.SliceOfN(run, bounds.least, bounds.most).Draw(t, "steps") {
			drawn = append(drawn, r...)
		}

		// The cap counts drawn steps, not the clock's.
		for _, g := range drawn[:max(0, min(len(drawn), total-len(s.Steps)))] {
			s.Steps = append(s.Steps, g...)
		}

		// A node moving onto an approver comes after the drawn steps,
		// which make room for it: cut short, it would not move.
		if approver {
			if as := approverScript(s.end(), who, way); len(as) > 0 {
				if over := len(s.Steps) + len(as) - total; over > 0 {
					s.Steps = s.Steps[:max(0, len(s.Steps)-over)]
					as = approverScript(s.end(), who, way)
				}

				s.Steps = append(s.Steps, as...)
			}
		}

		// A primary goes down last, so that no drawn step after it needs
		// its offline router: a failure that needs a node gone offline
		// shrinks to a drawn one, not to the script and the routers it
		// takes.
		if down {
			if pd := primaryDown(s.end()); len(pd) > 0 {
				if over := len(s.Steps) + len(pd) - total; over > 0 {
					s.Steps = s.Steps[:max(0, len(s.Steps)-over)]
					pd = primaryDown(s.end())
				}

				s.Steps = append(s.Steps, pd...)
			}
		}

		return s
	})
}

// flipScript is three steps on an eligible node of w: its client stops
// being official, its address moves, its client is official again, and
// then it reads.
func flipScript(w World, who int) []Step {
	v := NewView(w)

	var eligible []Node

	for _, n := range w.Topology.Nodes {
		if v.Eligible(n) {
			eligible = append(eligible, n)
		}
	}

	if len(eligible) == 0 {
		return nil
	}

	n := eligible[who%len(eligible)]

	to := movedAddr(4, uint64(n.ID))
	if n.V4 == to {
		to = ownAddr(4, uint64(n.ID))
	}

	return []Step{
		{Edits: []Edit{SetClient{n.ID, Unknown}}},
		{Edits: []Edit{SetAddr{n.ID, 4, to}}},
		{Edits: []Edit{SetClient{n.ID, Official}}, Reads: []types.NodeID{n.ID}},
	}
}

// flipElsewhereScript is four steps on an eligible node of w, which
// cut its address form and carry it across a change only that form sees:
// its client stops being official and it reads; it is official again;
// a node joins a source of its rules; its client stops being official
// again and it reads. None when no eligible node's rules have another
// node in such a source.
func flipElsewhereScript(w World, who int) []Step {
	v := NewView(w)

	var eligible []Node

	for _, n := range w.Topology.Nodes {
		if v.Eligible(n) {
			eligible = append(eligible, n)
		}
	}

	// The joiner is like a member of an identity source of n's rules, so
	// it joins that source.
	like := func(n Node) (Node, bool) {
		for _, ref := range w.Policy.Refs() {
			r := w.Policy.Rule(ref)
			if !slices.ContainsFunc(r.Dst, func(d Dest) bool { return v.names(d.Sel, n) }) {
				continue
			}

			for _, s := range r.Src {
				if s.Kind != SelUser && s.Kind != SelGroup && s.Kind != SelTag && s.Kind != SelMember && s.Kind != SelTagged {
					continue
				}

				if i := slices.IndexFunc(v.MembersOf(s), func(m Node) bool { return m.ID != n.ID }); i >= 0 {
					return v.MembersOf(s)[i], true
				}
			}
		}

		return Node{}, false
	}

	for k := range eligible {
		n := eligible[(who+k)%len(eligible)]

		m, ok := like(n)
		if !ok {
			continue
		}

		id := w.Topology.nextID()
		joiner := Node{ID: id, User: m.User, Tags: m.Tags, V4: ownAddr(4, uint64(id)), V6: ownAddr(6, uint64(id))}

		return []Step{
			{Edits: []Edit{SetClient{n.ID, Unknown}}, Reads: []types.NodeID{n.ID}},
			{Edits: []Edit{SetClient{n.ID, Official}}},
			{Edits: []Edit{Join{joiner}}},
			{Edits: []Edit{SetClient{n.ID, Unknown}}, Reads: []types.NodeID{n.ID}},
		}
	}

	return nil
}

// primaryDown takes offline the lowest-ID available router of the first
// route w has two routers for, which every session then reads, and brings
// it back: the election moves the route and moves it back. None when no
// route has two routers, one of them available.
func primaryDown(w World) []Step {
	byRoute := map[int][]Node{}

	for _, n := range w.Topology.Nodes {
		for _, r := range served(n) {
			if r != exit4 && r != exit6 {
				byRoute[r] = append(byRoute[r], n)
			}
		}
	}

	all := make([]types.NodeID, 0, len(w.Topology.Nodes))
	for _, n := range w.Topology.Nodes {
		all = append(all, n.ID)
	}

	for r := range Prefixes {
		routers := byRoute[r]

		i := slices.IndexFunc(routers, func(n Node) bool { return !n.Offline && !n.Expired && !n.Pending })
		if len(routers) < 2 || i < 0 {
			continue
		}

		id := routers[i].ID

		return []Step{
			{Edits: []Edit{SetOnline{id, false}}, Reads: all},
			{Edits: []Edit{SetOnline{id, true}}, Reads: all},
		}
	}

	return nil
}

// anchorMove moves the key of the first anchor w's document holds by its
// first rule's protocol, which keeps the selector table, and every
// session reads. None when w holds no anchor.
func anchorMove(w World) []Step {
	ans := NewView(w).anchors()
	if len(ans) == 0 {
		return nil
	}

	ref, then := ans[0].first, w.Policy.Rule(ans[0].then)
	r := w.Policy.Rule(ref)

	// The ip entry sharing then's protocol, for a grant.
	at, cur := 0, r.Proto
	if ref.Grant {
		at = slices.IndexFunc(r.IP, func(ip IP) bool { return slices.Contains(protos(then, ans[0].then.Grant), ip.Proto) })
		cur = r.IP[at].Proto
	}

	// TCP takes the ports every protocol before it does.
	proto := slices.Index(Protos, "tcp")
	if cur == proto {
		proto = 0
	}

	st := Step{Edits: []Edit{SetProto{ref, at, proto}}}
	for _, n := range w.Topology.Nodes {
		st.Reads = append(st.Reads, n.ID)
	}

	return []Step{st}
}

// Steps draws one step valid against w, for a state machine that takes
// its steps as it goes: one edit mostly; sometimes several committed
// together, a node deleted and another registered at its address, or a
// route announced and approved in one go; then which sessions read. A
// world with a clock (Now set) has the clock's edits drawn as in
// ClockScenarios: its steps first, then a deadline joined to the step's.
func Steps(w World) *rapid.Generator[Step] {
	return rapid.Custom(func(t *rapid.T) Step {
		var clock []Edit

		if !w.Now.IsZero() {
			for _, st := range drawClockSteps(t, w) {
				clock = append(clock, st.Edits...)
				w = w.Apply(st.Edits...)
			}
		}

		st := Step{Edits: drawEdits(t, w)}
		if !w.Now.IsZero() {
			st.Edits = append(st.Edits, drawJoinedDeadline(t, w, st)...)
		}

		st.Reads = drawReads(t, w.Apply(st.Edits...))
		st.Edits = append(clock, st.Edits...)

		return st
	})
}

var (
	policies = rapid.Custom(func(t *rapid.T) Policy {
		return canonPolicy(drawPolicy(t, drawSwarm(t)))
	})
	topologies = rapid.Custom(func(t *rapid.T) Topology {
		return canonTopology(drawTopology(t, drawSwarm(t), atoms{}))
	})
	worlds = rapid.Custom(func(t *rapid.T) World {
		// One swarm weighs the policy, the topology and the scripts alike,
		// so a case often drawing via grants also often draws tagged
		// routers, and a case drawing few scripts leaves its own draws be.
		sw := drawSwarm(t)

		// Shapes a policy and a topology make only together, each in one
		// world in eight to sixteen: an own rule that reaches nothing on
		// its receiver yet places a merged rule; an app grant to public space
		// that exits see one way; three rules merging into one; a merged
		// rule placed by an earlier rule its receiver does not get; a via
		// grant to autogroup:internet at an exit node among its sources,
		// beside public routes; a router meeting three contested clauses.
		// The merges go in last, as the first of them takes every ACL
		// away.
		merge := sw.chance(t, featScript, 14, "merge-anchor")
		anchor := sw.chance(t, featScript, 8, "own-anchor")
		oneWay := sw.chance(t, featScript, 8, "one-way-world")
		via := sw.chance(t, featScript, 5, "via-routers")
		down := chance(t, 2, "via-router-down")
		cover := chance(t, 2, "via-router-covered")
		fan := sw.chance(t, featScript, mergeFans, "merge-fan")
		who := rapid.IntRange(0, anyOf).Draw(t, "who")
		viaNet := sw.chance(t, featScript, viaInternetWorlds, "via-internet")
		viaNetShape := viaInternets.Draw(t, "via-internet-shape")
		stacked := sw.chance(t, featScript, stackedRouters, "stacked-router")

		// The policy and topology come after the chances: shrinking a list
		// moves every later draw, which could switch on a script that fails
		// a property alone, and the shrinker cannot take that out again.
		p := rapid.Custom(func(t *rapid.T) Policy { return canonPolicy(drawPolicy(t, sw)) }).Draw(t, "policy")
		// Nodes route what the policy names more often than not, so the
		// rules and the routes meet.
		named := p.atoms()
		w := World{Policy: p, Topology: rapid.Custom(func(t *rapid.T) Topology {
			return canonTopology(drawTopology(t, sw, named))
		}).Draw(t, "topology"), sw: sw}

		if via {
			viaRouters(&w, who, down, cover)
		}

		if viaNet {
			viaInternetWorld(&w, who+1, viaNetShape)
		}

		if stacked {
			stackedRouter(&w, who+2)
		}

		if anchor {
			ownAnchor(&w, who)
		}

		if oneWay {
			oneWayWorld(&w, who)
		}

		if fan {
			mergeFan(&w, who)
		}

		if merge {
			mergeAnchor(&w, who+1)
		}

		return settle(w)
	})
)

// ownAnchor puts in front of w's ACLs a self rule and a shared rule of one
// key, alice's to port 22, with a rule of another key between; makes a
// node of w, not alice's, a router of 10.0.0.0/24 and an IPv6 exit node;
// and leaves alice's nodes IPv4 only. An exit node takes every owner's
// self rules, and alice's reaches nothing on it, yet places where the
// shared rule, which reaches its route, merges. A world of one node, or
// without a tag or a second user to give the router, gets the rules alone.
func ownAnchor(w *World, who int) {
	alice := Sel{Kind: SelUser}
	ssh := slices.Index(Ports, "22")
	rules := []Rule{
		{Src: []Sel{alice}, Dst: []Dest{{Sel: Sel{Kind: SelSelf}, Ports: ssh}}},
		{Src: []Sel{{Kind: SelAll}}, Dst: []Dest{{Sel: Sel{Kind: SelAll}}}},
		{Src: []Sel{alice}, Dst: []Dest{{Sel: Sel{Kind: SelPrefix}, Ports: ssh}}},
	}
	w.Policy.ACLs, w.Policy.AllowAll = append(rules, w.Policy.ACLs...), false

	nodes, users := w.Topology.Nodes, w.Topology.Users
	if len(nodes) < 2 {
		return
	}

	n := &nodes[1+who%(len(nodes)-1)]

	switch tag := ownedTag(w.Policy); {
	case tag >= 0:
		n.User, n.Tags = 0, []int{tag}
	case len(users) > 1:
		n.User, n.Tags = users[1].ID, nil
	default:
		return
	}

	n.Announced, n.Approved = addRoutes(n.Announced, []int{0, exit6}), addRoutes(n.Approved, []int{0, exit6})

	// The rules' sources: alice's nodes, which the exit route misses.
	nodes[0].User, nodes[0].Tags = 1, nil

	for i := range nodes {
		if a := &nodes[i]; a.User == 1 && !a.Tagged() {
			a.V4, a.V6 = ownAddr(4, uint64(a.ID)), netip.Addr{}
		}
	}
}

// mergeAnchor puts in front of w's ACLs two UDP rules from the members,
// one to themselves and one to tag:c, with a rule from * to tag:c
// between; and makes a node of w a tag:c node whose client looks no
// capability up, so its filter goes as addresses. There the second
// member rule merges at the first's place, which the node does not
// receive: moving the first's key moves where the merged rule sits.
func mergeAnchor(w *World, who int) {
	members, tag := Sel{Kind: SelMember}, Sel{Kind: SelTag, I: 2}
	udp := slices.Index(Protos, "udp")
	rules := []Rule{
		{Src: []Sel{members}, Dst: []Dest{{Sel: members}}, Proto: udp},
		{Src: []Sel{{Kind: SelAll}}, Dst: []Dest{{Sel: tag}}},
		{Src: []Sel{members}, Dst: []Dest{{Sel: tag}}, Proto: udp},
	}
	w.Policy.ACLs, w.Policy.AllowAll = append(rules, w.Policy.ACLs...), false

	// A node to receive them, joining a world of one.
	if t := &w.Topology; len(t.Nodes) == 1 {
		id := t.nextID()
		t.Nodes, t.NextID = append(t.Nodes, Node{ID: id, V4: ownAddr(4, uint64(id)), V6: ownAddr(6, uint64(id))}), id+1
	}

	nodes := w.Topology.Nodes

	// The members' rules reach a member.
	m := &nodes[0]
	m.User, m.Tags = 1, nil

	// Not a router: those are recut whenever any rule moves.
	r := &nodes[1+who%(len(nodes)-1)]
	r.User, r.Tags, r.Client = 0, []int{tag.I}, Unknown
	r.Announced, r.Approved, r.AutoApproved = nil, nil, nil
}

// oneWayWorld leaves w one rule, alice's app grant to public space, and
// makes a node of w an exit: the exit sees alice's nodes, which do not see
// it. Not alice's, since her own nodes see each other both ways: an
// alice node is tagged with a tag tagOwners defines, and with none the
// exit stays alice's.
func oneWayWorld(w *World, who int) {
	w.Policy.ACLs, w.Policy.AllowAll = nil, false
	w.Policy.Grants = []Rule{{Src: []Sel{{Kind: SelUser}}, Dst: []Dest{{Sel: Sel{Kind: SelPrefix, I: publicPrefix}}}, App: []App{{}}}}

	if nodes := w.Topology.Nodes; len(nodes) > 0 {
		n := &nodes[who%len(nodes)]
		if tag := ownedTag(w.Policy); n.User == 1 && tag >= 0 {
			n.Tags, n.User = []int{tag}, 0
		}

		n.Announced, n.Approved = addRoutes(n.Announced, []int{exit4, exit6}), addRoutes(n.Approved, []int{exit4, exit6})
	}
}

// ownedTag is the first tag p's tagOwners defines, or -1. Injections tag
// nodes only with it: a tag they defined themselves would hold up the
// shrinker, which cannot drop the injection from a failure that needs a
// tag and nothing else of it.
func ownedTag(p Policy) int {
	for i := range numTags {
		if p.Defined[i] || len(p.TagOwners[i]) > 0 {
			return i
		}
	}

	return -1
}

// viaRouters leaves w one rule, alice's grant to 10.0.0.0/24 via the
// first tag w's tagOwners defines ([ownedTag]), and makes two nodes of w
// routers of that tag serving that route, so the via election has a
// choice; when down, the lower ID of them is one drawn offline. Nothing
// else gives alice the route, so steering alone decides who carries it.
// When covered, the first router also serves a route over alice's node,
// which puts it on its own grant's sources, and a node not alice's a
// route over the router: what headscale links with a covered via router,
// which drawn routes meet only among the first few nodes. A world of
// fewer than three nodes is left as it is: nodes added here would be
// ones the shrinker cannot take away.
func viaRouters(w *World, who int, down, covered bool) {
	t := &w.Topology

	tag := ownedTag(w.Policy)
	if len(t.Nodes) < 3 || tag < 0 {
		return
	}

	w.Policy.ACLs, w.Policy.AllowAll = nil, false
	w.Policy.Grants = []Rule{{Src: []Sel{{Kind: SelUser}}, Dst: []Dest{{Sel: Sel{Kind: SelPrefix}}}, IP: []IP{{}}, Via: []int{tag}}}

	nodes := t.Nodes

	// The source: an alice node.
	a := &nodes[0]
	a.User, a.Tags = 1, nil

	first := 1 + who%(len(nodes)-1)
	second := 1 + (first % (len(nodes) - 1))

	// Down makes the lower router a node drawn offline, and none when no
	// node is: an offline router made here would hold up the shrinker as
	// a tag would.
	if i := slices.IndexFunc(nodes[1:len(nodes)-1], func(n Node) bool { return n.Offline }); down && i >= 0 {
		first, second = 1+i, 2+i
	}

	for _, i := range []int{first, second} {
		r := &nodes[i]
		r.User, r.Tags, r.Offline, r.Expired, r.Pending = 0, []int{tag}, down && i == first && r.Offline && first < second, false, false
		r.Announced, r.Approved = addRoutes(r.Announced, []int{0}), addRoutes(r.Approved, []int{0})
	}

	r := &nodes[first]
	for i := range nodes {
		c := &nodes[i]
		if !covered || i == 0 || i == first || i == second || c.User == 1 && !c.Tagged() {
			continue
		}

		if src, ok := coverOf(*a); ok {
			r.Announced, r.Approved = addRoutes(r.Announced, []int{src}), addRoutes(r.Approved, []int{src})
		}

		if over, ok := coverOf(*r); ok {
			c.Announced, c.Approved = addRoutes(c.Announced, []int{over}), addRoutes(c.Approved, []int{over})
		}

		break
	}
}

// coverOf is the narrowest prefix a rule or route may name that holds one
// of n's addresses.
func coverOf(n Node) (int, bool) {
	best := -1

	for i, p := range Prefixes[:numRulePrefixes] {
		if slices.ContainsFunc(n.Addrs(), p.Contains) && (best < 0 || p.Bits() > Prefixes[best].Bits()) {
			best = i
		}
	}

	return best, best >= 0
}

// settle makes w a world headscale can hold: its policy accepted for its
// users, every tag a node carries defined, every node registered with what
// it announces auto-approved.
func settle(w World) World {
	v := NewView(w)
	w.Policy = w.Policy.mapRefs(func(r int) int { return unambiguous(v, r) })

	for _, n := range w.Topology.Nodes {
		for _, tag := range n.Tags {
			if !w.Policy.DefinesTag(tag) {
				w.Policy.Defined[tag] = true
			}
		}
	}

	// Registration approved what the auto-approvers approve of what each
	// node announces; an admin approved the rest.
	v = NewView(w)

	for i, n := range w.Topology.Nodes {
		for _, r := range n.Announced {
			if v.Approvable(n, r) {
				w.Topology.Nodes[i].Approved = addRoutes(w.Topology.Nodes[i].Approved, []int{r})
				w.Topology.Nodes[i].AutoApproved = addRoutes(w.Topology.Nodes[i].AutoApproved, []int{r})
			}
		}
	}

	canon(&w)

	return w
}

// unambiguous is ref if it names at most one user in v, else the next
// token that does: the domain and the provider identifier always do.
func unambiguous(v *View, ref int) int {
	for i := range UserRefs {
		if r := (ref + i) % len(UserRefs); !v.Ambiguous(r) {
			return r
		}
	}

	return ref
}

// chance is true about once in k draws, and false when shrunk.
func chance(t *rapid.T, k int, label string) bool {
	return rapid.IntRange(0, k-1).Draw(t, label) == k-1
}

func index(t *rapid.T, n int, label string) int { return rapid.IntRange(0, n-1).Draw(t, label) }

func pick[E any](t *rapid.T, from []E, label string) E { return from[index(t, len(from), label)] }

// pickAny picks from a list whose length the world decides, with a draw
// that does not: what it reads stays aligned when shrinking changes the
// list.
func pickAny[E any](t *rapid.T, from []E, label string) E {
	return from[rapid.IntRange(0, anyOf).Draw(t, label)%len(from)]
}

// other is an index into n items that is not i.
func other(t *rapid.T, n, i int, label string) int { return (i + 1 + index(t, n-1, label)) % n }

// The selector kinds each place takes, simplest first.
var (
	srcKinds     = []SelKind{SelAll, SelUser, SelGroup, SelTag, SelMember, SelTagged, SelDangerAll, SelHost, SelPrefix}
	dstKinds     = []SelKind{SelAll, SelUser, SelGroup, SelTag, SelMember, SelTagged, SelInternet, SelHost, SelPrefix}
	appDstKinds  = []SelKind{SelAll, SelUser, SelGroup, SelTag, SelMember, SelTagged, SelHost, SelPrefix}
	selfSrcACL   = []SelKind{SelAll, SelUser, SelGroup, SelMember}
	selfSrcGrant = []SelKind{SelUser, SelGroup, SelMember}
	targetKinds  = appDstKinds
	ownerKinds   = []SelKind{SelUser, SelGroup, SelTag, SelMember, SelTagged}
	// An autogroup owns tags and approves no routes.
	approverKinds = []SelKind{SelUser, SelGroup, SelTag}
	sshSrcKinds   = []SelKind{SelUser, SelGroup, SelTag, SelMember, SelTagged}
	sshDstKinds   = []SelKind{SelSelf, SelTag, SelTagged}
	sshTaggedDst  = []SelKind{SelTag, SelTagged}
)

func selGen(kinds []SelKind) *rapid.Generator[Sel] {
	return rapid.Custom(func(t *rapid.T) Sel { return drawSel(t, kinds) })
}

func drawSel(t *rapid.T, kinds []SelKind) Sel {
	s := Sel{Kind: pick(t, kinds, "kind")}

	switch s.Kind { //nolint:exhaustive // only these kinds index a pool
	case SelUser:
		s.I = index(t, len(UserRefs), "user")
	case SelGroup:
		s.I = index(t, numGroups, "group")
	case SelTag:
		s.I = index(t, numTags, "tag")
	case SelHost:
		s.I = index(t, numHosts, "host")
	case SelPrefix:
		s.I = index(t, numRulePrefixes, "prefix")
	}

	return s
}

// as is s turned into one of kinds, keeping its index where it can, for a
// rule whose shape narrows what a selector drawn for the general case may
// be.
func as(s Sel, kinds []SelKind) Sel {
	if slices.Contains(kinds, s.Kind) {
		return s
	}

	switch {
	case s.Kind == SelInternet && slices.Contains(kinds, SelPrefix):
		return Sel{Kind: SelPrefix, I: publicPrefix}
	case s.Kind == SelAll && slices.Contains(kinds, SelMember):
		return Sel{Kind: SelMember}
	case slices.Contains(kinds, SelUser):
		return Sel{Kind: SelUser, I: s.I % len(UserRefs)}
	}

	return Sel{Kind: kinds[0], I: s.I % numTags}
}

func asAll(sels []Sel, kinds []SelKind) []Sel {
	out := make([]Sel, len(sels))
	for i, s := range sels {
		out[i] = as(s, kinds)
	}

	return out
}

var (
	srcs      = rapid.SliceOfN(selGen(srcKinds), 1, 3)
	dsts      = rapid.SliceOfN(selGen(dstKinds), 1, 3)
	targets   = rapid.SliceOfN(selGen(targetKinds), 1, 2)
	owners    = rapid.SliceOfN(selGen(ownerKinds), 1, 2)
	approvers = rapid.SliceOfN(selGen(approverKinds), 1, 2)
	sshSrcs   = rapid.SliceOfN(selGen(sshSrcKinds), 1, 2)
	sshDsts   = rapid.SliceOfN(selGen(sshDstKinds), 1, 2)
	sshLogins = rapid.SliceOfN(rapid.IntRange(0, len(SSHUsers)-1), 1, 2)
	attrLists = rapid.SliceOfN(rapid.IntRange(0, len(Attrs)-1), 1, 2)
	attrRules = rapid.SliceOfN(rapid.Custom(func(t *rapid.T) NodeAttr {
		return NodeAttr{Targets: targets.Draw(t, "target"), Attrs: attrLists.Draw(t, "attr")}
	}), 1, 2)
	ips       = rapid.SliceOfN(rapid.Custom(drawIP), 1, 2)
	portDraws = rapid.SliceOfN(rapid.Custom(drawPorts), 3, 3)
)

func drawPolicy(t *rapid.T, sw swarm) Policy {
	var p Policy

	rules := ruleRuns(t, sw)

	for g := range numGroups {
		p.Groups[g] = groupMembers(drawMembers(t))
	}

	for i := range numTags {
		owned := chance(t, 3, "owned")
		os := owners.Draw(t, "owners")

		if owned {
			p.TagOwners[i] = tagOwners(os)
		}

		p.Defined[i] = chance(t, 3, "defined")
	}

	for h := range numHosts {
		moved := chance(t, 6, "host-moved")
		shift := 1 + index(t, numRulePrefixes-1, "shift")

		if moved {
			p.Hosts[h] = shift
		}
	}

	// Each rule sees those before it, so it can take one's sources.
	runsOf(t, rapid.Custom(func(t *rapid.T) bool {
		grant := sw.chance(t, featGrant, 2, "grant")
		r := drawRule(t, grant, p, sw)

		l := ruleList(&p, grant)
		*l = append(*l, r)

		return grant
	}), rules, "rules")

	// A capability to public space: the grant that makes exit nodes see
	// its sources one way.
	oneWay := chance(t, 8, "one-way")
	src := drawSel(t, []SelKind{SelMember, SelUser, SelGroup, SelTag})
	apps := drawApps(t)

	if oneWay {
		p.Grants = append(p.Grants, Rule{Src: []Sel{src}, Dst: []Dest{{Sel: Sel{Kind: SelPrefix, I: publicPrefix}}}, App: apps})
	}

	if chance(t, 12, "allow-all") {
		p.ACLs, p.Grants, p.AllowAll = nil, nil, true
	}

	if sw.chance(t, featSSH, 3, "ssh") {
		p.SSH = sshRules(sw).Draw(t, "ssh")
	}

	if chance(t, 3, "nodeAttrs") {
		p.NodeAttrs = attrRules.Draw(t, "nodeAttrs")
	}

	if chance(t, 4, "autoApprovers") {
		p.AutoApprovers = drawAutoApprovers(t, p, sw)
	}

	// Approvers alice's nodes hold, for the routes and exits they draw
	// most: so that auto-approval comes up.
	if chance(t, 6, "approvers-aligned") {
		alice := Sel{Kind: SelUser}

		i := slices.IndexFunc(p.AutoApprovers.Routes, func(ra RouteApproval) bool { return ra.Route == 1 })
		if i < 0 {
			p.AutoApprovers.Routes = append(p.AutoApprovers.Routes, RouteApproval{Route: 1})
			i = len(p.AutoApprovers.Routes) - 1
		}

		p.AutoApprovers.Routes[i].By = append(p.AutoApprovers.Routes[i].By, alice)
		p.AutoApprovers.Exit = append(p.AutoApprovers.Exit, alice)
	}

	return p
}

func drawMembers(t *rapid.T) []int {
	var out []int

	for i := range UserRefs {
		if chance(t, 3, "member") {
			out = append(out, i)
		}
	}

	return out
}

// drawRule draws an ACL or a grant to add to p. Every rule draws general
// sources and destinations, protocols and capabilities, then takes what
// its shape allows of them: a self rule, an app grant, one taking the
// sources of a rule p has so that they share a merge key. Each atom, the
// sources, the destinations, a via tag and the capabilities, may instead
// be one p names already: rules that meet on an atom are where a policy's
// rules interact.
func drawRule(t *rapid.T, grant bool, p Policy, sw swarm) Rule {
	variant := sw.chance(t, featReuse, 4, "variant")
	from := rapid.IntRange(0, 15).Draw(t, "variant-of")
	part := index(t, 2, "variant-part")
	tag := index(t, numTags, "variant-via")
	r := drawNewRule(t, grant, p, sw)

	if base, ok := reuseAt(p.List(grant), from); variant && ok {
		return variantOf(base, r, part, tag, grant, p)
	}

	return r
}

// variantOf is base, a rule of p, with one part changed, as a rule copied
// and edited is: its sources taken from r, or, for a grant to addresses,
// its via tag set to tag, or, for a grant steering already, to another.
func variantOf(base, r Rule, part, tag int, grant bool, p Policy) Rule {
	v := base.clone()
	self := slices.ContainsFunc(v.Dst, func(d Dest) bool { return d.Sel.Kind == SelSelf })

	switch {
	case part == 1 && grant && !self && len(v.IP) > 0:
		if len(v.Via) > 0 {
			tag = (v.Via[0] + 1 + tag%(numTags-1)) % numTags
		}

		v.Via = []int{tag}
		for i := range v.Dst {
			v.Dst[i].Sel = p.viaSel(v.Dst[i].Sel)
		}
	case self && grant:
		v.Src = asAll(r.Src, selfSrcGrant)
	case self:
		v.Src = asAll(r.Src, selfSrcACL)
	default:
		v.Src = slices.Clone(r.Src)
	}

	return v
}

// drawNewRule is [drawRule] for a rule of its own.
func drawNewRule(t *rapid.T, grant bool, p Policy, sw swarm) Rule {
	self := sw.chance(t, featSelf, 4, "self")
	app := grant && sw.chance(t, featApp, 4, "app")
	same := sw.chance(t, featReuse, 3, "same-sources")
	from := rapid.IntRange(0, 15).Draw(t, "from")
	src := srcs.Draw(t, "src")
	ident := chance(t, 3, "identity-src")
	idSrc := identitySrcs.Draw(t, "identity-src")
	mixed := chance(t, 2, "mixed-src")
	dst := dsts.Draw(t, "dst")
	more := chance(t, 4, "more-dst")
	public := chance(t, 4, "public-dst")
	public6 := chance(t, 2, "public-v6")
	proto := chance(t, 3, "proto")
	protoIdx := 1 + index(t, len(Protos)-1, "proto")
	ports := portDraws.Draw(t, "ports")
	apps := drawApps(t)
	ipList := ips.Draw(t, "ip")
	appAndIP := chance(t, 3, "app-and-ip")
	via := sw.chance(t, featVia, 4, "via")
	viaTag := index(t, numTags, "via-tag")
	// A via grant may carry several tags, which elect as one (via-grant-v109).
	viaSecond := chance(t, 2, "via-second-tag")
	viaNext := index(t, numTags, "via-tag")
	reuseDst := sw.chance(t, featReuse, 3, "reuse-dst")
	reuseVia := sw.chance(t, featReuse, 3, "reuse-via")
	reuseCap := sw.chance(t, featReuse, 3, "reuse-cap")
	dstAtom := rapid.IntRange(0, 15).Draw(t, "dst-atom")
	viaAtom := rapid.IntRange(0, 15).Draw(t, "via-atom")
	capAtom := rapid.IntRange(0, 15).Draw(t, "cap-atom")

	if ref, ok := reuseAt(p.Refs(), dstAtom); reuseDst && ok {
		var named []Sel

		for _, d := range p.Rule(ref).Dst {
			if d.Sel.Kind != SelSelf {
				named = append(named, d.Sel)
			}
		}

		if len(named) > 0 {
			dst = named
		}
	}

	if tag, ok := reuseAt(p.namedTags(), viaAtom); reuseVia && ok {
		viaTag = tag
	}

	if granted := slices.DeleteFunc(slices.Clone(p.Grants), func(r Rule) bool { return len(r.App) == 0 }); reuseCap {
		if r, ok := reuseAt(granted, capAtom); ok {
			apps = slices.Clone(r.App)
		}
	}

	selfSrc := selfSrcACL
	if grant {
		selfSrc = selfSrcGrant
	}

	kinds := dstKinds
	if app {
		kinds = appDstKinds
	}

	var r Rule

	// Self rules take single-user sources most: those are what an
	// owner's narrowed sources can share a merge key with.
	if refs := p.Refs(); same && len(refs) > 0 {
		ref := refs[from%len(refs)]
		r.Src = slices.Clone(p.Rule(ref).Src)

		if !grant && !ref.Grant {
			r.Proto = p.Rule(ref).Proto
			proto = false
		}
	} else {
		// Self rules keep their sources as drawn: * names owners by range.
		r.Src = identitySources(ident && !self, mixed, idSrc, src)
	}

	if self {
		r.Src = asAll(r.Src, selfSrc)
	}

	switch {
	case self:
		r.Dst = []Dest{{Sel: Sel{Kind: SelSelf}}}
		if more {
			r.Dst = append(r.Dst, Dest{Sel: as(dst[0], kinds)})
		}
	default:
		for _, d := range asAll(dst, kinds) {
			r.Dst = append(r.Dst, Dest{Sel: d})
		}

		// Capabilities to public space make exit nodes see their
		// sources one way.
		if app && public {
			pub := publicPrefix
			if public6 {
				pub = publicPrefix6
			}

			r.Dst = append(r.Dst, Dest{Sel: Sel{Kind: SelPrefix, I: pub}})
		}
	}

	if !grant {
		if proto {
			r.Proto = protoIdx
		}

		if r.Proto < portedProtos {
			for i := range r.Dst {
				r.Dst[i].Ports = ports[i%len(ports)]
			}
		}

		return r
	}

	if app {
		r.App = apps
		if appAndIP {
			r.IP = ipList
		}
	} else {
		r.IP = ipList
	}

	if !self && len(r.IP) > 0 && via {
		r.Via = []int{viaTag}
		if viaSecond && viaNext != viaTag {
			r.Via = []int{min(viaTag, viaNext), max(viaTag, viaNext)}
		}

		for i := range r.Dst {
			r.Dst[i].Sel = p.viaSel(r.Dst[i].Sel)
		}
	}

	return r
}

func kindsAll(sels []Sel, kinds []SelKind) bool {
	return !slices.ContainsFunc(sels, func(s Sel) bool { return !slices.Contains(kinds, s.Kind) })
}

// drawPorts draws an ACL destination's ports: any, mostly.
func drawPorts(t *rapid.T) int {
	set := chance(t, 2, "ports")
	ports := 1 + index(t, len(Ports)-1, "ports")

	if set {
		return ports
	}

	return 0
}

func drawIP(t *rapid.T) IP {
	var ip IP

	proto := chance(t, 3, "proto")
	protoIdx := 1 + index(t, len(Protos)-1, "proto")
	set := chance(t, 2, "ports")
	ports := 1 + index(t, grantPorts-1, "ports")

	if proto {
		ip.Proto = protoIdx
	}

	if ip.Proto < portedProtos && set {
		ip.Ports = ports
	}

	return ip
}

func drawApps(t *rapid.T) []App {
	first := index(t, len(Apps), "cap")
	out := []App{{Cap: first, Value: index(t, len(AppValues), "value")}}

	second := chance(t, 4, "second-cap")
	cap2, value2 := other(t, len(Apps), first, "cap"), index(t, len(AppValues), "value")

	if second {
		out = append(out, App{Cap: cap2, Value: value2})
	}

	return out
}

// sshRules draws an ssh section's rules, weighed by sw.
func sshRules(sw swarm) *rapid.Generator[[]SSHRule] {
	return rapid.SliceOfN(rapid.Custom(func(t *rapid.T) SSHRule { return drawSSH(t, sw) }), 1, 2)
}

// drawSSH draws an SSH rule: a user to itself, or sources to their own
// nodes or tagged ones; a tagged source reaches only tagged nodes and
// cannot be checked.
func drawSSH(t *rapid.T, sw swarm) SSHRule {
	var r SSHRule

	toUser := chance(t, 6, "to-user")
	u := Sel{Kind: SelUser, I: index(t, refUsers, "user")}
	src := sshSrcs.Draw(t, "src")
	dst := sshDsts.Draw(t, "dst")
	check := sw.chance(t, featSSH, 4, "check")
	period := 0

	if chance(t, 2, "check-period") {
		period = 1 + index(t, len(CheckPeriods)-1, "period")
	}

	r.Users = sshLogins.Draw(t, "users")
	r.Env = index(t, len(SSHEnvs), "accept-env")

	tagged := slices.ContainsFunc(src, func(s Sel) bool { return s.Kind == SelTag || s.Kind == SelTagged })

	switch {
	case toUser:
		r.Src, r.Dst, r.Check = []Sel{u}, []Sel{u}, check
	case tagged:
		r.Src, r.Dst = src, asAll(dst, sshTaggedDst)
	default:
		r.Src, r.Dst, r.Check = src, dst, check
	}

	if r.Check {
		r.Period = period
	}

	return r
}

// drawAutoApprovers draws an autoApprovers section for p: its first
// route and approvers may be a prefix p names and a rule's sources.
func drawAutoApprovers(t *rapid.T, p Policy, sw swarm) AutoApprovers {
	var aa AutoApprovers

	routes := chance(t, 2, "routes")
	first := index(t, numRulePrefixes, "route")
	by := approvers.Draw(t, "by")
	second := chance(t, 4, "second-route")
	route2, by2 := other(t, numRulePrefixes, first, "route"), approvers.Draw(t, "by")
	exit := chance(t, 2, "exit")
	exitBy := approvers.Draw(t, "exit")
	reuseRoute := sw.chance(t, featReuse, 3, "reuse-route")
	reuseBy := sw.chance(t, featReuse, 3, "reuse-approver")
	atom := rapid.IntRange(0, 15).Draw(t, "atom")

	if q, ok := reuseAt(p.namedPrefixes(), atom); reuseRoute && ok && q != route2 {
		first = q
	}

	if ref, ok := reuseAt(p.Refs(), atom); reuseBy && ok {
		by = asAll(p.Rule(ref).Src, approverKinds)
	}

	if routes {
		aa.Routes = []RouteApproval{{Route: first, By: by}}
		if second {
			aa.Routes = append(aa.Routes, RouteApproval{Route: route2, By: by2})
		}
	}

	if !routes || exit {
		aa.Exit = exitBy
	}

	return aa
}

// drawTopology draws users and nodes whose routes and tags are mostly
// among named, what a policy names, where it names any.
func drawTopology(t *rapid.T, sw swarm, named atoms) Topology {
	var (
		users []User
		nodes []Node
	)

	sz := drawTopologySize(t)

	rapid.SliceOfN(rapid.Custom(func(t *rapid.T) User {
		u := identities[len(users)]

		// An OIDC user takes whatever name the provider says; an API
		// user one /api/v1 creates beside the users before it.
		same := chance(t, 8, "same-name")
		as := rapid.IntRange(0, anyOf).Draw(t, "as")
		email := chance(t, 8, "email")
		e := pick(t, userEmails, "email")
		u.DisplayName = drawDisplayName(t)

		if same && len(users) > 0 {
			if name := users[as%len(users)].Name; u.OIDC() || apiCreates(users, name) {
				u.Name = name
			}
		}

		if email {
			u.Email = e
		}

		users = append(users, u)

		return u
	}), 1, sz.users).Draw(t, "users")

	// Nodes come in runs, so that a large topology grows to dozens.
	runsOf(t, rapid.Custom(func(t *rapid.T) Node {
		a := named
		a.routed = routedOf(nodes)

		//nolint:gosec // small
		n := drawNode(t, types.NodeID(len(nodes)+1), users, allTags, sw, a)
		nodes = append(nodes, n)

		return n
	}), sz.nodes, "nodes")

	n := len(nodes)

	// Exit nodes come up as often as the shapes pairing them need.
	exit := chance(t, 5, "exit")
	x := index(t, n, "exit-node")
	oneFamily := chance(t, 4, "one-family")
	family := index(t, 2, "family")

	if exit {
		rs := []int{exit4, exit6}
		if oneFamily {
			rs = rs[family : family+1]
		}

		nodes[x].Announced, nodes[x].Approved = addRoutes(nodes[x].Announced, rs), addRoutes(nodes[x].Approved, rs)
	}

	// A route that begins where 10.0.0.0/24, a frequent destination, ends.
	touch := chance(t, 6, "touching-route")
	y := index(t, n, "toucher")

	if touch {
		nodes[y].Announced, nodes[y].Approved = addRoutes(nodes[y].Announced, []int{touching}), addRoutes(nodes[y].Approved, []int{touching})
	}

	//nolint:gosec // small
	return Topology{Users: users, Nodes: nodes, NextID: types.NodeID(n + 1), NextUserID: uint(len(users) + 1)}
}

var allTags = []int{0, 1, 2}

// drawNode draws node id: owned by a user, or by tags from tags, routing
// mostly among named.
func drawNode(t *rapid.T, id types.NodeID, users []User, tags []int, sw swarm, named atoms) Node {
	n := Node{ID: id}

	// The routes right after their chance, so that the shrinker drops
	// both. A router is often tagged, as its documentation advises, and
	// the tags are often ones the policy names.
	var routes []routeEntry
	if sw.chance(t, featRoutes, 3, "routes") {
		routes = routeLists(named, sw).Draw(t, "routes")
	}

	tagged := sw.chance(t, featTagged, 5, "tagged")
	taggedRouter := chance(t, 2, "tagged-router")
	namedTag := chance(t, 2, "named-tag")

	if namedTag && len(named.tags) > 0 {
		tags = named.tags
	}

	ts := drawTags(t, tags)
	owner := rapid.IntRange(0, anyOf).Draw(t, "owner")
	tagged = tagged || len(routes) > 0 && taggedRouter

	// A router for a rule: tagged with a tag the rule names, routing a
	// prefix it routes to.
	forRule := sw.chance(t, featRoutes, 3, "router-for-rule")
	rule := rapid.IntRange(0, 15).Draw(t, "rule")
	ruleTag := rapid.IntRange(0, 15).Draw(t, "rule-tag")
	rulePrefix := rapid.IntRange(0, 15).Draw(t, "rule-prefix")

	var routeFor []int

	if ra, ok := reuseAt(named.rules, rule); forRule && ok {
		routeFor = []int{ra.prefixes[rulePrefix%len(ra.prefixes)]}

		if tag, ok := reuseAt(ra.tags, ruleTag); ok && slices.Contains(tags, tag) {
			ts, tagged = []int{tag}, true
		}
	}

	switch {
	case len(tags) > 0 && (tagged || len(users) == 0):
		n.Tags = ts
	case len(users) > 0:
		n.User = users[owner%len(users)].ID
	}

	// One family may be missing, not both: the server refuses a node
	// without addresses at startup.
	n.V4, n.V6 = drawAddr(t, 4, id), drawAddr(t, 6, id)
	if !n.V4.IsValid() && !n.V6.IsValid() {
		n.V4 = ownAddr(4, uint64(id))
	}

	for _, rt := range routes {
		n.Announced = addRoutes(n.Announced, rt.announce)
		n.Approved = addRoutes(n.Approved, rt.approve)
	}

	n.Announced, n.Approved = addRoutes(n.Announced, routeFor), addRoutes(n.Approved, routeFor)

	client := chance(t, 6, "client")
	c := Client(1 + index(t, numClients-1, "client")) //nolint:gosec // a few clients

	if client {
		n.Client = c
	}

	n.Expired = chance(t, 10, "expired")
	n.Offline = chance(t, 8, "offline")
	n.Pending = sw.chance(t, featPending, 8, "pending")

	return n
}

// drawTags draws one or two tags from tags.
func drawTags(t *rapid.T, tags []int) []int {
	first := rapid.IntRange(0, 15).Draw(t, "tag")
	second := chance(t, 4, "second-tag")
	next := rapid.IntRange(0, 15).Draw(t, "tag")

	if len(tags) == 0 {
		return nil
	}

	out := []int{tags[first%len(tags)]}
	if o := tags[next%len(tags)]; second && o != out[0] {
		out = append(out, o)
		slices.Sort(out)
	}

	return out
}

// drawAddr draws node id's address in family: its own, or rarely none.
func drawAddr(t *rapid.T, family int, id types.NodeID) netip.Addr {
	if chance(t, 8, "no-addr") {
		return netip.Addr{}
	}

	return ownAddr(family, uint64(id))
}

// routeChoices is what a node may route: every rule prefix, then an exit
// route, both halves together.
const routeChoices = numRulePrefixes + 1

// drawRouteChoice draws routes to announce or approve together: mostly
// one of named, the prefixes a policy names, where there are any.
func drawRouteChoice(t *rapid.T, named []int) []int {
	c := index(t, routeChoices, "route")
	oneFamily := chance(t, 4, "one-family")
	family := index(t, 2, "family")
	onNamed := usually(t, 2, "named-route")
	which := rapid.IntRange(0, 15).Draw(t, "named")

	switch q, ok := reuseAt(named, which); {
	case onNamed && ok:
		return []int{q}
	case c < numRulePrefixes:
		return []int{c}
	case oneFamily:
		return []int{exit4 + family}
	}

	return []int{exit4, exit6}
}

// routeEntry is routes a node announces, has approved, or both.
type routeEntry struct{ announce, approve []int }

// routeLists draws a node's routes: mostly among what the policy names,
// and sometimes one an earlier node routes, its standby.
func routeLists(named atoms, sw swarm) *rapid.Generator[[]routeEntry] {
	return rapid.SliceOfN(rapid.Custom(func(t *rapid.T) routeEntry { return drawRouteEntry(t, named, sw) }), 1, 2)
}

func drawRouteEntry(t *rapid.T, named atoms, sw swarm) routeEntry {
	rs := drawRouteChoice(t, named.prefixes)
	standby := sw.chance(t, featStandby, 3, "standby-route")
	which := rapid.IntRange(0, 15).Draw(t, "standby")

	if q, ok := reuseAt(named.routed, which); standby && ok {
		rs = []int{q}
	}

	unapproved := chance(t, 4, "unapproved")
	unannounced := chance(t, 5, "unannounced")

	switch {
	case unapproved:
		return routeEntry{announce: rs}
	case unannounced:
		return routeEntry{approve: rs}
	}

	return routeEntry{announce: rs, approve: rs}
}

func drawEdits(t *rapid.T, w World) []Edit {
	nodes := w.Topology.Nodes

	var auto []Node

	for _, n := range nodes {
		if len(n.AutoApproved) > 0 {
			auto = append(auto, n)
		}
	}

	// The gates are drawn whatever the world, so that a step reads the
	// same draws after the shrinker deletes a node an earlier step made.
	reuse := chance(t, 12, "reuse")
	announce := chance(t, 12, "announce-approve")
	withdraw := chance(t, 12, "withdraw-auto")
	move := chance(t, 12, "move-auto")
	unapproved := chance(t, 12, "announce-unapproved")
	// These may write the policy: not while it names a user that several are.
	writable := len(auto) > 0 && len(NewView(w).AmbiguousRefs()) == 0

	switch {
	case len(nodes) > 0 && reuse:
		return drawReuse(t, w)
	case len(nodes) > 0 && announce:
		return drawAnnounceApprove(t, w)
	case len(auto) > 0 && withdraw:
		n := pickAny(t, auto, "withdrawer")

		return []Edit{Withdraw{n.ID, drawHeld(t, n.AutoApproved)}}
	case writable && move:
		return drawMoveAuto(t, w, pickAny(t, auto, "moved"))
	case writable && unapproved:
		return drawAnnounceUnapproved(t, w, pickAny(t, auto, "announcer"))
	}

	// The gate sets only how long the list may grow: one edit or the
	// whole list stays aligned when the shrinker lowers it or deletes an
	// edit, which a list of at least two would not let it.
	most := 1
	if chance(t, 3, "several") {
		most = 3
	}

	cur := w

	return rapid.SliceOfN(rapid.Custom(func(t *rapid.T) Edit {
		e := drawEdit(t, cur)
		cur = cur.Apply(e)

		return e
	}), 1, most).Draw(t, "edits")
}

// drawAnnounceUnapproved has the auto-approvers stop approving a route of n that they
// approved, which alone takes no approval away, and n announce a route more or less, or
// an admin give it the tags that it has: no other owner.
func drawAnnounceUnapproved(t *rapid.T, w World, n Node) []Edit {
	r := pickAny(t, n.AutoApproved, "auto-route")
	out := []Edit{SetAutoApprovers{NotApproving(w.Policy.AutoApprovers, r)}}

	if n.Tagged() && rapid.Bool().Draw(t, "same-tags") {
		return stopApproving(w, r, Retag{ID: n.ID, Tags: slices.Clone(n.Tags)})
	}

	var more []int

	for i := range Prefixes {
		if !slices.Contains(n.Announced, i) {
			more = append(more, i)
		}
	}

	less := dropRoutes(n.Announced, []int{r})
	if len(less) > 0 && (len(more) == 0 || rapid.Bool().Draw(t, "one-less")) {
		return append(out, Withdraw{n.ID, []int{pickAny(t, less, "less")}})
	}

	if len(more) == 0 {
		return out
	}

	return append(out, Announce{ID: n.ID, Routes: []int{pickAny(t, more, "more")}})
}

// drawMoveAuto gives n, a route of which the auto-approvers approved, another
// owner: half the time one they approve it for too, and half the time once they
// stopped approving it, which alone takes no approval away. Some of the time that
// is all, and some of the time an admin approves the route too, which keeps it.
func drawMoveAuto(t *rapid.T, w World, n Node) []Edit {
	r := pickAny(t, n.AutoApproved, "auto-route")
	by := w.Policy.AutoApprovers

	var tags []int

	for i := range numTags {
		if w.Policy.DefinesTag(i) && !slices.Equal(n.Tags, []int{i}) {
			tags = append(tags, i)
		}
	}

	if len(tags) == 0 {
		return []Edit{drawEdit(t, w)}
	}

	move := Retag{ID: n.ID, Tags: []int{pickAny(t, tags, "to-tag")}}
	both, lost := chance(t, 2, "both-approve"), chance(t, 2, "approvers-first")

	switch {
	case chance(t, 3, "admin-too"):
		return []Edit{Approve{n.ID, []int{r}}, move}
	case both:
		return []Edit{SetAutoApprovers{Approving(by, r, Sel{Kind: SelTag, I: move.Tags[0]})}, move}
	case lost && chance(t, 2, "approvers-only"):
		return []Edit{SetAutoApprovers{NotApproving(by, r)}}
	case lost:
		return stopApproving(w, r, move)
	}

	return []Edit{move}
}

// stopApproving has the auto-approvers stop approving route r before retag. A tag that
// only they named would go with them, so the policy defines it first.
func stopApproving(w World, r int, retag Retag) []Edit {
	stop := SetAutoApprovers{NotApproving(w.Policy.AutoApprovers, r)}
	after := w.Apply(stop).Policy

	var out []Edit

	for _, tag := range retag.Tags {
		if !after.DefinesTag(tag) {
			out = append(out, SetTagOwners{Tag: tag, Defined: true})
		}
	}

	return append(out, stop, retag)
}

// drawReuse deletes a node and registers another taking the freed
// address over: a moved address only a store write can give it, since
// the sequential allocator never hands a freed address out again.
func drawReuse(t *rapid.T, w World) []Edit {
	x := pick(t, w.Topology.Nodes, "leaves")

	v6 := chance(t, 3, "v6")
	n, ok := drawJoiner(t, w)

	if !ok {
		return []Edit{Leave{x.ID}}
	}

	// The step is for the freed address. Whatever else the newcomer held
	// the shrinker could not split from it, and a plain Join draws anyway.
	n.Announced, n.Client, n.Offline = nil, Official, false

	switch {
	case !x.V6.IsValid() || x.V4.IsValid() && !v6:
		n.V4 = x.V4
	default:
		n.V6 = x.V6
	}

	return []Edit{Leave{x.ID}, Join{n}}
}

// drawJoiner draws a node registering into w: a user's, with its own
// fresh addresses, or tagged with tags the policy defines, which leaves
// it without a user; nothing approved but what auto-approval approves.
// False when nobody could register it.
func drawJoiner(t *rapid.T, w World) (Node, bool) {
	var defined []int

	for i := range numTags {
		if w.Policy.DefinesTag(i) {
			defined = append(defined, i)
		}
	}

	n := drawNode(t, w.Topology.nextID(), w.Topology.Users, defined, w.sw, w.Policy.atoms())
	n.Approved, n.AutoApproved, n.Expired = nil, nil, false

	return n, len(w.Topology.Users) > 0 || len(defined) > 0
}

// drawAnnounceApprove announces and approves, on one node, mostly a route
// another node already serves.
func drawAnnounceApprove(t *rapid.T, w World) []Edit {
	n := pick(t, w.Topology.Nodes, "node")

	var served []int

	for _, o := range w.Topology.Nodes {
		if o.ID == n.ID {
			continue
		}

		for _, r := range o.Approved {
			if slices.Contains(o.Announced, r) && !slices.Contains(served, r) && !slices.Contains(n.Announced, r) {
				served = append(served, r)
			}
		}
	}

	slices.Sort(served)

	rs := drawRouteChoice(t, w.Policy.namedPrefixes())
	unserved := chance(t, 4, "unserved")
	s := rapid.IntRange(0, 15).Draw(t, "served")

	if len(served) > 0 && !unserved {
		rs = []int{served[s%len(served)]}
	}

	var edits []Edit

	if ann := dropRoutes(rs, n.Announced); len(ann) > 0 {
		edits = append(edits, Announce{ID: n.ID, Routes: ann})
	}

	if app := dropRoutes(rs, w.Apply(edits...).mustNode(n.ID).Approved); len(app) > 0 {
		edits = append(edits, Approve{n.ID, app})
	}

	if len(edits) == 0 {
		return []Edit{drawEdit(t, w)}
	}

	return edits
}

func drawEdit(t *rapid.T, w World) Edit {
	switch index(t, 5, "area") {
	case 0, 1:
		return drawNodeEdit(t, w)
	case 2, 3:
		return drawPolicyEdit(t, w)
	default:
		return drawUserEdit(t, w)
	}
}

// The node edits drawNodeEdit picks from.
const (
	editJoin = iota
	editLeave
	editRetag
	editAnnounce
	editApprove
	editWithdraw
	editUnapprove
	editClient
	editExpire
	editOnline
	editDevice
	editAddr
	numNodeEdits = editAddr + addrShares
)

// addrShares is how many shares of the node edits move an address: each
// family has its own lost, gained and moved shapes to reach.
const addrShares = 4

func drawNodeEdit(t *rapid.T, w World) Edit {
	tp := w.Topology

	kind := index(t, numNodeEdits, "node-edit")
	if len(tp.Nodes) == 0 {
		kind = editJoin
	}

	if kind == editJoin {
		n, ok := drawJoiner(t, w)
		if !ok {
			return drawUserEdit(t, w)
		}

		return Join{n}
	}

	// Newest first: the simplest draw keeps naming the node a join made
	// when the shrinker deletes a node before it.
	n := tp.Nodes[len(tp.Nodes)-1-index(t, len(tp.Nodes), "node")]

	return drawNodeEditOn(t, w, kind, n)
}

// drawNodeEditOn draws an edit of kind, other than a join, of node n of w.
func drawNodeEditOn(t *rapid.T, w World, kind int, n Node) Edit {
	if kind >= editAddr {
		return drawSetAddr(t, n)
	}

	switch kind {
	case editLeave:
		return Leave{n.ID}
	case editRetag:
		if e, ok := drawRetag(t, w, n); ok {
			return e
		}
	case editAnnounce, editWithdraw:
		// Mostly what the auto-approvers approved, when there is any.
		if kind == editWithdraw && len(n.AutoApproved) > 0 && !chance(t, 3, "manual") {
			return Withdraw{n.ID, drawHeld(t, n.AutoApproved)}
		}

		if kind == editWithdraw && len(n.Announced) > 0 {
			return Withdraw{n.ID, drawHeld(t, n.Announced)}
		}

		// Now and then in place of routes it announced, in one report.
		var out []int
		if kind == editAnnounce && len(n.Announced) > 0 && chance(t, 2, "replace") {
			out = drawHeld(t, n.Announced)
		}

		rs := dropRoutes(drawRouteChoice(t, w.Policy.namedPrefixes()), n.Announced)
		var free []int

		for r := range Prefixes {
			if !slices.Contains(n.Announced, r) {
				free = append(free, r)
			}
		}

		if len(out) > 0 && len(rs) == 0 && len(free) > 0 {
			rs = []int{pickAny(t, free, "into")}
		}

		if len(rs) > 0 {
			return Announce{ID: n.ID, Routes: rs, Withdrawn: out}
		}

		return Withdraw{n.ID, drawHeld(t, n.Announced)}
	case editApprove, editUnapprove:
		if kind == editUnapprove && len(n.Approved) > 0 {
			return Unapprove{n.ID, drawHeld(t, n.Approved)}
		}

		// Mostly what the node announces and is not approved for.
		if pending := dropRoutes(n.Announced, n.Approved); len(pending) > 0 && !chance(t, 3, "unannounced") {
			return Approve{n.ID, drawHeld(t, pending)}
		}

		if rs := dropRoutes(drawRouteChoice(t, w.Policy.namedPrefixes()), n.Approved); len(rs) > 0 {
			return Approve{n.ID, rs}
		}

		return Unapprove{n.ID, drawHeld(t, n.Approved)}
	case editExpire:
		return SetExpired{n.ID, !n.Expired}
	case editOnline:
		return SetOnline{n.ID, n.Offline}
	case editDevice:
		return SetPending{n.ID, !n.Pending}
	}

	//nolint:gosec // a few clients
	return SetClient{n.ID, Client(other(t, numClients, int(n.Client), "client"))}
}

// Retags draws an owner move of node id as [drawRetag] does, nil when
// there is none to draw.
func Retags(w World, id types.NodeID) *rapid.Generator[Edit] {
	return rapid.Custom(func(t *rapid.T) Edit {
		n, ok := w.Topology.Node(id)
		if !ok {
			return nil
		}

		e, _ := drawRetag(t, w, n)

		return e
	})
}

// drawRetag tags n with tags the policy defines, as an admin does; or,
// for a tagged node, mostly, logs it in as a user, which untags it.
func drawRetag(t *rapid.T, w World, n Node) (Edit, bool) {
	var defined []int

	for i := range numTags {
		if w.Policy.DefinesTag(i) {
			defined = append(defined, i)
		}
	}

	untag := chance(t, 2, "untag")
	tags := drawTags(t, defined)

	// A retag onto a tag that auto-approves a route the node announces
	// unapproved, which the drawn tags rarely are.
	if approve := chance(t, 3, "onto-approver"); approve && !untag {
		if tag, ok := approvingTag(w, n); ok {
			tags = []int{tag}
		}
	}

	switch {
	case n.Tagged() && untag && len(w.Topology.Users) > 0:
		return Retag{n.ID, nil, pickAny(t, w.Topology.Users, "login").ID}, true
	case len(tags) > 0:
		return Retag{n.ID, tags, 0}, true
	}

	return nil, false
}

func drawFamily(t *rapid.T) int {
	if rapid.Bool().Draw(t, "v6") {
		return 6
	}

	return 4
}

// drawHeld draws routes from held, both halves of an exit route mostly
// together.
func drawHeld(t *rapid.T, held []int) []int {
	r := pick(t, held, "route")

	if r == exit4 || r == exit6 {
		both := exit4 + exit6 - r
		if slices.Contains(held, both) && !chance(t, 4, "one-family") {
			return []int{exit4, exit6}
		}
	}

	return []int{r}
}

// drawSetAddr moves n in one family: back to its own address, to none,
// to a tailnet address nobody owns.
func drawSetAddr(t *rapid.T, n Node) Edit {
	family := drawFamily(t)
	cur := n.Addr(family)

	to := []netip.Addr{ownAddr(family, uint64(n.ID)), {}, movedAddr(family, uint64(n.ID))}
	to = slices.DeleteFunc(to, func(a netip.Addr) bool { return a == cur })
	e := SetAddr{n.ID, family, pickAny(t, to, "to")}

	// None in its only family would leave n without addresses, which the
	// server refuses at startup: it gains the other family instead.
	if !e.Addr.IsValid() && len(n.Addrs()) == 1 {
		e.Family = 4
		if family == 4 {
			e.Family = 6
		}

		e.Addr = ownAddr(e.Family, uint64(n.ID))
	}

	return e
}

func drawUserEdit(t *rapid.T, w World) Edit {
	kind := index(t, 5, "user-edit")
	u := User{}

	if users := w.Topology.Users; len(users) > 0 {
		u = pickAny(t, users, "user")
	}

	return drawUserEditOn(t, w, kind, u)
}

// drawUserEditOn draws a user edit of kind: one of user u of w, or a new
// user.
func drawUserEditOn(t *rapid.T, w World, kind int, u User) Edit {
	users := w.Topology.Users

	switch {
	case kind == 1 && len(users) > 0:
		if names := renames(users, u); len(names) > 0 {
			return RenameUser{u.ID, pickAny(t, names, "name")}
		}
	case kind == 2 && len(users) > 0:
		var oidc []User

		for _, o := range users {
			if o.OIDC() {
				oidc = append(oidc, o)
			}
		}

		if len(oidc) > 0 {
			o := pickAny(t, oidc, "oidc")
			emails := slices.DeleteFunc(slices.Clone(userEmails), func(e string) bool { return e == o.Email })

			return SetEmail{o.ID, pickAny(t, emails, "email")}
		}
	case kind == 4 && len(users) > 0:
		names := slices.DeleteFunc(slices.Clone(displayNames), func(n string) bool { return n == u.DisplayName })

		return SetDisplayName{u.ID, pickAny(t, names, "display")}
	case kind == 3:
		var free []uint

		for _, o := range users {
			if !slices.ContainsFunc(w.Topology.Nodes, func(n Node) bool { return n.User == o.ID }) {
				free = append(free, o.ID)
			}
		}

		if len(free) > 0 {
			return DeleteUser{pickAny(t, free, "user")}
		}
	}

	id := w.Topology.nextUserID()
	oidc := chance(t, 2, "oidc")
	name, email := pick(t, userNames, "name"), pick(t, userEmails, "email")
	nu := User{ID: id, Name: name, Email: email, DisplayName: drawDisplayName(t)}

	// A name /api/v1 refuses lands as an OIDC user instead.
	if oidc || !apiCreates(users, name) {
		nu.Provider = providerPrefix + strconv.FormatUint(uint64(id), 10)
	}

	return AddUser{nu}
}

// drawDisplayName draws a new user's display name: often none.
func drawDisplayName(t *rapid.T) string {
	if !chance(t, 2, "display-name") {
		return ""
	}

	return pick(t, displayNames[1:], "display")
}

// renames is what u can be renamed to: for an API user, a name no other
// API user has, which the database's index holds and /api/v1 checks no
// further, so an OIDC user's is open to it; for an OIDC user, whatever the
// provider says.
func renames(users []User, u User) []string {
	return slices.DeleteFunc(slices.Clone(userNames), func(n string) bool {
		return n == u.Name || !u.OIDC() && slices.ContainsFunc(users, func(o User) bool { return o.ID != u.ID && !o.OIDC() && o.Name == n })
	})
}

// Contending draws a write a second client makes at once to user id of w:
// a delete, a rename into any name w holds, taken ones included, or an
// email rewrite. The store decides which of two such writes lands and may
// refuse one, so only a level that judges each write by what it answered
// draws it; [Steps] avoids the refusals.
func Contending(w World, id uint) *rapid.Generator[Edit] {
	return rapid.Custom(func(t *rapid.T) Edit {
		switch rapid.IntRange(0, 2).Draw(t, "contending write") {
		case 0:
			return DeleteUser{ID: id}
		case 1:
			users := w.Topology.Users

			return RenameUser{
				ID:   id,
				Name: users[rapid.IntRange(0, len(users)-1).Draw(t, "taken name")].Name,
			}
		default:
			return SetEmail{ID: id, Email: "contending@example.com"}
		}
	})
}

// apiCreates reports whether /api/v1 creates an API user named name beside
// users: the database's index refuses a name another API user holds, and
// the API one it finds a single user holding. Two OIDC users holding it
// make its lookup ambiguous, which it lets through.
func apiCreates(users []User, name string) bool {
	holders := 0

	for _, o := range users {
		if o.Name == name {
			if !o.OIDC() {
				return false
			}

			holders++
		}
	}

	return holders != 1
}

// The policy edits drawPolicyEdit picks from: half the time one that
// changes a rule in place, else one of the rest.
const (
	editSel = iota
	editPorts
	editProto
	editIP
	editVia
	editAddSel
	editRemoveSel
	editApp
	numRuleEdits

	editSwapRules = iota - 1
	editGroup
	editHost
	editTagOwners
	editAddRule
	editRemoveRule
	editAllowAll
	editSSH
	editNodeAttrs
	editAutoApprovers
	numPolicyEdits
)

// drawPolicyEdit draws a policy write headscale accepts. While the
// document holds a token users have since made ambiguous, the only one
// is replacing it; otherwise a token a draw makes ambiguous is moved to
// the next one that is not.
func drawPolicyEdit(t *rapid.T, w World) Edit {
	v := NewView(w)

	if amb := v.AmbiguousRefs(); len(amb) > 0 {
		e := ReplaceUserRefs{From: amb}
		for range amb {
			// Never the domain: a group or tagOwners holding the token
			// would refuse it.
			to := unambiguous(v, rapid.IntRange(0, len(UserRefs)-1).Draw(t, "to"))
			if to == domainRef {
				to = providerRef
			}

			e.To = append(e.To, to)
		}

		return e
	}

	return remapRefs(drawPolicyEditKind(t, w), func(r int) int { return unambiguous(v, r) })
}

// DrawPolicyEdit draws a policy write headscale accepts; access, one of what
// the policy says of people and devices: who owns a tag, who is in a group,
// whose routes are approved.
func DrawPolicyEdit(t *rapid.T, w World, access bool) Edit {
	if v := NewView(w); access && len(v.AmbiguousRefs()) == 0 {
		kind := pick(t, []int{editTagOwners, editGroup, editAutoApprovers}, "access-edit")

		return remapRefs(
			drawPolicyEditOf(t, w, kind), func(r int) int { return unambiguous(v, r) },
		)
	}

	return drawPolicyEdit(t, w)
}

func drawPolicyEditKind(t *rapid.T, w World) Edit {
	inPlace := chance(t, 2, "rule-edit")
	kind := numRuleEdits + index(t, numPolicyEdits-numRuleEdits, "policy-edit")
	ruleKind := index(t, numRuleEdits, "rule-edit-kind")

	if inPlace {
		kind = ruleKind
	}

	return drawPolicyEditOf(t, w, kind)
}

func drawPolicyEditOf(t *rapid.T, w World, kind int) Edit {
	p := w.Policy
	refs := p.Refs()

	var grants []RuleRef

	for _, ref := range refs {
		if ref.Grant {
			grants = append(grants, ref)
		}
	}

	switch kind {
	case editPorts:
		if e, ok := drawSetPorts(t, p, refs); ok {
			return e
		}
	case editProto:
		if e, ok := drawSetProto(t, p, refs); ok {
			return e
		}
	case editSwapRules:
		if e, ok := drawSwapRules(t, p); ok {
			return e
		}
	case editSel:
		if len(refs) > 0 {
			return drawSetSel(t, p, pick(t, refs, "rule"))
		}
	case editGroup:
		return SetGroup{index(t, numGroups, "group"), groupMembers(drawMembers(t))}
	case editHost:
		return drawSetHost(t, p)
	case editTagOwners:
		e := SetTagOwners{Tag: index(t, numTags, "tag")}
		none := chance(t, 3, "no-owners")
		os := owners.Draw(t, "owners")
		e.Defined = chance(t, 2, "defined")

		if !none {
			e.Owners = tagOwners(os)
		}

		return e
	case editIP, editApp, editVia:
		if len(grants) > 0 {
			if e, ok := drawGrantPart(t, p, pick(t, grants, "grant"), kind); ok {
				return e
			}
		}
	case editAddSel:
		if len(refs) > 0 {
			return drawAddSel(t, p, pick(t, refs, "rule"))
		}
	case editRemoveSel:
		if e, ok := drawRemoveSel(t, p, refs); ok {
			return e
		}
	case editRemoveRule:
		if len(refs) > 0 {
			return RemoveRule{pick(t, refs, "rule")}
		}
	case editAllowAll:
		if !p.AllowAll {
			return AllowAll{}
		}
	case editSSH:
		if chance(t, 4, "none") {
			return SetSSH{}
		}

		return SetSSH{sshRules(w.sw).Draw(t, "ssh")}
	case editNodeAttrs:
		// Without its service hosts, mostly, when it has any.
		if chance(t, 4, "none") || len(NewView(w).ServiceHosts()) > 0 && chance(t, 2, "drop-service") {
			return SetNodeAttrs{}
		}

		return SetNodeAttrs{attrRules.Draw(t, "nodeAttrs")}
	case editAutoApprovers:
		if chance(t, 4, "none") {
			return SetAutoApprovers{}
		}

		return SetAutoApprovers{drawAutoApprovers(t, w.Policy, w.sw)}
	}

	grant := w.sw.chance(t, featGrant, 2, "grant")

	return AddRule{RuleRef{grant, rapid.IntRange(0, len(p.List(grant))).Draw(t, "at")}, drawRule(t, grant, p, w.sw)}
}

// remapRefs returns e with every user token in what it writes passed
// through to.
func remapRefs(e Edit, to func(int) int) Edit {
	if g, ok := e.(SetGroup); ok {
		members := make([]int, len(g.Members))
		for i, m := range g.Members {
			members[i] = to(m)
		}

		g.Members = groupMembers(members)

		return g
	}

	v := reflect.New(reflect.TypeOf(e)).Elem()
	v.Set(reflect.ValueOf(e))
	remapValue(v, to)

	out, _ := v.Interface().(Edit)

	if o, ok := out.(SetTagOwners); ok {
		o.Owners = tagOwners(o.Owners)

		return o
	}

	return out
}

var selType = reflect.TypeFor[Sel]()

func remapValue(v reflect.Value, to func(int) int) {
	switch {
	case v.Type() == selType:
		if s, _ := v.Interface().(Sel); s.Kind == SelUser {
			v.Set(reflect.ValueOf(Sel{Kind: SelUser, I: to(s.I)}))
		}
	case v.Kind() == reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				remapValue(v.Field(i), to)
			}
		}
	case v.Kind() == reflect.Slice:
		if v.IsNil() {
			return
		}

		c := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		reflect.Copy(c, v)
		v.Set(c)

		for i := range v.Len() {
			remapValue(v.Index(i), to)
		}
	case v.Kind() == reflect.Array:
		for i := range v.Len() {
			remapValue(v.Index(i), to)
		}
	}
}

func drawSwapRules(t *rapid.T, p Policy) (Edit, bool) {
	var lists []bool

	for _, grant := range []bool{false, true} {
		if len(p.List(grant)) >= 2 {
			lists = append(lists, grant)
		}
	}

	if len(lists) == 0 {
		return nil, false
	}

	grant := pick(t, lists, "list")
	n := len(p.List(grant))
	i := index(t, n, "i")
	j := other(t, n, i, "j")

	return SwapRules{grant, min(i, j), max(i, j)}, true
}

// drawSetHost moves mostly a host the policy names.
func drawSetHost(t *rapid.T, p Policy) Edit {
	h := index(t, numHosts, "host")
	unnamed := chance(t, 4, "unnamed")
	n := rapid.IntRange(0, 15).Draw(t, "named")

	var hs []int

	for i, ok := range p.referenced().hosts {
		if ok {
			hs = append(hs, i)
		}
	}

	if !unnamed && len(hs) > 0 {
		h = hs[n%len(hs)]
	}

	shift := other(t, numRulePrefixes, p.Hosts[h], "shift")

	// A host a via grant names stays outside the Tailscale ranges.
	for at := (hostDefault[h] + shift) % numRulePrefixes; p.viaHost(h) && (viaPrefixOf[at] != at || shift == p.Hosts[h]); {
		at = (at + 1) % numRulePrefixes
		shift = (at - hostDefault[h] + numRulePrefixes) % numRulePrefixes
	}

	return SetHost{h, shift}
}

func drawSetPorts(t *rapid.T, p Policy, refs []RuleRef) (Edit, bool) {
	type place struct {
		ref RuleRef
		at  int
	}

	var places []place

	for _, ref := range refs {
		r := p.Rule(ref)
		if ref.Grant {
			for i, ip := range r.IP {
				if ip.Proto < portedProtos {
					places = append(places, place{ref, i})
				}
			}
		} else if r.Proto < portedProtos {
			for i := range r.Dst {
				places = append(places, place{ref, i})
			}
		}
	}

	if len(places) == 0 {
		return nil, false
	}

	pl := pick(t, places, "place")
	r := p.Rule(pl.ref)

	n, cur := len(Ports), 0
	if pl.ref.Grant {
		n, cur = grantPorts, r.IP[pl.at].Ports
	} else {
		cur = r.Dst[pl.at].Ports
	}

	return SetPorts{pl.ref, pl.at, other(t, n, cur, "ports")}, true
}

// drawSetProto changes a protocol to one the ports allow, in one of refs.
func drawSetProto(t *rapid.T, p Policy, refs []RuleRef) (Edit, bool) {
	refs = slices.DeleteFunc(slices.Clone(refs), func(ref RuleRef) bool { return ref.Grant && len(p.Rule(ref).IP) == 0 })
	if len(refs) == 0 {
		return nil, false
	}

	ref := pick(t, refs, "rule")
	r := p.Rule(ref)

	at, cur, ported := 0, r.Proto, slices.ContainsFunc(r.Dst, func(d Dest) bool { return d.Ports != 0 })
	if ref.Grant {
		at = index(t, len(r.IP), "ip")
		cur, ported = r.IP[at].Proto, r.IP[at].Ports != 0
	}

	n := len(Protos)
	if ported {
		n = portedProtos
	}

	proto := index(t, n-1, "proto")
	if proto >= cur {
		proto++
	}

	return SetProto{ref, at, proto}, true
}

// drawGrantPart replaces a grant's ip list, its app capabilities, or its
// via tags, keeping it a grant headscale accepts.
func drawGrantPart(t *rapid.T, p Policy, ref RuleRef, kind int) (Edit, bool) {
	r := p.Rule(ref)
	internet := slices.ContainsFunc(r.Dst, func(d Dest) bool { return d.Sel.Kind == SelInternet })

	switch kind {
	case editIP:
		none := chance(t, 4, "no-ip")
		ip := ips.Draw(t, "ip")

		if none && len(r.App) > 0 && len(r.Via) == 0 {
			return SetIP{ref, nil}, true
		}

		return SetIP{ref, ip}, true
	case editApp:
		none := chance(t, 4, "no-app")
		apps := drawApps(t)
		tail := chance(t, 3, "values-tail")

		switch {
		case none && len(r.IP) > 0:
			return SetApp{ref, nil}, true
		case internet:
			return nil, false
		case tail && slices.ContainsFunc(r.App, func(a App) bool { return a.Value > 0 }):
			// The same capabilities, values that differ past the first.
			return SetApp{ref, valuesTail(r.App)}, true
		}

		return SetApp{ref, apps}, true
	}

	if len(r.IP) == 0 || r.selfRule() {
		return nil, false
	}

	none := chance(t, 3, "no-via")
	tags := drawTags(t, allTags)

	if none {
		return SetVia{ref, nil}, true
	}

	if !p.viaDsts(r.Dst) {
		return nil, false
	}

	return SetVia{ref, tags}, true
}

// selKinds is what rule r takes at a source, or at a destination.
func selKinds(r Rule, grant, dst bool) []SelKind {
	switch {
	case dst && len(r.App) > 0:
		return appDstKinds
	case dst:
		return dstKinds
	case r.selfRule() && grant:
		return selfSrcGrant
	case r.selfRule():
		return selfSrcACL
	}

	return srcKinds
}

// drawNewSel draws a selector for kinds: half the time one the policy
// names elsewhere.
func drawNewSel(t *rapid.T, p Policy, kinds []SelKind) Sel {
	named := chance(t, 2, "named")
	n := rapid.IntRange(0, 15).Draw(t, "sel")
	fresh := drawSel(t, kinds)

	if cands := slices.DeleteFunc(p.Selectors(), func(s Sel) bool { return !slices.Contains(kinds, s.Kind) }); named && len(cands) > 0 {
		return cands[n%len(cands)]
	}

	return fresh
}

// drawSetSel replaces one selector of rule ref: half the time with one
// the policy names elsewhere, which keeps its selector set if the old one
// is named elsewhere too. autogroup:self is neither replaced nor added.
func drawSetSel(t *rapid.T, p Policy, ref RuleRef) Edit {
	r := p.Rule(ref)

	var dstAt []int

	for i, d := range r.Dst {
		if d.Sel.Kind != SelSelf {
			dstAt = append(dstAt, i)
		}
	}

	dst := len(dstAt) > 0 && rapid.Bool().Draw(t, "dst")

	at := index(t, len(r.Src), "at")
	if dst {
		at = pick(t, dstAt, "at")
	}

	sel := drawNewSel(t, p, selKinds(r, ref.Grant, dst))
	if dst && len(r.Via) > 0 {
		sel = p.viaSel(sel)
	}

	return SetSel{ref, dst, at, sel}
}

// drawAddSel adds a source or a non-self destination to rule ref.
func drawAddSel(t *rapid.T, p Policy, ref RuleRef) Edit {
	r := p.Rule(ref)
	dst := rapid.Bool().Draw(t, "dst")

	n := len(r.Src)
	if dst {
		n = len(r.Dst)
	}

	at := rapid.IntRange(0, n).Draw(t, "at")
	sel := drawNewSel(t, p, selKinds(r, ref.Grant, dst))
	ports := drawPorts(t)

	if dst && len(r.Via) > 0 {
		sel = p.viaSel(sel)
	}

	if !dst || ref.Grant || r.Proto >= portedProtos {
		ports = 0
	}

	return AddSel{ref, dst, at, sel, ports}
}

// drawRemoveSel removes a source or a non-self destination from one of
// refs that keeps one.
func drawRemoveSel(t *rapid.T, p Policy, refs []RuleRef) (Edit, bool) {
	var places []RemoveSel

	for _, ref := range refs {
		r := p.Rule(ref)
		if len(r.Src) > 1 {
			for i := range r.Src {
				places = append(places, RemoveSel{ref, false, i})
			}
		}

		if len(r.Dst) > 1 {
			for i, d := range r.Dst {
				if d.Sel.Kind != SelSelf {
					places = append(places, RemoveSel{ref, true, i})
				}
			}
		}
	}

	if len(places) == 0 {
		return nil, false
	}

	return pick(t, places, "place"), true
}

func canonPolicy(p Policy) Policy {
	w := World{Policy: p}
	canon(&w)

	return w.Policy
}

func canonTopology(tp Topology) Topology {
	w := World{Topology: tp}
	canon(&w)

	return w.Topology
}

// clockMoves is the most clock steps drawn before a step.
const clockMoves = 3

// drawClockSteps draws, against w, up to clockMoves steps of the clock
// alone: a key's deadline set (later, now, earlier, or none), the clock
// passing, the expiry sweep.
func drawClockSteps(t *rapid.T, w World) []Step {
	var out []Step

	for range rapid.IntRange(0, clockMoves).Draw(t, "clock-moves") {
		switch index(t, 3, "clock") {
		case 0:
			if len(w.Topology.Nodes) == 0 {
				continue
			}

			n := pickAny(t, w.Topology.Nodes, "armed")
			out = append(out, Step{Edits: []Edit{SetDeadline{n.ID, drawDeadline(t, w.Now)}}})
		case 1:
			out = append(out, Step{Edits: []Edit{Tick{drawSeconds(t, "passes")}}})
		default:
			out = append(out, Step{Edits: []Edit{Sweep{}}})
		}

		w = w.Apply(out[len(out)-1].Edits...)
	}

	return out
}

// drawJoinedDeadline draws, one step in two, a deadline set in st's own
// commit: on a node st writes, a due one first, as a re-registration
// renews a key that expired on the clock with its other writes.
func drawJoinedDeadline(t *rapid.T, w World, st Step) []Edit {
	joined := rapid.Bool().Draw(t, "deadline-joined")
	at := drawDeadline(t, w.Now)
	pickFrom := rapid.IntRange(0, anyOf).Draw(t, "deadline-node")

	next, change := w.Commit(st)
	if !joined || len(next.Topology.Nodes) == 0 {
		return nil
	}

	var written, due []Node

	for _, id := range change.Nodes {
		if n, ok := next.Topology.Node(id); ok {
			written = append(written, n)

			if old, _ := w.Topology.Node(id); old.Due(w.Now) {
				due = append(due, n)
			}
		}
	}

	from := next.Topology.Nodes

	switch {
	case len(due) > 0:
		from = due
	case len(written) > 0:
		from = written
	}

	return []Edit{SetDeadline{from[pickFrom%len(from)].ID, at}}
}

// drawDeadline draws a deadline against now: later, now, earlier, or none.
func drawDeadline(t *rapid.T, now time.Time) time.Time {
	kind := index(t, 4, "deadline")
	d := drawSeconds(t, "deadline-in")

	switch kind {
	case 0:
		return now.Add(d)
	case 1:
		return now
	case 2:
		return now.Add(-d)
	}

	return time.Time{}
}

func drawSeconds(t *rapid.T, label string) time.Duration {
	return time.Duration(rapid.IntRange(1, 10).Draw(t, label)) * time.Second
}
