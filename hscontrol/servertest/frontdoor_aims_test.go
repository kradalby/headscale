package servertest

import (
	"fmt"
	"slices"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"pgregory.net/rapid"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
)

// fdAim is a kind of race that is rare among the others, and what it is there for rarer
// still.
type fdAim struct {
	race string
	// weight is how many cards of it a deck has: more for those that must hit a moment.
	weight int
	// draw is the race, without operations if the world has nothing to draw it from.
	draw func(fd *frontDoor, at string, focus policymodel.Node) ([]*op, policymodel.Node)
	// joined: any others run beside what it draws, and the database may fail.
	joined bool
	// in says in which cases it can come, nil for all.
	in func(fd *frontDoor) bool
	// needs is what the world must have for it.
	needs fdNeed
}

// fdNeed is what a kind of race asks of the world. Nodes and users go in the races before
// it, so a kind that only waited for it would come in the first ones or not at all.
type fdNeed int

const (
	fdNeedsNone fdNeed = iota
	// fdNeedsUser is a user.
	fdNeedsUser
	// fdNeedsOwned is a node of a user who can log in.
	fdNeedsOwned
	// fdNeedsAnother is such a node, and another user who can log in.
	fdNeedsAnother
	// fdNeedsSeveral is two nodes of such a user.
	fdNeedsSeveral
	// fdNeedsEphemeral is an ephemeral node.
	fdNeedsEphemeral
)

// fdNeedsUpTo is how many nodes a world has at most that gets one for a race.
const fdNeedsUpTo = 8

// provides has the world get what need asks for, if it lacks that.
func (fd *frontDoor) provides(at string, need fdNeed) {
	if need == fdNeedsNone {
		return
	}

	users := 1
	if need == fdNeedsAnother {
		users = 2
	}

	for _, name := range []string{"alice", "bob", "carol"} {
		can := 0
		taken := false

		for _, u := range fd.w.Topology.Users {
			taken = taken || u.Name == name

			if fd.loginUser(u) {
				can++
			}
		}

		if can >= users {
			break
		}

		if taken {
			continue
		}

		fd.run.tally.step("a race gets its user")

		u := policymodel.User{ID: fd.nextUserID(), Name: name}
		fd.edit(at, policymodel.AddUser{User: u}, nil)
	}

	want := map[fdNeed]int{
		fdNeedsOwned: 1, fdNeedsAnother: 1, fdNeedsSeveral: 2, fdNeedsEphemeral: 1,
	}[need]

	for range want {
		of, owns := policymodel.User{}, 0

		for _, u := range fd.w.Topology.Users {
			if !fd.loginUser(u) || need == fdNeedsSeveral && u.OIDC() {
				continue
			}

			n := 0

			for _, id := range fd.ownedBy(u.ID) {
				nd := fd.nodes[id]
				if !nd.loggedOut && (need != fdNeedsEphemeral || nd.Ephemeral) {
					n++
				}
			}

			if of.ID == 0 || n > owns {
				of, owns = u, n
			}
		}

		if of.ID == 0 || owns >= want || len(fd.w.Topology.Nodes) >= fdNeedsUpTo {
			return
		}

		fd.run.tally.step("a race gets its node")

		fd.sureEphemeral = need == fdNeedsEphemeral
		n := policymodel.Node{ID: fd.nextNodeID(0), User: of.ID}
		fd.edit(at, policymodel.Join{Node: n}, map[types.NodeID]types.NodeID{})
		fd.sureEphemeral = false

		fd.quiet(at)
		fd.elect()
		fd.model()
	}
}

// Kinds that have a count of their own beside this name.
const (
	fdGoesRestarting = "a node goes as it starts again"
	fdJoinAgain      = "a join is decided on again"
	fdRefusedThen    = "a row fails, then another write"
	fdAsksAsItEnds   = "a key ends as its client asks"
	fdLostKey        = "the removal of a key is lost"
)

// fdAims are the kinds that a race can aim at.
func fdAims() []fdAim {
	patient := func(fd *frontDoor) bool { return fd.patient }
	forgets := func(fd *frontDoor) bool { return fd.forgetful }
	doubts := func(fd *frontDoor) bool { return fd.forgetful && fd.patient }
	approves := func(fd *frontDoor) bool { return fd.approval }

	return []fdAim{
		{"names cross", 3, (*frontDoor).namesCross, true, nil, fdNeedsNone},
		{"one node key", 3, (*frontDoor).oneNodeKey, true, nil, fdNeedsUser},
		{fdGoesRestarting, 2, (*frontDoor).goesAsItRestarts, true, nil, fdNeedsOwned},
		{fdGoesWithOwner, 3, (*frontDoor).goesWithOwner, false, nil, fdNeedsOwned},
		{fdUserWritesMeet, 1, (*frontDoor).userWritesMeet, false, patient, fdNeedsOwned},
		{fdKeyLosesUser, 2, (*frontDoor).keyLosesUser, false, forgets, fdNeedsUser},
		{"the operator comes", 2, (*frontDoor).operatorComes, true, nil, fdNeedsUser},
		{fdAsksAsItEnds, 2, (*frontDoor).asksAsItEnds, true, nil, fdNeedsOwned},
		{fdCheckWaits, 3, (*frontDoor).raceWaits, true, nil, fdNeedsUser},
		{fdChangesMany, 4, (*frontDoor).changesMany, false, nil, fdNeedsSeveral},
		{fdTagsAgain, 7, (*frontDoor).tagsMeet, false, nil, fdNeedsOwned},
		{fdComesBack, 4, (*frontDoor).comesBack, false, patient, fdNeedsEphemeral},
		{fdKeyLeaves, 4, (*frontDoor).keyLeaves, false, nil, fdNeedsOwned},
		{fdNewsBeside, 4, (*frontDoor).newsBeside, false, nil, fdNeedsOwned},
		{fdUserEndFails, 2, (*frontDoor).userEndFails, false, patient, fdNeedsOwned},
		{fdSeveralGo, 3, (*frontDoor).severalGo, false, nil, fdNeedsSeveral},
		{fdFinishes, 8, (*frontDoor).expiryOffMeets, false, nil, fdNeedsOwned},
		{fdNewerAnswered, 4, (*frontDoor).newerAnswered, false, nil, fdNeedsAnother},
		{fdKeyEndsUnanswered, 3, (*frontDoor).keyEndsUnanswered, false, nil, fdNeedsUser},
		{fdRefusedAsks, 3, (*frontDoor).refusedAsks, false, nil, fdNeedsOwned},
		{fdJoinAgain, 1, (*frontDoor).joinRedecided, true, approves, fdNeedsSeveral},
		{fdRefusedThen, 2, (*frontDoor).refusedThen, false, patient, fdNeedsUser},
		{fdBehindDoubt, 5, (*frontDoor).behindDoubt, false, doubts, fdNeedsUser},
		{"a write is lost", 5, (*frontDoor).lostWrite, false, forgets, fdNeedsOwned},
		{fdEndedAgain, 2, (*frontDoor).endedAgain, false, doubts, fdNeedsSeveral},
		{fdStaysInDoubt, 4, (*frontDoor).doubted, false, doubts, fdNeedsUser},
		{fdBreaksBeside, 4, (*frontDoor).breaksBeside, true, patient, fdNeedsOwned},
		// The cards that only a database with doubts has thin it out.
		{fdBreaksBeside, 4, (*frontDoor).breaksBeside, true, doubts, fdNeedsOwned},
		{fdChangesSwitched, 4, (*frontDoor).changesSwitched, false, nil, fdNeedsOwned},
		{fdLostKey, 2, (*frontDoor).lostKey, false, patient, fdNeedsOwned},
	}
}

// fdTries is how many kinds a race that aims tries at most: the world may not have what
// one needs.
const fdTries = 8

// card draws which of aims a race is to be, none of tried, from a deck that has each as
// often as it weighs. So a case meets all in their turn, however many there are, and
// what it does goes by its seed alone. It is -1 if none is left.
func (fd *frontDoor) card(aims []fdAim, tried []int) int {
	var can []int

	look := func() {
		can = can[:0]

		for i, c := range fd.deck {
			if !slices.Contains(tried, c) {
				can = append(can, i)
			}
		}
	}

	look()

	if len(can) == 0 {
		fd.run.tally.step("the aims are dealt")

		fd.deck = nil

		for i, a := range aims {
			if a.in == nil || a.in(fd) {
				fd.deck = append(fd.deck, slices.Repeat([]int{i}, a.weight)...)
			}
		}

		look()
	}

	if len(can) == 0 {
		return -1
	}

	i := can[uniform(fd.t, len(can), "aimed at")]
	c := fd.deck[i]
	fd.deck = slices.Delete(fd.deck, i, i+1)

	return c
}

// aimedRace draws the operations of a race that is aimed at something, the node most of them
// are on, and whether others join them. Without any the race is a free one.
func (fd *frontDoor) aimedRace(
	at string,
	focus policymodel.Node,
) ([]*op, policymodel.Node, bool) {
	var (
		aims  = fdAims()
		tried []int
	)

	for range fdTries {
		i := fd.card(aims, tried)
		if i < 0 {
			break
		}

		a := aims[i]
		tried = append(tried, i)
		fd.aim, fd.faults = a.race, nil

		fd.provides(at, a.needs)

		if a.joined && rapid.Bool().Draw(fd.t, "a fault of any kind") {
			fd.drawFault()
		}

		ops, n := a.draw(fd, at, focus)
		if len(ops) > 0 {
			fd.run.tally.step("aimed: " + a.race)

			if a.joined && len(ops) < orderLimit &&
				(a.race == fdBreaksBeside || fd.drawsBreak()) {
				ops, fd.breaks = append(ops, fd.breakOp()), true
			}

			return ops, n, a.joined
		}

		fd.run.tally.step("aimed in vain: " + a.race)
		fd.between.Store(nil)

		// It may have taken time, and the collector the node.
		_, there := fd.w.Topology.Node(focus.ID)
		if !there {
			break
		}
	}

	fd.aim, fd.faults = "", nil

	fd.run.tally.step("aimed at all in vain")

	return nil, focus, true
}

// fdKeyEndsUnanswered is a login whose auth key ends once the node is stored: its client
// has no answer yet, and the node no key any more.
const fdKeyEndsUnanswered = "a key ends before its login is answered"

// fdKeyLoginServed is a login with a key whose node is served: who waited for it to take its
// owners goes on, and its client has no answer.
var fdKeyLoginServed = fdMoment{
	name:  "the node of a login with a key is served and its client has no answer",
	point: "unlock",
	calls: []string{"(*State).HandleNodeFromPreAuthKey(", "sync.OnceFunc."},
}

// keyEndsUnanswered draws such a race.
func (fd *frontDoor) keyEndsUnanswered(
	at string,
	focus policymodel.Node,
) ([]*op, policymodel.Node) {
	if len(fd.w.Topology.Users) == 0 {
		return nil, focus
	}

	l := fd.sureLogin(at, focus, fd.loginUserDraw(focus))

	// Minting may take time, and the collector the node.
	if fd.collectible(focus.ID) {
		return nil, focus
	}

	l.op.machine, l.op.node = focus.Machine(), focus.ID

	hows := []string{"removed", "removed", "revoked", "expired"}
	ends := fd.keyEnds(l.key.keyID, hows[uniform(fd.t, len(hows), "the key's end")])

	switch uniform(fd.t, 4, "the key ends when") {
	case 0:
	case 1:
		fd.comesAt(&fdStoresLogin, l.op, ends, ends.isOver)
	default:
		fd.comesAt(&fdKeyLoginServed, l.op, ends, ends.isOver)
	}

	return []*op{l.op, ends}, focus
}

// nodeReowned has a node of u get tags, by an administrator or by a key that its client
// starts again with, or nil if u has none.
func (fd *frontDoor) nodeReowned(at string, u policymodel.User) *op {
	t, defined := fd.definedTag()
	if !defined {
		return nil
	}

	n, some := fd.pick("which is another's", func(n policymodel.Node, nd *fdNode) bool {
		return !n.Tagged() && n.User == u.ID && !nd.loggedOut
	})
	if !some {
		return nil
	}

	o := fd.tagsOp(n.ID, []int{t})
	if rapid.Bool().Draw(fd.t, "by its key") {
		o = fd.restartOf(at, n, fd.mint(at, policymodel.User{}, []int{t})).op
	}

	o.machine, o.node = n.Machine(), n.ID

	fd.run.tally.step(
		"the lost end of a user meets " + o.name + " that takes a node of it",
	)

	return o
}

// fdEndedAgain is the end of a user whose COMMIT was not stored, which the server cannot
// know: a node of the user gets another owner, and the user is ended again. The server
// then finds the user gone, and a node there that the first end had listed.
const fdEndedAgain = "a user is ended again once a node has another owner"

// endedAgain draws such a race.
func (fd *frontDoor) endedAgain(
	at string,
	_ policymodel.Node,
) ([]*op, policymodel.Node) {
	n, ok := fd.pick("which is another's", func(n policymodel.Node, nd *fdNode) bool {
		_, owned := fd.w.Topology.User(n.User)

		return owned && !n.Tagged() && !nd.loggedOut
	})
	if !ok {
		return nil, n
	}

	u, _ := fd.w.Topology.User(n.User)
	first, again := fd.userEndOp(u, true), fd.userEndOp(u, true)

	owns := fd.nodeReowned(at, u)
	if owns == nil || fd.collectible(n.ID) {
		return nil, n
	}

	// The client of that end asks no more.
	first.again = nil
	first.over, owns.over = make(chan struct{}), make(chan struct{})
	owns.after, again.after = first, owns

	fd.faults = &fdFaults{fails: true, in: "(*State).DeleteUserIf(", doubt: true}
	fd.faults.writes.Store(1)

	return []*op{first, owns, again}, n
}

// fdRefusedAsks is a device whose ask for tags was refused and ends while something else
// is written: its client asks for a tag that it may have or for none, or an
// administrator gives it one.
const fdRefusedAsks = "a refused ask ends beside another write"

// refusedAsks draws such a race.
func (fd *frontDoor) refusedAsks(
	at string,
	_ policymodel.Node,
) ([]*op, policymodel.Node) {
	asks := func(n policymodel.Node, nd *fdNode) bool {
		return !n.Tagged() && !nd.loggedOut && nd.mapped && (n.Refused || fd.keeps(n))
	}

	n, ok := fd.pick("was refused", func(n policymodel.Node, nd *fdNode) bool {
		return n.Refused && asks(n, nd)
	})
	if !ok {
		n, ok = fd.pick("is refused", asks)
		for range 3 {
			if !ok || n.Refused {
				break
			}

			fd.asksOnce(at, n.ID)
			n, ok = fd.w.Topology.Node(n.ID)
		}
	}

	if !ok || !n.Refused {
		return nil, n
	}

	gives := policymodel.NewView(fd.w).DrawGiver(fd.t, nil)
	gives.Owners = []policymodel.Sel{{Kind: policymodel.SelMember}}

	if !fd.writable(gives) {
		return nil, n
	}

	fd.edit(at, gives, nil)
	fd.quiet(at)
	fd.elect()

	id := n.ID

	n, ok = fd.w.Topology.Node(id)
	if !ok || !n.Refused {
		return nil, n
	}

	nd := fd.nodes[id]
	ends := fd.asksOp(id, nd.tc, fd.keys[id].node, []int{gives.Tag})

	switch uniform(fd.t, 4, "how it ends") {
	case 0:
		ends = fd.asksOp(id, nd.tc, fd.keys[id].node, nil)
	case 1:
		ends = fd.tagsOp(id, []int{gives.Tag})
	}

	// The policy takes the tag back, or something else is written on the node.
	lost := policymodel.SetTagOwners{Tag: gives.Tag}
	other := fd.policyWrite(fd.w.Apply(gives).Policy)

	if fd.writable(lost) {
		other = fd.policyWrite(fd.w.Apply(lost).Policy)
	}

	if uniform(fd.t, 3, "on the node") > 0 {
		draws := fd.nodeOps(n)

		o := draws[uniform(fd.t, len(draws), "what is written")]()
		if o.client == nil || o.client != ends.client {
			o.machine, o.node = n.Machine(), id
			other = o
		}
	}

	ends.machine, ends.node = n.Machine(), id

	return []*op{ends, other}, n
}

// drawsBreak reports whether every connection breaks in the race. A session that ends for
// good is offline only once the reconnect grace is over, which a patient case waits for.
func (fd *frontDoor) drawsBreak() bool {
	return fd.patient && uniform(fd.t, 4, "the connections break") == 0
}

// fdBreaksBeside is a write that loses its answer as every connection breaks.
const fdBreaksBeside = "the connections break beside a write"

// breaksBeside draws such a write.
func (fd *frontDoor) breaksBeside(
	at string,
	_ policymodel.Node,
) ([]*op, policymodel.Node) {
	n, ok := fd.pick("breaks", func(n policymodel.Node, nd *fdNode) bool {
		_, owned := fd.w.Topology.User(n.User)

		return owned && !n.Tagged() && !nd.loggedOut
	})
	if !ok {
		return nil, n
	}

	var (
		o    *op
		u, _ = fd.w.Topology.User(n.User)
	)

	switch uniform(fd.t, 6, "what loses its answer") {
	case 0, 1:
		return []*op{fd.userEndOp(u, true)}, n
	case 2:
		o = fd.deletionOp(n.ID)
	case 3:
		// Minting takes time, and the collector the node.
		l := fd.sureLogin(at, n, u)
		if fd.collectible(n.ID) {
			return nil, n
		}

		o = l.op
		ends := fd.keyEnds(l.key.keyID, "removed")
		o.machine, o.node = n.Machine(), n.ID

		return []*op{o, ends}, n
	case 4:
		return []*op{fd.policyOp()}, n
	default:
		o = fd.sureLogin(at, n, fd.loginUserDraw(n)).op
		if fd.collectible(n.ID) {
			return nil, n
		}
	}

	o.machine, o.node = n.Machine(), n.ID

	return []*op{o}, n
}

// fdChangesSwitched is a write of a node whose key expiry was turned off, before the login
// that waits for it is finished: on that node, or on an older one of its device, which the
// write does not stop.
const fdChangesSwitched = "a node changes between the writes of expiry off"

// changesSwitched draws such a race.
func (fd *frontDoor) changesSwitched(
	at string,
	_ policymodel.Node,
) ([]*op, policymodel.Node) {
	n, ok := fd.losesExpiry(at)
	if !ok || n.Tagged() {
		return nil, n
	}

	id := n.ID

	if !fd.expired(n) {
		fd.edit(at, policymodel.SetExpired{ID: id, Expired: true}, nil)
		fd.quiet(at)
		fd.elect()
	}

	// It takes time, and the collector the node.
	n, ok = fd.w.Topology.Node(id)
	has := fd.keys[id].node

	if !ok || has.IsZero() || fd.nodes[id].tc.Persist().PrivateNodeKey.IsZero() {
		return nil, n
	}

	fd.closesOldest(at)
	fd.waits = append(fd.waits, fd.opensLink(
		at,
		n,
		persist.Persist{
			PrivateNodeKey:    key.NewNode(),
			OldPrivateNodeKey: fd.nodes[id].tc.Persist().PrivateNodeKey,
		},
		fdLinks[2],
	))

	fd.rests(at)
	fd.model()

	n, ok = fd.w.Topology.Node(id)
	if !ok {
		return nil, n
	}

	u, owned := fd.w.Topology.User(n.User)
	if !owned || n.Tagged() {
		return nil, n
	}

	off := fd.turnsOff(id, true)
	off.machine, off.node = n.Machine(), id

	var (
		ops       []*op
		name      string
		elsewhere = fd.loginOutcome(n.Machine(), u, nil, nil).id != id
	)

	t, defined := fd.definedTag()

	moment := &fdSwitchedOff
	if elsewhere && rapid.Bool().Draw(fd.t, "once it was looked at") {
		moment = &fdFinishLooked
	}

	if defined && uniform(fd.t, 3, "tags of it") > 0 {
		ops, name = []*op{fd.tagsOp(id, []int{t})}, "tags"
	} else {
		ops, name = fd.changesBetween(at, n)
	}

	for _, o := range ops {
		if o.node == 0 && o.machine == 0 && o.user == 0 && o.key == "" {
			o.machine, o.node = n.Machine(), id
		}
	}

	fd.comeAt(moment, off, ops)
	fd.run.tally.step(fmt.Sprintf(
		"%s: %s, the login is another node's %t",
		fdChangesSwitched,
		name,
		elsewhere,
	))

	return append([]*op{off}, ops...), n
}
