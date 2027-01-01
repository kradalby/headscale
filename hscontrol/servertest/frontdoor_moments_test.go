package servertest

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
)

// Some faults are only there if one operation comes at one moment of another, which a
// schedule seldom draws. Such a race names the moment, a point of the server and the calls
// that it is within, and the first operation waits there until the other is done.

// fdMoment is such a moment, and what comes then.
type fdMoment struct {
	name string
	// point is "" for any of fdInsides.
	point string
	calls []string
	// skips is how often the race is there before.
	skips atomic.Int64
	// early: who waits there has done nothing yet that lasts. What came then and has
	// its answer came before all of it.
	early bool

	// comes reports whether what was to come then did, which reached keeps.
	comes   func() bool
	reached atomic.Bool
}

// fdAtMoment begins the count of a moment that a race named and reached.
const fdAtMoment = "another comes as "

// The moments that races name.
var (
	fdRowGone = fdMoment{
		name:  "a node's row is gone and memory has it",
		point: "state: row deleted",
	}
	fdUserRowsGone = fdMoment{
		name:  "the rows of a user and the nodes are gone and memory has them",
		point: "db: committed", calls: []string{"(*State).DeleteUserIf("},
	}
	fdRowToWrite = fdMoment{
		name:  "a node is changed in memory and its row is next",
		point: "db: update nodes", calls: []string{"(*State).writeRowLocked("},
	}
	fdUserStored = fdMoment{
		name:  "a user is written and memory has the old one",
		point: "db: committed", calls: []string{"(*State).writeUser("},
	}
	fdUserRead = fdMoment{
		name:  "a user is read to be written whole",
		point: "db: update users", calls: []string{"(*State).writeUser("},
	}
	fdKeyRead = fdMoment{
		name:  "a login read its key and not yet the user of it",
		point: "db: query users",
		calls: []string{"(*Headscale).handleRegister(", "db.authenticateCredential("},
	}
	fdLoginServed = fdMoment{
		name:  "the node of a login is served and its client has no answer",
		point: "unlock",
		calls: []string{"(*State).registerAuthRequest(", "sync.OnceFunc."},
	}
	fdOffLooked = fdMoment{
		name:  "expiry off has looked at the node and not yet locked it",
		point: "state: snapshot read",
		calls: []string{"(*State).claimWaitingLogin(", "(*State).GetNodeByID("},
	}
	fdSwitchedOff = fdMoment{
		name:  "expiry is off and the login of the node is not finished",
		point: "unlock",
		calls: []string{"(*State).expiryOff(", "sync.OnceFunc."},
	}
	fdFinishBegins = fdMoment{
		name:  "expiry is off and the login of the node is being finished",
		point: "db: query users",
		calls: []string{"(*State).finishWaitingLogin("},
	}
	fdFinishLooked = fdMoment{
		name:  "expiry off found the node as it left it and finishes the login of another",
		point: "state: snapshot read",
		calls: []string{"(*State).finishWaitingLogin.", "(*State).GetNodeByID("},
	}
	fdKeyHolderRead = fdMoment{
		name:  "a request knows who has its node key and holds no lock",
		point: "state: snapshot read",
		calls: []string{"(*Headscale).handleRegister(", "(*State).GetNodeByNodeKey("},
	}
)

// here reports whether m is now, at point of this goroutine: for one of them only. Another
// that waited there too might be what is to come, and all would go on at one time.
func (m *fdMoment) here(point string) bool {
	at := point == m.point || m.point == "" && slices.Contains(fdInsides, point)

	return at &&
		!slices.ContainsFunc(m.calls, func(call string) bool { return !inCall(call) }) &&
		m.skips.Add(-1) == -1
}

// comesBetween has o come once goes, a deletion, has the row and not the memory, which
// waits until done.
func (fd *frontDoor) comesBetween(goes, o *op, done func() bool) {
	fd.comesAt(&fdRowGone, goes, o, done)
}

// comesAt has o come once first is at the moment m, where it waits until done.
func (fd *frontDoor) comesAt(m *fdMoment, first, o *op, done func() bool) {
	there := make(chan struct{})
	reached := sync.OnceFunc(func() { close(there) })
	o.after, o.over = &op{over: there}, make(chan struct{})

	run := first.run
	first.run = func() {
		// It may be refused before that.
		defer reached()

		run()
	}

	fd.waitsAt(m, func() bool {
		reached()
		fd.letGo("another comes at a moment of it", done)

		if !done() {
			return false
		}

		if m.early {
			first.at.From, first.sent = time.Now(), first.turn.Add(1)
		}

		return true
	})
}

// comeAt is [frontDoor.comesAt] for ops, one after another.
func (fd *frontDoor) comeAt(m *fdMoment, first *op, ops []*op) {
	last := ops[len(ops)-1]
	fd.comesAt(m, first, ops[0], func() bool { return last.isOver() })

	for i, o := range ops[1:] {
		o.after, o.over = ops[i], make(chan struct{})
	}
}

// waitsAt has whoever is first at the moment m do comes, which reports whether what was to
// come did.
func (fd *frontDoor) waitsAt(m *fdMoment, comes func() bool) {
	var moments []*fdMoment
	if between := fd.between.Load(); between != nil {
		moments = slices.Clone(*between)
	}

	at := &fdMoment{name: m.name, point: m.point, calls: m.calls, comes: comes}
	at.skips.Store(m.skips.Load())

	moments = append(moments, at)
	fd.between.Store(&moments)
}

// talliesMoments counts the moments of the race that something came at.
func (fd *frontDoor) talliesMoments() {
	between := fd.between.Load()
	if between == nil {
		return
	}

	for _, m := range *between {
		if m.reached.Load() {
			fd.run.tally.step(fdAtMoment + m.name)
		}
	}
}

// fdInsides are the points at which any operation of a race may have another one run whole:
// what a lock is to keep apart shows then, which a schedule that draws each step seldom
// has. A change that is stored and not yet shown is the widest of them.
var fdInsides = []string{
	"db: committed", "db: committed", "db: committed", "db: commit",
	"db: query nodes", "db: update nodes", "state: snapshot read", "unlock",
}

// fdInside begins the names of such moments.
const fdInside = "one runs inside another: "

// oneInside draws that one of ops waits until another is at such a point, and has that one
// wait there until it is done, or for a while if a lock keeps the two apart. Or the reads
// are what runs then, if there are any.
func (fd *frontDoor) oneInside(ops []*op, reads bool) {
	free := slices.DeleteFunc(slices.Clone(ops), func(o *op) bool {
		return o.after != nil || o.over != nil
	})
	if fd.between.Load() != nil || len(free) == 0 || len(free) < 2 && !reads ||
		uniform(fd.t, 3, "one runs inside another") > 0 {
		return
	}

	i := uniform(fd.t, len(free), "the one that waits")
	first := free[i]
	free = slices.Delete(free, i, i+1)
	point := fdInsides[uniform(fd.t, len(fdInsides), "the point")]
	m := fdMoment{name: fdInside + point, point: point}
	m.skips.Store(int64(uniform(fd.t, 3, "how often it was there")))

	// Many operations never pass the one named.
	if uniform(fd.t, 2, "at whichever point") == 0 {
		m = fdMoment{name: fdInside + "whichever point"}
		m.skips.Store(int64(uniform(fd.t, 16, "how many points before it")))
	}

	if reads && fd.looks == nil &&
		(len(free) == 0 || uniform(fd.t, 3, "the reads come there") == 0) {
		m.name += ", the reads"
		fd.readsAt(&m, first)

		return
	}

	comes := free[uniform(fd.t, len(free), "the one inside")]
	fd.comesAt(&m, first, comes, comes.isOver)
}

// fdGoesWithOwner is a change of a node that finds no row while memory still has the node:
// a deletion of its user took it, or one of its own. As a key is removed beside that the
// server cannot tell which it was.
const fdGoesWithOwner = "a node changes as its row goes with its user"

// fdEndUnheard is what a change of a node goes beside that waits for its row, which the end
// of its user has, whose COMMIT got no answer: all nodes of the user are to leave at once.
const fdEndUnheard = "its user, whose end gets no answer"

// goesWithOwner draws such a race.
func (fd *frontDoor) goesWithOwner(
	_ string,
	_ policymodel.Node,
) ([]*op, policymodel.Node) {
	n, some := fd.pick("goes with its user", func(n policymodel.Node, _ *fdNode) bool {
		_, owned := fd.w.Topology.User(n.User)

		return owned && !n.Tagged()
	})
	if !some {
		return nil, n
	}

	u, _ := fd.w.Topology.User(n.User)
	nd := fd.nodes[n.ID]

	draws := []func() *op{
		func() *op { return fd.renameOp(n.ID, fd.nodeName("raced node name")) },
		func() *op { return fd.patchOp(n.ID) },
		func() *op { return fd.noExpiryOp(n.ID) },
		func() *op { return fd.deadlineOp(n.ID) },
		func() *op { return fd.deletionOp(n.ID) },
	}

	if !nd.loggedOut {
		held := fd.keys[n.ID].node
		logout := func() *op {
			return fd.logoutOp("a logout", n.ID, nd.tc, held, nd.tc.LogoutAndDisconnect)
		}

		// A logout is told that the node is gone in words of its own.
		draws = append(draws,
			func() *op { return fd.reportOp(n.ID, nd.tc, held) },
			logout,
			logout,
			logout,
		)
	}

	changes := draws[uniform(fd.t, len(draws), "how it changes")]()
	changes.machine, changes.node = n.Machine(), n.ID

	var ops []*op

	with, k := "its user", ""

	switch uniform(fd.t, 5, "what it goes beside") {
	case 0:
		k = fd.removable()
	case 1:
		with = "nothing"
	case 2, 3: //nolint:mnd // two of the draws
		// Only PostgreSQL has one write run while another has the row, and only the other
		// nodes of the user tell that one left before them.
		if fd.forgetful && len(fd.ownedBy(u.ID)) > 1 {
			with = fdEndUnheard
		}
	}

	switch {
	case with == fdEndUnheard:
		ends := fd.userEndOp(u, true)
		changes.over = make(chan struct{})
		fd.comesAt(&fdRowToWrite, changes, ends, ends.isOver)

		late := newFDLate(math.MaxInt64)
		fd.tb.Cleanup(late.arrive)

		// It has the row until the change waits for that.
		fd.faults = &fdFaults{loses: true, in: "(*State).DeleteUserIf(", late: late}
		fd.faults.answers.Store(1)

		ops = []*op{changes, ends}
	case k != "":
		with = "a key"
		goes, removed := fd.deletionOp(n.ID), fd.keyEnds(k, "removed")
		goes.machine, goes.node = n.Machine(), n.ID

		// The removal waits for the deletion, which alone hides from the change who has
		// the row.
		fd.comesBetween(goes, changes, fd.looked.Load)
		removed.after = changes.after

		ops = []*op{goes, removed, changes}
	case with == "nothing":
		goes := fd.deletionOp(n.ID)
		goes.machine, goes.node = n.Machine(), n.ID
		fd.comesBetween(goes, changes, fd.looked.Load)

		ops = []*op{goes, changes}
	default:
		ends := fd.userEndOp(u, true)
		fd.comesAt(&fdUserRowsGone, ends, changes, fd.looked.Load)

		ops = []*op{ends, changes}
	}

	// Who was told that the node is gone sees it no more, though memory waits still.
	fd.looks = changes

	fd.run.tally.step(fdGoesWithOwner + ": " + changes.name + ", beside " + with)

	return ops, n
}

// removable draws a key that is there and no node is ephemeral by, "" for none.
func (fd *frontDoor) removable() string {
	var ids []string

	for id, k := range fd.authKeys {
		if !k.gone && !k.ephemeral {
			ids = append(ids, id)
		}
	}

	if len(ids) == 0 {
		return ""
	}

	slices.Sort(ids)

	return ids[uniform(fd.t, len(ids), "the key removed")]
}

// fdUserWritesMeet is a write of a user that another write of the user comes within, where
// the first has read the user and is to write all of it, or the server mostly cannot read
// the users again and shows what the first one wrote.
const fdUserWritesMeet = "two writes of a user meet"

// userWritesMeet draws such a race. The server keeps the two apart, so the second waits.
func (fd *frontDoor) userWritesMeet(
	_ string,
	_ policymodel.Node,
) ([]*op, policymodel.Node) {
	local := slices.DeleteFunc(
		slices.Clone(fd.w.Topology.Users),
		policymodel.User.OIDC,
	)
	if len(local) == 0 {
		return nil, policymodel.Node{}
	}

	u := local[uniform(fd.t, len(local), "the user written twice")]
	n, _ := fd.pick("beside it", func(n policymodel.Node, _ *fdNode) bool {
		return !n.Tagged() && n.User == u.ID
	})

	first, second, m := fd.userRename(u), fd.userShows(u), &fdUserRead

	switch uniform(fd.t, 4, "the second write") {
	case 0:
		first, second = second, first
	case 1:
		second, m = fd.userRename(u), &fdUserStored
	case 2: //nolint:mnd // one of the draws
		second, m = fd.userEndOp(u, true), &fdUserStored
	}

	if m == &fdUserStored && uniform(fd.t, 4, "the users are read again") > 0 {
		fd.faults = &fdFaults{readBack: true, readIn: "(*State).publishWrittenUser("}
		fd.faults.reads.Store(1)
	}

	fd.comesAt(m, first, second, second.isOver)
	fd.run.tally.step(fmt.Sprintf(
		"%s: %s, then %s, the users are read again %t",
		fdUserWritesMeet,
		first.name,
		second.name,
		fd.faults == nil,
	))

	return []*op{first, second}, n
}

// fdKeyLosesUser is a login with a key whose user is deleted, and the key with the user, as
// the server read the key and not yet the user. The login has a lock that a deletion waits
// for, so only one comes then whose COMMIT was on its way once its connection broke.
const fdKeyLosesUser = "a key loses its user as a login reads it"

// keyLosesUser draws such a race.
func (fd *frontDoor) keyLosesUser(
	at string,
	_ policymodel.Node,
) ([]*op, policymodel.Node) {
	users := fd.w.Topology.Users
	if len(users) == 0 {
		return nil, policymodel.Node{}
	}

	n, some := fd.pick("logs in as its user ends", func(policymodel.Node, *fdNode) bool {
		return true
	})
	if !some {
		return nil, n
	}

	u := users[uniform(fd.t, len(users), "the key's user")]

	late := newFDLate(math.MaxInt64)
	fd.tb.Cleanup(late.arrive)

	fd.faults = &fdFaults{loses: true, in: "(*State).DeleteUserIf(", late: late}
	fd.faults.answers.Store(1)

	login, ends := fd.sureLogin(at, n, u).op, fd.userEndOp(u, true)
	login.machine, login.node = n.Machine(), n.ID
	ends.over, login.after = make(chan struct{}), ends

	fd.waitsAt(&fdKeyRead, func() bool {
		// The server can know by now that the user is there or gone.
		if !fd.faults.noAnswer.Load() || late.arrived.Load() {
			return false
		}

		late.arrive()
		<-late.landed

		return true
	})
	fd.run.tally.step(fdKeyLosesUser)

	return []*op{ends, login}, n
}

// fdLogsOutLate is a logout whose node key goes to another node of the device once the
// server read which node had it: the one that has it then ends.
const fdLogsOutLate = "one node key: a logout meets the logins that move its key"

// logsOutLate has the client of node n log out while leaves, a login of n's user, gives n
// another node key, and then takes, one of another user, gets the one that n had.
func (fd *frontDoor) logsOutLate(n policymodel.Node, leaves, takes *op) *op {
	tc := fd.sibling(fd.nodes[n.ID].tc, fd.nodes[n.ID].tc.Persist())

	out := fd.logoutOp(
		"a stale logout",
		n.ID,
		tc,
		fd.keys[n.ID].node,
		tc.LogoutAndDisconnect,
	)
	out.machine, out.node = n.Machine(), n.ID
	takes.over = make(chan struct{})

	fd.comesAt(&fdKeyHolderRead, out, leaves, takes.isOver)

	takes.after = leaves

	fd.run.tally.step(fdLogsOutLate)

	return out
}

// fdMustMeet are what a deep run must have met, each by the begin of its count: states that
// found a fault once, and that a change of the draws could lose without a word.
var fdMustMeet = []string{
	fdFinishes + ": beside a policy that approves otherwise",
	fdRoutesJudged + "true: " + fdNoApprover,
	fdRoutesJudged + "true: " + fdNewApprover,
	fdRoutesJudged + "true: " + fdByAdminAlone,
	fdLinkOfNobody,
	fdOlderLink,
	fdClientGone,
	fdExcuse + fdGoesBeside,
	fdLeavesBeside,
	fdExcuse + "a change is gone, stopped in order, the database refuses all",
	fdAtMoment + fdRowGone.name,
	fdAtMoment + fdUserRowsGone.name,
	fdAtMoment + fdKeyHolderRead.name,
	fdAtMoment + fdInside + "db: committed",
	fdStaysOut,
	fdTagsAgain,
	fdOmitsRegions,
	fdUserWritesMeet + ": " + fdUserRename + ", then " + fdUserShows +
		", the users are read again true",
	"names cross: a write fails true",
	fdFinishesElsewhere,
	fdFinishesTagged,
	fdFinishesAsked,
	fdHearsNo,
	fdHearsNo + fdAsItWaits,
	fdAtMoment + fdOffLooked.name,
	fdAtMoment + fdSwitchedOff.name,
	fdAtMoment + fdFinishBegins.name,
	fdSeveralGo,
	fdAtMoment + fdIdleFound.name,
	fdAtMoment + fdTagsRead.name,
	fdAtMoment + fdMapKeyRead.name,
	fdAtMoment + fdStoresLogin.name,
	fdNewsBeside,
	fdLooks,
	"aimed: " + fdKeyEndsUnanswered,
	fdAtMoment + fdKeyLoginServed.name,
	"aimed: " + fdRefusedAsks,
	"aimed: " + fdBreaksBeside,
	"aimed: " + fdChangesSwitched,
	fdChangedLate,
}

// fdMustMeetLost are those that take a database which loses an answer, or one that reads,
// as each request that says who asks, while another has a write to store.
var fdMustMeetLost = []string{
	fdAtMoment + fdUserEndStores.name,
	fdAtMoment + fdKeyRead.name,
	fdAtMoment + fdRowToWrite.name,
	fdDeletedTwice,
	fdKeepsKey,
	fdBehindDoubt,
	"aimed: " + fdEndedAgain,
}

// unmet are those of must that no case of the run met.
func (t *fdTally) unmet(must []string) []string {
	return slices.DeleteFunc(slices.Clone(must), func(what string) bool {
		for step := range t.steps {
			if strings.HasPrefix(step, what) {
				return true
			}
		}

		return false
	})
}
