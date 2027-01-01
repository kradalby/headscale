package servertest

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"maps"
	"math"
	"math/bits"
	"net/http"
	"net/netip"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	apiv0 "github.com/juanfont/headscale/hscontrol/api/headscale/v0"
	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"pgregory.net/rapid"
	"tailscale.com/control/controlclient"
	"tailscale.com/envknob"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
	"tailscale.com/util/vizerror"
)

// op is one operation on the world: what a person, a script or a client does.
// It is the same operation alone and beside others.
type op struct {
	name string
	// client is the client it speaks through, nil for an administrator: one
	// client makes one request at a time.
	client *TestClient
	// run does it at the server and keeps the answer. It draws nothing and
	// changes nothing of the model: it runs beside others.
	run func()
	// apply does it to m, a model of its own, and returns how its answer
	// differs from what the world that all the operations left wants of it.
	apply func(m *frontDoor) func(m *frontDoor) string

	// at is when it ran. sent and answered count the requests sent and answers
	// had by then: a bubble's clock may stand still between two.
	at             statemodel.Window
	sent, answered int64
	// began and ended are when it was under way, also when its answer was lost.
	began, ended int64

	// machine is the device it is on; node the node it writes, 0 for none, as
	// the last model it was applied to has it.
	machine, node types.NodeID
	// newDevice: its device is none that had a node before the race.
	newDevice bool
	// key is the auth key it uses or ends; all that it is on every device, as
	// a write of the policy.
	key string
	all bool
	// user is whose login it is, or whom it renames or deletes.
	user uint

	// other accepts a second answer of an administrator's write, where
	// otherWhen holds.
	other     func(status int, msg string) bool
	otherWhen func(m *frontDoor) bool

	// confirms: once it answers well, what it asks for is shown, also when it
	// was so already.
	confirms bool

	// read is what a GET showed; an op that reads writes nothing.
	read *fdRead
	// memory: its answer is of what memory holds ([fdLag.answers]).
	memory bool
	// first is what the server asks or writes in a transaction of its own before
	// it does the rest, nil for nothing; leads is the operation o is the first of.
	first func(m *frontDoor)
	leads *op
	// begins is told of the model an order starts from, before any operation.
	begins func(m *frontDoor)

	// canRun, if set, says whether it can still be drawn.
	canRun func() bool

	// renames: it is a report that may say another host name than the node has.
	renames bool
	// login is the login that it is, nil for none.
	login *loginOp

	// approves: it is an SSH check that a person approves.
	approves bool

	// newest is the new node that it deleted, as it was seen, if it did.
	newest types.NodeView

	// breaks: it breaks every connection.
	breaks bool

	// streams: its client opens a stream. polls: it had one once all was quiet;
	// the restart after a lost answer ends it.
	streams, polls bool

	// failed is the error it ended with, nil for one that asks by no
	// connection. lost says that the connection broke before its answer came: it
	// was done or it was not.
	failed func() error
	lost   bool
	// refused is that the write it was lost by is one that the database refused and
	// that leaves nothing: it was not done ([fdFaults.judges]).
	refused bool
	// untold is that the server cannot know that it was not done: it was the COMMIT that
	// was refused ([fdFaults.judges]).
	untold bool
	// doubted is that the server may not know what became of it ([frontDoor.mayLose]).
	doubted bool
	// holdsOwners is that it deletes a user or a key: no other deletion ends meanwhile.
	holdsOwners bool
	// inForce is that every write that it can have been lost by is one that memory has
	// first: it was done, whatever its answer ([fdFaults.judges]).
	inForce bool
	// waitsForTags is that it was not done, as tags of a node of its user are in memory
	// and not stored: only an order that has such a node there explains it.
	waitsForTags bool
	// waitsForEnd is that the end of a user was not known, which leaves the server unsure
	// of each node of that user ([frontDoor.waitsForEnd]).
	waitsForEnd bool
	// happened tells which of the two, where the nodes, the users and the policy
	// do not show it. undone is what it leaves of its client when it was not.
	happened func() bool
	undone   func(m *frontDoor)
	// skipped is that it was not done, in the order that won; again is what its
	// client does then once the race is over.
	skipped bool
	// lostAtStop is that it was done, and that the start after it does not have it.
	lostAtStop bool
	again      func(at string)
	// retry has what the server serves of o be stored too, where it is served
	// first, and returns the answer to o now. Nil for a write that is stored first:
	// one that fails must leave nothing.
	retry func() error
	// wroteNothing is that it met no node, or that its answer is a refusal that a client
	// can get: no row has anything of it.
	wroteNothing bool
	// heals has the row of a login's node written once more: a name or routes that
	// the login got besides may lack there.
	heals func()

	// by is the operation whose request makes it too, once that is written; nil for none. It
	// has no answer of its own. next is such a one of this.
	by, next *op

	// after is the operation it is sent after, whose end over says; nil for none.
	after *op
	over  chan struct{}
	// then is what its client does next of its own accord, nil for nothing.
	then *op
	// settles says that the server asks the database first what is stored of the device,
	// if it does not know: it answers so only while the database does not tell.
	settles bool
	// asksOn says that the server tries again while the device is in doubt, for
	// [fdAsksOn].
	asksOn bool
	// saw is what a login's client was told, for the log.
	saw string
	// turn counts the race's requests and answers, and unsure is set once the
	// server lost the answer to a COMMIT ([fdFaults.met]).
	turn   *atomic.Int64
	unsure *atomic.Bool
}

func (o *op) starts() {
	o.at.From, o.sent = time.Now(), o.turn.Add(1)
	o.began = o.sent
}

// orAnswers has o take another answer too, which other accepts, where when holds
// of the model at its place.
func (o *op) orAnswers(
	other func(status int, msg string) bool,
	when func(m *frontDoor) bool,
) *op {
	o.other, o.otherWhen = other, when

	return o
}

func (o *op) ends() {
	o.at.To, o.answered = time.Now(), o.turn.Add(1)
	o.ended = o.answered

	// The server may go on with it for as long as it likes.
	if o.failed != nil && o.lostWith(o.failed()) {
		o.lost, o.answered = true, math.MaxInt64
	}
}

// unsureOf reports whether err is the server not knowing whether o was done, for
// it lost the answer to a COMMIT: its own failure, or v1's 400 for every error. A
// login refused with a reason ("authkey already used") is sure, and so are that nobody
// has the node key of a report, that an approved login is to start over, and why the
// server refuses an approval, which one through its OIDC side has as it is.
func (o *op) unsureOf(err error) bool {
	_, told := errors.AsType[vizerror.Error](err)
	_, page := errors.AsType[*pageRefusedError](err)
	told = told || page || nodeLeaving(err) ||
		err != nil && strings.Contains(err.Error(), "initial fetch failed 404") ||
		err != nil && strings.Contains(err.Error(), "404: dst node not found") ||
		err != nil && strings.Contains(err.Error(), errOtherMachine) ||
		errors.Is(err, errLoginStartedOver) && !errors.Is(err, errNotApproved) ||
		slices.ContainsFunc([]error{
			hsdb.ErrNodeNotFoundRegistrationCache, hsdb.ErrUserNotFound,
			state.ErrNodeKeyInUse, state.ErrLoginNodeChanged,
			state.ErrRequestedTagsInvalidOrNotPermitted,
		}, func(e error) bool { return errors.Is(err, e) })

	return err != nil && o.unsure != nil && o.unsure.Load() &&
		(!refused(err) && !told || strings.Contains(err.Error(), errCommitAnswer.Error()) ||
			strings.Contains(err.Error(), errWriteFails.Error()) ||
			strings.Contains(err.Error(), errReadFails.Error()))
}

// err is what o failed with, nil for nothing or for one that does not tell.
func (o *op) err() error {
	if o.failed == nil {
		return nil
	}

	return o.failed()
}

// lostWith reports whether err leaves it open whether o was done.
func (o *op) lostWith(err error) bool { return lostAnswer(err) || o.unsureOf(err) }

// leavesInDoubt reports whether a COMMIT without an answer is why the server said to o
// that it does not know what is stored. One that settles it first is told so only while
// that COMMIT can be on its way: its row is locked till then.
func (f *fdFaults) leavesInDoubt(o *op) bool {
	if !inDoubt(o.failed()) || !f.unsaid.Load() {
		return false
	}

	if f.knownBefore(o) {
		return false
	}

	if !o.settles {
		return true
	}

	if f.late == nil {
		return false
	}

	over := f.late.over.Load()

	return over == 0 || o.began <= over
}

// unexcused is the first of ops whose answer was lost to no fault that it met, nil
// for none. A server that fails a request says so for a reason: the write or COMMIT
// that failed was its own, or its device is in doubt after a COMMIT unanswered, and
// then it names that. The failure of one is no excuse for another.
func (f *fdFaults) unexcused(ops []*op) *op {
	var struck []fdStrike
	if f != nil {
		struck = slices.Clone(f.struck)
	}

	// Those that name the fault are known to have met it.
	mine := func(o *op) bool {
		return o.names(errWriteFails) || o.names(errCommitAnswer) || o.names(errReadFails)
	}
	failed := slices.DeleteFunc(slices.Clone(ops), func(o *op) bool { return !o.lost })

	slices.SortStableFunc(failed, func(a, b *op) int {
		if m := mine(a); m != mine(b) {
			return map[bool]int{true: -1, false: 1}[m]
		}

		return cmp.Compare(a.ended, b.ended)
	})

	of := make([]*op, len(struck))

	// give finds o a fault of its own. One that met several leaves another the
	// fault that only that one can have met.
	var give func(o *op, asked []bool) bool

	give = func(o *op, asked []bool) bool {
		for i, s := range struck {
			if asked[i] || !s.met(o) {
				continue
			}

			asked[i] = true

			if of[i] == nil || give(of[i], asked) {
				of[i] = o

				return true
			}
		}

		return false
	}

	// The user stays while tags wait for their row, and of whose node they are only an
	// order tells ([fdUnstored.keeps]).
	keepsUser := func(o *op) bool {
		o.waitsForTags = strings.HasPrefix(o.name, fdUserEnds) &&
			notDecided(o.failed()) && slices.ContainsFunc(ops, func(p *op) bool {
			return f.leftRow(p, o.ended)
		})

		return o.waitsForTags
	}

	for _, o := range failed {
		if o.waitsForEnd || f != nil && f.leavesInDoubt(o) || keepsUser(o) ||
			lostAnswer(o.failed()) && o.cutBy(ops) {
			continue
		}

		if !give(o, make([]bool, len(struck))) {
			return o
		}
	}

	return nil
}

// leftRow reports whether o was told that it failed, and before turn till had left a row
// without what memory serves of it.
func (f *fdFaults) leftRow(o *op, till int64) bool {
	return f != nil && o.lost && slices.ContainsFunc(f.struck, func(s fdStrike) bool {
		return s.losesRow() && s.turn < till && s.met(o)
	})
}

// fdUnstored are the nodes, in an order so far, whose tags are in memory and not in their
// row, whatever operation brought them.
type fdUnstored map[types.NodeID]fdOwned

// fdOwned is a node whose row still has user as its owner, and the operation that left it.
type fdOwned struct {
	user uint
	by   *op
}

// follows has u be what o makes of it, which owned are the nodes and their owners before.
func (u fdUnstored) follows(m *frontDoor, o *op, owned map[types.NodeID]uint) {
	if !m.faults.leftRow(o, math.MaxInt64) {
		return
	}

	for id, user := range owned {
		n, ok := m.w.Topology.Node(id)
		if ok && n.Tagged() {
			u[id] = fdOwned{user: user, by: o}
		}
	}
}

// keeps reports whether a node of u keeps the user whom o deletes: its row was not
// written before o was sent.
func (u fdUnstored) keeps(m *frontDoor, o *op) bool {
	for id, left := range u {
		if left.user == o.user && m.faults.leftRow(left.by, o.ended) &&
			!slices.ContainsFunc(m.beside, func(p *op) bool {
				return p.ended < o.sent && left.by.storedAfter(p, id) &&
					!m.faults.leftRow(p, math.MaxInt64)
			}) {
			return true
		}
	}

	return false
}

// owners are the nodes that users own, and who.
func (fd *frontDoor) owners() map[types.NodeID]uint {
	out := map[types.NodeID]uint{}

	for _, n := range fd.w.Topology.Nodes {
		if !n.Tagged() {
			out[n.ID] = n.User
		}
	}

	return out
}

// names reports whether o failed with a text that has fault's.
func (o *op) names(fault error) bool {
	err := o.err()

	return err != nil && strings.Contains(err.Error(), fault.Error())
}

// losesRow reports whether s left the row of a change that memory serves already without
// it: the database refused the row, or failed a read of the write that was to store it.
func (s fdStrike) losesRow() bool { return s.served && (s.refused || s.read) }

// met reports whether o can be the operation whose statement s is.
func (s fdStrike) met(o *op) bool {
	if s.turn <= o.began || o.ended <= s.turn {
		return false
	}

	if o.names(errReadFails) {
		return s.read
	}

	if refused := o.names(errWriteFails); refused || o.names(errCommitAnswer) {
		return refused && s.refused || o.names(errCommitAnswer) && !s.refused && !s.read
	}

	return s.api || s.request && o.client != nil
}

// judges says of o, whose answer was lost, what the writes that the database refused it
// leave: nothing, or, if each is one that memory has first, all that o asked for. A COMMIT
// without an answer that it may have met instead, a connection that broke and writes of
// both kinds leave open whether it was done.
func (f *fdFaults) judges(o *op) {
	o.refused, o.inForce, o.untold = false, false, false
	if f == nil || !o.lost || lostAnswer(o.err()) {
		return
	}

	met := slices.DeleteFunc(
		slices.Clone(f.struck), func(s fdStrike) bool { return !s.met(o) },
	)
	if len(met) == 0 ||
		slices.ContainsFunc(met, func(s fdStrike) bool { return !s.refused }) {
		return
	}

	served := slices.DeleteFunc(
		slices.Clone(met), func(s fdStrike) bool { return !s.served },
	)
	o.refused, o.inForce = len(served) == 0, len(served) == len(met)

	// Memory had it before its answer, so nothing that was sent after that came first.
	if o.inForce {
		o.answered = o.ended
	}

	o.untold = o.refused &&
		slices.ContainsFunc(met, func(s fdStrike) bool { return s.commit })
}

// takesBack reports whether a start may take back what o did: the database refused the
// row, memory had it, and o was told that it failed. Or the row waited for what is
// stored of its device, as o was told.
//
// A write of the node that was answered well since stored that too, unless the database
// refused the row again: then it stored its own change alone.
//
// A login that was let in is stored, and only the name that it settled on after can be
// refused so ([frontDoor.storedAs]).
func (f *fdFaults) takesBack(o *op, order []*op) bool {
	if f == nil || !o.lost && o.login == nil ||
		slices.ContainsFunc(order, func(p *op) bool {
			return o.storedBy(p) && !slices.ContainsFunc(
				f.struck,
				func(s fdStrike) bool { return (s.refused || s.losesRow()) && s.met(p) },
			)
		}) {
		return false
	}

	return o.lost && o.failed != nil && storedLater(o.failed()) ||
		!o.refused && slices.ContainsFunc(f.struck, func(s fdStrike) bool {
			return s.losesRow() && s.met(o)
		})
}

// storedBy reports whether p, sent once o was over, was to write the row of o's node.
func (o *op) storedBy(p *op) bool {
	return o.node != 0 && o.storedAfter(p, o.node)
}

// storedAfter reports whether p, sent once o was over, was to write the row of node id.
func (o *op) storedAfter(p *op, id types.NodeID) bool {
	return o.ended < p.sent && p.writesRowOf(id)
}

// fdDecision is the name of a decision on a device.
const fdDecision = "a decision on the device"

// writesRowOf reports whether o was to write the row of node id, and was answered well.
func (o *op) writesRowOf(id types.NodeID) bool {
	return o.node == id && !o.lost && !o.wroteNothing &&
		o.err() == nil && (o.retry != nil || o.kind() == fdDecision ||
		o.login != nil && o.login.told != nil)
}

// fdFound is what a model has of a node.
type fdFound struct {
	node policymodel.Node
	nd   fdNode
	keys fdKeys
}

// fdRow is what an operation of an order found of a node that it changed, and left of it.
type fdRow struct {
	fdFound

	by   *op
	left fdFound
}

// changes returns the rows as they were in was of the nodes that o changed since.
func (fd *frontDoor) changes(o *op, was *frontDoor) []fdRow {
	var out []fdRow

	for id, nd := range was.nodes {
		n, had := was.w.Topology.Node(id)
		is, has := fd.w.Topology.Node(id)

		if had && has && (!reflect.DeepEqual(n, is) || was.keys[id] != fd.keys[id] ||
			!reflect.DeepEqual(nd, fd.nodes[id])) {
			out = append(out, fdRow{
				node: n, nd: *nd, keys: was.keys[id],
				by:   o,
				left: fdFound{node: is, nd: *fd.nodes[id], keys: fd.keys[id]},
			})
		}
	}

	return out
}

// takeBack has the start find what the node was before r.by, in all that no later
// operation changed too. Of a row that the database refuses again the server stores the
// expiry alone, as memory has it, so a later write of the node that was answered well
// leaves that. A decision on the device does not: its own is no part of the row.
func (fd *frontDoor) takeBack(r fdRow, order []*op) {
	id := r.node.ID

	i := slices.IndexFunc(
		fd.w.Topology.Nodes, func(n policymodel.Node) bool { return n.ID == id },
	)
	if i < 0 {
		return
	}

	n, nd, keys := fd.w.Topology.Nodes[i], fd.nodes[id], fd.keys[id]
	expired, deadline, life := n.Expired, n.Deadline, nd.life

	undoFields(&n, r.left.node, r.node)
	undoFields(&nd.Joined, r.left.nd.Joined, r.nd.Joined)
	undoFields(&nd.life, r.left.nd.life, r.nd.life)
	undo(&keys.node, r.left.keys.node, r.keys.node)
	undo(&keys.disco, r.left.keys.disco, r.keys.disco)
	undo(&nd.unknownKey, r.left.nd.unknownKey, r.nd.unknownKey)
	undo(&nd.madeKey, r.left.nd.madeKey, r.nd.madeKey)
	undo(&nd.settles, r.left.nd.settles, r.nd.settles)
	undo(&nd.bare, r.left.nd.bare, r.nd.bare)
	undo(&nd.called, r.left.nd.called, r.nd.called)
	undo(&nd.unheard, r.left.nd.unheard, r.nd.unheard)
	undo(&nd.asked, r.left.nd.asked, r.nd.asked)
	undo(&nd.host, r.left.nd.host, r.nd.host)
	undo(&nd.name, r.left.nd.name, r.nd.name)
	undo(&nd.mapped, r.left.nd.mapped, r.nd.mapped)

	if nd.keyID == r.left.nd.keyID {
		nd.keyID, nd.reusable, nd.keyMinted = r.nd.keyID, r.nd.reusable, r.nd.keyMinted
		nd.keyEphemeral, nd.keyTags = r.nd.keyEphemeral, r.nd.keyTags
	}

	switch {
	case nd.tc != r.left.nd.tc:
	case nd.tc != r.nd.tc:
		nd.tc, nd.extras, nd.loggedOut = r.nd.tc, r.nd.extras, r.nd.loggedOut
	default:
		// It may have logged out since.
		undo(&nd.loggedOut, r.left.nd.loggedOut, r.nd.loggedOut)
	}

	if slices.ContainsFunc(order[slices.Index(order, r.by)+1:], func(p *op) bool {
		return p.writesRowOf(id) && p.kind() != fdDecision
	}) {
		n.Expired, n.Deadline = expired, deadline
		nd.life.Expiry, nd.life.NoExpiry = life.Expiry, life.NoExpiry
	}

	fd.w.Topology.Nodes = slices.Clone(fd.w.Topology.Nodes)
	fd.w.Topology.Nodes[i], fd.keys[id] = n, keys
}

// startsWithout has the start find what it does if taken are lost, of which rows are the
// changes.
func (fd *frontDoor) startsWithout(taken map[*op]bool, rows []fdRow, order []*op) {
	for _, row := range slices.Backward(rows) {
		if taken[row.by] {
			fd.takeBack(row, order)
		}
	}

	for _, o := range order {
		switch {
		case taken[o] && !o.lost:
			fd.storedAs(o)
		case taken[o] && o.undone != nil:
			o.undone(fd)
		}
	}
}

// losses are the sets of back, as bits, that a start may have lost, but for each that it
// starts from the same model without as without one before: what is wrong with that one is
// wrong with this one too.
func (fd *frontDoor) losses(back []*op, rows []fdRow, order []*op) []int {
	// found is all that [frontDoor.startsWithout] can change.
	type found struct {
		topology []policymodel.Node
		nodes    map[types.NodeID]fdNode
		keys     map[types.NodeID]fdKeys
		armed    map[types.NodeID]fdArm
	}

	is := func() found {
		f := found{
			topology: fd.w.Topology.Nodes,
			nodes:    make(map[types.NodeID]fdNode, len(fd.nodes)),
			keys:     maps.Clone(fd.keys),
			armed:    maps.Clone(fd.armed),
		}
		for id, nd := range fd.nodes {
			f.nodes[id] = *nd
		}

		return f
	}

	var out []int

	was := is()
	seen := []found{was}

	for lost := 1; lost < 1<<len(back); lost++ {
		taken := map[*op]bool{}
		for i, o := range back {
			taken[o] = lost&(1<<i) != 0
		}

		fd.startsWithout(taken, rows, order)

		now := is()
		if !slices.ContainsFunc(
			seen, func(f found) bool { return reflect.DeepEqual(f, now) },
		) {
			seen = append(seen, now)
			out = append(out, lost)
		}

		fd.w.Topology.Nodes = was.topology
		fd.keys, fd.armed = maps.Clone(was.keys), maps.Clone(was.armed)

		for id, nd := range was.nodes {
			*fd.nodes[id] = nd
		}
	}

	return out
}

// undo has now be was, if it is as an operation left it.
func undo[T any](now *T, left, was T) {
	if reflect.DeepEqual(*now, left) {
		*now = was
	}
}

// undoFields is [undo] for each field of a struct.
func undoFields[T any](now *T, left, was T) {
	is, then, before := reflect.ValueOf(now).
		Elem(),
		reflect.ValueOf(
			left,
		), reflect.ValueOf(
			was,
		)

	for i := range is.NumField() {
		if reflect.DeepEqual(is.Field(i).Interface(), then.Field(i).Interface()) {
			is.Field(i).Set(before.Field(i))
		}
	}
}

// storedAs has the start find the names that login o was stored with, before memory had
// it: the server chooses again as it is shown, and the row of that was refused.
func (fd *frontDoor) storedAs(o *op) {
	for _, g := range fd.chose {
		nd := fd.nodes[g.node]
		nv, ok := fd.srv.State().GetNodeByID(g.node)

		if g.by != o || !ok || nd == nil || nd.name != g.name {
			continue
		}

		was, on := fd.had, fd.lag.on
		fd.had, fd.lag.on = map[types.NodeID]string{g.node: nv.GivenName()}, true
		// Else it is the one who has the name.
		nd.name = ""
		nd.name = fd.nameFor(o, g.node, nd.host)
		fd.had, fd.lag.on = was, on
	}
}

// inDoubt reports whether err says that the server does not know what is stored of
// the device yet.
func inDoubt(err error) bool { return notDecided(err) || storedLater(err) }

// firstLost is the first of errs that leaves it open whether o was done, else the
// first one there is.
func (o *op) firstLost(errs ...error) error {
	if i := slices.IndexFunc(errs, o.lostWith); i >= 0 {
		return errs[i]
	}

	return cmp.Or(errs...)
}

// cutBy reports whether o was under way when one of ops broke the connections, or is the
// first request of its client after that, which can still go out on the broken one.
func (o *op) cutBy(ops []*op) bool {
	return slices.ContainsFunc(ops, func(p *op) bool {
		if !p.breaks || p.began >= o.ended {
			return false
		}

		return o.began < p.ended ||
			o.client != nil && !slices.ContainsFunc(ops, func(q *op) bool {
				return q != o && q.client == o.client && p.began < q.ended &&
					q.began < o.began
			})
	})
}

// TestABrokenConnectionCostsOneRequest: a client learns of it from one request, that
// which was under way or its next. One that speaks on no connection it had loses none.
func TestABrokenConnectionCostsOneRequest(t *testing.T) {
	tc := &TestClient{}
	breaks := &op{breaks: true, began: 3, ended: 4}
	before := &op{client: tc, began: 1, ended: 2}
	under := &op{client: tc, began: 2, ended: 5}
	first := &op{client: tc, began: 6, ended: 7}
	next := &op{client: tc, began: 8, ended: 9}
	other := &op{client: &TestClient{}, began: 5, ended: 6}
	admin := &op{began: 5, ended: 6}

	assert.False(t, before.cutBy([]*op{before, breaks}))
	assert.True(t, under.cutBy([]*op{under, breaks, first}))
	assert.False(t, first.cutBy([]*op{under, breaks, first}))
	assert.True(t, first.cutBy([]*op{before, breaks, other, first, next}))
	assert.False(t, next.cutBy([]*op{breaks, first, next}))
	assert.False(t, admin.cutBy([]*op{breaks, admin}))
	assert.False(t, first.cutBy([]*op{first, next}), "nothing broke")
}

// lostAnswer reports whether err is a connection that broke, not an answer.
func lostAnswer(err error) bool {
	if _, refused := errors.AsType[*fdRefusalError](err); err == nil || refused {
		return false
	}

	return slices.ContainsFunc([]string{
		"EOF", "closed network connection", "closed pipe", "connection reset",
		"broken pipe", "all connection attempts failed", "client connection lost",
		"http2: client connection force closed",
	}, func(text string) bool { return strings.Contains(err.Error(), text) })
}

// before reports whether o was answered before p was sent, so that p saw all
// that o did.
func (o *op) before(p *op) bool { return o.answered < p.sent }

// fdStored is a write of an order and the model before it.
//
// A write has two moments within its own request: it is stored in the database,
// and later it is shown, by memory. An answer that reads the database may follow
// from a write that no list shows yet, so an order is the one the writes were
// stored in, and a read, which is of memory alone, may miss those before it that
// were not answered when it was sent ([frontDoor.missing]). A read that misses an
// answered write, or shows what was never stored, has no order.
//
// TestReadsLagBehindAStoredLogin and TestLoginOutlivesItsTags turn red once the
// server stores and shows a write at one moment; this goes with them.
type fdStored struct {
	by  *op
	was *frontDoor
	// nodes and users are those it changed.
	nodes []types.NodeID
	users []uint
	// decided are the nodes there before and after whose device's decision it
	// changed, true where it changed nothing else of the node.
	decided map[types.NodeID]bool
}

// changed notes what became of w in m, the model after it.
func (w *fdStored) changed(m *frontDoor) {
	now := time.Now()

	// Whose name a node shows is the user's, not the node's.
	was := w.was.fork()
	was.w.Topology.Users = m.w.Topology.Users

	w.decided = map[types.NodeID]bool{}

	same := func(id types.NodeID) bool {
		a, before := was.w.Topology.Node(id)
		b, after := m.w.Topology.Node(id)

		if !before || !after {
			return before == after
		}

		// The model names a device by a node of it, and by another once that one
		// leaves: nobody writes the rest for it.
		a.Device = b.Device

		decided := a.Pending != b.Pending
		a.Pending = b.Pending

		rest := reflect.DeepEqual(a, b) &&
			was.nodes[id].life.Expiry == m.nodes[id].life.Expiry &&
			maps.Equal(was.shows(a, now), m.shows(b, now))
		if decided {
			w.decided[id] = rest
		}

		return rest && !decided
	}

	for _, n := range slices.Concat(was.w.Topology.Nodes, m.w.Topology.Nodes) {
		if !same(n.ID) && !slices.Contains(w.nodes, n.ID) {
			w.nodes = append(w.nodes, n.ID)
		}
	}

	for _, u := range slices.Concat(w.was.w.Topology.Users, m.w.Topology.Users) {
		a, before := w.was.w.Topology.User(u.ID)
		b, after := m.w.Topology.User(u.ID)

		if (before != after || a != b) && !slices.Contains(w.users, u.ID) {
			w.users = append(w.users, u.ID)
		}
	}
}

// holdsBack reports whether o, a write after w, is shown only once w is, as both
// changed one node or one user. A decision on a device holds none of its nodes
// between its two moments: a rename or a deletion of one is shown before it.
func (w *fdStored) holdsBack(o *fdStored) bool {
	return slices.ContainsFunc(w.nodes, func(id types.NodeID) bool {
		_, decides := o.decided[id]

		return slices.Contains(o.nodes, id) && (!w.decided[id] || decides)
	}) || slices.ContainsFunc(w.users, func(id uint) bool {
		return slices.Contains(o.users, id)
	})
}

// shows reports whether a read can tell that w was done.
func (w *fdStored) shows() bool { return len(w.nodes)+len(w.users) > 0 }

// keepsOut reports whether o waits until memory has w too: a read of v0 and the end of a
// user with the nodes never run at one time, unless the COMMIT of that got no answer.
func (w *fdStored) keepsOut(o *op) bool {
	return w.by.name == fdUserEndsNodes && !w.by.lost && o.read != nil &&
		strings.HasPrefix(o.read.kind.name, "v0")
}

// toldGone reports whether someone was told before o that a node which w changed is gone,
// as it is in m: memory lacks it by then. That an auth key is gone says so of the
// database alone, as the end of a user ends its keys before memory loses its nodes.
func (w *fdStored) toldGone(m *frontDoor, o *op) bool {
	return slices.ContainsFunc(m.beside, func(p *op) bool {
		if !p.before(o) || p.key != "" && p.client == nil ||
			!slices.Contains(w.nodes, p.node) {
			return false
		}

		_, there := m.w.Topology.Node(p.node)
		r, ok := errors.AsType[*fdRefusalError](p.err())

		return !there && ok && r.status == http.StatusNotFound
	})
}

// toldNoKey reports whether a login was told before o that its auth key is gone, which w
// ended with its user. A login waits until memory has all of w, unless the COMMIT of that
// got no answer.
func (w *fdStored) toldNoKey(m *frontDoor, o *op) bool {
	return w.by.name == fdUserEndsNodes && !w.by.lost &&
		slices.ContainsFunc(m.beside, func(p *op) bool {
			if p.login == nil || p.login.mistyped != nil || !p.before(o) {
				return false
			}

			k := w.was.authKeys[p.key]
			err := p.err()

			return k != nil && !k.gone && k.user == w.by.user && err != nil &&
				strings.Contains(err.Error(), "invalid pre auth key")
		})
}

// missing is this model as memory has it without those of stored that misses
// says, or nil: who writes a node or a user waits until the write before it is
// shown, and one sent after another was answered is not shown before that.
func (fd *frontDoor) missing(stored []fdStored, misses uint) *frontDoor {
	m := fd.fork()

	for i := range slices.Backward(stored) {
		w := &stored[i]
		if misses&(1<<i) == 0 {
			continue
		}

		for j := i + 1; j < len(stored); j++ {
			if misses&(1<<j) == 0 && (w.holdsBack(&stored[j]) ||
				stored[j].shows() && w.by.before(stored[j].by)) {
				return nil
			}
		}

		for _, id := range w.nodes {
			if w.decided[id] {
				n, _ := w.was.w.Topology.Node(id)
				m.w.Topology.Nodes = slices.Clone(m.w.Topology.Nodes)

				if i := slices.IndexFunc(
					m.w.Topology.Nodes,
					func(n policymodel.Node) bool { return n.ID == id },
				); i >= 0 {
					m.w.Topology.Nodes[i].Pending = n.Pending
				}

				continue
			}

			m.w.Topology.Nodes = slices.DeleteFunc(
				slices.Clone(m.w.Topology.Nodes),
				func(n policymodel.Node) bool { return n.ID == id },
			)

			if n, there := w.was.w.Topology.Node(id); there {
				m.w.Topology.Nodes = append(m.w.Topology.Nodes, n)
				m.nodes[id], m.keys[id] = w.was.nodes[id], w.was.keys[id]
			}
		}

		for _, id := range w.users {
			m.w.Topology.Users = slices.DeleteFunc(
				slices.Clone(m.w.Topology.Users),
				func(u policymodel.User) bool { return u.ID == id },
			)

			if u, there := w.was.w.Topology.User(id); there {
				m.w.Topology.Users = append(m.w.Topology.Users, u)
			}
		}
	}

	return m
}

// fdLag is what the reads of an order so far may have missed: each a set of the
// first seen writes that no later read may add to.
//
// Unless on, no read misses anything.
type fdLag struct {
	on     bool
	stored []fdStored
	missed []uint
	seen   int
	// gone are the nodes a read missed since the collector takes them in the
	// race: they do not come back.
	gone map[types.NodeID]bool
}

// stores does o, a write, to m, and notes it.
func (l *fdLag) stores(m *frontDoor, o *op, do func()) {
	// An ID that is free again can be the next node's.
	defer maps.DeleteFunc(l.gone, func(id types.NodeID, _ bool) bool {
		_, there := m.w.Topology.Node(id)

		return !there
	})

	if !l.on {
		do()

		return
	}

	w := fdStored{by: o, was: m.fork()}

	do()
	w.changed(m)
	l.stored = append(l.stored, w)
}

// unanswered are the writes stored that memory may lack when o comes, given m, the model
// after them.
func (l *fdLag) unanswered(m *frontDoor, o *op) uint {
	var could uint

	for i, w := range l.stored {
		if !w.by.before(o) && w.shows() && !w.toldGone(m, o) &&
			!w.toldNoKey(m, o) && !w.keepsOut(o) {
			could |= 1 << i
		}
	}

	return could
}

// may reports whether memory may lack misses after what the reads so far showed.
func (l *fdLag) may(misses uint) bool {
	old := misses & (1<<l.seen - 1)

	return l.seen == 0 || slices.ContainsFunc(
		l.missed,
		func(before uint) bool { return old&^before == 0 },
	)
}

// answers reports whether o, which memory answers and which m cannot explain, was
// answered from memory that lacked writes stored by then, and does o to m if so.
//
// This bends the rule of [fdStored] no wider than the gap is (PBT.md, "what is
// stored and what memory shows"): such a write was unanswered when o was sent, a
// request answered before that came after it, as one that reads the rows does, and
// o itself wrote nothing.
func (l *fdLag) answers(m *frontDoor, o *op) bool {
	told := func(m *frontDoor) string { return o.apply(m)(m) }
	if !l.on || !o.memory || o.lost || told(m.fork()) == "" {
		return false
	}

	var missed []uint

	could := l.unanswered(m, o)
	for misses := could; misses > 0; misses = (misses - 1) & could {
		// Else o may as well come before the write.
		followed := slices.ContainsFunc(
			l.stored[bits.Len(misses):],
			func(w fdStored) bool { return w.by.before(o) },
		)
		if !followed || !l.may(misses) {
			continue
		}

		was := m.missing(l.stored, misses)
		if was == nil {
			continue
		}

		at := was.fork()
		at.policyRace = m.policyRace

		if told(at) != "" {
			continue
		}

		w := fdStored{was: was}
		if w.changed(at); w.shows() {
			continue
		}

		if len(missed) > 0 {
			at.sshEither(m.approvals)
		}

		missed, m.approvals = append(missed, misses), at.approvals
	}

	if len(missed) == 0 {
		return false
	}

	l.missed, l.seen = missed, len(l.stored)

	if o.undone != nil {
		o.undone(m)
	}

	return true
}

// nameFor is the name that o gives node id under host. A login chooses it before it is
// stored and among the names memory holds, which can be of a node whose deletion or
// rename is stored already, and none that is held ([frontDoor.nameHeld]).
func (fd *frontDoor) nameFor(o *op, id types.NodeID, host string) string {
	name := fd.uniqueName(id, host)
	if o == nil || fd.lag == nil || !fd.lag.on {
		return name
	}

	for _, given := range fd.namedAs(id) {
		if slices.Contains(given, name) {
			return name
		}

		got, could := fd.nameGiven(o, id, host, given)
		if could {
			return got
		}
	}

	return name
}

// nameGiven is the one of given that o can have given node id under host, if it can.
func (fd *frontDoor) nameGiven(
	o *op,
	id types.NodeID,
	host string,
	given []string,
) (string, bool) {
	could := fd.lag.unanswered(fd, o)
	for misses := could; misses > 0; misses = (misses - 1) & could {
		at := fd.missing(fd.lag.stored, misses)
		if at == nil {
			continue
		}

		if got := at.uniqueName(id, host); slices.Contains(given, got) {
			fd.run.tally.steps["race: a login avoids a name that is free since"]++

			return got, true
		}
	}

	for got := range namesOf(host) {
		has := fd.nameHolder(got)

		switch {
		case slices.Contains(given, got) && (has == 0 || has == id):
			fd.run.tally.steps["race: a node gets no name that is held"]++

			return got, true
		case has == 0 && fd.nameHeld(o, id, got):
		case has == 0 || has == id:
			return "", false
		}
	}

	return "", false
}

// namedAs are the names that a login can have given node id, the likeliest first: the one
// that the server gives it, those that the reads of the race show and the one that its row
// began with, as another operation may have renamed or deleted it since. The first is of
// the server before a stop, but for what is played to see what the start has of it.
func (fd *frontDoor) namedAs(id types.NodeID) [][]string {
	var names [][]string

	if fd.stopped {
		if name, ok := fd.had[id]; ok {
			names = append(names, []string{name})
		}
	} else if nv, ok := fd.srv.State().GetNodeByID(id); ok {
		names = append(names, []string{nv.GivenName()})
	}

	var shown []string

	for _, o := range fd.beside {
		if o.read == nil {
			continue
		}

		if name, ok := o.read.nodes[id]["name"]; ok {
			shown = append(shown, name)
		}
	}

	names = append(names, shown)

	if row, ok := fd.firstRowOf(id); ok {
		names = append(names, []string{row.GivenName})
	}

	return names
}

// firstRowOf is node id as the race stored it first, if it did. A row that was not stored gives
// its number to the next one.
func (fd *frontDoor) firstRowOf(id types.NodeID) (types.Node, bool) {
	for _, n := range slices.Backward(fd.firstRows) {
		if n.ID == id {
			return n, true
		}
	}

	return types.Node{}, false
}

// namesOf are the names a node of hostname host may get, the first that is free.
func namesOf(host string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for i, name := 1, host; yield(name); i++ {
			name = fmt.Sprintf("%s-%d", host, i)
		}
	}
}

// fdNamed is the name that a node had until by gave it another, or that by gave it.
type fdNamed struct {
	node types.NodeID
	name string
	by   *op
}

// fdRenamed is that by renamed user, who was called was.
type fdRenamed struct {
	user uint
	was  string
	by   *op
}

// fdRetagged is that an administrator's by gave a node tags, which was was.
type fdRetagged struct {
	was policymodel.Node
	by  *op
}

// renames has o give node id name.
func (fd *frontDoor) renames(o *op, id types.NodeID, name string) {
	nd := fd.nodes[id]
	if nd.name == name {
		return
	}

	fd.gave = append(slices.Clone(fd.gave), fdNamed{node: id, name: nd.name, by: o})
	nd.name = name
}

// nameHeld reports whether the server may have held name, which no node has, for
// another than node id while o was under way: a login that was storing it, or the row
// that has it still of a node that got another (DECISIONS.md, "A name is taken as long
// as a row may have it").
func (fd *frontDoor) nameHeld(o *op, id types.NodeID, name string) bool {
	had := func(name string) bool {
		return slices.ContainsFunc(fd.gave, func(g fdNamed) bool {
			return g.name == name && g.node != id &&
				(g.by.holds(o) || fd.faults.leavesRow(o))
		})
	}

	if had(name) {
		return true
	}

	// The logins of one host name take the free names in turn.
	logins := map[string][]*op{}

	for _, p := range fd.beside {
		if p != o && p.login != nil && p.holds(o) {
			logins[p.login.host] = append(logins[p.login.host], p)
		}
	}

	for host, by := range logins {
		if slices.ContainsFunc(by, func(p *op) bool {
			return fd.chooses(p, func(at *frontDoor) bool {
				n := len(by)

				for got := range namesOf(host) {
					if at.nameHolder(got) != 0 || had(got) {
						continue
					}

					if n--; got == name || n == 0 {
						return got == name
					}
				}

				return false
			})
		}) {
			return true
		}
	}

	return false
}

// chooses reports whether is holds of a state that login o may have chosen a name in:
// memory can have been without what was not answered when o was sent.
func (fd *frontDoor) chooses(o *op, is func(at *frontDoor) bool) bool {
	if is(fd) {
		return true
	}

	if fd.lag == nil {
		return false
	}

	could := fd.lag.unanswered(fd, o)
	for misses := could; misses > 0; misses = (misses - 1) & could {
		if at := fd.missing(fd.lag.stored, misses); at != nil && is(at) {
			return true
		}
	}

	return false
}

// holds reports whether o may still hold a name while p is under way: they overlap, or
// what became of o the server learns only later. One whose connection broke goes on at the
// server after its end.
func (o *op) holds(p *op) bool {
	return (o.began < p.ended || lostAnswer(p.err())) &&
		(p.began < o.ended || o.lost && (!o.refused || o.untold))
}

// leavesRow reports whether a row that memory had first was refused before o ended:
// until the server writes it again it has what the node had.
func (f *fdFaults) leavesRow(o *op) bool {
	return f != nil && slices.ContainsFunc(f.struck, func(s fdStrike) bool {
		return s.losesRow() && s.turn < o.ended
	})
}

// canName reports whether o may give node id name. Of a name that is held the server's
// answer tells.
func (fd *frontDoor) canName(o *op, id types.NodeID, name string) bool {
	if has := fd.nameHolder(name); has != 0 {
		return has == id
	}

	r, refused := errors.AsType[*fdRefusalError](o.err())
	if !refused || fd.lag == nil || !fd.lag.on ||
		r.status != http.StatusBadRequest && r.status != http.StatusConflict ||
		!fd.nameHeld(o, id, name) {
		return true
	}

	fd.run.tally.steps["race: a rename to a name that is held is refused"]++

	return false
}

// unconfirmed reports whether o, a read, would miss with misses what a write
// before it was told is so: one that changed nothing, as another had written the
// same, and was answered though that was not shown.
func (l *fdLag) unconfirmed(o *op, misses uint) bool {
	for j, w := range l.stored {
		if misses&(1<<j-1) == 0 || w.shows() ||
			!w.by.confirms || !w.by.before(o) || w.by.failed() != nil {
			continue
		}

		met := w.was.missing(l.stored[:j], misses&(1<<j-1))
		if met == nil {
			continue
		}

		again := fdStored{was: met.fork()}
		w.by.apply(met)
		again.changed(met)

		if again.shows() {
			return true
		}
	}

	return false
}

// read is how o, a read, differs from every state that memory may have been in
// at its place in the order that m is of, or "".
func (l *fdLag) read(m *frontDoor, o *op, collected map[types.NodeID]bool) string {
	for id := range l.gone {
		if _, shown := o.read.nodes[id]; shown {
			return fmt.Sprintf("%s shows n%d, gone in a read before it", o.name, id)
		}
	}

	d := l.differs(m, o, collected)
	if d != "" {
		return d
	}

	for id := range collected {
		_, there := m.w.Topology.Node(id)
		_, shown := o.read.nodes[id]

		if there && !shown && (!o.read.kind.one || o.read.id == id) {
			if l.gone == nil {
				l.gone = map[types.NodeID]bool{}
			}

			l.gone[id] = true
		}
	}

	return ""
}

func (l *fdLag) differs(
	m *frontDoor,
	o *op,
	collected map[types.NodeID]bool,
) string {
	if !l.on {
		return m.readDiffers(o.read, collected)
	}

	could := l.unanswered(m, o)

	var (
		missed []uint
		differ string
	)

	// Each subset of could, and nothing at the last.
	for misses := could; ; misses = (misses - 1) & could {
		if l.may(misses) {
			if at := m.missing(l.stored, misses); at != nil &&
				!l.unconfirmed(o, misses) {
				differ = at.readDiffers(o.read, collected)
				if differ == "" {
					missed = append(missed, misses)
				}
			}
		}

		if misses == 0 {
			break
		}
	}

	if len(missed) > 0 {
		l.missed, l.seen = missed, len(l.stored)

		return ""
	}

	return cmp.Or(differ, "a read shows a write again that the one before it missed")
}

// raceKinds are the operations a race draws, by [op.kind].
var raceKinds = []string{
	"a login with a key",
	"a login with a tagged key",
	"a login in a browser",
	"a login at the provider",
	"a login asking for tags",
	"a rejected login",
	"a restart with a key",
	"a logout",
	"a stale logout",
	"an expiry that is over",
	"a reconnect",
	"a report",
	"tags asked for in a report",
	"tags",
	"routes",
	"a rename",
	"an expiry",
	"no expiry",
	"a deadline",
	"a deletion",
	newDeletion,
	fdDecision,
	"a key's end",
	"a user's end",
	"a user's end with the nodes",
	"a user's rename",
	"a policy",
	"a policy if it is the one read",
	"a policy past its file",
	"the expiry sweep",
	"extra records",
	"a DERP refresh",
	"the collector",
	"an approved ssh check",
	"the connections break",
	fdBackfill,
	"a login left open",
}

// raceRare are those a deep run may miss, for all that is known: it says so,
// and does not fail.
var raceRare = []string{"an expiry", "the expiry sweep"}

// orderLimit bounds the operations at once: every order of them is tried.
const orderLimit = 4

// orders runs ops at once under the case's schedule, reads beside them. One
// order of them all, as real time allows, must explain everything: what the
// server holds after it, what it answered each write, and what each read showed
// at its place.
func (fd *frontDoor) orders(at string, ops []*op, reads []int, focus types.NodeID) {
	names := make([]string, len(ops))
	for i, o := range ops {
		names[i] = o.name
	}

	shape := strings.Join(names, " × ")

	fd.crowded = len(ops) > 1
	defer func() { fd.crowded = false }()

	atOnce := fd.stopsAtOnce(ops)

	reportsApart(ops)

	var turn atomic.Int64

	fns := make([]func(), 0, len(ops)+1)

	for _, o := range ops {
		fns = append(fns, func() {
			fd.raceOne(o, &turn)
		})
	}

	var asked, unheard []*op

	if len(reads) > 0 {
		fns = append(fns, func() {
			asked, unheard = fd.readInTurn(at, &turn, reads, focus)
		})
	}

	was := map[types.NodeID]bool{}
	for _, n := range fd.w.Topology.Nodes {
		was[n.ID] = true
	}

	fd.births.forget()
	fd.gotKeys.forget()
	fd.asksBefore = len(fd.asksMade.after(0))

	// The quiet after them runs the sweep and the collector on the model.
	before := fd.fork()

	fd.notesClients(before, ops)

	if fd.faults != nil {
		fd.faults.turn = &turn
		fd.gotKeys.doubts.Store(true)
	}

	fd.racing, fd.raced = true, true
	fd.injected.Store(fd.faults)
	fd.concurrently(at+": "+shape, nil, fns...)

	// The server can wait for a row that such a COMMIT holds, and the clock stands
	// still for as long.
	if fd.faults != nil && fd.faults.late != nil {
		if fd.faults.late.waitsForStart(fd.faults) {
			atOnce = true
		} else {
			fd.faults.late.arrive()
		}
	}

	if !atOnce {
		fd.quiet(at)
	}

	fd.racing = false
	fd.injected.Store(nil)

	if !atOnce {
		before.linksOver = fd.readsLinks(at)
		before.linksRefused = fd.asksLinks(ops, before.linksOver)
		before.linksHeard = fd.hearAlready()
	}

	fd.faults.tallies(fd.run.tally)
	fd.talliesMoments()

	sent := slices.Concat(ops, asked, unheard, follow(ops))

	fd.excuses(at+": "+shape, sent)

	for _, o := range sent {
		fd.faults.judges(o)

		if o.refused {
			fd.run.tally.step("a refused write leaves nothing: " + o.kind())
		}
	}

	before.stopped = atOnce
	before.had = fd.givenNames()

	if fd.faultMet() && !fd.faults.noAnswer.Load() && !atOnce {
		fd.recovers(at)
		fd.retries(at, ops)
	}

	for _, o := range ops {
		o.polls = o.streams && o.client.Polling()
	}

	lost, reloaded := fd.reloads(at, ops, atOnce)
	before.loses, before.stopHow = fd.loses, fd.stopHow
	before.losesDoubted, before.heldAtStop = fd.losesDoubted, fd.heldAtStop

	fd.answersInTime(at+": "+shape, ops)

	// A server that asks for what is stored can take longer than an ephemeral node
	// with no session may stay.
	fd.model()

	// A login that the server settles is let in while the client before it polls on
	// still, which it may elect.
	fd.elect()

	before.notesNew(ops, was)
	before.newNodeIDs(at+": "+shape, before.new...)

	all := slices.Concat(ops, asked, follow(ops))

	collected := map[types.NodeID]bool{}

	for id := range before.nodes {
		if _, held := fd.nodes[id]; !held {
			collected[id] = true
		}
	}

	end := func(m *frontDoor, judges []func(*frontDoor) string) string {
		return fd.endsAs(before, m, judges, lost, reloaded)
	}

	won, order, diffs := before.explain(
		all, collected, func(m *frontDoor, judges []func(*frontDoor) string) string {
			d := end(m, judges)
			if d == "" && !reloaded {
				d = m.streamsEnd()
			}

			return d
		},
	)

	// One that only the streams are against is judged by them after the race.
	if won == nil && !before.cut {
		won, order, _ = before.explain(all, collected, end)
	}

	if won == nil {
		fd.noOrder(at, shape, all, before, diffs)
	}

	for _, o := range order {
		fd.t.Logf("%s: in order: %s of u%d on n%d %s", at, o.name, o.user, o.node, o.saw)

		if o.writesUser() {
			fd.usersDid = append(fd.usersDid, fmt.Sprintf(
				"%s: %s of u%d, not done %t, answered %v",
				at,
				o.name,
				o.user,
				o.skipped,
				o.err(),
			))
		}

		if o.approves {
			fd.run.tally.steps["race: "+o.name+": "+o.saw]++
		}
	}

	// Else the model goes on with a guess, and a later step fails for it.
	if won.undecided != "" {
		fd.t.Fatalf(
			"%s: %s: more than one order explains it, and no read shows which: %s",
			at,
			shape,
			won.undecided,
		)
	}

	fd.run.tally.step("orders: " + orderName(order))
	fd.collided(ops)

	for _, o := range asked {
		fd.run.tally.steps["race read: "+o.name]++
	}

	fd.t.Logf(
		"%s: %s at once, focus n%d, of\n%s",
		at,
		shape,
		focus,
		before.w.Topology.GoString(),
	)
	fd.adopt(won, before)

	fd.deletedNew(ops, before, reloaded)
	fd.sameNodes(at + ": " + shape)

	// A write that lands before another elects its node for a moment; it then
	// holds routes the history never saw it take.
	fd.strand()
}

// endsAs is what is wrong with m, an order of a race on before, at the end of it: lost is
// whether an answer to a COMMIT was, and reloaded whether the server started again.
func (fd *frontDoor) endsAs(
	before, m *frontDoor,
	judges []func(*frontDoor) string,
	lost, reloaded bool,
) string {
	if reloaded {
		m.elections = fd.elections
		m.onward = nil
		clear(m.approvals)
	}

	for _, nd := range m.nodes {
		if reloaded {
			nd.life.Restarted()
		}
	}

	if lost {
		for id, nd := range m.nodes {
			was := before.nodes[id]
			nv, ok := fd.srv.State().GetNodeByID(id)
			nd.unheard = (was == nil || !was.mapped && !was.called) &&
				ok && !nv.LastControlAddress().Valid()
		}
	}

	m.collected(before, fd)

	links := cmp.Or(
		m.linksDiffer(before.linksOver),
		m.refusalsDiffer(before.linksRefused),
		m.heardDiffers(before.linksHeard),
	)
	if links != "" && !reloaded {
		return links
	}

	// A name that the collector freed is free for a login without an answer too.
	if lost {
		for id := range m.nodes {
			if nv, ok := fd.srv.State().GetNodeByID(id); ok {
				m.settlesName(id, nv.GivenName())
			}
		}
	}

	m.settleClock()
	m.sessions()

	// A login asks for tags too, so either may be what the server heard last.
	for id := range m.nodes {
		if d := m.lastAsked(id); d != "" {
			return d
		}
	}

	d := m.fits(judges)
	if d == "" {
		m.readsExpiries()
		m.deadlines()
	}

	return d
}

// readsExpiries has the lives of a model that fits expire when the server says: a login
// knows that only as well as when it was sent and answered, and an order that asks for the
// same time once more knows it better than one that does not.
func (fd *frontDoor) readsExpiries() {
	for id, nd := range fd.nodes {
		nv, ok := fd.srv.State().GetNodeByID(id)
		if !ok || !nd.life.Expiry.Set || !nv.Expiry().Valid() {
			continue
		}

		if at := nv.Expiry().Get(); nd.life.Expiry.Holds(at) {
			nd.life.Expiry.At = statemodel.Window{From: at, To: at}
		}
	}
}

// givenNames are the names that the server has for its nodes.
func (fd *frontDoor) givenNames() map[types.NodeID]string {
	out := map[types.NodeID]string{}

	for _, nv := range fd.srv.State().ListNodes().All() {
		out[nv.ID()] = nv.GivenName()
	}

	return out
}

// follow are the operations that follow from ops.
func follow(ops []*op) []*op {
	var out []*op

	for _, o := range ops {
		if o.then != nil {
			out = append(out, o.then)
		}

		if o.next != nil {
			out = append(out, o.next)
		}

		if o.login != nil && o.login.looks != nil {
			out = append(out, o.login.looks)
		}
	}

	return out
}

// reportsApart has the reports of the logins count apart beside one that renames a node,
// and beside a login under the same node key: a report is of the node that has the key as
// it comes, whichever login gave it.
func reportsApart(ops []*op) {
	renames := slices.ContainsFunc(ops, func(o *op) bool { return o.renames })

	for _, o := range ops {
		l := o.login
		if l == nil {
			continue
		}

		l.parts = l.parts || renames ||
			!l.held.IsZero() && slices.ContainsFunc(ops, func(p *op) bool {
				return p.login != nil && p.login != l && p.login.held == l.held
			})
	}
}

// deletedNew counts what the deletions of new nodes among ops met.
func (fd *frontDoor) deletedNew(ops []*op, before *frontDoor, reloaded bool) {
	for _, o := range ops {
		if o.name == newDeletion && o.newest.Valid() {
			_, taken := before.whose[o.newest.NodeKey()]
			fd.run.tally.step(fmt.Sprintf(
				"%s: it took another's node key %t, a write fails %t, reloaded %t",
				newDeletion,
				taken,
				fd.faultMet() && fd.faults.fails,
				reloaded,
			))
		}
	}
}

// stopsAtOnce draws whether the server stops as soon as ops are done.
func (fd *frontDoor) stopsAtOnce(ops []*op) bool {
	// Such a stop is before the work that the server put off, as a repair.
	often := 8

	// Later the rows that failed are stored.
	switch f := fd.faults; {
	case f != nil && (f.stops || f.servedFirst && f.more.Load() > 0):
		often = 1
	case f != nil && f.servedFirst:
		often = 2
	}

	if slices.ContainsFunc(ops, func(o *op) bool { return o.name == newDeletion }) {
		often = 2

		// The rows show what such a write left only until the server repairs it.
		if fd.faults != nil && fd.faults.servedFirst {
			often = 1
		}
	}

	return !fd.breaks && (fd.faults == nil || fd.faults.late == nil) &&
		uniform(fd.t, often, "the server stops at once") == 0
}

// raceOne runs o of a race whose turns turn counts, and what follows from it.
func (fd *frontDoor) raceOne(o *op, turn *atomic.Int64) {
	o.turn = turn
	if fd.faults != nil {
		o.unsure = &fd.faults.met
	}

	if o.after != nil {
		<-o.after.over
	}

	if o.over != nil {
		defer close(o.over)
	}

	asked := o
	fd.faults.begins(asked)
	o.starts()
	o.run()

	if o.then != nil {
		o = o.then
	}

	o.ends()
	o.nexts(fd.faults)

	if fd.faults.lastOfCommit(asked, o) {
		go fd.faults.learns(fd.srv.State())
	}
}

// nexts has the write that o's request makes too have run as long as o did.
func (o *op) nexts(f *fdFaults) {
	n := o.next
	if n == nil {
		return
	}

	n.at, n.sent, n.answered, n.began, n.ended = o.at, o.sent, o.answered, o.began, o.ended

	// Nobody is told of a fault that it met.
	n.lost = o.lost || f != nil && f.struckIn(o, func(fdStrike) bool { return true })

	// The request is answered, and the server learns only later that it was stored.
	if f != nil && f.struckIn(o, func(s fdStrike) bool {
		return s.finishes && !s.refused && !s.read
	}) {
		n.answered = math.MaxInt64
	}
}

// struckIn reports whether a fault that is one of which met anyone while o was under way.
func (f *fdFaults) struckIn(o *op, which func(fdStrike) bool) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.ContainsFunc(f.struck, func(s fdStrike) bool {
		return o.began < s.turn && s.turn < o.ended && which(s)
	})
}

// follows reports whether o can only come after p, by what they are.
func (o *op) follows(p *op) bool { return p.leads == o || p == o.by }

// begins notes that o is under way.
func (f *fdFaults) begins(o *op) {
	if f == nil {
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.underWay == nil {
		f.underWay = map[*op]bool{}
	}

	f.underWay[o] = true
}

// lastOfCommit notes that o has its answer, which is of last, and reports whether the
// request whose COMMIT got no answer has its own by now, for sure. The server then asks
// what became of it already.
func (f *fdFaults) lastOfCommit(o, last *op) bool {
	if f == nil {
		return false
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	delete(f.underWay, o)

	if !f.may[o] {
		return false
	}

	// The server goes on with one whose connection broke.
	if lostAnswer(last.err()) {
		f.own = true
	}

	delete(f.may, o)

	return len(f.may) == 0 && !f.own
}

// knownBefore reports whether the server knew what became of the COMMIT that got no answer
// before o was sent: o is then told for nothing that it does not.
func (f *fdFaults) knownBefore(o *op) bool {
	known := f.known.Load()

	return known != 0 && o.began > known
}

// stillAsks reports whether o may have been sent before the server knew what became of p,
// which has its answer: the one to its COMMIT was lost, or the read after it failed.
func (f *fdFaults) stillAsks(p, o *op) bool {
	return f != nil && !f.knownBefore(o) && f.struckIn(p, func(s fdStrike) bool {
		return !s.refused || s.commit
	})
}

// learns notes when the server has nothing more to learn.
func (f *fdFaults) learns(s *state.State) {
	s.WaitLearnedForTest()
	f.known.Store(f.turn.Load())
}

// readInTurn asks for each of reads, one after another. The second it returns are those
// whose answer was lost.
func (fd *frontDoor) readInTurn(
	at string,
	turn *atomic.Int64,
	reads []int,
	focus types.NodeID,
) ([]*op, []*op) {
	var asked, unheard []*op

	defer fd.looked.Store(true)

	if fd.looks != nil {
		<-fd.looks.over
	}

	for _, r := range reads {
		o := &op{name: fdReads[r].name, turn: turn}
		if fd.faults != nil {
			o.unsure = &fd.faults.unread
		}

		o.starts()

		got, err := fd.read(fdReads[r], focus)
		o.read, o.failed = &got, func() error { return err }

		o.ends()

		// What it would have shown nobody knows.
		if o.lost {
			unheard = append(unheard, o)

			continue
		}

		if err != nil {
			fd.t.Fatalf("%s: %s: %v", at, o.name, err)
		}

		asked = append(asked, o)
	}

	return asked, unheard
}

// notesClients notes in before how often each client registered until ops, and which
// stream on through them.
func (fd *frontDoor) notesClients(before *frontDoor, ops []*op) {
	before.racers = map[*TestClient]int{}

	for _, nd := range before.nodes {
		before.racers[nd.tc] = len(nd.tc.RegisterAttempts())
	}

	for _, o := range ops {
		if o.client != nil {
			before.racers[o.client] = len(o.client.RegisterAttempts())
		}
	}

	before.streamed = map[*TestClient]key.NodePublic{}

	for id, nd := range before.nodes {
		if nd.tc.Polling() && !fd.breaks &&
			!slices.ContainsFunc(ops, func(o *op) bool { return o.client == nd.tc }) {
			before.streamed[nd.tc] = before.keys[id].node
		}
	}
}

// excuses fails if one of sent lost its answer and no fault is to blame.
func (fd *frontDoor) excuses(at string, sent []*op) {
	// Nobody is told of the second write of a request.
	sent = slices.DeleteFunc(slices.Clone(sent), func(o *op) bool { return o.by != nil })

	for _, o := range sent {
		// Or no rule for a device in doubt sees it.
		if d := fd.offDevice(o); d != "" {
			fd.t.Fatalf("%s: %s", at, d)
		}

		o.waitsForEnd = fd.waitsForEnd(o, sent)
	}

	fd.notesUserEnds(sent)

	o := fd.faults.unexcused(sent)
	if o == nil {
		o = fd.unsureOfNothing(sent)
	}

	if o == nil {
		return
	}

	// A run that cannot be repeated leaves this text alone.
	var ran strings.Builder

	for _, p := range sent {
		fmt.Fprintf(
			&ran,
			"; %s, turns %d to %d, lost %t: %v",
			p.name,
			p.began,
			p.ended,
			p.lost,
			p.err(),
		)
	}

	if fd.faults != nil {
		fmt.Fprintf(&ran, "; the faults struck %+v", fd.faults.struck)
	}

	fd.t.Fatalf(
		"%s: %s loses its answer: %v%s",
		at,
		o.name,
		o.failed(),
		ran.String(),
	)
}

// offDevice is how o says another device than the one it writes, or none, or "". One that
// is on every device, on a user's or on none, as an SSH check, says so.
func (fd *frontDoor) offDevice(o *op) string {
	var machine types.NodeID

	n, known := fd.w.Topology.Node(o.node)

	switch {
	case o.read != nil:
		return ""
	case o.login != nil:
		machine = o.login.near.Machine()
	case known:
		machine = n.Machine()
	case o.machine != 0 || o.newDevice || o.all || o.breaks || o.approves || o.user != 0 ||
		o.key != "":
		return ""
	default:
		return o.name + " does not say which device it is on"
	}

	if o.machine != machine {
		return fmt.Sprintf("%s is on n%d, not n%d", o.name, o.machine, machine)
	}

	return ""
}

// TestAnOperationSaysItsDevice: what a race does to a node says which device that is of,
// or no rule for a device in doubt sees it.
func TestAnOperationSaysItsDevice(t *testing.T) {
	const device, node types.NodeID = 1, 4

	fd := &frontDoor{}
	fd.w.Topology.Nodes = []policymodel.Node{{ID: node, Device: device}}

	for name, tt := range map[string]struct {
		op   op
		says bool
	}{
		"its device":              {op{node: node, machine: device}, true},
		"no device":               {op{node: node}, false},
		"another device":          {op{node: node, machine: node}, false},
		"nothing at all":          {op{name: "a stale logout"}, false},
		"a new node of a device":  {op{node: node + 1, machine: device}, true},
		"a new node of a new one": {op{node: node + 1, newDevice: true}, true},
		"a new node of none":      {op{node: node + 1}, false},
		"a user":                  {op{user: 1}, true},
		"a key":                   {op{key: "1"}, true},
		"every device":            {op{all: true}, true},
		"an approved ssh check":   {op{approves: true}, true},
		"a read":                  {op{node: node, read: &fdRead{}}, true},
		"a login on a new device": {op{login: &loginOp{}}, true},
		"a login on no device":    {op{login: &loginOp{near: fd.w.Topology.Nodes[0]}}, false},
		"a login on its device":   {op{machine: device, login: &loginOp{near: fd.w.Topology.Nodes[0]}}, true},
	} {
		assert.Equal(t, tt.says, fd.offDevice(&tt.op) == "", name)
	}
}

// unsureOfNothing is the first of ops that the API told, as a read failed, that its device
// is in doubt, though no COMMIT of the device was left without an answer; nil for none.
func (fd *frontDoor) unsureOfNothing(ops []*op) *op {
	if fd.faults == nil {
		return nil
	}

	for _, o := range ops {
		if !o.lost || o.waitsForTags || o.waitsForEnd ||
			!o.names(state.ErrDeviceUnsure) && !o.names(errLoginUnsure) ||
			!slices.ContainsFunc(
				fd.faults.struck, func(s fdStrike) bool { return s.read && s.met(o) },
			) ||
			o.at.From.Before(fd.doubts[o.machine]) {
			continue
		}

		if fd.faults.knownBefore(o) || !slices.ContainsFunc(ops, func(p *op) bool {
			// The server goes on with one whose connection broke.
			return p != o && p.lost && (p.machine == o.machine ||
				o.names(errLoginUnsure) && p.user != 0 && p.user == o.user ||
				fd.endsNodeOf(p, o.machine)) &&
				slices.ContainsFunc(fd.faults.struck, func(s fdStrike) bool {
					return !s.read && (!s.refused || s.commit) &&
						p.began < s.turn && s.turn < o.ended
				})
		}) {
			return o
		}
	}

	return nil
}

// endsNodeOf reports whether o deletes a user with the nodes, of whom one is on machine:
// they leave together, once the server knows that they do.
func (fd *frontDoor) endsNodeOf(o *op, machine types.NodeID) bool {
	return o.name == fdUserEndsNodes && fd.ownsOn(o.user, machine)
}

// ownsOn reports whether user has a node on machine.
func (fd *frontDoor) ownsOn(user uint, machine types.NodeID) bool {
	return slices.ContainsFunc(
		fd.w.Topology.Nodes,
		func(n policymodel.Node) bool {
			return !n.Tagged() && n.User == user && n.Machine() == machine
		},
	)
}

// fdUserEnd is the deletion of a user with the nodes that lost its COMMIT, and known when
// the server had learned what became of it, 0 before.
type fdUserEnd struct {
	user  uint
	known atomic.Int64
}

// losesEnd reports whether o deletes a user with the nodes and lost its COMMIT before
// turn till.
func (f *fdFaults) losesEnd(o *op, till int64) bool {
	return f != nil && o.name == fdUserEndsNodes && o.lost &&
		slices.ContainsFunc(f.struck, func(s fdStrike) bool {
			return !s.read && (!s.refused || s.commit) &&
				o.began < s.turn && s.turn < min(o.ended, till)
		})
}

// waitsForEnd reports whether o was told that the server is unsure as it did not know yet
// whether a user was deleted, in this race or since one before: it then changes no node
// that the user owned, and gives no node an address.
func (fd *frontDoor) waitsForEnd(o *op, ops []*op) bool {
	if !o.lost || !inDoubt(o.failed()) || o.names(state.ErrUserUnsure) {
		return false
	}

	of := func(user uint) bool { return fd.ownsOn(user, o.machine) }
	if o.name == fdBackfill {
		of = func(uint) bool { return o.names(state.ErrDeviceUnsure) }
	}

	return slices.ContainsFunc(fd.userEndsLost, func(e *fdUserEnd) bool {
		known := e.known.Load()

		return of(e.user) && (known == 0 || o.at.From.UnixNano() <= known)
	}) || slices.ContainsFunc(ops, func(p *op) bool {
		return p != o && fd.faults.losesEnd(p, o.ended) && of(p.user) &&
			!fd.faults.knownBefore(o)
	})
}

// notesUserEnds notes those of ops that delete a user and lost their COMMIT: the server
// may ask what became of it for longer than the race.
func (fd *frontDoor) notesUserEnds(ops []*op) {
	for _, o := range ops {
		if !fd.faults.losesEnd(o, math.MaxInt64) {
			continue
		}

		e := &fdUserEnd{user: o.user}
		fd.userEndsLost = append(fd.userEndsLost, e)
		s, cut := fd.srv.State(), lostAnswer(o.err())

		go func() {
			// The server goes on with one whose connection broke.
			if cut {
				<-time.After(2 * time.Second)
			}

			s.WaitLearnedForTest()
			e.known.Store(time.Now().UnixNano())
		}()
	}
}

// answersInTime fails if an operation hung or was answered late, and counts the slow
// ones.
func (fd *frontDoor) answersInTime(at string, ops []*op) {
	for _, o := range ops {
		took := o.at.To.Sub(o.at.From)

		// The time that the test itself lets pass: nobody answered.
		if took >= fdHang {
			fd.t.Fatalf(
				"%s: %s hangs: no answer in %v: %v",
				at,
				o.name,
				took,
				o.err(),
			)
		}

		if took >= fdTooLate && !fd.faultMet() && !fd.breaks {
			fd.t.Fatalf(
				"%s: %s is late: %v for its answer: %v",
				at,
				o.name,
				took,
				o.err(),
			)
		}

		if o.gaveUp(took) && !fd.breaks {
			fd.t.Fatalf(
				"%s: %s is told that its device is in doubt after %v, not %v",
				at,
				o.name,
				took,
				fdAsksOn,
			)
		}

		if took >= time.Second {
			fd.run.tally.step(fmt.Sprintf(
				"an operation takes %v: %s",
				took.Round(time.Second),
				o.kind(),
			))
		}
	}
}

// gaveUp reports whether the server, after took, told o that it does not know what is
// stored, though it had time to ask again: the client of a logout does not.
func (o *op) gaveUp(took time.Duration) bool {
	return o.asksOn && took < fdAsksOn && notDecided(o.err())
}

// fdBirths are the nodes that the server stored since the last race, as each row was at
// first.
type fdBirths struct {
	mu   sync.Mutex
	rows []types.Node
}

func (b *fdBirths) add(n types.Node) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.rows = append(b.rows, n)
}

func (b *fdBirths) forget() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.rows = nil
}

func (b *fdBirths) all() []types.Node {
	b.mu.Lock()
	defer b.mu.Unlock()

	return slices.Clone(b.rows)
}

// notesNew notes the nodes that ops made, all but those that were there before, by the
// IDs the server gave them.
func (fd *frontDoor) notesNew(ops []*op, was map[types.NodeID]bool) {
	fd.firstRows = fd.births.all()

	for _, nv := range fd.srv.State().Snapshot().ListNodes().All() {
		if !was[nv.ID()] {
			fd.new = append(fd.new, nv.ID())
		}
	}

	for _, o := range ops {
		if !o.newest.Valid() || slices.Contains(fd.new, o.newest.ID()) {
			continue
		}

		fd.new = append(fd.new, o.newest.ID())
	}

	slices.Sort(fd.new)
}

// noOrder fails a race that no order of ops explains, with what the server and
// the model before held.
func (fd *frontDoor) noOrder(
	at, shape string,
	all []*op,
	before *frontDoor,
	diffs []string,
) {
	// Of a race that does not repeat only the text of the failure stays.
	ran := make([]string, len(all))

	for i, o := range all {
		ran[i] = fmt.Sprintf(
			"%s n%d turns %d to %d lost %t refused %t: %v %s",
			o.name,
			o.node,
			o.began,
			o.ended,
			o.lost,
			o.refused,
			o.err(),
			o.saw,
		)

		fd.t.Logf(
			"%s: %s on n%d of u%d with key %q: %v to %v, turns %d to %d %s",
			at,
			o.name,
			o.node,
			o.user,
			o.key,
			o.at.From,
			o.at.To,
			o.sent,
			o.answered,
			o.saw,
		)
	}

	for id, nd := range before.nodes {
		fd.t.Logf(
			"%s: n%d before: key %s, %+v",
			at,
			id,
			before.keys[id].node.ShortString(),
			nd.life,
		)
	}

	fd.t.Logf("%s: before:\n%s", at, before.w.Topology.GoString())
	fd.t.Logf("%s: the policy before: %s", at, before.policyDoc)
	fd.t.Logf("%s: the server after, judged at %v:", at, time.Now())

	users, _ := fd.srv.State().ListAllUsers()
	for _, u := range users {
		fd.t.Logf(
			"u%d %s <%s> %s",
			u.ID,
			u.Name,
			u.Email,
			u.ProviderIdentifier.String,
		)
	}

	nodes := fd.srv.State().ListNodes()
	held := make([]string, 0, nodes.Len())

	for _, n := range nodes.All() {
		by, _ := n.LoginUser()
		held = append(held, fmt.Sprintf(
			"n%d %s of u%d by u%d tags %v key %s auth key %d ephemeral %t",
			n.ID(),
			n.GivenName(),
			n.TypedUserID(),
			by,
			n.Tags().AsSlice(),
			n.NodeKey().ShortString(),
			n.AuthKeyID().GetOr(0),
			n.IsEphemeral(),
		))
	}

	fd.t.Fatalf(
		"%s: %s at once: what the server holds and answered is no order of them: "+
			"%s; they ran: %s; the server has %s",
		at,
		shape,
		strings.Join(diffs, "; "),
		strings.Join(ran, "; "),
		strings.Join(held, "; "),
	)
}

// retries has what the server serves before it is stored be stored after a write
// that failed: until then the row lacks it. A login, a deletion, a decision on a
// device and all but the nodes are stored first.
func (fd *frontDoor) retries(at string, ops []*op) {
	for _, o := range ops {
		if o.heals != nil {
			o.heals()
		}

		for ; o != nil; o = o.then {
			if o.lost && o.retry != nil {
				o.lost = o.retry() != nil
			}
		}
	}

	// No other write failed, so this hides none.
	if fd.faults.onlyLogged.Load() {
		fd.writesAll()
	}

	fd.quiet(at)
}

// stores is for an operation that memory has before the row of node id does. Its
// next write brings the row what it lacks, here a rename to the name it has: to
// ask for the same again would do it after what came since.
func (o *op) stores(fd *frontDoor, id types.NodeID) *op {
	o.retry = func() error {
		fd.writes(id)

		return o.failed()
	}

	return o
}

// writes has the server write the row of node id, if it is there.
func (fd *frontDoor) writes(id types.NodeID) {
	nv, ok := fd.srv.State().GetNodeByID(id)
	if !ok {
		return
	}

	_, err := fd.srv.State().RenameNode(id, nv.GivenName())
	if err != nil {
		fd.t.Fatalf("n%d cannot be stored: %v", id, err)
	}
}

func (fd *frontDoor) writesAll() {
	for _, nv := range fd.srv.State().ListNodes().All() {
		fd.writes(nv.ID())
	}
}

// storesOf is the retry of a report o of tc. Whether it was done stays open: tc does
// not send it here, for it would speak after all that the race heard since, at a time
// that no order has. One that was not done it sends again after the race.
func (fd *frontDoor) storesOf(o *op, tc *TestClient) func() error {
	return func() error {
		fd.writesOf(tc)

		return o.failed()
	}
}

// writesOf is [frontDoor.writes] of the node that tc's login is on.
func (fd *frontDoor) writesOf(tc *TestClient) {
	k := tc.Persist().PrivateNodeKey
	if k.IsZero() {
		return
	}

	if nv, ok := fd.srv.State().GetNodeByNodeKey(k.Public()); ok {
		fd.writes(nv.ID())
	}
}

// faultMet reports whether a write of the race at hand failed, or the server lost
// the answer to a COMMIT.
func (fd *frontDoor) faultMet() bool { return fd.faults != nil && fd.faults.met.Load() }

// reloads reports whether the race lost the answer to a COMMIT, and has the server
// find out what is stored. Then it starts the server again, or not, which it reports
// too: a server that goes on must hold what the rows do, and one that starts again
// loads it, whatever memory had wrong. atOnce has it stop first, before it found out
// or did what it put off, also with no fault: what it answered holds then.
func (fd *frontDoor) reloads(at string, ops []*op, atOnce bool) (bool, bool) {
	if !fd.faultMet() {
		if atOnce {
			fd.run.tally.step(fdStopsAtOnce + ": no fault")
			fd.startsAgain(at)
		}

		return false, atOnce
	}

	fd.run.tally.step(
		fmt.Sprintf(
			"the database fails: a read %t, a write %t, a COMMIT unanswered %t, late %t",
			!fd.faults.fails && !fd.faults.loses,
			fd.faults.fails,
			fd.faults.noAnswer.Load(),
			fd.faults.noAnswer.Load() && fd.faults.late != nil,
		),
	)

	if fd.faults.unsaid.Load() {
		fd.sure = time.Now().Add(fdAsksAgain)
	}

	// The server knows that a write failed, and what it holds stands.
	if !fd.faults.noAnswer.Load() {
		if atOnce {
			fd.run.tally.step(fdStopsAtOnce + ": a write failed")

			fd.startsAgain(at)
		}

		return atOnce, atOnce
	}

	for _, what := range fd.faults.meets {
		if what == fdInDoubt+fdDecides && fd.faults.joined.Load() {
			what = fdInDoubt + fdDecidesJoin
		}

		fd.run.tally.step(what)
	}

	for _, o := range ops {
		// No device is in doubt for the end of a key, nor for what the database refused.
		if o.lost && !o.refused && !o.inForce && (o.key == "" || o.client != nil) {
			fd.doubts[o.machine] = time.Now().Add(fdAsksAgain)
		}

		if o.lost && !o.refused && !o.inForce {
			o.doubted = true

			if l := o.login; l != nil && !l.shares && l.keptKey() {
				fd.run.tally.step(fdKeepsKey)
			}

			fd.unsure = append(fd.unsure, fdUnsure{o, time.Now().Add(fdAsksAgain)})
		}
	}

	if atOnce {
		fd.run.tally.step(fdStopsAtOnce + ": a COMMIT unanswered")

		if l := fd.faults.late; l != nil && l.waitsForStart(fd.faults) {
			fd.talliesLate(ops)
		}

		fd.startsAgain(at)

		return true, true
	}

	fd.recovers(at)

	if fd.faults.fails {
		fd.retries(at, ops)
	}

	if !rapid.Bool().Draw(fd.t, "the server starts again") {
		fd.run.tally.step(fdGoesOn)

		fd.goesOn = true

		// The server asked for a while, in which a key may have ended.
		fd.quiet(at)

		return true, false
	}

	fd.startsAgain(at)

	return true, true
}

// talliesLate counts the writes of ops whose COMMIT arrives after the stop, and that others
// were behind it.
func (fd *frontDoor) talliesLate(ops []*op) {
	if fd.faults.fails && fd.faults.servedFirst {
		fd.run.tally.step(fdBehindDoubt)
	}

	for _, o := range ops {
		if o.lost {
			fd.run.tally.step("a COMMIT arrives after the stop, of " + o.kind())
		}
	}
}

// fdStopsAtOnce is the stop that comes before the server did what it put off.
const fdStopsAtOnce = "the server stops at once"

const fdStopsHow = "the server stops "

// fdStops are the ways a server stops. In order it stores what only memory has, if the
// database takes it; a crash stores nothing.
var fdStops = []string{
	"in order", "in order, the database refuses all", "by a crash",
}

// stops draws how the server stops, and has the database take no write if it is to lose
// what only memory has. With a COMMIT on its way it stops in order, and cannot know what
// is stored of that device.
func (fd *frontDoor) stops() {
	f := fd.faults
	if f != nil && f.late != nil && f.late.waitsForStart(f) {
		fd.loses, fd.losesDoubted, fd.stopHow = true, true, "with a COMMIT on its way"

		return
	}

	// In order as often as not: it is the one that must keep all.
	how := max(uniform(fd.t, len(fdStops)+1, "how it stops")-1, 0)
	fd.loses, fd.losesDoubted, fd.stopHow = how > 0, false, fdStops[how]
	fd.killed.Store(fd.loses)

	if how == len(fdStops)-1 {
		fd.srv.State().CrashForTest()
	}

	fd.run.tally.step(fdStopsHow + fdStops[how])
}

// mayLose reports whether the server that stopped may lose what only memory had of what o
// wrote.
func (fd *frontDoor) mayLose(o *op) bool {
	_, known := fd.w.Topology.Node(o.node)

	return fd.loses && (!fd.losesDoubted || o.doubted || fd.heldAtStop[o.node] ||
		o.node != 0 && !known)
}

// fdUnsure is an operation that lost its COMMIT, and until when the server may not know
// what became of it.
type fdUnsure struct {
	op    *op
	until time.Time
}

// holds reports whether the transaction of the operation can have the row of a node, which
// nothing else then writes: that of the node itself, of all that refer to a user or a key
// that ends, or of all of a device that it approves or takes a node key from. here says
// that it is on the device of the row.
func (u fdUnsure) holds(row *types.Node, here bool) bool {
	o := u.op

	ofUser := func(id *uint) bool { return id != nil && *id == o.user }

	switch {
	case o.node == row.ID:
		return true
	case o.client == nil && o.user != 0:
		return ofUser(row.UserID) || ofUser(row.CreatedByUserID) ||
			row.AuthKey != nil && ofUser(row.AuthKey.UserID)
	case o.client == nil && o.key != "":
		return row.AuthKeyID != nil && *row.AuthKeyID == keyID(o.key)
	case !here:
		return false
	}

	// A login chooses among the nodes of its user, and takes over a tagged one. One at the
	// provider may not know its user yet.
	return o.name == fdDecision ||
		o.login != nil && (o.user == 0 || o.login.shares || o.login.byHand()) ||
		o.client != nil && o.user != 0 && (row.IsTagged() || ofUser(row.UserID))
}

// onDevice reports whether o is on the device that row is of. It goes by the machine key,
// as the race that the server stops after can have made the node of the row.
func (fd *frontDoor) onDevice(o *op, row *types.Node) bool {
	if o.client != nil {
		return o.client.MachineKey() == row.MachineKey
	}

	return slices.ContainsFunc(fd.w.Topology.Nodes, func(n policymodel.Node) bool {
		return n.Machine() == o.machine &&
			fd.nodes[n.ID].tc.MachineKey() == row.MachineKey
	})
}

// TestALostCommitIsOnADeviceByItsKey: also of a node that the model does not know yet.
func TestALostCommitIsOnADeviceByItsKey(t *testing.T) {
	const node, added types.NodeID = 1, 2

	mine := &TestClient{machineKey: key.NewMachine()}
	other := &TestClient{machineKey: key.NewMachine()}
	fd := &frontDoor{nodes: map[types.NodeID]*fdNode{node: {tc: mine}}}
	fd.w.Topology.Nodes = []policymodel.Node{{ID: node}}
	row := &types.Node{ID: added, MachineKey: mine.MachineKey()}

	assert.True(t, fd.onDevice(&op{machine: node}, row), "a decision")
	assert.True(t, fd.onDevice(&op{client: mine, machine: node}, row), "a login")
	assert.False(t, fd.onDevice(&op{client: other, machine: node}, row))
	assert.False(t, fd.onDevice(&op{}, row), "no device")
}

// TestALostCommitHoldsItsRows: a stop stores each row that the lost write does not hold.
func TestALostCommitHoldsItsRows(t *testing.T) {
	const device, other, node types.NodeID = 1, 2, 4

	client := &TestClient{}
	mine := &types.Node{ID: node, UserID: new(uint(1))}
	byKey := &types.Node{ID: node, UserID: new(uint(1)), AuthKeyID: new(uint64(7))}
	made := &types.Node{ID: node, Tags: []string{"tag:a"}, CreatedByUserID: new(uint(2))}

	for name, tt := range map[string]struct {
		op    op
		row   *types.Node
		on    types.NodeID
		holds bool
	}{
		"a deletion of it":        {op{node: node, machine: device}, mine, device, true},
		"a deletion of another":   {op{node: 5, machine: device}, mine, device, false},
		"a decision":              {op{name: fdDecision, node: 5, machine: device}, mine, device, true},
		"on another device":       {op{name: fdDecision, node: 5, machine: other}, mine, device, false},
		"a login of its user":     {op{client: client, user: 1, node: 5, machine: device}, mine, device, true},
		"a login of another":      {op{client: client, user: 2, node: 5, machine: device}, mine, device, false},
		"a login may take tagged": {op{client: client, user: 1, node: 5, machine: device}, made, device, true},
		"a login at the provider": {op{client: client, login: &loginOp{}, node: 5, machine: device}, made, device, true},
		"its user ends":           {op{user: 1}, mine, device, true},
		"its maker ends":          {op{user: 2}, made, device, true},
		"another user ends":       {op{user: 2}, mine, device, false},
		"its key ends":            {op{key: "7"}, byKey, device, true},
		"another key ends":        {op{key: "8"}, byKey, device, false},
	} {
		assert.Equal(
			t,
			tt.holds,
			fdUnsure{op: &tt.op}.holds(tt.row, tt.op.machine == tt.on),
			name,
		)
	}
}

// TestAUsersEndHasTwoMoments: its keys end before memory loses its nodes, so that a key is
// gone says nothing of a node, and a read of v0 and a login wait for both.
func TestAUsersEndHasTwoMoments(t *testing.T) {
	const id types.NodeID = 7

	w := &fdStored{
		by:    &op{name: fdUserEndsNodes, sent: 1, answered: 9},
		nodes: []types.NodeID{id},
	}
	reads := func(kind string) *op {
		return &op{sent: 4, answered: 5, read: &fdRead{kind: fdReadKind{name: kind}}}
	}
	gone := func() error { return &fdRefusalError{status: http.StatusNotFound} }
	keyEnds := &op{key: "36", node: id, sent: 2, answered: 3, failed: gone}
	deletes := &op{node: id, sent: 2, answered: 3, failed: gone}

	assert.False(t, w.toldGone(&frontDoor{beside: []*op{keyEnds}}, reads("v2 list")))
	assert.True(t, w.toldGone(&frontDoor{beside: []*op{deletes}}, reads("v2 list")))

	assert.False(t, w.keepsOut(reads("v2 list")))
	assert.False(t, w.keepsOut(reads("v1 node")))
	assert.True(t, w.keepsOut(reads("v0 list")))

	w.by.user = 3
	w.was = &frontDoor{authKeys: map[string]*fdKey{"36": {user: 3}, "37": {user: 4}}}
	login := func(key string) *frontDoor {
		return &frontDoor{beside: []*op{{
			key:      key,
			sent:     2,
			answered: 3,
			login:    &loginOp{},
			failed: func() error {
				return errors.New("401: invalid pre auth key") //nolint:err113
			},
		}}}
	}

	assert.True(t, w.toldNoKey(login("36"), reads("v2 list")))
	assert.False(t, w.toldNoKey(login("37"), reads("v2 list")), "another user's key")

	w.by.lost = true
	assert.False(t, w.keepsOut(reads("v0 list")), "memory hears of it later")
	assert.False(t, w.toldNoKey(login("36"), reads("v2 list")), "as of its keys")
}

// startsAgain stops the server and starts it from its database.
func (fd *frontDoor) startsAgain(at string) {
	fd.stops()

	// A server that starts again knows no session before.
	fd.sat = map[types.NodeID]bool{}
	for id := range fd.nodes {
		fd.sat[id] = fd.opened(id)
	}

	fd.stopsUnsure()

	keepsNames := fd.names()
	start := func() {
		ends := fd.alonePolicy()

		fd.srv.RestartWith(
			fd.tb,
			func(cfg *types.Config) { cfg.Node.DeviceApproval = fd.approval },
		)
		ends()
		keepsNames(at)
	}

	f := fd.faults
	if f == nil || f.late == nil || !f.late.waitsForStart(f) {
		start()
		fd.startsAnew()
		fd.quiet(at)

		return
	}

	// A start that waits for the COMMIT has it arrive ([policymodel.Schedule.Stuck]).
	fd.outlastsStop.Store(f.late.outlastsAll())
	fd.concurrently(at+": the start", nil, start)
	fd.outlastsStop.Store(false)

	if fd.stopWaits.Load() {
		fd.t.Fatalf(
			"%s: the stop waits without a limit for a row that a lost write has, and the others behind it are not stored",
			at,
		)
	}

	fd.startsAnew()
	fd.run.tally.step(fmt.Sprintf(
		"a COMMIT arrives after the stop: the start waits for it %t",
		f.late.arrived.Load(),
	))
	f.late.arrive()
	<-f.late.landed

	fd.servesStored(at)
	fd.quiet(at)
}

// waitsForStart reports whether the COMMIT that got no answer is still on its way, and
// stays so until the next start.
func (l *fdLate) waitsForStart(f *fdFaults) bool {
	return l.afterStart && f.noAnswer.Load() && !l.arrived.Load()
}

// servesStored holds the server to the rows: a COMMIT that arrived after its start is
// served within the time it takes to ask again.
func (fd *frontDoor) servesStored(at string) {
	differs := func() string {
		s := fd.srv.State()

		stored, err := fd.keptPolicy()
		if err != nil {
			return fmt.Sprintf("the stored policy cannot be read: %v", err)
		}

		if served := s.Policy().Data; served != stored {
			return fmt.Sprintf(
				"the policy in force is %q, the stored one %q",
				served,
				stored,
			)
		}

		return fd.notStored()
	}

	d := differs()
	for wait := time.Duration(0); d != "" && wait < 2*fdAsksAgain; wait += time.Second {
		<-time.After(time.Second)

		d = differs()
	}

	if d != "" {
		fd.t.Fatalf(
			"%s: a COMMIT arrived after the start, and the server does not serve it: %s",
			at,
			d,
		)
	}
}

// notStored is how the rows differ from what memory has, or "": the users, and all that
// [statemodel.Persisted] holds.
func (fd *frontDoor) notStored() string {
	s := fd.srv.State()

	users, err := s.ListAllUsers()
	if err != nil {
		return fmt.Sprintf("the users cannot be read: %v", err)
	}

	if d := usersDiffer(users, s.Snapshot().Users()); d != "" {
		return d
	}

	return statemodel.Persisted(s)
}

// usersDiffer is how the users that are served differ from the stored ones, or "".
func usersDiffer(stored, served []types.User) string {
	if was, is := usersNamed(stored), usersNamed(served); !slices.Equal(was, is) {
		return fmt.Sprintf("the users served are %v, the stored ones %v", is, was)
	}

	return ""
}

// usersNamed is each of us with all that a policy can name it by.
func usersNamed(us []types.User) []string {
	out := make([]string, 0, len(us))
	for _, u := range us {
		out = append(out, fmt.Sprintf(
			"%d %s %q %s %s",
			u.ID,
			u.Name,
			u.DisplayName,
			u.Email,
			u.ProviderIdentifier.String,
		))
	}

	slices.Sort(out)

	return out
}

// fdAsksAgain bounds how long after the database answers again the server may first
// ask it: its longest wait, and half of that at random.
const fdAsksAgain = 15 * time.Second

// fdUntold is when the row of a node said that it was last seen, as the server stopped
// in the way that stop says, and memory knew better. mem is what that said, if a write that
// got no answer has the row, as it can bring it there after this look; zero else.
type fdUntold struct {
	at, mem time.Time
	stop    string
}

// stopsUnsure notes, of a server about to stop, the nodes whose last seen a restart
// loses, as memory alone has it (DECISIONS.md, "What is durable is served"): those whose
// row a lost write still holds, and all if the server stores nothing more. The first it
// notes also of one that loses nothing: the start reads what that write stored.
func (fd *frontDoor) stopsUnsure() {
	// A fork has the same list.
	unsure := slices.DeleteFunc(
		slices.Clone(fd.unsure),
		func(u fdUnsure) bool { return !time.Now().Before(u.until) },
	)

	clear(fd.doubts)

	fd.heldAtStop, fd.unsure, fd.userEndsLost = map[types.NodeID]bool{}, nil, nil

	st := fd.srv.State()

	rows, err := st.DB().ListNodes()
	if err != nil {
		fd.t.Fatalf("the rows of a server about to stop: %v", err)
	}

	for _, row := range rows {
		fd.heldAtStop[row.ID] = slices.ContainsFunc(
			unsure,
			func(u fdUnsure) bool { return u.holds(row, fd.onDevice(u.op, row)) },
		)

		nv, ok := st.GetNodeByID(row.ID)
		if !fd.loses || !ok || row.LastSeen == nil || !nv.LastSeen().Valid() {
			continue
		}

		if (fd.heldAtStop[row.ID] || fd.killed.Load()) &&
			(nv.ActiveSessions() > 0 ||
				row.LastSeen.Before(nv.LastSeen().Get().Truncate(time.Microsecond))) {
			u := fdUntold{at: *row.LastSeen, stop: fd.stopHow}
			if fd.heldAtStop[row.ID] {
				u.mem = nv.LastSeen().Get().Truncate(time.Microsecond)
			}

			fd.untold[row.ID] = u
		}
	}
}

// recovers waits until the server has asked after a write that got no answer, and
// done one that failed again, by itself and in its own time: then the rows hold what
// memory has, and the policy reads the users that are stored.
func (fd *frontDoor) recovers(at string) {
	<-time.After(2 * time.Second)

	if d := fd.notStored(); d != "" {
		wait := 10 * time.Second

		// It asked in vain for so long that it now asks as seldom as it ever does, and
		// as seldom writes the rows that it could not write meanwhile.
		if fd.faults.doubt {
			wait = 2 * fdAsksAgain
		}

		<-time.After(wait)

		if d = fd.notStored(); d != "" {
			fd.t.Fatalf("%s: after the database failed: %s", at, d)
		}
	}
}

// explained bounds the different reasons against the orders a failure lists.
const explained = 40

// fdPlays bounds how often a race is played to explain it, so that the search ends. A race
// that needs more fails: what is past the bound may explain it, and may not.
const (
	fdPlays = 20000
	fdCut   = "the search for an order was cut, so none is proven to be missing"
)

// begin tells the operations of order of the model it starts from.
func begin(order []*op, m *frontDoor) {
	defer func() { m.asOf = time.Time{} }()

	for _, o := range order {
		if o.begins != nil {
			m.asOf = o.at.To
			o.begins(m)
		}
	}
}

// done is whether o was done, tried in turn, after order, of which not says what
// was not.
func (o *op) done(order []*op, not map[*op]bool) []bool {
	switch {
	case o.by != nil && (not[o.by] || o.by.err() != nil && !lostAnswer(o.by.err())):
		return []bool{false}
	case !o.lost:
		return []bool{true}
	case o.by != nil:
		return []bool{true, false}
	case slices.ContainsFunc(
		order,
		func(p *op) bool { return p.leads == o && not[p] },
	):
		// Its first write was not done, so the rest was not.
		return []bool{false}
	// Before the other, which goes by the status that both have.
	case o.failed != nil && (storedLater(o.failed()) || heardAndFailed(o.failed())):
		return []bool{true}
	case o.refused, o.failed != nil && notDecided(o.failed()):
		return []bool{false}
	case o.inForce:
		return []bool{true}
	case o.happened != nil:
		return []bool{o.happened()}
	}

	return []bool{true, false}
}

// TestTheSecondWriteFollowsTheFirst: the second write of a request comes after the first
// and only if that was made, and may be lost to a fault that nobody is told of.
func TestTheSecondWriteFollowsTheFirst(t *testing.T) {
	const began, ended = 2, 6

	inside, after := fdStrike{turn: 4}, fdStrike{turn: 8}
	own := fdStrike{turn: 4, finishes: true}
	refused := fdStrike{turn: 4, finishes: true, refused: true, commit: true}
	eof := errors.New("EOF") //nolint:err113

	for _, tt := range []struct {
		name   string
		told   error
		not    bool
		struck []fdStrike
		want   []bool
		later  bool
	}{
		{"nothing met it", nil, false, []fdStrike{after}, []bool{true}, false},
		{"a fault while it ran", nil, false, []fdStrike{inside}, []bool{true, false}, false},
		{"no answer to it", nil, false, []fdStrike{own}, []bool{true, false}, true},
		{"it was refused", nil, false, []fdStrike{refused}, []bool{true, false}, false},
		{"the first was not made", nil, true, nil, []bool{false}, false},
		{"the first was refused", errWriteFails, false, nil, []bool{false}, false},
		{"no answer", eof, false, []fdStrike{inside}, []bool{true, false}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			first := &op{
				began: began, ended: ended, answered: ended,
				failed: func() error { return tt.told },
			}
			first.next = &op{by: first}
			first.nexts(&fdFaults{struck: tt.struck})

			assert.True(t, first.next.follows(first))
			assert.False(t, first.follows(first.next))
			assert.Equal(
				t,
				tt.later,
				first.next.answered > ended,
				"it may show after the answer",
			)
			assert.Equal(
				t,
				tt.want,
				first.next.done(nil, map[*op]bool{first: tt.not}),
			)
		})
	}
}

// storedLater reports whether err says that a change was made, though its row
// could not be written as its device came in doubt.
func storedLater(err error) bool {
	return err != nil && slices.ContainsFunc([]string{
		"the change is in force", pageMade,
	}, func(text string) bool { return strings.Contains(err.Error(), text) })
}

// heardAndFailed reports whether err is what a client is told whose map request the
// server took: memory has it before the row, and only the row can fail with this status.
func heardAndFailed(err error) bool {
	return strings.Contains(fmt.Sprint(err), "initial fetch failed 500")
}

// errLoginUnsure is what a client says of a login that the server answers so: it does not
// know what is stored of the device or of the user, and the client cuts which.
var errLoginUnsure = errors.New("register request: http 503")

// notDecided reports whether err says that a decision on a device was not taken,
// or a user not written, for the server did not know what is stored of it. A client cuts the text of an
// answer, and shows its status.
func notDecided(err error) bool {
	return err != nil && slices.ContainsFunc([]string{
		"device_unsure", state.ErrDeviceUnsure.Error(), state.ErrUserUnsure.Error(),
		pageUnchanged, errLoginUnsure.Error(), "initial fetch failed 503",
	}, func(text string) bool { return strings.Contains(err.Error(), text) })
}

// explain looks for an order of ops that real time allows and that does to a
// fork of this model what was seen: each read shows it as it is at the read's
// place, and end finds nothing to say of it after the last. It returns that
// fork and the order, or how the orders differ.
//
//nolint:gocyclo // its closures share what the search is at
func (fd *frontDoor) explain(
	ops []*op,
	collected map[types.NodeID]bool,
	end func(m *frontDoor, judges []func(*frontDoor) string) string,
) (*frontDoor, []*op, []string) {
	for _, o := range ops {
		fd.faults.judges(o)
	}

	// against are the reasons against the orders, each with the longest that it is
	// against: many orders fail for the same.
	against := map[string]string{}

	// not are the operations of the order under way whose answer was lost and
	// that were never done.
	not := map[*op]bool{}

	// rows are what the operations changed that the start may have taken back, and taken
	// those of them that it did.
	var rows []fdRow

	taken := map[*op]bool{}

	// plays is how often an order was played.
	plays := 0

	// split has the first write of an operation and the rest be two.
	split := false

	// meanwhile has a login leave what a report said while it was stored, and decide
	// before its user was renamed.
	meanwhile := false

	// heardFirst is the login that read its node only after such a report, and so has
	// its own host name win, whatever the others of the race do.
	var heardFirst *op

	// late has the reads miss what was stored and not shown yet.
	late := false

	// play does order to a fork, up to a read that shows something else.
	play := func(order []*op) (*frontDoor, []func(*frontDoor) string, string) {
		m := fd.fork()

		var (
			judges []func(*frontDoor) string
			lag    = fdLag{on: late}
			tags   = fdUnstored{}
		)

		plays++
		rows = nil
		m.lag = &lag
		m.beside, m.meanwhile, m.heardFirst = order, meanwhile, heardFirst

		saw := func(o *op) {
			for _, see := range m.watch {
				see(o)
			}
		}

		begin(order, m)

		defer func() { m.asOf = time.Time{} }()

		for _, o := range order {
			m.asOf = o.at.To

			if o.waitsForTags && !tags.keeps(m, o) {
				return m, nil, o.name + " is not done, and no node of the user has tags " +
					"that are not stored"
			}

			if not[o] {
				m.notes(o, "not done")

				if o.undone != nil {
					o.undone(m)
				}

				continue
			}

			if o.read != nil {
				if d := lag.read(m, o, collected); d != "" {
					return m, nil, d
				}

				// What was answered before it was so by then.
				saw(o)

				continue
			}

			if lag.answers(m, o) {
				lag.stores(m, o, func() {})

				continue
			}

			lag.stores(m, o, func() {
				if o.first != nil && !split {
					o.first(m)
					saw(o)
				}

				var was *frontDoor
				if o.lost && fd.stopped && fd.mayLose(o) {
					was = m.fork()
				}

				owned := m.owners()
				judge := o.apply(m)

				tags.follows(m, o, owned)

				if was != nil {
					rows = append(rows, m.changes(o, was)...)
				}

				if !o.lost {
					judges = append(judges, judge)
				}

				saw(o)
			})
		}

		// All that ran beside a change saw it, until the start.
		m.startsWithout(taken, rows, order)

		return m, judges, ""
	}

	// ends plays order to its end. The server that stopped at once may have lost what it
	// was told that failed: the reads showed that, and the start does not have it.
	ends := func(order []*op) (*frontDoor, string) {
		m, judges, d := play(order)
		if d != "" {
			return m, d
		}

		var back []*op

		for _, o := range order {
			o.lostAtStop = false

			// Of what the play has them be.
			if fd.stopped && fd.mayLose(o) && !not[o] &&
				fd.faults.takesBack(o, order) {
				back = append(back, o)
			}
		}

		losses := m.losses(back, rows, order)

		d = end(m, judges)
		if d == "" {
			return m, ""
		}

		defer clear(taken)

		tried := []string{d}

		for _, lost := range losses {
			for i, o := range back {
				taken[o] = lost&(1<<i) != 0
			}

			was, _, _ := play(order)

			without := end(was, judges)
			if without == "" {
				for i, o := range back {
					o.lostAtStop = lost&(1<<i) != 0

					switch {
					case o.lostAtStop && !o.lost:
						was.steps = append(was.steps, fmt.Sprintf(
							"%sthe name a login settled on is gone, stopped %s",
							fdExcuse,
							fd.stopHow,
						))
					case o.lostAtStop:
						was.steps = append(was.steps, fmt.Sprintf(
							"%sa change is gone, stopped %s, put off by a doubt %t",
							fdExcuse,
							fd.stopHow,
							storedLater(o.failed()),
						))
					}
				}

				return was, ""
			}

			tried = append(
				tried,
				fmt.Sprintf("without %b of what failed: %s", lost, without),
			)
		}

		return m, strings.Join(tried, "; ")
	}

	differs := func(order []*op, d string) {
		d = d[:min(len(d), 1600)]
		if name := orderName(order); len(name) > len(against[d]) {
			against[d] = name
		}
	}

	var walk func(order, rest []*op) (*frontDoor, []*op)

	walk = func(order, rest []*op) (*frontDoor, []*op) {
		if plays >= fdPlays {
			fd.cut = true

			return nil, nil
		}

		// No order that starts like this one explains what a read here showed.
		if n := len(order); n > 0 && order[n-1].read != nil && len(rest) > 0 {
			if _, _, d := play(order); d != "" {
				differs(order, d)

				return nil, nil
			}
		}

		if len(rest) == 0 {
			m, d := ends(order)
			if d == "" {
				for _, o := range order {
					o.skipped = not[o]
				}

				return m, slices.Clone(order)
			}

			differs(order, d)

			return nil, nil
		}

		for i, o := range rest {
			if slices.ContainsFunc(
				rest,
				func(p *op) bool { return p.before(o) || o.follows(p) },
			) {
				continue
			}

			for _, done := range o.done(order, not) {
				not[o] = !done

				m, won := walk(
					append(slices.Clone(order), o),
					append(slices.Clone(rest[:i]), rest[i+1:]...),
				)

				delete(not, o)

				if m != nil {
					return m, won
				}
			}
		}

		return nil, nil
	}

	won, order := walk(nil, ops)

	// Another operation may have come between an operation's two writes, and a
	// read between the moments of one. What fits is many more then, so it is
	// tried only when none above fits.
	parts := firsts(ops)
	if won == nil && len(parts) > 0 {
		split = true
		won, order = walk(nil, append(slices.Clone(parts), ops...))
	}

	if won == nil {
		late = true
		won, order = walk(nil, append(slices.Clone(parts), ops...))

		if won != nil {
			fd.run.tally.steps["race: a read misses what is stored"]++
		}
	}

	if won == nil && slices.ContainsFunc(ops, func(o *op) bool {
		return o.renames || o.name == fdUserRename || o.name == fdTags
	}) {
		meanwhile = true
		won, order = walk(nil, append(slices.Clone(parts), ops...))

		for _, o := range ops {
			if won == nil && o.login != nil {
				heardFirst = o
				won, order = walk(nil, append(slices.Clone(parts), ops...))
			}
		}
	}

	if won != nil {
		others := fd.others(order, func(other []*op, skips map[*op]bool) *frontDoor {
			clear(not)
			maps.Copy(not, skips)

			m, d := ends(other)
			if d != "" {
				return nil
			}

			return m
		})

		// Again, as the operations tell of the last one played.
		clear(not)

		for _, o := range order {
			not[o] = o.skipped
		}

		won, _ = ends(order)

		for _, other := range others {
			won.sshEither(other.approvals)
			won.firstEither(other.authKeys)
			won.contactEither(other.nodes)
			won.undecided = cmp.Or(won.undecided, won.differs(other))
		}
	}

	if won != nil {
		fd.run.tally.step(fmt.Sprintf(
			"race: plays to explain it: %d digits",
			len(strconv.Itoa(plays)),
		))
	}

	diffs := make([]string, 0, len(against)+1)
	for d, order := range against {
		diffs = append(diffs, order+": "+d)
	}

	// What came furthest says most.
	slices.SortFunc(diffs, func(a, b string) int {
		return cmp.Or(
			strings.Count(b, ", then ")-strings.Count(a, ", then "),
			strings.Compare(a, b),
		)
	})

	diffs = diffs[:min(len(diffs), explained)]
	if fd.cut {
		diffs = slices.Insert(diffs, 0, fmt.Sprintf("%s, after %d plays", fdCut, plays))
	}

	return won, order, diffs
}

// fdOthers bounds how many other orders [frontDoor.others] tries of a race; most
// have fewer.
const fdOthers = 60

// others are the models that other orders of the operations of order leave, where
// they explain the race as well: tries does one, with the lost operations that it
// has as not done, and returns nil where it does not. Orders with one SSH check
// elsewhere come first, as only an approval is known to differ.
func (fd *frontDoor) others(
	order []*op,
	tries func(order []*op, not map[*op]bool) *frontDoor,
) []*frontDoor {
	var out []*frontDoor

	left := fdOthers
	try := func(order []*op, not map[*op]bool) {
		left--

		if m := tries(order, not); m != nil {
			out = append(out, m)
		}
	}

	not := map[*op]bool{}
	for _, o := range order {
		not[o] = o.skipped
	}

	for _, other := range moved(order) {
		try(other, not)
	}

	clear(not)

	var walk func(done, rest []*op)

	walk = func(done, rest []*op) {
		if left <= 0 {
			return
		}

		if len(rest) == 0 {
			try(done, not)

			return
		}

		for i, o := range rest {
			if slices.ContainsFunc(
				rest,
				func(p *op) bool { return p.before(o) || o.follows(p) },
			) {
				continue
			}

			for _, is := range o.done(done, not) {
				not[o] = !is

				walk(
					append(slices.Clone(done), o),
					append(slices.Clone(rest[:i]), rest[i+1:]...),
				)

				delete(not, o)
			}
		}
	}

	walk(nil, order)

	return out
}

// firstEither has the first use of a key be any of those that the orders which explain
// a race have: whose login the server stored first no read shows.
func (fd *frontDoor) firstEither(others map[string]*fdKey) {
	for id, k := range fd.authKeys {
		if o := others[id]; o != nil && k.used && o.used &&
			!k.firstUse.From.IsZero() && !o.firstUse.From.IsZero() {
			if o.firstUse.From.Before(k.firstUse.From) {
				k.firstUse.From = o.firstUse.From
			}

			if o.firstUse.To.After(k.firstUse.To) {
				k.firstUse.To = o.firstUse.To
			}
		}
	}
}

// contactEither has the last contact of a node be the later one of those that the orders
// which explain a race have: the server is held to no contact after it.
func (fd *frontDoor) contactEither(others map[types.NodeID]*fdNode) {
	for id, nd := range fd.nodes {
		if o := others[id]; o != nil && o.contact.After(nd.contact) {
			nd.contact = o.contact
		}
	}
}

// timeText is a time in the text of a struct: the first is its nanoseconds or, of one
// that prints itself, the part below a second.
var timeText = regexp.MustCompile(
	`wall:(\d+)( ext:\d+) loc:(?:0x[0-9a-f]+|<nil>)|(:\d\d\.\d{6})\d+`,
)

// asRead is text with its times to the microsecond, all that a read shows, and without
// where they are.
func asRead(text string) string {
	return timeText.ReplaceAllStringFunc(text, func(t string) string {
		part := timeText.FindStringSubmatch(t)

		ns, err := strconv.ParseUint(part[1], 10, 64)
		if err != nil {
			return part[3]
		}

		return fmt.Sprintf("wall:%d%s", ns/1000, part[2])
	})
}

// differs is how other, which an order left that explains a race as well as the one
// of this model does, differs in what later steps go by, or "". An approval of an
// SSH check may ([frontDoor.sshEither]), and which of the test's clients and keys a
// node goes on with: each is as good.
func (fd *frontDoor) differs(other *frontDoor) string {
	diff := func(what string, x, y any) string {
		is, or := fmt.Sprintf("%+v", x), fmt.Sprintf("%+v", y)
		if asRead(is) == asRead(or) {
			return ""
		}

		return fmt.Sprintf("%s: %s, or %s", what, is, or)
	}
	fields := func(what string, x, y any, but ...string) string {
		is, or := reflect.ValueOf(x), reflect.ValueOf(y)

		var out string

		for i := range is.NumField() {
			if name := is.Type().Field(i).Name; !slices.Contains(but, name) {
				out = cmp.Or(out, diff(what+" "+name, is.Field(i), or.Field(i)))
			}
		}

		return out
	}

	out := cmp.Or(
		diff("the users", fd.w.Topology.Users, other.w.Topology.Users),
		diff("the policy", fd.policyDoc, other.policyDoc),
		diff("who holds routes", fd.elections, other.elections),
		diff("the provider's users", fd.oidcUsers, other.oidcUsers),
		diff("the keys of nodes", fd.keys, other.keys),
		diff("the count of auth keys", len(fd.authKeys), len(other.authKeys)),
		diff("the count of nodes", len(fd.nodes), len(other.nodes)),
	)

	for id, k := range fd.authKeys {
		if o := other.authKeys[id]; o != nil {
			// Nothing is left of it that tells, or that a later step goes by.
			if k.erased() && o.erased() {
				continue
			}

			var but []string
			if k.used && o.used {
				// Whichever was first ([frontDoor.firstEither]).
				but = []string{"firstUse"}
			}

			out = cmp.Or(out, fields("auth key "+id, *k, *o, but...))
		}
	}

	for id, nd := range fd.nodes {
		if o := other.nodes[id]; o != nil {
			what := fmt.Sprintf("n%d:", id)

			but := []string{
				"Joined",
				"called",
				// The later one counts ([frontDoor.contactEither]).
				"contact",
				"tc",
				"reusable",
				"keyID",
				"keyMinted",
				"keyEphemeral",
				"keyTags",
				"extras",
				"counted",
				"unknownKey",
				"madeKey",
				"settles",
			}
			if nd.tc != o.tc {
				but = append(but, "loggedOut")
			}

			out = cmp.Or(
				out,
				fields(what, *nd, *o, but...),
				fields(what, nd.Joined, o.Joined, "Key"),
				diff(what+" heard", nd.mapped || nd.called, o.mapped || o.called),
			)
		}

		n, _ := fd.w.Topology.Node(id)
		o, _ := other.w.Topology.Node(id)

		// A key that is over is not due again: when it ended the life has, which the
		// stored time is held to.
		if n.Expired && o.Expired {
			n.Deadline, o.Deadline = time.Time{}, time.Time{}
		}

		out = cmp.Or(out, fields(fmt.Sprintf("n%d:", id), n, o))
	}

	return out
}

// moved are the orders that real time allows with one SSH check of order at another
// place.
func moved(order []*op) [][]*op {
	var out [][]*op

	for i, o := range order {
		if !o.approves {
			continue
		}

		rest := slices.Delete(slices.Clone(order), i, i+1)

		for j := range order {
			if j == i || slices.ContainsFunc(rest[:j], o.before) ||
				slices.ContainsFunc(
					rest[j:],
					func(p *op) bool { return p.before(o) },
				) {
				continue
			}

			out = append(out, slices.Insert(slices.Clone(rest), j, o))
		}
	}

	return out
}

// collided tallies each pair of ops by what both were on, as the order that won
// has it: a pair on two devices says little of a race.
func (fd *frontDoor) collided(ops []*op) {
	for i, o := range ops {
		for _, p := range ops[i+1:] {
			on := "apart"

			switch {
			case o.all || p.all:
				on = "with every device"
			case o.key != "" && o.key == p.key:
				on = "one key"
			case o.node != 0 && o.node == p.node:
				on = "one node"
			case o.machine != 0 && o.machine == p.machine:
				on = "one device"
			case o.user != 0 && o.user == p.user:
				on = "one user"
			}

			when := "at once"
			if o.before(p) || p.before(o) {
				when = "in turn"
			}

			names := []string{o.kind(), p.kind()}
			slices.Sort(names)
			fd.run.tally.step(fmt.Sprintf(
				"pair, %s, %s: %s",
				on,
				when,
				strings.Join(names, " × "),
			))
		}
	}
}

// firsts are the first writes of ops, or what they first ask, each an operation of
// its own.
func firsts(ops []*op) []*op {
	var out []*op

	for _, o := range ops {
		if o.first == nil {
			continue
		}

		out = append(out, &op{
			name: "the start of " + o.name, leads: o,
			at: o.at, sent: o.sent, answered: o.answered, lost: o.lost,
			apply: func(m *frontDoor) func(*frontDoor) string {
				o.first(m)

				return func(*frontDoor) string { return "" }
			},
		})
	}

	return out
}

// kind is o's name without whose client makes it.
func (o *op) kind() string { return strings.TrimSuffix(o.name, " of a new profile") }

func orderName(order []*op) string {
	names := make([]string, len(order))
	for i, o := range order {
		names[i] = o.name
	}

	return strings.Join(names, ", then ")
}

// fork is a model of its own, over the same server and clients: what is done
// to it leaves fd be.
func (fd *frontDoor) fork() *frontDoor {
	m := &frontDoor{
		t:            fd.t,
		tb:           fd.tb,
		run:          fd.run,
		srv:          fd.srv,
		sched:        fd.sched,
		capSources:   fd.capSources,
		chunks:       fd.chunks,
		patient:      fd.patient,
		clock:        fd.clock,
		approval:     fd.approval,
		magicDNS:     fd.magicDNS,
		v2:           fd.v2,
		tokenExpiry:  fd.tokenExpiry,
		expires:      fd.expires,
		verifiedOnly: fd.verifiedOnly,
		admission:    fd.admission,
		w:            fd.w,
		at:           fd.at,
		settled:      fd.settled,
		restarted:    fd.restarted,
		policyDoc:    fd.policyDoc,
		policyWrites: fd.policyWrites,
		policyStores: fd.policyStores,
		policyFile:   fd.policyFile,
		policyTurn:   fd.policyTurn,
		policyRelays: fd.policyRelays,
		given:        fd.given,
		configured:   fd.configured,
		elections:    fd.elections,
		oidcUsers:    maps.Clone(fd.oidcUsers),
		nodes:        map[types.NodeID]*fdNode{},
		authKeys:     map[string]*fdKey{},
		keys:         maps.Clone(fd.keys),
		whose:        maps.Clone(fd.whose),
		approvals:    maps.Clone(fd.approvals),
		idle:         maps.Clone(fd.idle),
		gone:         maps.Clone(fd.gone),
		armed:        maps.Clone(fd.armed),
		ended:        maps.Clone(fd.ended),
		live:         maps.Clone(fd.live),
		held:         maps.Clone(fd.held),
		spoke:        map[types.NodeID]bool{},
		new:          slices.Clone(fd.new),
		births:       fd.births,
		firstRows:    fd.firstRows,
		keyless:      fd.keyless,
		streamed:     fd.streamed,
		onward:       maps.Clone(fd.onward),
		usersFrom:    fd.nextUserID(),
		racers:       fd.racers,
		order:        true,
		crowded:      fd.crowded,
		faults:       fd.faults,
		stopped:      fd.stopped,
		loses:        fd.loses,
		losesDoubted: fd.losesDoubted,
		heldAtStop:   fd.heldAtStop,
		stopHow:      fd.stopHow,
		had:          fd.had,
		waits:        fd.waits,
		unsure:       fd.unsure,
		turnedOff:    fd.turnedOff,
		asksMade:     fd.asksMade,
		asksBefore:   fd.asksBefore,
		gotKeys:      fd.gotKeys,
	}

	for id, nd := range fd.nodes {
		c := *nd
		c.extras = slices.Clone(nd.extras)
		m.nodes[id] = &c
	}

	for id, k := range fd.authKeys {
		c := *k
		m.authKeys[id] = &c
	}

	return m
}

// adopt takes m, a fork of before, for the model, which was before.
func (fd *frontDoor) adopt(m, before *frontDoor) {
	fd.raced = false

	for _, step := range m.steps {
		fd.run.tally.step(step)
	}

	used := map[*TestClient]bool{}

	for _, nd := range m.nodes {
		for _, tc := range append([]*TestClient{nd.tc}, nd.extras...) {
			used[tc] = true
		}
	}

	for _, nd := range before.nodes {
		if !used[nd.tc] {
			nd.tc.cleanupOnce()
		}
	}

	// Who was heard meanwhile fd noted itself.
	for id, nd := range m.nodes {
		if was := fd.nodes[id]; was != nil && was.contact.After(nd.contact) {
			nd.contact = was.contact
		}
	}

	fd.nodes, fd.authKeys, fd.keys, fd.approvals = m.nodes, m.authKeys, m.keys, m.approvals

	// Now they are those that the server has.
	for _, nd := range fd.nodes {
		nd.madeKey, nd.settles = false, ""
	}

	for id, arm := range m.armed {
		if now, seen := fd.armed[id]; seen && arm.at.After(now.at) {
			now.at = arm.at
			fd.armed[id] = now
		}
	}

	fd.finished, fd.toldNo, fd.usedUp = m.finished, m.toldNo, m.usedUp
	fd.whose = m.whose
	fd.keyless, fd.onward, fd.outdated = m.keyless, m.onward, m.outdated
	fd.streamed = m.streamed
	fd.oidcUsers = m.oidcUsers
	maps.DeleteFunc(fd.oidcUsers, func(_ string, id uint) bool {
		_, there := m.w.Topology.User(id)

		return !there
	})

	for id := range fd.idle {
		if m.nodes[id] == nil {
			delete(fd.idle, id)
			delete(fd.gone, id)
			delete(fd.armed, id)
		}
	}

	if m.policyDoc != fd.policyDoc {
		fd.policyDoc, fd.policyRelays = m.policyDoc, nil
	}

	// A server that stopped in the race has forgotten what it was given.
	if fd.restarted.Equal(before.restarted) {
		fd.given = m.given
	}

	fd.policyWrites, fd.policyStores = m.policyWrites, m.policyStores
	// Whether a write that was not answered was done, only its text can say.
	if fd.faultMet() || fd.breaks {
		fd.policyTag = nil
	}

	m.w.Topology.NextID = before.nextNodeID(len(m.joined) - m.untoldJoins)
	fd.setWorld(m.w)
}

// nextNodeID is the lowest ID that a node may have after a race from this model
// on, in which clients were told of joined new ones.
func (fd *frontDoor) nextNodeID(joined int) types.NodeID {
	next := fd.w.Topology.NextID + types.NodeID(joined) //nolint:gosec // small
	for _, id := range fd.new {
		next = max(next, id+1)
	}

	return next
}

// collected takes from this model the nodes the collector took from was, which
// is now after, in a race that began at from.
func (fd *frontDoor) collected(was, after *frontDoor) {
	for id := range was.nodes {
		if _, held := after.nodes[id]; !held && fd.nodes[id] != nil {
			fd.forget(id)
		}
	}

	// One the operations made, too, if it is as old: an operation that waits
	// for an answer that broke off takes as long.
	for id, nd := range maps.Clone(fd.nodes) {
		if was.nodes[id] != nil || !nd.Ephemeral || nd.tc.Polling() ||
			time.Since(nd.life.Created.From) < fd.inactivity() {
			continue
		}

		if _, there := fd.srv.State().GetNodeByID(id); !there {
			fd.forget(id)
		}
	}
}

// settleClock runs on m what the clock did while the operations ran.
func (fd *frontDoor) settleClock() {
	fd.w.Now = time.Now()
	fd.w = fd.w.Apply(policymodel.Sweep{})
}

// sessions has every node of the model online that its client's session keeps
// so.
func (fd *frontDoor) sessions() {
	for _, n := range fd.w.Topology.Nodes {
		nd := fd.nodes[n.ID]

		polls := nd.tc.Polling() || slices.ContainsFunc(nd.extras, (*TestClient).Polling)
		if polls == n.Offline {
			fd.w = fd.w.Apply(policymodel.SetOnline{ID: n.ID, Online: polls})
		}
	}
}

// fits is how the server and the answers differ from this model, or "".
func (fd *frontDoor) fits(judges []func(*frontDoor) string) string {
	if len(fd.new) > 0 {
		// Before the judges: one of a login that this model refuses says less.
		return fmt.Sprintf(
			"the server made %v besides: %s",
			fd.new,
			strings.Join(fd.did, "; "),
		)
	}

	if fd.unsent != "" {
		return fd.unsent
	}

	for id, nd := range fd.nodes {
		nv, ok := fd.srv.State().GetNodeByID(id)
		if ok && nd.madeKey && fd.keys[id].node.IsZero() {
			return fmt.Sprintf(
				"n%d has node key %s, and no login gave it that",
				id,
				nv.NodeKey().ShortString(),
			)
		}
	}

	kept, err := fd.keptPolicy()
	if err != nil {
		return fmt.Sprintf("the policy cannot be read: %v", err)
	}

	if kept != fd.policyDoc {
		return fmt.Sprintf("the policy kept is %s, not %s", kept, fd.policyDoc)
	}

	if held := fd.srv.State().Policy().Data; held != fd.policyDoc {
		return fmt.Sprintf("the policy in force is %s, not %s", held, fd.policyDoc)
	}

	// Of a request whose answer was lost only the record tells whether it used
	// a key, or ended one.
	for _, id := range slices.Sorted(maps.Keys(fd.authKeys)) {
		k := fd.authKeys[id]

		held, err := fd.srv.State().GetPreAuthKeyByID(keyID(id))
		if there := err == nil; there == k.erased() {
			return fmt.Sprintf("auth key %s is there: %t", id, there)
		} else if used := there && (held.Used || held.FirstUsed != nil); there &&
			(used != k.used || held.Revoked == nil != k.revoked.From.IsZero()) {
			return fmt.Sprintf(
				"auth key %s: used %t, revoked %v; the model used %t, revoked %v",
				id,
				used,
				held.Revoked,
				k.used,
				k.revoked,
			)
		} else if there {
			if d := (apiKey{k: k}).expiry(held.Expiration); d != "" {
				return fmt.Sprintf("auth key %s: %s", id, d)
			}
		}
	}

	for _, judge := range judges {
		if d := judge(fd); d != "" {
			return d
		}
	}

	return statemodel.Stored(fd)
}

// editModel applies e to this model alone.
func (fd *frontDoor) editModel(e policymodel.Edit) { fd.w = fd.w.Apply(e) }

// through sends an administrator's write: in v2's form when the case writes
// through v2.
func (fd *frontDoor) through(method, path string, body any) func() error {
	if fd.v2 {
		kind, m, p, b, ctype, raw, ok := fd.translate2(method, path, body)
		if ok {
			token := fd.v2Token()

			return func() error {
				return fd.apiBearer(token, kind, m, p, b, ctype, raw, nil)
			}
		}
	}

	return func() error { return fd.send(method, path, body, nil) }
}

// refusal is why an administrator's write is refused though what it names is
// there, and the status that says so.
type refusal struct {
	when   func(m *frontDoor) bool
	status int
}

// admin is an administrator's request on a resource present says is there: it
// is refused as unknown once that is gone, and apply says what it does.
func (fd *frontDoor) admin(
	name string,
	send func() error,
	present func(m *frontDoor) bool,
	apply func(m *frontDoor, during statemodel.Window),
	refusals ...refusal,
) *op {
	var err error

	o := &op{
		name:     name,
		run:      func() { err = send() },
		failed:   func() error { return err },
		confirms: true,
	}
	o.apply = func(m *frontDoor) func(*frontDoor) string {
		other := o.otherWhen != nil && o.otherWhen(m)
		want := http.StatusOK

		// 404 for an object that is gone, unless the operation says which other
		// reason comes first.
		if !present(m) {
			want = http.StatusNotFound

			for _, r := range refusals {
				if r.when(m) {
					want = r.status

					break
				}
			}
		}

		if want == http.StatusOK {
			apply(m, o.at)
		}

		var going fdGoing

		if o.retry != nil {
			going = m.goesBeside(o, o.node)
		}

		return func(*frontDoor) string {
			got := http.StatusOK
			if r, ok := errors.AsType[*fdRefusalError](err); ok {
				got = r.status
			} else if err != nil {
				return fmt.Sprintf("%s fails: %v", name, err)
			}

			if excuse := going.tells(err); excuse != "" {
				m.steps = append(m.steps, excuse+name)

				return ""
			}

			if got != want && (!other || err == nil || !o.other(got, err.Error())) {
				return fmt.Sprintf("%s answers %d, not %d: %v", name, got, want, err)
			}

			return ""
		}
	}

	return o
}

// fdExcuse begins the count of what is accepted for once, in the order that explains a
// race. One that no long run needs is to go.
const (
	fdExcuse     = "excuse: "
	fdGoesBeside = "its node goes before the answer to "
	// fdLeavesBeside is not one: [state.ErrNodeLeaving].
	fdLeavesBeside = "its node is being deleted, says the answer to "
)

// fdGoing is how a node goes beside an operation that changes it: its row first.
type fdGoing struct {
	// gone is that the node is gone for all by the answer to the operation.
	gone *bool
	// leaves is that a deletion beside it takes the node, before or after it, and that
	// of a user or a key runs, which the server does not wait for to tell which.
	leaves *bool
}

// goesBeside has m tell how node id goes beside o, which changed it: memory has such a
// change first, and to store it finds no row then.
func (fd *frontDoor) goesBeside(o *op, id types.NodeID) fdGoing {
	g := fdGoing{new(bool), new(bool)}
	_, had := fd.w.Topology.Node(id)
	over, held := false, fd.ownersHeld(o)
	*g.leaves = !had && held

	fd.watch = append(fd.watch, func(p *op) {
		_, there := fd.w.Topology.Node(id)
		over = over || o.before(p)
		*g.gone = *g.gone || !there && !over
		*g.leaves = *g.leaves || held && had && !there && !o.before(p)
		had = there
	})

	return g
}

// tells is what is accepted if err says that the node goes and it does, "" else. Who is
// told that it is gone sees it nowhere after that; who is told that it is being deleted
// may.
func (g fdGoing) tells(err error) string {
	switch {
	case err == nil || g.gone == nil:
	case *g.gone && strings.Contains(err.Error(), "404"):
		return fdExcuse + fdGoesBeside
	case *g.leaves && nodeLeaving(err):
		return fdLeavesBeside
	}

	return ""
}

// expires is what is accepted if a client is told that its key expired as the row of its
// node is gone: others may see the node until the server knows of the user or the key.
func (g fdGoing) expires() string {
	switch {
	case g.gone == nil:
	case *g.gone:
		return fdExcuse + fdGoesBeside
	case *g.leaves:
		return fdLeavesBeside
	}

	return ""
}

// nodeLeaving reports whether err is [state.ErrNodeLeaving], as an API or a map tells it.
func nodeLeaving(err error) bool {
	return err != nil &&
		strings.Contains(err.Error(), "node is being deleted; look again")
}

// TestANodeOnItsWayOut: a write whose row is gone is told so only if nobody sees the node
// after that, and that it is being deleted only while a user or a key is.
func TestANodeOnItsWayOut(t *testing.T) {
	const id types.NodeID = 4

	gone := &fdRefusalError{status: http.StatusNotFound}
	leaving := &fdRefusalError{
		status: http.StatusServiceUnavailable, msg: []byte(state.ErrNodeLeaving.Error()),
	}

	for name, tt := range map[string]struct {
		err error
		// read is that a read between the write and the deletion began after the answer.
		read, holds, stays, late, fine bool
		// expires is that its client may be told that its key expired.
		expires bool
	}{
		"gone":                           {err: gone, fine: true, expires: true},
		"gone, and seen since":           {err: gone, read: true},
		"gone, and never deleted":        {err: gone, stays: true},
		"leaving with its user":          {err: leaving, holds: true, fine: true, expires: true},
		"leaving, and seen since":        {err: leaving, holds: true, read: true, fine: true, expires: true},
		"leaving, and no user is":        {err: leaving, expires: true},
		"leaving, and never deleted":     {err: leaving, holds: true, stays: true},
		"leaving, before a user's end":   {err: leaving, holds: true, late: true},
		"a node of a device in doubt":    {err: state.ErrDeviceUnsure, holds: true, expires: true},
		"a write that nobody has failed": {holds: true, expires: true},
	} {
		t.Run(name, func(t *testing.T) {
			o := &op{sent: 1, began: 1, answered: 5, ended: 5}
			sees := &op{sent: 4, began: 4, answered: 7, ended: 7}
			ends := &op{sent: 2, began: 2, answered: 9, ended: 9, holdsOwners: tt.holds}

			if tt.read {
				sees.sent, sees.began = 6, 6
			}

			if tt.late {
				ends.sent, ends.began = 8, 8
			}

			m := &frontDoor{beside: []*op{o, sees, ends}}
			m.w.Topology.Nodes = []policymodel.Node{{ID: id}}
			going := m.goesBeside(o, id)

			for _, p := range m.beside {
				if p == ends && !tt.stays {
					m.w.Topology.Nodes = nil
				}

				for _, see := range m.watch {
					see(p)
				}
			}

			assert.Equal(t, tt.fine, going.tells(tt.err) != "")
			assert.Equal(t, tt.expires, going.expires() != "")
		})
	}
}

// TestWhoIsToldThatANodeIsGoneSeesItNoMore: memory may have a node on after its row was
// deleted, until somebody is told that it is gone.
func TestWhoIsToldThatANodeIsGoneSeesItNoMore(t *testing.T) {
	const id types.NodeID = 4

	for name, tt := range map[string]struct {
		err  error
		node types.NodeID
		sent int64
		may  uint
	}{
		"told before":        {&fdRefusalError{status: http.StatusNotFound}, id, 6, 0},
		"told meanwhile":     {&fdRefusalError{status: http.StatusNotFound}, id, 4, 1},
		"another is gone":    {&fdRefusalError{status: http.StatusNotFound}, id + 1, 6, 1},
		"told of a deletion": {&fdRefusalError{status: http.StatusServiceUnavailable}, id, 6, 1},
		"told nothing":       {nil, id, 6, 1},
	} {
		t.Run(name, func(t *testing.T) {
			told := &op{
				sent:     2,
				answered: 5,
				node:     tt.node,
				failed:   func() error { return tt.err },
			}
			ends := &op{sent: 1, answered: 9, node: id}
			l := &fdLag{
				on:     true,
				stored: []fdStored{{by: ends, nodes: []types.NodeID{id}}},
			}

			assert.Equal(t, tt.may, l.unanswered(
				&frontDoor{beside: []*op{told, ends}},
				&op{sent: tt.sent},
			))
		})
	}
}

// ownersHeld reports whether a deletion of a user or a key can run beside o, or one that
// lost its COMMIT is not known yet: the server then cannot tell who took a row. It can
// still read whether that one was stored after the answer to it.
func (fd *frontDoor) ownersHeld(o *op) bool {
	return slices.ContainsFunc(fd.beside, func(p *op) bool {
		return p.holdsOwners && !o.before(p) &&
			(!p.before(o) || fd.faults.stillAsks(p, o))
	}) || slices.ContainsFunc(fd.unsure, func(u fdUnsure) bool {
		return u.op.holdsOwners && !u.until.Before(o.at.From)
	})
}

// nodeOps are the operations on node n that its administrator and its client
// can do now.
func (fd *frontDoor) nodeOps(n policymodel.Node) []func() *op {
	id := n.ID
	nd := fd.nodes[id]
	path := fmt.Sprintf("/api/v1/node/%d", id)
	present := func(m *frontDoor) bool { _, ok := m.w.Topology.Node(id); return ok }

	out := []func() *op{
		func() *op {
			return fd.admin("an expiry", func() error {
				// v2 has it in two requests, which another may part.
				return fd.send(http.MethodPost, path+"/expire", map[string]any{}, nil)
			}, present, func(m *frontDoor, during statemodel.Window) {
				m.editModel(policymodel.SetExpired{ID: id, Expired: true})
				m.nodes[id].life.Expired(during)
				m.sshDoubt(id)
			}).stores(fd, id)
		},
		func() *op { return fd.deletionOp(id) },
		func() *op { return fd.decisionOp(n) },
	}

	out = append(out,
		func() *op { return fd.routesOp(n, path, present) },
		func() *op { return fd.renameOp(id, fd.nodeName("raced node name")) },
		func() *op { return fd.patchOp(id) },
		func() *op { return fd.noExpiryOp(id) },
		func() *op { return fd.deadlineOp(id) },
	)

	if t, ok := fd.definedTag(); ok || n.Tagged() {
		out = append(out, func() *op {
			if !ok || n.Tagged() && rapid.Bool().Draw(fd.t, "the tags it has") {
				return fd.tagsOp(id, fd.tagsAgain(n))
			}

			return fd.tagsOp(id, []int{t})
		})
	}

	if nd.life.NoExpiry {
		out = append(out, func() *op { return fd.expiryOnOp(id) })
	}

	if nd.loggedOut {
		return out
	}

	held := fd.keys[id].node

	if nd.tc.Polling() || !fd.expired(n) {
		out = append(out, func() *op { return fd.reconnectOp(id, nd.tc, held) })
	}

	out = append(out,
		func() *op { return fd.reportOp(id, nd.tc, held) },
		func() *op { return fd.asksOp(id, nd.tc, held, fd.tagsToAsk(n)) },
		func() *op {
			return fd.logoutOp("a logout", id, nd.tc, held, nd.tc.LogoutAndDisconnect)
		},
	)

	if !fd.expired(n) {
		// One that still has the key it joined with is a [loginOp].
		out = append(out, func() *op {
			return fd.soonerOp(id, fd.sibling(nd.tc, nd.tc.Persist()), held)
		})
	}

	// A logout an earlier request of the machine still carries.
	out = append(out, func() *op {
		tc := fd.sibling(nd.tc, nd.tc.Persist())

		return fd.logoutOp("a stale logout", id, tc, held, tc.LogoutAndDisconnect)
	})

	return out
}

// overOp has a client of n's device, under node key k, ask for an expiry that is over,
// also with an auth key, as a client that restarts with one does. It is a logout: the
// client is told that its key has ended, and so is the new one that it tries then, and
// the auth key is left alone, whether n is there or not.
func (fd *frontDoor) overOp(n policymodel.Node, k key.NodePublic) *op {
	nd := fd.nodes[n.ID]
	tc := fd.sibling(nd.tc, nd.tc.Persist())
	keyed := len(fd.w.Topology.Users) > 0 &&
		rapid.Bool().Draw(fd.t, "an expiry that is over with an auth key")

	if keyed {
		direct, err := tc.newDirect(
			nd.tc.Persist(),
			fd.mint("an expiry that is over", fd.loginUserDraw(n), nil).Key,
			tc.saysOfItself,
		)
		if err != nil {
			fd.t.Fatal(err)
		}

		tc.direct.Close()
		tc.direct = direct
	}

	return fd.logoutOp("an expiry that is over", n.ID, tc, k, func(
		ctx context.Context,
	) error {
		err := tc.SetExpirySooner(ctx, time.Now().Add(-time.Minute))

		fd.run.tally.step(fmt.Sprintf(
			"an expiry that is over: with an auth key %t, ephemeral %t, its node known %t",
			keyed,
			nd.Ephemeral,
			firstAnswer(tc.RegisterAttempts()).authorized,
		))

		if err != nil && strings.Contains(err.Error(), "server says NodeKeyExpired") {
			return nil
		}

		return err
	})
}

// deadlineOp has an administrator give node id's key another end, one that is over too.
func (fd *frontDoor) deadlineOp(id types.NodeID) *op {
	return fd.deadlineIn(id, rapid.SampledFrom([]time.Duration{
		time.Hour, -time.Minute,
	}).Draw(fd.t, "raced deadline"))
}

// deadlineIn is [frontDoor.deadlineOp] of an end d from now.
func (fd *frontDoor) deadlineIn(id types.NodeID, d time.Duration) *op {
	at := fdMicro(time.Now().Add(d))

	return fd.admin("a deadline", func() error {
		return fd.send(
			http.MethodPost,
			fmt.Sprintf("/api/v1/node/%d/expire", id),
			map[string]any{"expiry": fdFiner(at)},
			nil,
		)
	}, func(m *frontDoor) bool {
		_, ok := m.w.Topology.Node(id)

		return ok
	}, func(m *frontDoor, _ statemodel.Window) {
		m.editModel(policymodel.SetDeadline{ID: id, At: at})
		m.nodes[id].life.Expired(statemodel.Window{From: at, To: at})

		if !at.After(time.Now()) {
			m.sshDoubt(id)
		}
	}).stores(fd, id)
}

// mayJoin reports whether o is a login, which can make a node.
func (o *op) mayJoin() bool {
	return o.client != nil && strings.HasPrefix(o.name, "a login")
}

// newDeletion names a deletion of a node that the race makes.
const newDeletion = "a deletion of a new node"

// newDeletionOp deletes the first node that a login of the race makes, once the server
// shows it: that login may be under way still.
func (fd *frontDoor) newDeletionOp() *op {
	was := map[types.NodeID]bool{}
	on := map[key.MachinePublic]types.NodeID{}

	for _, n := range fd.w.Topology.Nodes {
		was[n.ID] = true
		on[fd.nodes[n.ID].tc.MachineKey()] = n.Machine()
	}

	var nv types.NodeView

	id := func() types.NodeID {
		if !nv.Valid() {
			return 0
		}

		return nv.ID()
	}

	o := fd.admin(newDeletion, func() error {
		wakes := fd.srv.State().Subscribe()
		defer wakes.Close()

		for {
			for _, n := range fd.srv.State().Snapshot().ListNodes().All() {
				if !was[n.ID()] {
					nv = n

					return fd.send(
						http.MethodDelete,
						fmt.Sprintf("/api/v1/node/%d", n.ID()),
						nil,
						nil,
					)
				}
			}

			select {
			case <-wakes.C:
			case <-time.After(time.Millisecond):
				// The clock moves only once nobody goes on: no login made one.
				return nil
			}
		}
	}, func(m *frontDoor) bool { return !nv.Valid() || m.nodes[id()] != nil },
		func(m *frontDoor, _ statemodel.Window) {
			if nv.Valid() {
				m.forget(id())
			}
		})

	run := o.run
	o.run = func() {
		run()

		o.node, o.newest = id(), nv
		// Of a device that comes with the login, or of none.
		o.newDevice = true

		if nv.Valid() {
			o.machine = on[nv.MachineKey()]
			o.newDevice = o.machine == 0
		}
	}

	return o
}

// decisionOp turns the decision on n's device.
func (fd *frontDoor) decisionOp(n policymodel.Node) *op {
	return fd.admin(
		fdDecision,
		func() error { return fd.writePending(n.ID, !n.Pending) },
		func(m *frontDoor) bool { return m.nodes[n.ID] != nil },
		func(m *frontDoor, _ statemodel.Window) {
			m.editModel(policymodel.SetPending{ID: n.ID, Pending: !n.Pending})
		},
	)
}

// fdDeletion is a deletion of a node.
const fdDeletion = "a deletion"

func (fd *frontDoor) deletionOp(id types.NodeID) *op {
	return fd.admin(
		fdDeletion,
		fd.through(http.MethodDelete, fmt.Sprintf("/api/v1/node/%d", id), nil),
		func(m *frontDoor) bool { return m.nodes[id] != nil },
		func(m *frontDoor, _ statemodel.Window) { m.forget(id) },
	)
}

func (fd *frontDoor) renameOp(id types.NodeID, name string) *op {
	present := func(m *frontDoor) bool { return m.nodes[id] != nil }

	var o *op

	o = fd.admin(
		"a rename",
		fd.through(
			http.MethodPost,
			fmt.Sprintf("/api/v1/node/%d/rename/%s", id, name),
			nil,
		),
		func(m *frontDoor) bool {
			return present(m) && m.canName(o, id, name)
		},
		func(m *frontDoor, _ statemodel.Window) { m.renames(o, id, name) },
		refusal{present, http.StatusBadRequest},
	).stores(fd, id)

	return o
}

// decided is what node id's revision stands for: it "changes when the owner, the
// tags, the enabled routes, the name, the expiry or device approval changes" (v0
// Node.revision).
func (fd *frontDoor) decided(id types.NodeID) string {
	n, ok := fd.w.Topology.Node(id)
	if !ok {
		return ""
	}

	nd := fd.nodes[id]

	// A time kept while expiry is off is told to nobody.
	expiry := nd.life.Expiry
	if nd.life.NoExpiry {
		expiry = statemodel.Expiry{}
	}

	// The model can learn only later how the server cut it, and the revision stays.
	expiry.At.From, expiry.At.To = fdMicro(expiry.At.From), fdMicro(expiry.At.To)

	return policymodel.JSON([]any{
		n.User, n.Tags, n.Approved, nd.name, nd.life.NoExpiry, expiry, n.Pending,
	})
}

// fdSeen is a node as a program read it once: its revision, and what of it moves
// that.
type fdSeen struct{ revision, is string }

// readNodes has a program read each node that it does not know yet, for a guarded
// write in this race or in a later one ([frontDoor.patchOp]).
func (fd *frontDoor) readNodes() {
	for _, n := range fd.w.Topology.Nodes {
		nd := fd.nodes[n.ID]
		if _, known := fd.reads[n.ID]; known || nd == nil {
			continue
		}

		// The bounds of an expiry can close later while the revision stays.
		if e := nd.life.Expiry; e.Set && !e.At.From.Equal(e.At.To) {
			continue
		}

		if nv, ok := fd.srv.State().GetNodeByID(n.ID); ok {
			fd.reads[n.ID] = fdSeen{revision: nv.Revision(), is: fd.decided(n.ID)}
		}
	}
}

// patchOp is v0's write of a node: its name, its expiry or both at once, or neither
// where one of them is refused. It may hold for the node alone as it is now, or as a
// program read it before other writes.
func (fd *frontDoor) patchOp(id types.NodeID) *op {
	return fd.patchOf(id, rapid.SampledFrom([]string{
		fdPatchNow, fdPatchLater, fdPatchNever, fdPatchStays,
	}).Draw(fd.t, "patched expiry"))
}

// What a write through v0 does to the expiry of a node.
const (
	fdPatchStays = "stays"
	fdPatchNow   = "now"
	fdPatchLater = "later"
	fdPatchNever = "never"
)

// patchOf is [frontDoor.patchOp] that does expiry.
func (fd *frontDoor) patchOf(id types.NodeID, expiry string) *op {
	var (
		body     = map[string]any{}
		path     = fmt.Sprintf("/api/headscale/v0/nodes/%d", id)
		present  = func(m *frontDoor) bool { return m.nodes[id] != nil }
		at       = time.Now().Add(time.Hour).Truncate(time.Microsecond)
		renamed  = expiry == fdPatchStays || rapid.Bool().Draw(fd.t, "patched name")
		name     string
		revision string
		is       = fd.decided(id)
		method   = http.MethodPatch
	)

	switch expiry {
	case fdPatchNow:
		body["expiry"] = "now"
	case fdPatchLater:
		body["expiry"] = fdFiner(at)
	case fdPatchNever:
		body["expiry"] = nil

		fd.gotKeys.watched.Store(true)
	}

	if renamed {
		if uniform(fd.t, 4, "the name of its host") > 0 {
			name = fd.nodeName("patched node name")
		}

		body["name"] = name
	}

	if expiry == fdPatchNow && !renamed &&
		rapid.Bool().Draw(fd.t, "by the expire route") {
		method, path, body = http.MethodPost, path+"/expire", nil
	}

	guard := rapid.SampledFrom([]string{"since before", "since now", "no"}).
		Draw(fd.t, "if it is unchanged")
	read, known := fd.reads[id]

	if nv, ok := fd.srv.State().GetNodeByID(id); ok && guard != "no" {
		revision = nv.Revision()

		if known && guard == "since before" {
			if read.revision != revision {
				guard = "since before, changed"
			}

			revision, is = read.revision, read.is

			delete(fd.reads, id)
		}
	}

	fd.run.tally.step(fmt.Sprintf(
		"a v0 write of a node: expiry %s, name %t, if unchanged: %s",
		expiry,
		renamed,
		guard,
	))

	var o *op

	fresh := func(m *frontDoor) bool { return revision == "" || m.decided(id) == is }
	free := func(m *frontDoor) bool {
		return !renamed || name == "" || m.canName(o, id, name)
	}

	o = fd.admin(
		"a v0 write of a node",
		func() error {
			if body == nil {
				return fd.sendIf(revision, method, path, nil, nil)
			}

			return fd.sendIf(revision, method, path, body, nil)
		},
		func(m *frontDoor) bool { return present(m) && fresh(m) && free(m) },
		func(m *frontDoor, during statemodel.Window) {
			nd := m.nodes[id]

			if renamed && name == "" {
				m.renames(o, id, m.nameFor(o, id, nd.host))
			} else if renamed {
				m.renames(o, id, name)
			}

			switch expiry {
			case fdPatchNow:
				m.editModel(policymodel.SetExpired{ID: id, Expired: true})
				nd.life.Expired(during)
			case fdPatchLater:
				m.editModel(policymodel.SetDeadline{ID: id, At: at})
				nd.life.Expired(statemodel.Window{From: at, To: at})
			case fdPatchNever:
				m.neverExpires(o, id)
			}

			m.sshLapsed(id)
		},
		refusal{
			func(m *frontDoor) bool { return present(m) && !fresh(m) },
			http.StatusPreconditionFailed,
		},
		refusal{
			func(m *frontDoor) bool { return present(m) && !free(m) },
			http.StatusConflict,
		},
	).stores(fd, id)

	if expiry == fdPatchNever {
		o.next = fd.finishingOp(o, id)
	}

	return o
}

// forget takes node id from the model.
func (fd *frontDoor) forget(id types.NodeID) {
	fd.editModel(policymodel.Leave{ID: id})
	delete(fd.nodes, id)
	delete(fd.keys, id)
	delete(fd.idle, id)
	delete(fd.gone, id)
}

// holds reports whether node id is there under node key k.
func (fd *frontDoor) holds(id types.NodeID, k key.NodePublic) bool {
	_, ok := fd.w.Topology.Node(id)

	return ok && fd.keys[id].node == k
}

// named is the node of which a client of machine that had node id under node key k
// speaks: another login of the device may have given the key to another node.
func (fd *frontDoor) named(
	id, machine types.NodeID,
	k key.NodePublic,
) (types.NodeID, bool) {
	if n, ok := fd.holder(k); ok && n.Machine() == machine {
		return n.ID, true
	}

	return id, false
}

// anotherDevices reports whether a node of another device than that of tc has node key k: a
// login can bring it there once no node has it.
func (fd *frontDoor) anotherDevices(tc *TestClient, k key.NodePublic) bool {
	n, held := fd.holder(k)

	return held && fd.nodes[n.ID].tc != nil &&
		fd.nodes[n.ID].tc.MachineKey() != tc.MachineKey()
}

// toldAnotherDevices is what is wrong with err as the answer to a registration under the
// node key of another device, "" for the refusal that it has to be.
func toldAnotherDevices(name string, err error) string {
	if err != nil && strings.Contains(err.Error(), errOtherMachine) {
		return ""
	}

	return fmt.Sprintf("%s under the node key of another device answers %v", name, err)
}

// holder is the node under node key k: no two have one.
func (fd *frontDoor) holder(k key.NodePublic) (policymodel.Node, bool) {
	for _, n := range fd.w.Topology.Nodes {
		if !k.IsZero() && fd.keys[n.ID].node == k {
			return n, true
		}
	}

	return policymodel.Node{}, false
}

// sentAs returns what an operation of tc calls as it sends: k, the node key that it was
// drawn with, becomes the one that a login gave tc since, if any did.
func sentAs(tc *TestClient, k *key.NodePublic) func() {
	// A test makes a client that never connects.
	if tc.direct == nil {
		return func() {}
	}

	had := tc.Persist().PrivateNodeKey

	return func() {
		now := tc.Persist().PrivateNodeKey
		if !now.IsZero() && !now.Equal(had) {
			*k = now.Public()
		}
	}
}

// reconnectOp ends tc's stream and opens another under node key k. Its request
// goes on after the op, so what became of it is asked once all is quiet: the
// client has a stream while the node is its own, and its key lives. One whose
// node another login took may keep it, as [loginOp.apply] says.
func (fd *frontDoor) reconnectOp(id types.NodeID, tc *TestClient, k key.NodePublic) *op {
	var (
		err    error
		served bool
	)

	sends := sentAs(tc, &k)

	near, _ := fd.w.Topology.Node(id)
	o := &op{name: "a reconnect", client: tc, streams: true, run: func() {
		ctx, cancel := context.WithTimeout(context.Background(), fdHang)
		defer cancel()

		sends()

		// It is over once the server answered: what came later came before the request.
		err = tc.RestartPoll(ctx)
		if err == nil {
			err = tc.AwaitStream(ctx)
			_, maps := tc.Stream()
			served = maps > 0
		}
	}}
	o.apply = func(m *frontDoor) func(*frontDoor) string {
		on, there := m.named(id, near.Machine(), k)
		// The session is that node's, and so is its end.
		o.node = on

		if there {
			m.heardOf(on)
			m.streamsAs(tc, id, on)
		}

		// A login took the key and another brought it back: a request between the two is
		// told that no node has it, and one before them that the node changed, or its
		// stream ends. The client asks again ([frontDoor.afterRace]).
		lost := false
		// The collector leaves a node whose client has a stream.
		streams, collected := there && served, false

		m.watch = append(m.watch, func(p *op) {
			lost = lost || !m.holds(id, k)

			if p.name == fdCollector && m.nodes[on] == nil {
				collected = collected || streams
			}

			streams = streams && m.nodes[on] != nil && !p.breaks &&
				(p == o || p.client == nil)
		})

		return func(m *frontDoor) string {
			n, _ := m.w.Topology.Node(id)

			switch {
			case err != nil:
				return fmt.Sprintf("a reconnect fails: %v", err)
			case collected:
				return fmt.Sprintf("n%d is collected, and its client has a stream", on)
			case !there && served:
				return fmt.Sprintf(
					"a stream opens under n%d's node key, which no node has",
					id,
				)
			case !o.polls && tc.PollErr() != nil && slices.ContainsFunc(
				reconnectEnds(there, lost, o.sent != o.began),
				func(e string) bool { return strings.Contains(tc.PollErr().Error(), e) },
			):
			case !fd.breaks && m.holds(id, k) && !m.expired(n) &&
				!m.nodes[id].loggedOut && !o.polls:
				return fmt.Sprintf("n%d's client has no stream: %v", id, tc.PollErr())
			}

			return ""
		}
	}

	return o
}

// reconnectEnds are the errors that a reconnect may end with, of a client whose node key
// a node had or not when it asked, and lost to another node after that or not. One that was
// let in before the node lost it is overtaken.
func reconnectEnds(there, lost, overtaken bool) []string {
	switch {
	case !there && overtaken:
		return []string{"404", "503"}
	case !there:
		return []string{"404"}
	case lost:
		return []string{"503", "EOF"}
	}

	return nil
}

// streamsAs has the stream that tc, node id's client before, opens under a node key that
// node on has now be a session of on.
func (fd *frontDoor) streamsAs(tc *TestClient, id, on types.NodeID) {
	is := func(o *TestClient) bool { return o == tc }

	// Its node may be gone since, and the client goes on under the key all the same.
	was := fd.nodes[id]
	if on == id || was != nil && !slices.ContainsFunc(was.extras, is) ||
		fd.nodes[on].tc == tc {
		return
	}

	if was != nil {
		was.extras = slices.DeleteFunc(slices.Clone(was.extras), is)
	}

	fd.nodes[on].extras = append(slices.Clone(fd.nodes[on].extras), tc)
	fd.keyless = slices.DeleteFunc(slices.Clone(fd.keyless), is)
}

// TestAStreamGoesOnAsAnotherNode: a client that opens a stream under a node key which
// another node of its device has by now is a session of that one, also when its own node
// is gone, and one that kept its node is not.
func TestAStreamGoesOnAsAnotherNode(t *testing.T) {
	const own, other types.NodeID = 4, 5

	for name, tt := range map[string]struct {
		node *fdNode
		as   bool
	}{
		"its node is gone":       {nil, true},
		"another has its node":   {&fdNode{tc: &TestClient{}}, true},
		"it has its node itself": {&fdNode{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			tc := &TestClient{}
			m := &frontDoor{nodes: map[types.NodeID]*fdNode{other: {tc: &TestClient{}}}}

			if tt.node != nil {
				m.nodes[own] = tt.node

				if tt.as {
					tt.node.extras = []*TestClient{tc}
				} else {
					tt.node.tc = tc
				}
			}

			m.streamsAs(tc, own, other)

			assert.Equal(t, tt.as, slices.Contains(m.nodes[other].extras, tc))

			if tt.node != nil {
				assert.Empty(t, tt.node.extras)
			}
		})
	}
}

// fdCollector names the collector's deletion of a node.
const fdCollector = "the collector"

// collectorOp is the collector's deletion of n, whose timer fired: only while n
// is ephemeral, and has no session. ends says whether another operation may end
// the session n had before the race.
func (fd *frontDoor) collectorOp(n policymodel.Node, ends *bool) *op {
	live := fd.nodes[n.ID].tc.Polling()

	var (
		deleted bool
		err     error
	)

	o := &op{name: fdCollector, node: n.ID, machine: n.Machine(), run: func() {
		deleted, err = fd.srv.App.CollectEphemeralForTest(n.ID)
	}, failed: func() error { return err }}
	// One that failed has the timer run for the whole timeout again.
	o.undone = func(m *frontDoor) {
		if arm := m.armed[n.ID]; err != nil && o.at.To.After(arm.at) {
			arm.at = o.at.To
			m.armed[n.ID] = arm
		}
	}
	o.apply = func(m *frontDoor) func(*frontDoor) string {
		nd := m.nodes[n.ID]
		may := nd != nil && nd.Ephemeral

		if may && (deleted || o.lost) {
			m.forget(n.ID)
		}

		return func(*frontDoor) string {
			// With nobody else about, an idle ephemeral node goes.
			if err != nil || deleted && (!may || live && !*ends) ||
				!deleted && may && !live && !*ends {
				return fmt.Sprintf(
					"the collector deletes n%d %t, in session before %t: %v",
					n.ID,
					deleted,
					live,
					err,
				)
			}

			return ""
		}
	}

	return o
}

// breakOp breaks every connection: a request under way loses its answer, and
// each client its stream.
func (fd *frontDoor) breakOp() *op {
	return &op{
		name: "the connections break", all: true, breaks: true,
		run: fd.srv.BreakConnections,
		apply: func(*frontDoor) func(*frontDoor) string {
			return func(*frontDoor) string { return "" }
		},
	}
}

// sweepOp is the server's look for keys that came due.
func (fd *frontDoor) sweepOp() *op {
	last := fd.lastSweep

	var swept bool

	o := &op{name: "the expiry sweep", all: true, run: func() {
		_, swept = fd.srv.App.ExpireNodesForTest(last)
	}}
	o.apply = func(m *frontDoor) func(*frontDoor) string {
		// As of when it ran: the clock went on since.
		m.w.Now = o.at.To

		// It takes the keys that expired since the last one, by a deadline
		// that came or by a write that says now.
		due, sure := false, false

		for _, n := range m.w.Topology.Nodes {
			e := m.nodes[n.ID].life.Expiry
			if !e.Set || m.nodes[n.ID].life.NoExpiry || e.At.To.Before(last) {
				continue
			}

			due = due || !e.At.From.After(o.at.To)
			sure = sure || e.At.To.Before(o.at.From)
		}

		m.w = m.w.Apply(policymodel.Sweep{})

		return func(*frontDoor) string {
			if swept && !due || !swept && sure {
				return fmt.Sprintf(
					"the expiry sweep took a node: %t, one was due: %t",
					swept,
					due,
				)
			}

			return ""
		}
	}

	return o
}

// routesOp sets the approved routes of n, the whole list, to some of those it
// announces; of the two exit routes the API takes both or none.
func (fd *frontDoor) routesOp(
	n policymodel.Node,
	path string,
	present func(*frontDoor) bool,
) *op {
	exits := []int{exitRoute(4), exitRoute(6)}
	want, routes := []int{}, []string{}

	for _, r := range n.Announced {
		if !slices.Contains(want, r) && rapid.Bool().Draw(fd.t, "raced route") {
			add := []int{r}
			if slices.Contains(exits, r) {
				add = exits
			}

			for _, r := range add {
				want = append(want, r)
				routes = append(routes, policymodel.Prefixes[r].String())
			}
		}
	}

	return fd.admin("routes", fd.through(
		http.MethodPost,
		path+"/approve_routes",
		map[string]any{"routes": routes},
	), present, func(m *frontDoor, _ statemodel.Window) {
		was, _ := m.w.Topology.Node(n.ID)
		m.editModel(policymodel.Unapprove{
			ID: n.ID, Routes: policymodel.Without(was.Approved, want),
		})
		m.editModel(policymodel.Approve{ID: n.ID, Routes: want})
	}).stores(fd, n.ID)
}

// reportOp is a client's report of its endpoints under node key k.
func (fd *frontDoor) reportOp(id types.NodeID, tc *TestClient, k key.NodePublic) *op {
	return fd.reportAs(id, tc, k, "")
}

// reportAs is [frontDoor.reportOp] of a client that calls itself host, "" for as before.
func (fd *frontDoor) reportAs(
	id types.NodeID,
	tc *TestClient,
	k key.NodePublic,
	host string,
) *op {
	eps := fdEndpoints[rapid.IntRange(0, len(fdEndpoints)-1).Draw(fd.t, "raced endpoints")]
	n, _ := fd.w.Topology.Node(id)
	asked := fd.nodes[id].asked
	hi := fd.loginHostinfo(n, asked)

	if host != "" {
		hi.Hostname = host
	}

	var o *op

	o = fd.saysOp(
		"a report", id, tc, k,
		func() {
			// A login that was refused left its client asking for other tags.
			tc.says(hi)
			tc.Direct().SetEndpoints(eps)
		},
		func(m *frontDoor, id types.NodeID, at statemodel.Window) {
			m.nodes[id].life.Endpoints = addrPorts(eps)

			if !slices.Equal(m.nodes[id].asked, asked) {
				m.asks(id, asked, at)
			}

			if host != "" {
				m.rehosted(o, id, host)
			}
		},
	)
	o.renames = host != ""

	return o
}

// saysOp is a report of a client under node key k that says something new: says has the
// client know it, and heard is what it makes of the node that has the key.
func (fd *frontDoor) saysOp(
	name string,
	id types.NodeID,
	tc *TestClient,
	k key.NodePublic,
	says func(),
	heard func(m *frontDoor, id types.NodeID, at statemodel.Window),
) *op {
	var err error

	sends := sentAs(tc, &k)

	// It says all that its client is.
	near, _ := fd.w.Topology.Node(id)
	itself := &loginOp{near: near}
	host := fd.nodes[id].host

	o := &op{name: name, client: tc, run: func() {
		ctx, cancel := context.WithTimeout(context.Background(), fdHang)
		defer cancel()

		says()
		sends()

		err = tc.Direct().SendUpdate(ctx)
	}, failed: func() error { return err }}

	o.retry = fd.storesOf(o, tc)

	// The client has them still, and its next update says so.
	o.again = func(at string) {
		if !fd.holds(id, k) || fd.nodes[id].tc != tc || fd.nodes[id].loggedOut {
			return
		}

		from := time.Now()

		o.run()

		if err != nil {
			fd.t.Fatalf("%s: n%d reports again: %v", at, id, err)
		}

		heard(fd, id, statemodel.Window{From: from, To: time.Now()})
		fd.heardOf(id)
	}

	o.apply = func(m *frontDoor) func(*frontDoor) string {
		err := o.failed()

		// It waits for a login of the device, which took its node key: nobody was heard.
		if err != nil && strings.Contains(err.Error(), "404") && m.takenBeside(o, k) {
			m.steps = append(m.steps, "a report whose node key is taken meanwhile")

			m.called(id)

			return func(*frontDoor) string { return "" }
		}

		on, there := m.named(id, near.Machine(), k)
		going := m.goesBeside(o, cmp.Or(on, id))

		if there {
			// Another client may have spoken for the node under the same key meanwhile.
			if is, _ := m.w.Topology.Node(on); on != id || is.Client != near.Client ||
				!slices.Equal(is.Announced, near.Announced) {
				itself.describes(m, on)
			}

			m.rehosted(o, on, host)
			m.keys[on] = fdKeys{node: k, disco: tc.discoKey}

			heard(m, on, o.at)
			m.heardOf(on)
		}

		return func(*frontDoor) string {
			if excuse := going.tells(err); excuse != "" {
				m.steps = append(m.steps, excuse+name)

				return ""
			}

			// The client reads a refusal's status from its text alone.
			if (err == nil) != there ||
				err != nil && !strings.Contains(err.Error(), "404") {
				return fmt.Sprintf("%s answers %v, its node there %t", name, err, there)
			}

			return ""
		}
	}

	return o
}

// logoutOp is a logout under node key k: it expires the node, an ephemeral one
// is deleted, expired or not (DECISIONS.md); one of a node gone or no longer
// under that key changes nothing, and is told that its key expired. One whose key
// a login gives to another node of the device meanwhile ends that one.
func (fd *frontDoor) logoutOp(
	name string,
	id types.NodeID,
	tc *TestClient,
	k key.NodePublic,
	out func(context.Context) error,
) *op {
	own := fd.nodes[id].tc == tc
	sends := sentAs(tc, &k)

	var (
		err  error
		said registerAnswer
	)

	o := &op{
		name:    name,
		client:  tc,
		memory:  true,
		settles: true,
		asksOn:  true,
		run: func() {
			ctx, cancel := context.WithTimeout(context.Background(), fdHang)
			defer cancel()

			sends()

			before := len(tc.RegisterAttempts())
			err = out(ctx)
			said = firstAnswer(tc.RegisterAttempts()[before:])
		},
		failed: func() error { return err },
	}

	o.stores(fd, id)

	// The client forgets its login whatever it is told.
	o.undone = func(m *frontDoor) {
		if nd := m.nodes[id]; own && nd != nil && nd.tc == tc {
			nd.loggedOut = true
		}
	}
	o.apply = func(m *frontDoor) func(*frontDoor) string {
		// A restart under a key another login replaced makes a node of its own
		// with it, which is then the one the logout names.
		id := id

		for other := range m.keys {
			if m.holds(other, k) {
				id = other
			}
		}

		// One that another device holds is not its to end, and it is told so.
		if m.anotherDevices(tc, k) {
			o.undone(m)
			o.wroteNothing = true

			return func(*frontDoor) string { return toldAnotherDevices(name, err) }
		}

		o.wroteNothing = !m.holds(id, k)

		// Of a key nobody holds it says that it expired (DECISIONS.md, "A stale
		// logout answers its key expired"), and nothing of the machine.
		want := registerAnswer{expired: true}
		atOnce := false

		if n, there := m.w.Topology.Node(id); there && m.holds(id, k) {
			want.authorized = !n.Pending
			// The key expires as it is asked, and works at that instant.
			atOnce = !m.nodes[id].Ephemeral
		}

		var going fdGoing

		if m.holds(id, k) {
			n, _ := m.w.Topology.Node(id)
			lives := !m.nodes[id].Ephemeral && !m.expired(n)

			m.logsOut(n, o.at)

			if lives {
				going = m.goesBeside(o, id)
			}
		}

		o.undone(m)

		return func(*frontDoor) string {
			if err != nil {
				return name + " fails: " + err.Error()
			}

			excuse := going.expires()
			if excuse != "" && said == (registerAnswer{expired: true}) && said != want {
				m.steps = append(m.steps, excuse+name)

				return ""
			}

			if said != want && (!atOnce || said.authorized != want.authorized) {
				return fmt.Sprintf("%s answers %v, not %v", name, said, want)
			}

			return ""
		}
	}

	return o
}

// takenBeside reports whether a login that ran beside o took node key k from a node.
func (fd *frontDoor) takenBeside(o *op, k key.NodePublic) bool {
	return slices.ContainsFunc(fd.moved, func(l *loginOp) bool {
		return l.holding() == k && !l.op.before(o) && !o.before(l.op)
	})
}

// soonerOp has the client of node id, under node key k, ask for an earlier expiry, as
// `tailscale debug set-expire` does. It is stored, also while an administrator keeps
// expiry off, whatever time it is, and then counts once it is on again; a later one is
// refused, the one that it has is not, and one under a key that ended or that no node has changes nothing
// (testdata/steps/expiry.hujson).
func (fd *frontDoor) soonerOp(id types.NodeID, tc *TestClient, k key.NodePublic) *op {
	at := fd.expiryAsked(id)

	return fd.soonerAt(id, tc, k, at, func(ctx context.Context) error {
		return tc.SetExpirySooner(ctx, fdFiner(at))
	})
}

// soonerAt is [frontDoor.soonerOp] for a time that is drawn, which ask asks for.
func (fd *frontDoor) soonerAt(
	id types.NodeID,
	tc *TestClient,
	k key.NodePublic,
	at time.Time,
	ask func(context.Context) error,
) *op {
	sends := sentAs(tc, &k)
	near, _ := fd.w.Topology.Node(id)

	var (
		o   *op
		err error
	)

	o = &op{
		name:    "an earlier expiry",
		client:  tc,
		settles: true,
		run: func() {
			ctx, cancel := context.WithTimeout(context.Background(), fdHang)
			defer cancel()

			sends()

			err = ask(ctx)
		},
		failed: func() error {
			if refusesSooner(err) {
				return nil
			}

			return err
		},
	}
	o.stores(fd, id)

	o.apply = func(m *frontDoor) func(*frontDoor) string {
		if m.anotherDevices(tc, k) {
			o.wroteNothing = true

			return func(*frontDoor) string { return toldAnotherDevices(o.name, err) }
		}

		refused := refusesSooner(err)
		// Of a key that another took meanwhile it says that it expired.
		want := false

		on, there := m.named(id, near.Machine(), k)
		// Each order says it anew: in another one the key can be another device's.
		o.wroteNothing = refused || !there

		if there {
			n, _ := m.w.Topology.Node(on)
			want = m.asksExpiry(n, at, o.at.From, refused)
		}

		return func(*frontDoor) string {
			if err != nil && !refused || refused != want {
				return fmt.Sprintf(
					"an earlier expiry %v is refused %t, not %t: %v",
					at,
					refused,
					want,
					err,
				)
			}

			return ""
		}
	}

	return o
}

// expiryAsked draws a time for a client to ask for as the expiry of its key, of node id:
// often the one that it has or a later one, which it may not have.
func (fd *frontDoor) expiryAsked(id types.NodeID) time.Time {
	if nd := fd.nodes[id]; nd != nil && nd.life.Expiry.Set &&
		time.Now().Before(nd.life.Expiry.At.From) &&
		rapid.Bool().Draw(fd.t, "not sooner") {
		return nd.life.Expiry.At.To.Add(rapid.SampledFrom([]time.Duration{
			0, time.Microsecond, time.Hour,
		}).Draw(fd.t, "later by")).Truncate(time.Microsecond)
	}

	return time.Now().Add(rapid.SampledFrom([]time.Duration{
		time.Minute, time.Minute, time.Minute, 30 * time.Minute, 2 * time.Hour,
	}).Draw(fd.t, "sooner")).Truncate(time.Microsecond)
}

// asksExpiry has the client of n ask, in a request sent at sent, that its key expires at
// at, and reports whether the server refuses it. Of a time within the bounds of what is
// known only the answer, refused, tells, as of a key that expires at this instant, where
// a bubble's clock may stand.
func (fd *frontDoor) asksExpiry(
	n policymodel.Node,
	at, sent time.Time,
	refused bool,
) bool {
	id := n.ID
	life := &fd.nodes[id].life

	if fd.expired(n) {
		return refused && fd.endsAt(id, sent)
	}

	// Both to the microsecond, which PostgreSQL keeps.
	e := life.Expiry
	last := e.At.To.Truncate(time.Microsecond)

	if e.Set && !life.NoExpiry && at.After(e.At.From.Truncate(time.Microsecond)) &&
		(refused || at.After(last)) {
		return true
	}

	// The one that it has already stays as it is stored.
	if e.Set && at.Equal(last) {
		life.Expiry.At.From = at

		return false
	}

	if !life.NoExpiry {
		fd.editModel(policymodel.SetDeadline{ID: id, At: at})
	}

	life.Expiry = statemodel.ExpiryAt(&at)

	return false
}

// logsOut has n be what a logout of its client during makes it: an ephemeral node is
// deleted, and any other's key ends, though its expiry was off.
func (fd *frontDoor) logsOut(n policymodel.Node, during statemodel.Window) {
	nd := fd.nodes[n.ID]

	switch {
	case nd.Ephemeral:
		fd.forget(n.ID)
	case !fd.expired(n):
		fd.editModel(policymodel.SetExpired{ID: n.ID, Expired: true})
		nd.life.Expired(during)
		fd.sshDoubt(n.ID)
	}
}

// asksOp has the client of node id, under node key k, ask for tags from now on, as
// `tailscale set --advertise-tags` does.
func (fd *frontDoor) asksOp(
	id types.NodeID,
	tc *TestClient,
	k key.NodePublic,
	tags []int,
) *op {
	n, _ := fd.w.Topology.Node(id)
	hi := fd.loginHostinfo(n, tags)

	return fd.saysOp(
		"tags asked for in a report", id, tc, k,
		func() { tc.says(hi) },
		func(m *frontDoor, id types.NodeID, at statemodel.Window) {
			m.asks(id, tags, at)
		},
	)
}

// lastAsked is how the tags that the server last heard node id ask for differ from the
// model's, or "": where the tags of the node are the same, nothing else shows whether a
// report without an answer was heard, or which of a report and a login came last.
func (fd *frontDoor) lastAsked(id types.NodeID) string {
	nv, ok := fd.srv.State().GetNodeByID(id)

	nd := fd.nodes[id]
	if !ok || nd == nil || !nv.Hostinfo().Valid() {
		return ""
	}

	heard, want := nv.Hostinfo().RequestTags().AsSlice(), tagNames(nd.asked)
	slices.Sort(heard)
	slices.Sort(want)

	if slices.Equal(heard, want) {
		return ""
	}

	return fmt.Sprintf("n%d asked last for %v, the model %v", id, heard, want)
}

// asks has node id be what its client's request for tags makes it.
func (fd *frontDoor) asks(id types.NodeID, tags []int, at statemodel.Window) {
	n, _ := fd.w.Topology.Node(id)
	nd := fd.nodes[id]
	got := policymodel.NewView(fd.w).Asks(n, nd.asked, tags)
	judged := got.Expires || !slices.Equal(nd.asked, tags)
	nd.asked = tags

	switch {
	case !got.Refused && len(tags) == 0:
		fd.refusal(id, false, refusedDropped)
	case !got.Refused:
		fd.refusal(id, false, refusedAllowed)
	case !n.Refused:
		fd.refusal(id, true, refusedBegins)
	case got.Expires:
		fd.refusal(id, true, refusedAgain)
	}

	switch {
	case got.Tags != nil:
		fd.editModel(policymodel.Retag{ID: id, Tags: got.Tags})
	case got.Expires:
		// A day in the past, as Tailscale answers.
		fd.editModel(policymodel.SetExpired{ID: id, Expired: true})
		nd.life.Expired(statemodel.Window{
			From: at.From.Add(-fdAskExpires),
			To:   at.To.Add(-fdAskExpires),
		})
	}

	if judged {
		fd.sshLapsed(id)
	}

	fd.steps = append(fd.steps, fmt.Sprintf(
		"tags asked for: tagged %t, none %t: given %t, expires %t",
		n.Tagged(),
		len(tags) == 0,
		got.Tags != nil,
		got.Expires,
	))
}

// fdAskExpires is how far back a key expires for tags that may not be asked for.
const fdAskExpires = 24 * time.Hour

// tagsToAsk draws tags for n's client to ask for, none too, often where it was refused.
func (fd *frontDoor) tagsToAsk(n policymodel.Node) []int {
	if n.Refused && uniform(fd.t, 3, "it drops its ask") == 0 {
		return nil
	}

	if n.Tagged() {
		return slices.Sorted(
			slices.Values(policymodel.NewView(fd.w).DrawGive(fd.t, n.Tags)),
		)
	}

	set := uniform(fd.t, 1<<len(policymodel.Tags), "tags asked for")

	var tags []int

	for t := range policymodel.Tags {
		if set&(1<<t) != 0 {
			tags = append(tags, t)
		}
	}

	return tags
}

// asksForTags has n's client ask for tags, and one that is refused often ask again.
func (fd *frontDoor) asksForTags(at string, n policymodel.Node) {
	if !n.Refused && uniform(fd.t, 3, "asks for tags") > 0 {
		return
	}

	id := n.ID

	for range 3 {
		if !fd.asksOnce(at, id) ||
			uniform(fd.t, 3, "a refused device asks no more") == 0 {
			return
		}
	}
}

// asksOnce has the client of node id ask for tags, often once the policy lets a tag of
// its own, or every member, give one: few policies drawn do. It reports whether the
// device is refused then.
func (fd *frontDoor) asksOnce(at string, id types.NodeID) bool {
	var (
		n  policymodel.Node
		nd *fdNode
	)

	asks := func() bool {
		var ok bool

		n, ok = fd.w.Topology.Node(id)
		nd = fd.nodes[id]

		return ok && !nd.loggedOut && (n.Refused || !fd.expired(n)) && nd.mapped &&
			len(policymodel.NewView(fd.w).AmbiguousRefs()) == 0
	}

	if !asks() {
		return false
	}

	if n.Refused {
		fd.leavesRefusal(at, n)

		if !asks() {
			return false
		}
	}

	if uniform(fd.t, 3, "a policy that gives tags") > 0 {
		gives := policymodel.NewView(fd.w).DrawGiver(fd.t, n.Tags)
		if !n.Tagged() {
			gives.Owners = []policymodel.Sel{{Kind: policymodel.SelMember}}
		}

		fd.edit(at, gives, nil)
		fd.quiet(at)
		fd.elect()
	}

	if !asks() {
		return false
	}

	o := fd.asksOp(id, nd.tc, fd.keys[id].node, fd.tagsToAsk(n))
	o.machine, o.node = n.Machine(), id
	ops := []*op{o}
	fd.faults = nil

	fd.orders(at, ops, nil, id)
	fd.afterRace(at, ops, nil)

	n, _ = fd.w.Topology.Node(id)

	return n.Refused
}

// expiryOnOp turns the expiry of node id on: the time that it has counts again, and one
// that passed meanwhile ends its key at that moment.
func (fd *frontDoor) expiryOnOp(id types.NodeID) *op {
	return fd.admin("expiry on", func() error {
		return fd.send(
			http.MethodPost,
			fmt.Sprintf("/api/v2/device/%d/key", id),
			map[string]any{"keyExpiryDisabled": false},
			nil,
		)
	}, func(m *frontDoor) bool {
		return m.nodes[id] != nil
	}, func(m *frontDoor, _ statemodel.Window) {
		life := &m.nodes[id].life
		if !life.NoExpiry {
			return
		}

		life.NoExpiry = false

		switch e := life.Expiry; {
		case !e.Set:
			return
		case e.At.From.Equal(e.At.To), e.At.From.After(m.now()):
			// Of the moment at which it was given: it is stored cut, so already over.
			m.editModel(policymodel.SetDeadline{ID: id, At: fdMicro(e.At.From)})
		default:
			// The moment of an administrator's "now".
			m.editModel(policymodel.SetExpired{ID: id, Expired: true})
		}

		m.sshLapsed(id)
	}).stores(fd, id)
}

// asksForExpiry has the client of n ask for an expiry twice, or once an administrator
// turned its expiry off all the same, which passes or not before this returns.
func (fd *frontDoor) asksForExpiry(at string, n policymodel.Node) {
	nd := fd.nodes[n.ID]
	if nd.loggedOut || fd.expired(n) ||
		uniform(fd.t, 3, "asks for an expiry") > 0 {
		return
	}

	alone := func(o *op) {
		o.machine, o.node = n.Machine(), n.ID
		ops := []*op{o}

		fd.orders(at, ops, nil, n.ID)
		fd.afterRace(at, ops, nil)
	}

	fd.faults = nil

	asks := func() {
		alone(fd.soonerOp(n.ID, fd.sibling(nd.tc, nd.tc.Persist()), fd.keys[n.ID].node))
	}

	if rapid.Bool().Draw(fd.t, "twice") {
		asks()

		nd = fd.nodes[n.ID]
		if has, ok := fd.w.Topology.Node(n.ID); ok && !fd.expired(has) {
			asks()
			fd.run.tally.step("a time asked for twice")
		}

		return
	}

	alone(fd.noExpiryOp(n.ID))

	if fd.nodes[n.ID] == nil {
		return
	}

	asks()

	what := "a time asked while expiry is off"

	if e := nd.life.Expiry; e.Set && time.Until(e.At.To) < 2*time.Minute &&
		uniform(fd.t, 4, "it passes") > 0 {
		for time.Now().Before(e.At.To.Add(time.Second)) {
			time.Sleep(time.Second) //nolint:forbidigo // the bubble's clock
			fd.model()
		}

		what += ", and passed"
	}

	fd.run.tally.step(what)
}

// noExpiryOp turns the expiry of node id off.
func (fd *frontDoor) noExpiryOp(id types.NodeID) *op {
	return fd.offBy(id, fd.through(
		http.MethodPost,
		fmt.Sprintf("/api/v1/node/%d/expire", id),
		map[string]any{"disableExpiry": true},
	))
}

// offBy is [frontDoor.noExpiryOp] that send does.
func (fd *frontDoor) offBy(id types.NodeID, send func() error) *op {
	var o *op

	fd.gotKeys.watched.Store(true)

	o = fd.admin("no expiry", send, func(m *frontDoor) bool {
		return m.nodes[id] != nil
	}, func(m *frontDoor, _ statemodel.Window) {
		m.neverExpires(o, id)
	}).stores(fd, id)
	o.next = fd.finishingOp(o, id)

	return o
}

// refusesSooner reports whether err says that an expiry was not earlier.
func refusesSooner(err error) bool {
	return err != nil &&
		strings.Contains(err.Error(), "http 403: can't extend key expiry")
}

// registerAnswer is what a registration was answered of the node key and the
// device; none that no answer came.
type registerAnswer struct{ expired, authorized, none bool }

// answeredSince is the last answer tc's registrations had after the first n.
func answeredSince(tc *TestClient, n int) registerAnswer {
	since := tc.RegisterAttempts()[n:]
	slices.Reverse(since)

	return firstAnswer(since)
}

// firstAnswer is the first answer that attempts had.
func firstAnswer(attempts []testcapture.RegisterAttempt) registerAnswer {
	for _, r := range attempts {
		if r.NodeKeyExpired != nil && r.MachineAuthorized != nil {
			return registerAnswer{
				expired:    *r.NodeKeyExpired,
				authorized: *r.MachineAuthorized,
			}
		}
	}

	return registerAnswer{none: true}
}

// loginOp is a login on a device: of node from's client, or of a client the
// device had not before.
type loginOp struct {
	fd *frontDoor
	op *op

	// near is the node whose device it is; client its client, or a new one
	// that says of itself what near's does.
	// near is a node of the device as it was before the race, which may collect
	// it, and host its host name.
	near   policymodel.Node
	host   string
	client *TestClient
	fresh  bool
	// shares: another client has its node key too, which is held. opened is whether the
	// server gave it a page for a person, as it does for a node key that it does not know.
	// approved is whether its answer was one that lets it in, and was taken.
	shares, opened, approved bool
	// before are what the client could be told of the node that had its node key while
	// a person had yet to answer: the server does not go by the page then.
	before []loginAnswer
	// left is the client of a node that client held before; see [loginOp.holds].
	left *TestClient

	user policymodel.User
	// named is who had the name an administrator approves the login by when it
	// was drawn; nil when no name is asked for. By then it may be another's.
	// found is whether the name reached one user when the server asked.
	named *policymodel.User
	found bool
	// tags are those a browser's login asks for; key what a key's presents.
	tags []int
	key  *fdNode
	// retags: it is a start of a client that asks for other tags than it did last. Under
	// a live node key only the report after it says so.
	retags bool
	// asks is the expiry its client asks for, with a key: `tailscale debug set-expire`
	// on a device that is not logged in, or that sends its key with every request.
	asks time.Time
	// mistyped is how the key comes to be typed, nil for as it is.
	mistyped func(key string) string
	// as is who it logs in as, in the model it is applied to: user, or nobody
	// once they are deleted, whose tagged keys still work.
	as uint
	// url is of a login that waits for a person already, wait what it is then.
	url  string
	wait *fdWait
	// names is the node key that a login in a browser is to replace, zero for none, and
	// replaces the node that had it. authID is what its link names, once a person has it.
	names    key.NodePublic
	replaces types.NodeID
	authID   string
	// answered: the person was told that the answer is taken. person is why it is not,
	// where the client was let in all the same.
	answered bool
	person   error
	// unseen: key expiry that was turned off finishes it, and nobody looks at the device.
	unseen bool
	// rejects: the person asked says no.
	rejects bool
	// byID: an administrator answers it in v0, which names the user by their ID and
	// takes any, also one of the identity provider.
	byID bool
	// held is the node key it starts again under, sending key as a container
	// does on every start; zero for a login.
	held key.NodePublic
	// lapsed is whether the key it holds had ended at some moment of the order
	// before it.
	lapsed bool
	// claims is the ID token of a login through the identity provider, sub
	// whose, and profile what it says of them; nil for any other login.
	// info is the provider's userinfo answer with it, and stranger who comes to the
	// callback of the login first, whom the server refuses.
	claims   map[string]any
	info     map[string]any
	stranger *fdStranger
	// meddler comes to its confirmation page before the person confirms.
	meddler *fdMeddler
	// wrong is what was wrong on the way, whatever became of the login.
	wrong   string
	sub     string
	profile fdProfile

	// pauses, if set, runs between its answer and its client's report.
	pauses func()
	// looks is what the server had once all else was over and before that report, nil if
	// nobody looked.
	looks *op
	// parts: its report counts apart, answered or not.
	parts bool
	told  *persist.Persist
	said  registerAnswer
	err   error
}

// is makes l the operation of that name. No other way makes one: the model asks an
// operation for its login.
func (l *loginOp) is(name string) *op {
	l.op = &op{
		name: name, client: l.client, run: l.run, apply: l.apply, login: l,
		machine: l.near.Machine(), failed: l.unanswered, heals: l.heals,
	}

	return l.op
}

// throughProvider makes l a login through the identity provider, over its real
// callback: of l.user, who logged in so before, or of a person new to the
// server when there is none. Any claim may have changed since.
func (l *loginOp) throughProvider() *op {
	fd := l.fd

	name := "a login at the provider"
	if l.fresh {
		name += " of a new profile"
	}

	// The callback writes who the person is, and only then has the login take
	// its node.
	l.is(name).first = l.signsIn
	l.op.newDevice = l.op.machine == 0

	// The provider has one answer at a time: another login of the race is the
	// same person's, on two devices at once.
	if p := fd.provided; p != nil {
		l.sub, l.user, l.claims, l.profile = p.sub, p.user, p.claims, p.profile
		l.info, p.stranger = p.info, nil
		l.op.user = l.user.ID
		fd.run.tally.steps[stepNames[stepOIDC]+": twice at once"]++

		return l.op
	}

	fd.provided = l

	for sub, id := range fd.oidcUsers {
		if id == l.user.ID {
			l.sub = sub
		}
	}

	what := ": a first login"

	if l.sub == "" {
		fd.oidcSubjects++
		l.sub = "s" + strconv.Itoa(fd.oidcSubjects)
		l.user = policymodel.User{
			Provider: fd.idp.URL + "/" + l.sub,
			Name:     fd.drawName("oidc-name"),
			Email:    fd.drawEmail("oidc-email"),
		}
	} else {
		what = ": another device"

		if rapid.Bool().Draw(fd.t, "oidc-changes-name") {
			l.user.Name, what = fd.drawName("oidc-new-name"), ": a changed name"
		}

		if rapid.Bool().Draw(fd.t, "oidc-changes-email") {
			l.user.Email, what = fd.drawEmail("oidc-new-email"), ": a changed e-mail"
		}
	}

	fd.run.tally.steps[stepNames[stepOIDC]+what]++

	// An address is kept as the provider writes it.
	if l.user.Email != "" && uniform(fd.t, 3, "oidc-email-case") == 0 {
		l.user.Email = capital(l.user.Email)
	}

	if !fd.admission.admits(l.user.Email) {
		l.user.Email = fdUserEmails[1+uniform(fd.t, len(fdUserEmails)-1, "oidc-admitted")]
	}

	if !fd.admission.open() && uniform(fd.t, 4, "a stranger comes first") > 0 {
		l.stranger = fd.stranger(l.sub)
	}

	if rapid.Bool().Draw(fd.t, "another browser comes") {
		l.meddler = drawMeddler(fd.t)
	}

	l.claims, l.info, l.profile = fd.oidcLogin(l.sub, l.user.Name, l.user.Email)

	l.op.user = l.user.ID

	return l.op
}

// signsIn has m know who logs in as the provider's claims say: a user the
// callback makes, or the one the subject names, of whom it writes everything.
func (l *loginOp) signsIn(m *frontDoor) {
	// Under a node key that has a node by now nobody is asked to sign in.
	if !l.opened {
		return
	}

	// One deleted before it signs in again is a person new to the server.
	id := m.oidcUsers[l.sub]
	if _, known := m.w.Topology.User(id); !known {
		id = l.madeAs(m)
		m.editModel(policymodel.AddUser{User: policymodel.User{
			ID: id, Name: l.user.Name, Provider: l.user.Provider,
		}})
		m.oidcUsers[l.sub] = id
	}

	for _, e := range []policymodel.Edit{
		policymodel.RenameUser{ID: id, Name: l.user.Name},
		policymodel.SetEmail{ID: id, Email: l.profile.email},
		policymodel.SetDisplayName{ID: id, Name: l.profile.name},
		policymodel.SetPicture{ID: id, URL: l.profile.picture},
	} {
		m.editModel(e)
	}

	l.user, _ = m.w.Topology.User(id)
	l.op.user = id
}

// madeAs is the ID of the user the callback made of a person new to m: the
// server's, if m says it may be, so that any other shows as a difference.
func (l *loginOp) madeAs(m *frontDoor) uint {
	users, err := m.srv.State().ListAllUsers()
	if err != nil {
		m.t.Fatalf("the users: %v", err)
	}

	for _, u := range users {
		if u.ProviderIdentifier.String == l.user.Provider && m.newUserID(u.ID) {
			return u.ID
		}
	}

	return m.nextUserID()
}

// ownKey is the auth key nd's node last registered with.
func (nd *fdNode) ownKey() *fdNode {
	return &fdNode{
		Method:       util.RegisterMethodAuthKey,
		Key:          nd.Key,
		KeyUser:      nd.KeyUser,
		Tagged:       nd.Tagged,
		keyID:        nd.keyID,
		reusable:     nd.reusable,
		keyTags:      nd.keyTags,
		keyMinted:    nd.keyMinted,
		keyEphemeral: nd.keyEphemeral,
	}
}

// loginUserDraw draws who logs in on n's device.
func (fd *frontDoor) loginUserDraw(n policymodel.Node) policymodel.User {
	us := fd.w.Topology.Users
	user := us[uniform(fd.t, len(us), "login as")]

	// Most people log in again as who they are.
	if us := fd.contenders(n.Machine()); len(us) > 0 &&
		rapid.Bool().Draw(fd.t, "login as one who may take several") {
		return us[uniform(fd.t, len(us), "login as contender")]
	}

	if rapid.Bool().Draw(fd.t, "login as one of the device") {
		var own []policymodel.User

		for _, o := range fd.w.Topology.Nodes {
			for _, u := range us {
				if o.Machine() == n.Machine() && fd.nodes[o.ID].life.Login == u.ID {
					own = append(own, u)
				}
			}
		}

		if len(own) > 0 {
			return own[uniform(fd.t, len(own), "login as own")]
		}
	}

	return user
}

// loginDraw draws a login on n's device, with key k unless it is nil.
func (fd *frontDoor) loginDraw(at string, n policymodel.Node, k *fdNode) *op {
	if len(fd.w.Topology.Users) == 0 {
		return nil
	}

	fresh := rapid.Bool().Draw(fd.t, "login of another profile")

	return fd.loginOf(at, n, k, fresh).op
}

// loginOf is [frontDoor.loginDraw] of n's client, or of a new profile. There is a
// user.
//
//nolint:gocyclo // one draw after another, one branch per kind of login
func (fd *frontDoor) loginOf(
	at string,
	n policymodel.Node,
	k *fdNode,
	fresh bool,
) *loginOp {
	nd := fd.nodes[n.ID]
	l := &loginOp{
		fd:   fd,
		near: n,
		host: nd.host,
		user: fd.loginUserDraw(n),
	}

	if fd.inBrowser != nil {
		l.user = *fd.inBrowser
	}

	if fresh {
		l.client, l.fresh = fd.sibling(nd.tc, persist.Persist{}), true

		// Two that come under one hostname compete for its names.
		if other, some := fd.pick(
			"a hostname of", func(policymodel.Node, *fdNode) bool { return true },
		); some && rapid.Bool().Draw(fd.t, "another's hostname") {
			l.host = fd.nodes[other.ID].host
		}
	} else {
		l.client = nd.tc
	}

	// A container sends the key it joined with, spent or not, and a person may log
	// in with it again.
	restarts := !l.fresh && !nd.loggedOut &&
		(fd.restarts || uniform(fd.t, 4, "it starts again") == 0)
	if !l.fresh && k == nil && nd.Key != "" &&
		rapid.Bool().Draw(fd.t, "with its own key") {
		k = nd.ownKey()
	}

	name := "a login in a browser"
	t, defined := fd.definedTag()

	how := 0
	if fd.inBrowser == nil {
		how = rapid.IntRange(0, 2).Draw(fd.t, "login how")
	}

	switch {
	case k != nil:
		l.key = k
		// A token's key is no user's.
		if u, ok := fd.w.Topology.User(k.KeyUser); ok {
			l.user = u
		}

		name = "a login with a key"
		if k.Tagged {
			name = "a login with a tagged key"
			l.tags = fd.tagsBeside(k)
		}
	case how == 0 && !restarts && fd.idp != nil && fd.inBrowser == nil &&
		rapid.Bool().Draw(fd.t, "at the provider"):
		l.throughProvider()

		return l
	case how == 0 && !restarts && fd.loginUser(l.user):
		if l.tags = fd.tagsAsked(l.user); len(l.tags) > 0 {
			name = "a login asking for tags"
		}
	case how == 2 && defined:
		l.key = fd.mint(at, l.user, fd.keyTagsDraw(t))
		name = "a login with a tagged key"
		l.tags = fd.tagsBeside(l.key)
	default:
		l.key = fd.mint(at, l.user, nil)
		name = "a login with a key"

		l.tags = fd.tagsAsked(l.user)
	}

	if l.key == nil && fd.inBrowser == nil && uniform(fd.t, 5, "a person rejects") == 0 {
		l.rejects, name = true, "a rejected login"
	}

	l.byID = l.key == nil && rapid.Bool().Draw(fd.t, "answered in v0")

	if restarts {
		l.held, name = fd.keys[n.ID].node, "a restart with a key"
		l.retags = !slices.Equal(l.tags, nd.asked)
	}

	if l.key != nil {
		l.withKey(restarts)
	}

	if l.fresh {
		name += " of a new profile"
	}

	l.is(name).begins = l.begins
	l.op.user = l.user.ID

	fd.raceUsers = append(fd.raceUsers, l.user)

	switch {
	case l.key != nil:
		l.op.key = l.key.keyID
	case !l.user.OIDC() && !l.rejects && !l.byID:
		l.approvedBy()
	}

	return l
}

// withKey draws how the client sends its key: with an expiry it asks for, or mistyped.
func (l *loginOp) withKey(restarts bool) {
	fd := l.fd

	if (l.fresh || restarts) && uniform(fd.t, 4, "asks for an expiry") == 0 {
		l.asks = fd.expiryAsked(l.near.ID)
		fd.run.tally.step(
			fmt.Sprintf("an expiry asked for with a key: restart %t", restarts),
		)
	}

	if uniform(fd.t, 10, "a mistyped key") > 0 || fd.goodKey {
		return
	}

	l.mistyped = rapid.SampledFrom([]func(string) string{
		func(k string) string { return k[:len(k)-1] },
		func(k string) string { return k + "x" },
		strings.ToUpper,
		func(k string) string { return k[len(k)/2:] },
		func(string) string { return "tskey-auth-not-one" },
	}).Draw(fd.t, "how it is mistyped")

	fd.run.tally.step(fmt.Sprintf("a mistyped key: restart %t", restarts))
}

// tagsAsked are the tags a login of u asks for: one that u may give, or none.
func (fd *frontDoor) tagsAsked(u policymodel.User) []int {
	t, defined := fd.definedTag()
	if !defined || !policymodel.NewView(fd.w).UserOwnsTag(u.ID, t) ||
		rapid.Bool().Draw(fd.t, "asks for no tags") {
		return nil
	}

	return []int{t}
}

// tagsBeside are the tags a login with the tagged key k asks for, or none.
func (fd *frontDoor) tagsBeside(k *fdNode) []int {
	if rapid.Bool().Draw(fd.t, "asks for no tags") {
		return nil
	}

	return slices.Sorted(
		slices.Values(policymodel.NewView(fd.w).DrawGive(fd.t, k.keyTags)),
	)
}

// keyTagsDraw are the tags of a key: t, sometimes with another.
func (fd *frontDoor) keyTagsDraw(t int) []int {
	if o, _ := fd.definedTag(); o != t && uniform(fd.t, 3, "a key of two tags") == 0 {
		return []int{min(o, t), max(o, t)}
	}

	return []int{t}
}

// mint makes an auth key of u, or of the operator for no user, tagged or not, and what it makes of a node.
func (fd *frontDoor) mint(at string, u policymodel.User, tags []int) *fdNode {
	k := &fdNode{
		reusable:     rapid.Bool().Draw(fd.t, "reusable") || fd.goodKey,
		keyEphemeral: rapid.IntRange(0, 3).Draw(fd.t, "ephemeral key") == 3,
		keyTags:      tags,
	}
	k.Method, k.KeyUser, k.Tagged = util.RegisterMethodAuthKey, u.ID, len(tags) > 0

	if k.Tagged && u.ID != 0 && uniform(fd.t, 3, "a token's key") == 0 {
		k.KeyUser = 0
		k.keyID, k.Key = fd.tokenKey(at, tags, k.reusable, k.keyEphemeral)
		k.keyMinted = time.Now()
		fd.raceKeys = append(fd.raceKeys, k)

		return k
	}

	body := map[string]any{
		"reusable": k.reusable, "ephemeral": k.keyEphemeral,
		"user": strconv.FormatUint(uint64(u.ID), 10),
	}

	// A tagged key without a user is the operator's.
	if u.ID == 0 || k.Tagged && uniform(fd.t, 3, "an operator's key") == 0 {
		k.KeyUser = 0

		delete(body, "user")
	}

	if k.Tagged {
		body["aclTags"] = tagNames(tags)
	}

	var out struct {
		PreAuthKey struct {
			ID  string `json:"id"`
			Key string `json:"key"`
		} `json:"preAuthKey"`
	}

	// It is over before the login: a millisecond passes after each write.
	expires := uniform(fd.t, 8, "an expired key") == 0 && !fd.goodKey
	if expires {
		fd.keyExpiry = time.Now().Add(500 * time.Microsecond)
		body["expiration"] = fd.keyExpiry
	}

	// Only v0 makes a pre-approved key, and of no maker when it is tagged.
	preapproved := !expires && !k.Tagged &&
		rapid.IntRange(0, 3).Draw(fd.t, "preapproved key") == 3
	if preapproved {
		fd.keyExpiry = time.Now().Add(24 * time.Hour)
		v0 := map[string]any{
			"userId":      body["user"],
			"reusable":    k.reusable,
			"ephemeral":   k.keyEphemeral,
			"preapproved": true,
			"expiry":      fd.keyExpiry,
		}
		fd.describes(v0)
		fd.mustAPI(
			at,
			http.MethodPost,
			"/api/headscale/v0/auth-keys",
			v0,
			&out.PreAuthKey,
		)
	} else {
		fd.mustAPI(at, http.MethodPost, "/api/v1/preauthkey", body, &out)
	}

	k.Key, k.keyID, k.keyMinted = out.PreAuthKey.Key, out.PreAuthKey.ID, time.Now()
	fd.minted(k)
	fd.authKeys[k.keyID].preapproved = preapproved
	fd.raceKeys = append(fd.raceKeys, k)

	return k
}

// namesCross has n's user log in with a new client under another host name, while n's
// client reports a third, and another device log in under the first: the row of n can have
// that name though memory has the next, above all if the writes of the next fail. Or an
// administrator gives n the next name, and the other device wants the one that n had.
func (fd *frontDoor) namesCross(
	at string,
	n policymodel.Node,
) ([]*op, policymodel.Node) {
	// No node has them yet.
	now := time.Now().UnixMilli()
	first, next := fmt.Sprintf("crossed%d", now), fmt.Sprintf("between%d", now)

	if fd.nodes[n.ID] == nil || len(fd.w.Topology.Users) == 0 ||
		!fd.comes(3, "names cross") {
		return nil, n
	}

	byHand := uniform(fd.t, 3, "an administrator renames it") == 0
	if byHand {
		// The name that n's row has until the next is stored.
		first = fd.nodes[n.ID].name
	} else {
		// Its user logs in beside its client. A name that a person gave it stays.
		var fits bool

		n, fits = fd.pick("whose name", func(n policymodel.Node, nd *fdNode) bool {
			_, owned := fd.w.Topology.User(n.User)

			return owned && !n.Tagged() && fd.keeps(n) && nd.derived()
		})
		if !fits {
			return nil, n
		}
	}

	other, some := fd.pick(
		"who wants the name",
		func(o policymodel.Node, _ *fdNode) bool { return o.Machine() != n.Machine() },
	)
	if !some {
		return nil, n
	}

	login := func(n policymodel.Node, u policymodel.User) *op {
		l := fd.sureLogin(at, n, u)
		l.host = first
		l.op.machine, l.op.node = n.Machine(), n.ID

		return l.op
	}

	wants := login(other, fd.loginUserDraw(other))

	if byHand {
		renames := fd.renameOp(n.ID, next)
		renames.machine, renames.node = n.Machine(), n.ID

		if rapid.Bool().Draw(fd.t, "once the first is in") {
			renames.over = make(chan struct{})
			wants.after = renames
		}

		fd.namesFail()
		fd.run.tally.step(
			fmt.Sprintf("names cross: by hand, a write fails %t", fd.faults != nil),
		)

		return []*op{renames, wants}, n
	}

	u, _ := fd.w.Topology.User(n.User)
	again := login(n, u)
	says := fd.reportAs(n.ID, fd.nodes[n.ID].tc, fd.keys[n.ID].node, next)
	says.machine, says.node = n.Machine(), n.ID

	if rapid.Bool().Draw(fd.t, "once the first is in") {
		again.over = make(chan struct{})
		wants.after = again
	}

	if fd.namesFail() {
		if uniform(fd.t, 4, "the report comes at any time") > 0 {
			fd.meetsWrite(again, says, wants, next)
		}
	}

	fd.run.tally.step(fmt.Sprintf("names cross: a write fails %t", fd.faults != nil))

	return []*op{again, says, wants}, n
}

// meetsWrite has says, a report that calls the node of login again name, come once that
// login chose its name and before memory has it, and wants, another login, before again's
// client reports: until then the row can have the one name and memory the other.
func (fd *frontDoor) meetsWrite(again, says, wants *op, name string) {
	writes, stored := make(chan struct{}), make(chan struct{})
	reports := sync.OnceFunc(func() { close(writes) })
	logsIn := sync.OnceFunc(func() { close(stored) })
	says.after, wants.after = &op{over: writes}, &op{over: stored}
	again.over, wants.over = nil, make(chan struct{})

	waits := sync.OnceFunc(func() {
		reports()
		fd.letGo("the report comes first", func() bool {
			nv, ok := fd.srv.State().GetNodeByID(says.node)

			return !ok || nv.GivenName() == name
		})
	})
	fd.faults.stores = func() {
		if inCall("(*State).HandleNodeFromPreAuthKey(") {
			waits()
		}
	}

	again.login.pauses = func() {
		logsIn()
		fd.letGo("another login comes first", wants.isOver)
	}

	run := again.run
	again.run = func() {
		// It may be refused before any of this.
		defer reports()
		defer logsIn()

		run()
	}
}

// isOver reports whether o, which others wait for, is done.
func (o *op) isOver() bool {
	select {
	case <-o.over:
		return true
	default:
		return false
	}
}

// letGo lets others go on until done, for a while: a whole write and the reads after it
// pass in it. What it lets go may wait for it, and then nobody else passes a point.
func (fd *frontDoor) letGo(point string, done func() bool) {
	const stuck = 20

	alone := 0

	for range 400 {
		if done() || alone == stuck {
			return
		}

		passed := fd.passed.Load()
		fd.sched.GiveWay(point)

		alone++

		if fd.passed.Load() != passed {
			alone = 0
		}
	}
}

// namesFail draws that the database refuses the first row of a name that memory serves
// already, and reports whether it does.
func (fd *frontDoor) namesFail() bool {
	if !fd.patient || fd.faults != nil || uniform(fd.t, 4, "the rows fail") == 0 {
		return false
	}

	fd.faults = &fdFaults{fails: true, failsNodes: true, servedFirst: true}
	fd.faults.writes.Store(1)

	// The server soon tries again, and the last is all until the race is over: only then
	// a stop finds the rows as the refusal left them.
	more := []int64{0, 3, math.MaxInt64, math.MaxInt64, math.MaxInt64}
	fd.faults.more.Store(more[uniform(fd.t, len(more), "how many more")])

	return true
}

// sureLogin is a login of u with a new client on n's device, by a key that is good.
func (fd *frontDoor) sureLogin(
	at string,
	n policymodel.Node,
	u policymodel.User,
) *loginOp {
	fd.goodKey = true
	defer func() { fd.goodKey = false }()

	return fd.loginOf(at, n, fd.mint(at, u, nil), true)
}

// keeps reports whether n's client has its login, under the node key that n has.
func (fd *frontDoor) keeps(n policymodel.Node) bool {
	nd, k := fd.nodes[n.ID], fd.keys[n.ID].node

	return !k.IsZero() && !nd.loggedOut && !n.Expired &&
		nd.tc.Persist().PrivateNodeKey.Public() == k
}

// oneNodeKey has two clients log in at once under one node key that the server does not
// know: those of one device, as of a client that runs twice, or of two, the second on a
// copy of the first one's state. Or one comes under the node key that a client has. Of
// two devices only the first gets in; on one, who logs in last has the key.
func (fd *frontDoor) oneNodeKey(at string) ([]*op, policymodel.Node) {
	if len(fd.w.Topology.Users) == 0 || !fd.comes(5, "one node key") {
		return nil, policymodel.Node{}
	}

	if ops, n := fd.leavesItsKey(at); ops != nil {
		return ops, n
	}

	n, _ := fd.pick(
		"one node key on",
		func(policymodel.Node, *fdNode) bool { return true },
	)
	p := persist.Persist{PrivateNodeKey: key.NewNode()}
	has := fd.nodes[n.ID].tc.Persist().PrivateNodeKey

	known := !has.IsZero() && rapid.Bool().Draw(fd.t, "a client has it")
	copied := rapid.Bool().Draw(fd.t, "on another device")

	var ops []*op

	i := slices.IndexFunc(fd.waits, func(w *fdWait) bool {
		return !w.shared.IsZero() && fd.nodes[w.nodes[0]] != nil
	})
	// Its login takes the key from the stream of the one that comes now.
	known = known && (i < 0 || uniform(fd.t, 3, "though a login waits") == 0)

	switch {
	case known:
		p.PrivateNodeKey = has
	case i >= 0:
		// A person has yet to answer the login of the other.
		n, _ = fd.w.Topology.Node(fd.waits[i].nodes[0])
		p.PrivateNodeKey = fd.waits[i].shared
		fd.run.tally.step("one node key: the other login waits")
	default:
		ops = append(ops, fd.sharing(at, n, nil, p, false))
	}

	ops = append(ops, fd.sharing(at, n, nil, p, copied))

	fd.run.tally.step(fmt.Sprintf(
		"one node key: a client has it %t, on another device %t",
		known,
		copied,
	))

	return ops, n
}

// losesItsKey has the client of a node log out whose node key one of ops, a login of
// another client, brings along, nil for none: the node that has the key by then ends.
func (fd *frontDoor) losesItsKey(ops []*op) *op {
	for _, o := range ops {
		if o.login == nil || o.login.client == nil {
			continue
		}

		k := o.login.client.Persist().PrivateNodeKey
		if k.IsZero() {
			continue
		}

		n, held := fd.holder(k.Public())
		if !held || fd.nodes[n.ID].tc == o.login.client {
			continue
		}

		// One that logged out by itself has no key to send.
		has := fd.nodes[n.ID].tc.Persist()
		if !has.PrivateNodeKey.Equal(k) {
			continue
		}

		if !rapid.Bool().Draw(fd.t, "who has its key logs out") {
			return nil
		}

		fd.run.tally.step("a logout beside a login that brings its node key along")

		tc := fd.sibling(fd.nodes[n.ID].tc, has)

		o := fd.logoutOp(
			"a stale logout",
			n.ID,
			tc,
			k.Public(),
			tc.LogoutAndDisconnect,
		)
		o.machine, o.node = n.Machine(), n.ID

		return o
	}

	return nil
}

// leavesItsKey has the user of a node log in on its device under a new node key, and at
// once another user under the one that the node has: if in that order, the old stream goes
// on while its key is another node's.
func (fd *frontDoor) leavesItsKey(at string) ([]*op, policymodel.Node) {
	if len(fd.w.Topology.Users) < 2 || !rapid.Bool().Draw(fd.t, "a node leaves its key") {
		return nil, policymodel.Node{}
	}

	n, some := fd.pick("leaves its key", func(n policymodel.Node, nd *fdNode) bool {
		_, owned := fd.w.Topology.User(n.User)

		return owned && !n.Tagged() && !nd.tc.Persist().PrivateNodeKey.IsZero()
	})
	if !some {
		return nil, n
	}

	owner, _ := fd.w.Topology.User(n.User)
	others := slices.DeleteFunc(
		slices.Clone(fd.w.Topology.Users),
		func(u policymodel.User) bool { return u.ID == n.User },
	)
	other := others[uniform(fd.t, len(others), "who takes it")]
	p := persist.Persist{PrivateNodeKey: fd.nodes[n.ID].tc.Persist().PrivateNodeKey}

	fd.run.tally.step("one node key: its node leaves it as another takes it")

	late := !fd.nodes[n.ID].loggedOut &&
		rapid.Bool().Draw(fd.t, "its client logs out late")
	fd.goodKey = late
	leaves := fd.loginOf(at, n, fd.mint(at, owner, nil), true).op
	takes := fd.sharing(at, n, fd.mint(at, other, nil), p, false)
	fd.goodKey = false

	if late {
		out := fd.logsOutLate(n, leaves, takes)

		return []*op{out, leaves, takes}, n
	}

	if rapid.Bool().Draw(fd.t, "once the first is in") {
		leaves.over, takes.after = make(chan struct{}), leaves
	}

	return []*op{leaves, takes}, n
}

// comesFirst has a login on n's device wait for a person, and another client come under
// its node key meanwhile, which then streams: the race, which answers such a login
// before any other, takes the key from that stream.
func (fd *frontDoor) comesFirst(at string, n policymodel.Node) {
	if len(fd.waits) >= fdWaits || uniform(fd.t, 5, "a login comes first") > 0 ||
		!slices.ContainsFunc(fd.w.Topology.Users, fd.loginUser) {
		return
	}

	w := fd.loginWait(at, n, true)
	// The server may stop meanwhile, and forget it.
	fd.waits = append(fd.waits, w)
	ops := []*op{fd.sharing(at, n, nil, persist.Persist{PrivateNodeKey: w.shared}, false)}
	fd.faults = nil

	fd.orders(at, ops, nil, n.ID)
	fd.afterRace(at, ops, nil)

	// Nothing stores a node without a stream again, once a login took its key.
	on, held := fd.holder(w.sharedKey())
	if held && fd.patient && rapid.Bool().Draw(fd.t, "its client goes away") {
		fd.setOnline(at, "end", policymodel.SetOnline{ID: on.ID, Online: false})
		fd.quiet(at)
		fd.model()
	}

	fd.run.tally.step(fmt.Sprintf(
		"one node key: a login comes first, held %t, streams %t",
		held,
		fd.streamsUnder(w.shared),
	))
}

// sharing is a login of a new client on n's device, or on a new one, that has the login
// p, as another client does. It comes with auth key k, or as drawn for nil.
func (fd *frontDoor) sharing(
	at string,
	n policymodel.Node,
	k *fdNode,
	p persist.Persist,
	copied bool,
) *op {
	l := fd.loginOf(at, n, k, true)
	l.shares, l.held = true, p.PrivateNodeKey.Public()
	// What each reports is then the same, whichever node has the key.
	l.host, l.tags = fd.nodes[n.ID].host, nil
	l.client = fd.sibling(fd.nodes[n.ID].tc, p)
	l.op.client, l.op.begins = l.client, l.begins
	l.op.machine, l.op.node = n.Machine(), n.ID

	if copied {
		l.client.machineKey = key.NewMachine()
		l.near = policymodel.Node{Client: n.Client, Announced: n.Announced}
		l.op.machine, l.op.node, l.op.newDevice = 0, 0, true
	}

	return l.op
}

// thenReports ends the login, and starts its client's report.
func (l *loginOp) thenReports() {
	l.op.ends()
	l.op.then = &op{
		name: "its report", client: l.client, apply: l.reports,
		machine: l.op.machine, newDevice: l.op.machine == 0,
		turn: l.op.turn, unsure: l.op.unsure,
		failed: func() error { return l.err },
		again:  l.reportsAgain,
		undone: l.callsHolder,
		// It can come between the two moments of another login of the device.
		renames: true,
	}
	l.op.then.retry = l.fd.storesOf(l.op.then, l.client)
	l.op.then.starts()
}

func (l *loginOp) run() {
	fd := l.fd

	hi := fd.loginHostinfo(l.near, l.tags)
	hi.Hostname = l.host

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	var (
		approve func(string) error
		secret  string
	)

	flags := controlclient.LoginInteractive
	if !l.held.IsZero() {
		flags = controlclient.LoginDefault
	}

	switch {
	case l.key != nil:
		secret = l.key.Key
		if l.mistyped != nil {
			secret = l.mistyped(secret)
		}
	case l.claims != nil:
		approve = func(authID string) error {
			if l.stranger != nil {
				var err error

				l.wrong, err = l.stranger.comes(fd, authID)
				if err != nil || l.wrong != "" {
					return err
				}
			}

			fd.idp.SetUserInfo(l.info)
			fd.idp.SetClaims(l.claims)

			return DriveOIDCLogin(
				fd.tb,
				fd.srv,
				fd.idp,
				authID,
				func(page, token string) {
					if l.meddler != nil {
						l.wrong = l.meddler.comes(fd, page, token)
					}
				},
			)
		}
	case l.byID:
		approve = l.answersInV0
	default:
		approve = func(authID string) error {
			if l.rejects {
				return fd.send(
					http.MethodPost,
					"/api/v1/auth/reject",
					map[string]any{"authId": authID},
					nil,
				)
			}

			return fd.approveAs(l.user, authID)
		}
	}

	l.opened = l.url != ""

	if k := l.client.Persist().PrivateNodeKey; l.url == "" && l.key == nil &&
		!k.IsZero() {
		l.names = k.Public()

		if nv, ok := fd.srv.State().GetNodeByNodeKey(l.names); ok {
			l.replaces = nv.ID()
		}
	}

	if answers := approve; answers != nil {
		approve = func(authID string) error {
			l.opened, l.authID = true, authID

			err := answers(authID)
			l.approved, l.answered = err == nil && !l.rejects, err == nil
			fd.asksMade.answers(authID, err)

			if l.comesTooLate(authID, err) {
				l.person, err = err, nil
			}

			return err
		}
	}

	attempts := len(l.client.RegisterAttempts())

	// told is the turn, and the moment, between the answer and the report.
	var (
		told   int64
		toldAt time.Time
	)

	l.client.onTold = l.thenReports
	if l.key != nil && !l.shares && !l.retags {
		l.client.onTold = func() { told, toldAt = l.op.turn.Add(2)-1, time.Now() }
	}

	if l.pauses != nil {
		told := l.client.onTold
		l.client.onTold = func() {
			told()
			l.pauses()
		}
	}

	if !l.asks.IsZero() {
		l.client.asks = fdFiner(l.asks)
	}

	defer func() { l.client.onTold, l.client.asks = nil, time.Time{} }()

	if l.url != "" {
		l.err = l.client.resumeLogin(ctx, l.url, approve)
	} else {
		l.err = l.client.login(
			ctx,
			l.client.Persist(),
			secret,
			flags,
			hi,
			approve,
			false,
		)
	}

	l.told = l.client.told
	l.said = answeredSince(l.client, attempts)
	l.op.saw = fmt.Sprintf("let in %t, %+v, %v", l.told != nil, l.said, l.err)

	if l.told != nil {
		l.op.saw += " under " + l.told.PrivateNodeKey.Public().ShortString()
	}

	// Whether it may be told of a node goes by both.
	l.op.saw += " of machine " + l.client.MachineKey().ShortString()
	if !l.held.IsZero() {
		l.op.saw += " with node key " + l.held.ShortString()
	}

	// The report after a login with a key says what the login did, and counts
	// apart only once its answer is lost, or if another report says another host name.
	if l.op.then == nil && l.told != nil && (l.parts || l.op.lostWith(l.err)) {
		l.thenReports()
		l.toldAt(toldAt, told)
	}
}

// toldAt has the login end at the turn told, with its answer, and its report come after
// that and whoever looked.
func (l *loginOp) toldAt(at time.Time, told int64) {
	l.op.at.To, l.op.answered, l.op.ended = at, told, told

	if o := l.looks; o != nil {
		at, told = o.at.To, o.answered
	}

	r := l.op.then
	r.at.From, r.sent, r.began = at, told+1, told+1
}

// answersInV0 has an administrator read the waiting login authID and answer it.
func (l *loginOp) answersInV0(authID string) error {
	path := "/api/headscale/v0/auth-requests/" + authID

	var got apiv0.AuthRequest

	err := l.fd.send(http.MethodGet, path, nil, &got)
	if err != nil {
		return err
	}

	if got.Kind != apiv0.AuthRequestRegistration || got.Hostname != l.host {
		l.wrong = fmt.Sprintf("v0 says of the login of %q: %+v", l.host, got)
	}

	if l.rejects {
		return l.fd.send(http.MethodPost, path+"/reject", nil, nil)
	}

	return l.fd.send(
		http.MethodPost,
		path+"/register",
		map[string]any{"userId": strconv.FormatUint(uint64(l.user.ID), 10)},
		nil,
	)
}

// approveAs completes the login authID as u, as [frontDoor.approveNow] does
// without its notes.
func (fd *frontDoor) approveAs(u policymodel.User, authID string) error {
	if !u.OIDC() {
		return fd.send(
			http.MethodPost,
			"/api/v1/auth/register",
			map[string]any{"authId": authID, "user": u.Name},
			nil,
		)
	}

	id, err := types.AuthIDFromString(authID)
	if err != nil {
		return err
	}

	_, err = fd.srv.State().
		HandleNodeFromAuthPath(id, types.UserID(u.ID), nil, util.RegisterMethodOIDC)

	return err
}

func (l *loginOp) apply(m *frontDoor) func(*frontDoor) string {
	judge := l.outcome(m)

	return func(m *frontDoor) string { return cmp.Or(l.wrong, judge(m)) }
}

// outcome is what l does to m, and what is wrong with how it ended.
//
//nolint:gocyclo // one branch per way a login ends
func (l *loginOp) outcome(m *frontDoor) func(*frontDoor) string {
	near := l.near
	machine := near.Machine()

	var k *fdKey
	if l.key != nil {
		k = m.authKeys[l.key.keyID]
	}

	if k != nil && k.worksAt(l.op.at.From, l.err) {
		still := *k
		// It had not ended before, or that end would stand.
		still.over, still.expiry = statemodel.Window{}, time.Time{}
		k = &still

		// No later login has it.
		defer m.keyEnded(l.key.keyID)
	}

	// It is as unknown as one that was deleted.
	if l.mistyped != nil {
		unknown := *k
		unknown.gone = true
		k = &unknown
	}

	// A person can answer it all the same if the server did not know that it was.
	if f, over := m.letIn(l); over &&
		(!l.answered || f.op == nil || !f.op.lost) {
		return l.comesIn(m, f)
	}

	if l.answered || l.told != nil {
		m.over = append(slices.Clone(m.over), l)
	}

	n, some := m.holder(l.held)
	switch {
	case l.keyInDoubt(m):
		m.notes(l.op, "refused, a login without an answer may have its node key")

		return func(*frontDoor) string { return l.judgeRefused(true, false) }
	case !some || l.rekeyed(m):
	case n.Machine() != machine:
		m.notes(
			l.op,
			fmt.Sprintf("refused, n%d of another device has its node key", n.ID),
		)

		_, there := m.w.Topology.User(l.user.ID)

		return func(*frontDoor) string { return l.judgeRefused(true, !there) }
	case !l.opened && (!m.expired(n) || l.woke(m.nodes[n.ID].life) ||
		refusesSooner(l.err) && m.endsAt(n.ID, l.op.at.From)):
		m.notes(l.op, fmt.Sprintf("starts n%d again", n.ID))

		return l.wakes(m, n)
	}

	gone := l.nobody(m)
	out := loginOutcome{refused: true}

	forgotten := l.wait != nil && l.wait.lost
	if !gone && !l.rejects && !forgotten {
		m.beforeRename(l.op, l.user.ID, func() {
			out = m.beforeRetag(l.op, func() loginOutcome {
				return m.loginOutcome(machine, l.user, k, l.tags)
			})
		})
		// Of a user's own node it stays, as [frontDoor.loginOutcome] has it.
		if was, own := m.w.Topology.Node(out.id); l.byID && (!own || was.Tagged()) {
			out.method = util.RegisterMethodCLI
		}
	}

	// The follow-up of a login left open is answered first as the start of the node
	// that has its node key by then, whatever the person says to the login.
	if out.refused && l.told != nil && some && !l.rekeyed(m) &&
		(!m.expired(n) || m.endsAt(n.ID, l.op.at.From)) {
		m.notes(l.op, fmt.Sprintf(
			"refused, %s, and told that it is n%d",
			l.refusedFor(k, gone),
			n.ID,
		))

		return l.wakes(m, n)
	}

	if l.tooLate() {
		return func(*frontDoor) string {
			return fmt.Sprintf(
				"%s is let in, and the person who answers it is told %v",
				l.op.name,
				l.person,
			)
		}
	}

	if out.refused {
		m.notes(l.op, "refused, "+l.refusedFor(k, gone))

		return func(*frontDoor) string { return l.judgeRefused(false, gone) }
	}

	id := out.id
	did := "takes"

	m.beforeRename(l.op, l.user.ID, func() {
		if id == 0 {
			id = l.join(m, near, out)
			did = "makes"
		} else {
			l.renew(m, out)
		}
	})
	m.notes(l.op, fmt.Sprintf("%s n%d%s", did, id, l.with()))

	l.holds(m, id)

	// It is answered at some moment after it took the node, all at once, with
	// what the node is by then, while it is its own.
	seen := l.answers(m, id)

	l.op.node = id

	l.deadline(m, id)

	return func(m *frontDoor) string { return l.judge(m, id, seen) }
}

// deadline has node id, which the login took, expire when the login says: node.expiry's
// deadlines come from the lives; a token's, and one that the client asks for, only from
// here.
func (l *loginOp) deadline(m *frontDoor, id types.NodeID) {
	if life := &m.nodes[id].life; (l.byToken() || !l.asks.IsZero()) &&
		life.Expiry.Set && !life.NoExpiry {
		m.editModel(policymodel.SetDeadline{ID: id, At: life.Expiry.At.From})
	}
}

// looksUp has l know whom the name reaches that an administrator approves it by: the
// server asks that first, and has the user by ID from then on, whatever becomes of
// the name.
func (l *loginOp) looksUp(m *frontDoor) {
	l.user = m.goesBy(*l.named)
	l.op.user = l.user.ID
	l.found = m.loginUser(l.user)
}

// approvedBy has the login be one that an administrator approves by l.user's name.
func (l *loginOp) approvedBy() { l.named, l.op.first = new(l.user), l.looksUp }

// nobody reports whether m has no such user as logs in, and tells l who does.
func (l *loginOp) nobody(m *frontDoor) bool {
	// Who the login is of may be gone by now.
	u, there := m.w.Topology.User(l.user.ID)
	l.as = u.ID

	return l.key == nil && (!there || l.named != nil && !l.found)
}

// answers has m tell l, each time something changes, what its client could be
// told as the holder of node id, and whether the node's key has ended: until the
// first operation that was sent once the client had its answer.
func (l *loginOp) answers(m *frontDoor, id types.NodeID) *loginSeen {
	seen := &loginSeen{}
	over := false

	m.watch = append(m.watch, func(o *op) {
		n, ok := m.w.Topology.Node(id)
		seen.there = ok

		if over = over || l.op.before(o); over {
			return
		}

		if !ok || m.nodes[id].tc != l.client {
			seen.left = true
		}

		if k := l.holding(); !ok || !m.holds(id, k) {
			seen.rekeyed = true
		}

		by, held := m.holder(l.holding())
		if held && by.Machine() != l.near.Machine() {
			seen.elsewhere = true
		}

		if ok && m.nodes[id].tc == l.client && (n.Expired ||
			!n.Deadline.IsZero() && !n.Deadline.After(l.op.at.To)) {
			seen.expired = true
		}

		if !ok || l.told == nil || !m.holds(id, l.told.PrivateNodeKey.Public()) {
			return
		}

		a := answerOf(n)

		// A key works at the instant it expires, where the clock may stand.
		if !m.expired(n) || m.endsAt(id, l.op.at.From) {
			seen.was = append(seen.was, a)
		}

		// Who waits for a person is sent to log in again instead.
		if m.expired(n) && (l.key != nil || !l.held.IsZero()) {
			a.expired = true
			seen.was = append(seen.was, a)
		}
	})

	return seen
}

// answerOf is what the client of n is told of it.
func answerOf(n policymodel.Node) loginAnswer {
	a := loginAnswer{user: n.User, authorized: !n.Pending}
	if n.Tagged() {
		a.user = types.TaggedDevices.ID
	}

	return a
}

// loginSeen is what became of a login's node from the login to its answer.
type loginSeen struct {
	// was are the answers it could be told.
	was []loginAnswer
	// expired: its key came to its end, and the client must start over.
	expired bool
	// left: the node was gone or another client's; rekeyed: under another key.
	// elsewhere: a node of another device had its key.
	left, rekeyed, elsewhere bool
	// there is whether the operations of the order left the node.
	there bool
}

// collected reports whether node id is gone though no operation took it: the
// collector did, at a moment nobody knows.
func (s *loginSeen) collected(m *frontDoor, id types.NodeID) bool {
	_, there := m.w.Topology.Node(id)

	return s.there && !there
}

// holding is the node key the login's client has.
func (l *loginOp) holding() key.NodePublic {
	if l.told != nil {
		return l.told.PrivateNodeKey.Public()
	}

	return l.held
}

// wakes is the start of node n's client under the node key it has: no login,
// whoever's key it sends, which is neither judged nor spent ([loginmodel] R8).
func (l *loginOp) wakes(m *frontDoor, n policymodel.Node) func(*frontDoor) string {
	l.op.node = n.ID

	// Its report came with the answer, and says all that this client is: the node may be
	// that of a login whose own client never reported. A start that sends an auth key
	// says it as it asks, before any report; one that sends none does not.
	reported := l.told != nil && l.err == nil && l.op.then == nil
	if reported || l.told != nil && l.key != nil {
		m.rehosted(l.op, n.ID, l.host)

		if l.key != nil {
			m.nodes[n.ID].bare = nil
		}

		l.describes(m, n.ID)
	}

	if reported {
		m.heardOf(n.ID)
		m.keys[n.ID] = fdKeys{node: m.keys[n.ID].node, disco: l.client.discoKey}
	}

	seen := l.answers(m, n.ID)
	refused := refusesSooner(l.err)

	if !l.asks.IsZero() && m.asksExpiry(n, l.asks, l.op.at.From, refused) != refused {
		return func(*frontDoor) string {
			return fmt.Sprintf(
				"%s: n%d asks for the expiry %v: %v",
				l.op.name,
				n.ID,
				l.asks,
				l.err,
			)
		}
	}

	// The server arms the collector anew: of another client under the node key,
	// [frontDoor.collect] sees nothing.
	if arm := m.armed[n.ID]; !refused && l.op.at.To.After(arm.at) {
		arm.at = l.op.at.To
		m.armed[n.ID] = arm
	}

	if reported && !slices.Equal(m.nodes[n.ID].asked, l.tags) {
		m.asks(n.ID, l.tags, l.op.at)
	}

	return func(m *frontDoor) string {
		if refused {
			return ""
		}

		if l.told != nil {
			return l.saidOne(seen.was)
		}

		// Another operation may have ended its key before it was answered.
		if l.err != nil && !seen.rekeyed && !seen.expired &&
			!seen.collected(m, n.ID) {
			return fmt.Sprintf("%s: n%d does not start: %v", l.op.name, n.ID, l.err)
		}

		return ""
	}
}

// goesBy is who an approval by u's name reaches: the one user of that name,
// whom it lets in as one the server made; u when there is none or several.
func (fd *frontDoor) goesBy(u policymodel.User) policymodel.User {
	var same []policymodel.User

	for _, o := range fd.w.Topology.Users {
		if o.Name == u.Name {
			same = append(same, o)
		}
	}

	if len(same) != 1 {
		return u
	}

	same[0].Provider = ""

	return same[0]
}

// begins has m note when the key of a restart has ended.
func (l *loginOp) begins(m *frontDoor) {
	l.lapsed, l.before = false, nil

	took, over := false, false
	see := func() {
		n, ok := m.holder(l.held)
		if !ok {
			return
		}

		if m.expired(n) {
			l.lapsed = true
		}

		// A key that ended by now may have been good when the server looked. Another
		// device is never told whose node has it. After its login the client is told of
		// the node that has its key as it asks, which another login may have given it.
		if l.shares && l.key == nil && (!took || !l.rekeyed(m)) &&
			n.Machine() == l.near.Machine() &&
			(!m.expired(n) || m.endsAt(n.ID, l.op.at.From)) {
			l.before = append(l.before, answerOf(n))
		}
	}

	see()

	m.watch = append(m.watch, func(o *op) {
		if over = over || l.op.before(o); over {
			return
		}

		if took = took || o == l.op; o.before(l.op) {
			l.before = nil
		}

		see()
	})
}

// keyInDoubt reports whether l was refused as a login of another device may have its
// node key: that one got no answer, and until the server knows what is stored of it
// nobody else gets the key.
func (l *loginOp) keyInDoubt(m *frontDoor) bool {
	page, ok := errors.AsType[*pageRefusedError](l.err)
	if l.told != nil || l.err == nil || (!ok || page.why != pageKeyInUse) &&
		!strings.Contains(l.err.Error(), state.ErrNodeKeyInUse.Error()) {
		return false
	}

	return slices.ContainsFunc(m.beside, func(p *op) bool {
		return p.login != nil && p.lost && p.login.held == l.held &&
			p.login.client.MachineKey() != l.client.MachineKey() &&
			p.began < l.op.ended
	})
}

// rekeyed reports whether the client, told that its key had ended, logged in
// under a new one: another operation may have made the old one good again
// between the two requests.
func (l *loginOp) rekeyed(m *frontDoor) bool {
	return l.lapsed &&
		(l.untold(m) || l.told != nil && l.told.PrivateNodeKey.Public() != l.held)
}

// renews reports whether the client sent another node key than the one it held, as one
// that is told that its key has ended does, whatever became of its login.
func (l *loginOp) renews(m *frontDoor) bool {
	return l.client != nil && slices.ContainsFunc(
		l.client.RegisterAttempts()[m.racers[l.client]:],
		func(r testcapture.RegisterAttempt) bool {
			return r.NodeKey != "" && r.NodeKey != l.held.ShortString()
		},
	)
}

// untold reports whether nobody told the client which node key it has, and it sent another
// than the one it held: which that is only its requests say, and it dropped it since.
func (l *loginOp) untold(m *frontDoor) bool { return l.told == nil && l.renews(m) }

// woke reports whether it started under its node key though life has the key
// end, at that very moment: a key is good until its deadline has passed, and a
// bubble's clock may stand still between the two.
func (l *loginOp) woke(life statemodel.Life) bool {
	return l.told != nil && l.told.PrivateNodeKey.Public() == l.held &&
		life.Expiry.Set && !life.Expiry.At.To.Before(l.op.at.From)
}

// contenders are the users who may take over several nodes of machine: which
// one a login takes is then a choice.
func (fd *frontDoor) contenders(machine types.NodeID) []policymodel.User {
	w := fd.loginWorld(machine)

	return slices.DeleteFunc(
		slices.Clone(fd.w.Topology.Users),
		func(u policymodel.User) bool {
			may := 0

			for _, n := range w.Nodes {
				if w.MayTake(loginWho(u.ID), n) {
					may++
				}
			}

			return may < 2
		},
	)
}

// contest makes a device's nodes ones a user has the choice of: another user
// logs in on a user's device, whose older node an administrator then gives a tag
// the newcomer owns.
func (fd *frontDoor) contest(at string) {
	n, ok := fd.pick("to contest", func(n policymodel.Node, _ *fdNode) bool {
		return !n.Tagged() && len(fd.strangers(n)) > 0
	})
	if !ok {
		return
	}

	us := fd.strangers(n)
	u := us[uniform(fd.t, len(us), "contender")]
	fd.joinProfile(at, n, []policymodel.User{u})
	fd.quiet(at)
	fd.elect()

	if t, ok := fd.renewableTag(at, u); ok {
		if _, there := fd.w.Topology.Node(n.ID); there {
			fd.edit(at, policymodel.Retag{ID: n.ID, Tags: []int{t}}, nil)
		}
	}

	fd.quiet(at)
	fd.elect()
}

// holds has the login's client hold node id, and whoever held it before, or
// that client's node before, no more.
//
//nolint:gocyclo // one branch per answer that a login gets
func (l *loginOp) holds(m *frontDoor, id types.NodeID) {
	m.nodes[id].unknownKey, m.nodes[id].madeKey = l.told == nil, false

	// Its answer lost, the node has the key the client made for it, which no
	// client knows: the server alone can say it, unless another took the node
	// since. Its disco key comes with its client's reports.
	if l.op.lost {
		m.keys[id] = fdKeys{disco: m.keys[id].disco}

		// One that another client has too is known, and that client's login is a start
		// of the node, whoever takes it later.
		nv, ok := l.fd.srv.State().GetNodeByID(id)

		switch {
		case l.shares && !l.renews(m):
			m.nodes[id].unknownKey = false
			m.keys[id] = fdKeys{node: l.held, disco: m.keys[id].disco}
		case ok && m.registered(l.client, nv.NodeKey()):
			m.keys[id] = fdKeys{node: nv.NodeKey(), disco: m.keys[id].disco}
		}
	}

	// Who takes it next logs this client out.
	if l.losesKey() {
		m.keys[id] = fdKeys{node: l.held, disco: m.keys[id].disco}
	}

	if l.told != nil {
		m.toldOf(l.told.PrivateNodeKey.Public(), id)

		// Whoever held the node before holds nothing now.
		was := m.keys[id].disco
		m.keys[id] = fdKeys{
			node:  l.told.PrivateNodeKey.Public(),
			disco: l.client.discoKey,
		}

		// The report brings it, if that counts apart, and one turned away brings none.
		if l.op.then != nil || l.turnedAway() {
			m.keys[id] = fdKeys{node: m.keys[id].node, disco: was}
		}
	}

	startsOver := l.told == nil && !l.op.lost && errors.Is(l.err, errLoginStartedOver)
	if startsOver {
		// It took the node, and was not told under which key; one that is gone
		// since had a key nobody knows.
		was, disco := m.keys[id].node, m.keys[id].disco
		m.keys[id] = fdKeys{disco: disco}

		// The login itself was a contact; no report follows it that fd would
		// note, so the node keeps it when fd adopts the order.
		m.spoke[id], m.nodes[id].contact = true, time.Now()

		// Under the key it had before, its old client took it back since.
		nv, ok := l.fd.srv.State().GetNodeByID(id)

		switch {
		case l.shares && !l.renews(m):
			m.keys[id] = fdKeys{node: l.held, disco: disco}
		case ok && nv.NodeKey() != was:
			later := m.finishesKey(l.client, nv.NodeKey())
			if !later {
				m.sentKey(nv)
			}

			// The login of the client that sent it brings it, after this one.
			if later ||
				!m.registered(l.client, nv.NodeKey()) && m.sentByAny(nv.NodeKey()) {
				m.nodes[id].madeKey = true
				m.keys[id] = fdKeys{disco: disco}

				break
			}

			m.keys[id] = fdKeys{node: nv.NodeKey(), disco: nv.DiscoKey()}
		}
	}

	nd := m.nodes[id]
	nd.loggedOut = l.op.lost || startsOver

	// A client whose login got no answer tries again under the same key, and holds
	// it once that one is answered, whichever of the two is stored last. One that
	// shares its key does not: nobody has it try again.
	if holds := l.client.Persist().PrivateNodeKey; l.op.lost && !l.shares &&
		!holds.IsZero() {
		nv, ok := l.fd.srv.State().GetNodeByID(id)
		nd.loggedOut = !ok || nv.NodeKey() != holds.Public()
	}

	switch {
	case l.op.then != nil || l.op.lost || startsOver:
	case l.turnedAway(), l.losesKey():
		// The login was a contact; the report left its address at most.
		m.spoke[id] = true
		m.called(id)
	default:
		m.heardOf(id)
	}

	// Its own stream ended with the login, and the node it was before is
	// nobody's client now.
	for other, o := range m.nodes {
		o.extras = slices.DeleteFunc(
			slices.Clone(o.extras), func(tc *TestClient) bool { return tc == l.client },
		)

		if other != id && o.tc == l.client {
			// Every order tried has the same one: a client costs timers.
			if l.left == nil {
				l.left = l.fd.sibling(o.tc, persist.Persist{})
			}

			o.tc, o.loggedOut = l.left, true
		}
	}

	l.takesKey(m, id)

	// The stream of the client it took the node from goes on, under a key
	// nobody holds.
	if nd.tc != l.client {
		nd.extras = append(nd.extras, nd.tc)

		if _, streams := m.streamed[nd.tc]; streams {
			if m.onward == nil {
				m.onward = map[*TestClient]types.NodeID{}
			}

			m.onward[nd.tc] = id
		}
	}

	nd.tc, nd.asked = l.client, l.tags
}

// toldOf notes that an answered login gave node key k to node id.
func (fd *frontDoor) toldOf(k key.NodePublic, id types.NodeID) {
	if fd.whose == nil {
		fd.whose = map[key.NodePublic]types.NodeID{}
	}

	fd.whose[k] = id
}

// names has what it returns hold a server that started since to the names that memory or
// the rows have now: a start gives a node another one only if two rows have one name,
// which no write may leave behind.
func (fd *frontDoor) names() func(at string) {
	rows, err := fd.srv.State().DB().ListNodes()
	if err != nil {
		fd.t.Fatalf("the rows of a server about to stop: %v", err)
	}

	// The name of the row may come back only if the server may lose something, or did not
	// know yet what is stored of the node.
	had := map[types.NodeID][]string{}

	for _, row := range rows {
		if fd.loses && !fd.losesDoubted || fd.heldAtStop[row.ID] {
			had[row.ID] = append(had[row.ID], row.GivenName)
		}
	}

	for _, nv := range fd.srv.State().ListNodes().All() {
		had[nv.ID()] = append(had[nv.ID()], nv.GivenName())
	}

	return func(at string) {
		for _, nv := range fd.srv.State().ListNodes().All() {
			was := had[nv.ID()]
			if len(was) > 0 && (!fd.losesDoubted || !fd.heldAtStop[nv.ID()]) &&
				!slices.Contains(was, nv.GivenName()) {
				fd.t.Fatalf(
					"%s: the start names n%d %s, which had %v",
					at,
					nv.ID(),
					nv.GivenName(),
					was,
				)
			}
		}
	}
}

// sameNodes holds each node key to the node that the last answered login gave it, or to
// none, once that node is deleted. No order of a race and no fault excuses another, nor
// does a start: whoever polls under that key is then that other node, and its user.
func (fd *frontDoor) sameNodes(at string) {
	for id, k := range fd.keys {
		if !k.node.IsZero() && !fd.nodes[id].unknownKey {
			fd.toldOf(k.node, id)
		}
	}

	for k, id := range fd.whose {
		nv, ok := fd.srv.State().GetNodeByNodeKey(k)
		if !ok || nv.ID() == id {
			continue
		}

		// A login without an answer may have given it to that one.
		if nd := fd.nodes[nv.ID()]; nd != nil && nd.unknownKey {
			continue
		}

		fd.t.Fatalf(
			"%s: node key %s is that of n%d by the last answer, and is n%d's of %s now",
			at,
			k.ShortString(),
			id,
			nv.ID(),
			nv.Owner().Name(),
		)
	}
}

// takesKey has the node that had the node key of the login, which took or made node id,
// lose it: it gets one that no client has, and stays as it is until its user logs in.
func (l *loginOp) takesKey(m *frontDoor, id types.NodeID) {
	// It took the node under the key that it sent last, which no other node had.
	if l.untold(m) {
		return
	}

	for other, o := range m.nodes {
		if other == id || !l.shares || m.keys[other].node != l.holding() {
			continue
		}

		m.keys[other] = fdKeys{disco: m.keys[other].disco}
		// Until a login gives it a key, a read may show the one that the server made,
		// of a node that is gone since too. One that the server has under the key
		// still got it back: this order is wrong without a later login that did.
		o.madeKey = true

		// One that a client sent is of a login after this one, which gives it.
		nv, ok := l.fd.srv.State().GetNodeByID(other)
		if ok && nv.NodeKey() != l.holding() && !m.sentByAny(nv.NodeKey()) {
			m.keys[other] = fdKeys{node: nv.NodeKey(), disco: m.keys[other].disco}
		}

		// So do the streams that other clients of the node left open under that key.
		// Those under a key before it may end with them.
		for tc, id := range m.onward {
			if id != other {
				continue
			}

			delete(m.onward, tc)

			if m.streamed[tc] == l.holding() {
				m.keyless = append(slices.Clone(m.keyless), tc)
			}
		}

		if l.left == nil {
			l.left = l.fd.sibling(o.tc, persist.Persist{})
		}

		// It was this login's own client: the node has the new one already, which has
		// no stream to go on with, and is not to be closed as one that has.
		if o.tc != l.left {
			o.extras = append(slices.Clone(o.extras), o.tc)
			m.keyless = append(slices.Clone(m.keyless), o.tc)
		}

		m.moved = append(m.moved, l)

		if n, ok := m.w.Topology.Node(other); ok {
			m.steps = append(m.steps, fmt.Sprintf(
				"a node key taken: its client streams %t",
				!n.Offline,
			))
		}

		o.tc, o.loggedOut = l.left, true

		m.notes(l.op, fmt.Sprintf("takes the node key of n%d", other))
	}
}

// streamsEnd is the stream that goes on or ends other than this model has it, or "".
// Another node's login that takes a live node key ends the stream of the node that had
// it: that is ours, and not recorded.
func (fd *frontDoor) streamsEnd() string {
	for _, tc := range fd.keyless {
		if tc.Polling() {
			k := tc.Persist().PrivateNodeKey.Public()

			// Zero for none.
			var has types.NodeID
			if nv, ok := fd.srv.State().GetNodeByNodeKey(k); ok {
				has = nv.ID()
			}

			return fmt.Sprintf(
				"the stream of a node goes on under a node key it lost: %s, which n%d has",
				k.ShortString(),
				has,
			)
		}
	}

	for tc, id := range fd.onward {
		if fd.nodes[id] != nil && !tc.Polling() {
			return fmt.Sprintf(
				"the stream of n%d ends, whose own login alone gave it another node key: %v",
				id,
				tc.PollErr(),
			)
		}
	}

	return ""
}

// goOn holds the streams that go on under a node key that their node left to all that a
// new one of the node is given.
func (fd *frontDoor) goOn(at string) {
	snap := fd.srv.State().Snapshot()

	for tc, id := range fd.onward {
		if fd.nodes[id] == nil {
			continue
		}

		fd.run.tally.step(fmt.Sprintf(
			"a stream goes on after its node's own login: the key is another's %t",
			fd.taken(fd.streamed[tc], id),
		))

		d := policymodel.NetmapDiff(tc.Netmap(), freshNetmap(fd, snap, id, tc.Persist()))
		if d != "" {
			fd.t.Fatalf(
				"%s: n%d has a new node key by its own login, and its old stream holds other than a new one is given: %s",
				at,
				id,
				d,
			)
		}
	}
}

// taken reports whether another node than id has node key k.
func (fd *frontDoor) taken(k key.NodePublic, id types.NodeID) bool {
	nv, ok := fd.srv.State().GetNodeByNodeKey(k)

	return ok && nv.ID() != id
}

// registered reports whether tc sent node key k in a login of the race.
func (fd *frontDoor) registered(tc *TestClient, k key.NodePublic) bool {
	return slices.ContainsFunc(
		tc.RegisterAttempts()[fd.racers[tc]:],
		func(r testcapture.RegisterAttempt) bool { return r.NodeKey == k.ShortString() },
	)
}

// sentByAny reports whether a client sent node key k in a login of the race.
func (fd *frontDoor) sentByAny(k key.NodePublic) bool {
	for tc := range fd.racers {
		if fd.registered(tc, k) {
			return true
		}
	}

	return false
}

// sentKey holds the node key the server has for nv, which a login took in the
// race, to those its clients registered under meanwhile.
func (fd *frontDoor) sentKey(nv types.NodeView) {
	if fd.sentByAny(nv.NodeKey()) {
		return
	}

	fd.unsent = fmt.Sprintf(
		"n%d has node key %s, which no client of the race sent",
		nv.ID(),
		nv.NodeKey().ShortString(),
	)
}

// sibling is another client of tc's device, which holds the login p.
func (fd *frontDoor) sibling(tc *TestClient, p persist.Persist) *TestClient {
	c, err := idleClient(fd.tb, fd.srv, tc.Name+"-again", tc, p, &tailcfg.Hostinfo{
		BackendLogID: "frontdoor-sibling", Hostname: tc.saysOfItself.Hostname,
	})
	if err != nil {
		fd.t.Fatalf("a client of %s's device: %v", tc.Name, err)
	}

	return c
}

// byHand reports whether the login is an administrator's doing, which approves
// its device.
func (l *loginOp) byHand() bool {
	if l.key != nil {
		return l.fd.authKeys[l.key.keyID].preapproved
	}

	return !l.unseen && (l.byID || !l.user.OIDC())
}

// login is the login as the life of a node takes it: from n, tagged before or
// not.
func (l *loginOp) login(m *frontDoor, wasTagged, tagged bool) statemodel.Login {
	in := statemodel.Login{User: l.as, WasTagged: wasTagged, Tagged: tagged}
	if l.key != nil {
		in.Key, in.User = keyID(l.key.keyID), m.authKeys[l.key.keyID].maker
	}

	// oidc.use_expiry_from_token: "instead of node.expiry".
	if l.byToken() {
		//nolint:forcetypeassert // [frontDoor.oidcLogin] made it
		//nolint:forcetypeassert // [frontDoor.oidcLogin] made it
		exp := time.Unix(l.claims["exp"].(int64), 0)
		in.Expiry = statemodel.ExpiryAt(&exp)
	}

	in.Asked = statemodel.ExpiryAt(&l.asks)

	return l.fd.defaultExpiry(in, l.op.at)
}

// byToken reports whether the node's key ends with the login's ID token.
func (l *loginOp) byToken() bool { return l.claims != nil && l.fd.tokenExpiry }

// notes keeps what o, if it is a login, did to this model beside what it was told.
func (fd *frontDoor) notes(o *op, did string) {
	if o.saw != "" {
		fd.did = append(fd.did, fmt.Sprintf("%s (%s): %s", o.name, o.saw, did))
	}
}

// with names the auth key the login came with, if any.
func (l *loginOp) with() string {
	if l.key == nil {
		return ""
	}

	return " with key " + l.key.keyID
}

// refusedFor is why the model refuses the login, whose auth key is k by then, or
// whose user is gone.
func (l *loginOp) refusedFor(k *fdKey, gone bool) string {
	switch {
	case gone:
		return fmt.Sprintf("u%d is not there under that name", l.user.ID)
	case l.rejects:
		return "a person rejects it"
	case l.wait != nil && l.wait.lost:
		return "the server forgot it"
	case k == nil:
		return fmt.Sprintf("u%d may not log in so", l.user.ID)
	case k.gone:
		return "key " + l.key.keyID + " is gone"
	case k.expired():
		return "key " + l.key.keyID + " has expired"
	case k.used && !k.reusable:
		return "key " + l.key.keyID + " is used up"
	}

	return "key " + l.key.keyID + " is good, but not for this"
}

// newID is the ID of the node the login makes in m: that of the node that the server
// stored first for this login, whoever has it by now and whether it is still there. With
// none, m is left with one node too many.
func (l *loginOp) newID(m *frontDoor) types.NodeID {
	var id types.NodeID

	for i, n := range m.firstRows {
		// A row that was not stored gives its number to the next one.
		if m.nodes[n.ID] != nil || slices.Contains(m.joined, n.ID) || !l.bore(m, n) ||
			slices.ContainsFunc(
				m.firstRows[i+1:], func(o types.Node) bool { return o.ID == n.ID },
			) {
			continue
		}

		id = n.ID
		if slices.Contains(m.new, id) {
			break
		}
	}

	if id == 0 {
		// No ID is given twice, also not that of a node gone since.
		for id = max(l.fd.w.Topology.NextID, 1); slices.Contains(m.new, id) ||
			slices.Contains(m.joined, id) || m.nodes[id] != nil; {
			id++
		}
	}

	m.new = slices.DeleteFunc(
		slices.Clone(m.new),
		func(o types.NodeID) bool { return o == id },
	)
	m.joined = append(m.joined, id)

	// Whether it made one nobody told its client, and so nobody knows whether the
	// number is used.
	if l.told == nil {
		m.untoldJoins++
	}

	return id
}

// bore reports whether the server stored n for the login: a node of its device, under a
// node key that its client sent, with its auth key or else its user.
func (l *loginOp) bore(m *frontDoor, n types.Node) bool {
	if n.MachineKey != l.client.MachineKey() || !m.registered(l.client, n.NodeKey) {
		return false
	}

	if l.key != nil {
		return n.AuthKeyID != nil && strconv.FormatUint(*n.AuthKeyID, 10) == l.key.keyID
	}

	user := cmp.Or(n.UserID, n.CreatedByUserID)

	return n.AuthKeyID == nil && user != nil && *user == l.user.ID
}

// join adds to m the node the login makes on near's device.
func (l *loginOp) join(
	m *frontDoor,
	near policymodel.Node,
	out loginOutcome,
) types.NodeID {
	id := l.newID(m)

	nd := &fdNode{tc: l.client, host: l.host}
	n := policymodel.Node{
		ID:      id,
		Offline: true,
		Device:  near.Machine(),
		User:    l.user.ID,
		Tags:    out.tags,
	}

	if l.key == nil {
		// Nobody knows its client yet.
		hi := l.fd.hostinfo(l.near, true)
		n.Client = policymodel.Unknown
		nd.bare = &tailcfg.Hostinfo{Hostname: l.host, OS: hi.OS}
	} else {
		n.Client, n.Announced = near.Client, slices.Clone(near.Announced)
		c := *l.key
		c.tc, c.host = nd.tc, nd.host
		nd = &c
	}

	nd.Method, nd.Ephemeral = out.method, out.ephemeral

	if n.Tagged() {
		n.User = 0
	}

	// The device's decision, else the setting's.
	known := false

	for _, o := range m.w.Topology.Nodes {
		if o.Machine() == near.Machine() {
			n.Pending, known = o.Pending, true
		}
	}

	if !known {
		n.Pending = m.approval
	}

	// Another operation may have given it others since, or deleted it.
	if row, ok := m.firstRowOf(id); ok {
		n.V4, n.V6 = row.View().IPv4().Get(), row.View().IPv6().Get()
	} else if nv, ok := l.fd.srv.State().GetNodeByID(id); ok {
		n.V4, n.V6 = nv.IPv4().Get(), nv.IPv6().Get()
	} else {
		// Gone by now, and nobody knows what addresses it had.
		n.V4 = netip.MustParseAddr("100.127.255.254")
		n.V6 = netip.MustParseAddr("fd7a:115c:a1e0:ffff:ffff:ffff:ffff:fffe")
	}

	m.nodes[id] = nd
	m.editModel(policymodel.Join{Node: n})
	nd.name = m.nameFor(l.op, id, nd.host)
	m.chose = append(m.chose, fdNamed{node: id, name: nd.name, by: l.op})

	if l.op.lost {
		nd.settles = nd.name
	}

	nd.contact = time.Now()
	nd.life = statemodel.Life{Created: l.op.at}
	nd.life.LoggedIn(l.login(m, false, n.Tagged()))
	l.used(m)

	if l.byHand() {
		m.editModel(policymodel.SetPending{ID: id, Pending: false})
	}

	return id
}

// used notes that a node took the login's key; a login that failed took none.
func (l *loginOp) used(m *frontDoor) {
	if l.key != nil && (l.told != nil || l.op.lost) {
		k := m.authKeys[l.key.keyID]
		if !k.used {
			k.used, k.firstUse = true, l.op.at
		}
	}
}

// renew has the login take the node over that out names.
func (l *loginOp) renew(m *frontDoor, out loginOutcome) {
	id := out.id
	n, _ := m.w.Topology.Node(id)
	nd := m.nodes[id]
	wasTagged := n.Tagged()

	nd.life.LoggedIn(l.login(m, wasTagged, len(out.tags) > 0))
	nd.Method, nd.Ephemeral = out.method, out.ephemeral

	m.refusal(id, false, refusedLogin)

	switch {
	case len(out.tags) > 0 && !slices.Equal(n.Tags, out.tags):
		m.editModel(policymodel.Retag{ID: id, Tags: out.tags})
	case len(out.tags) == 0 && (wasTagged || n.User != l.user.ID):
		m.editModel(policymodel.Retag{ID: id, User: l.user.ID})
	}

	m.editModel(policymodel.SetExpired{ID: id, Expired: false})

	switch {
	case l.key != nil:
		nd.Key, nd.KeyUser, nd.Tagged = l.key.Key, l.key.KeyUser, l.key.Tagged
		nd.keyID, nd.reusable, nd.keyTags = l.key.keyID, l.key.reusable, l.key.keyTags
		nd.keyMinted, nd.keyEphemeral = l.key.keyMinted, l.key.keyEphemeral
	case wasTagged:
		nd.Key, nd.KeyUser, nd.Tagged = "", 0, false
		nd.keyID, nd.reusable, nd.keyTags = "", false, nil
	}

	l.used(m)

	// The client says of itself what near's does: its name, which a derived
	// one follows, its kind and its routes.
	m.rehosted(l.op, id, l.host)

	if l.key != nil {
		nd.bare = nil

		l.describes(m, id)
	}

	// A new node key has the announced routes judged again. Of a login without an answer
	// only its requests say that it sent one.
	if !m.holds(id, l.holding()) || l.untold(m) {
		m.editModel(policymodel.Rekey{ID: id})
	}

	if l.byHand() {
		m.editModel(policymodel.SetPending{ID: id, Pending: false})
	}
}

// derived reports whether nd's name follows its host name.
func (nd *fdNode) derived() bool { return policymodel.NameFollows(nd.name, nd.host) }

// rehosted has node id's client call itself host, which a derived name follows, in
// login o of a race.
func (fd *frontDoor) rehosted(o *op, id types.NodeID, host string) {
	nd := fd.nodes[id]
	if host == nd.host {
		return
	}

	derived := nd.derived()
	if fd.keepsHost(o, id) {
		// It was stored with the name of its own host all the same.
		if derived {
			fd.gave = append(
				slices.Clone(fd.gave),
				fdNamed{node: id, name: fd.uniqueName(id, host), by: o},
			)
		}

		return
	}

	nd.host = host

	// The login says so before any report does.
	if nd.bare != nil {
		nd.bare = &tailcfg.Hostinfo{Hostname: host, OS: nd.bare.OS}
	}

	if derived {
		fd.renames(o, id, fd.nameFor(o, id, host))
		fd.chose = append(fd.chose, fdNamed{node: id, name: nd.name, by: o})

		if o != nil && o.lost {
			nd.settles = nd.name
		}
	}
}

// keepsHost reports whether login o leaves node id the host name that a report gave it
// while the login was being stored, in the orders tried so: what came meanwhile stays.
// The logins of one device are stored in turn, so it came while the first after it was.
func (fd *frontDoor) keepsHost(o *op, id types.NodeID) bool {
	if !fd.meanwhile || o == nil || o.login == nil || o == fd.heardFirst ||
		!slices.ContainsFunc(fd.gave, func(g fdNamed) bool {
			return g.node == id && g.by.renames && g.by.holds(o) &&
				!fd.loginBetween(g.by, o)
		}) {
		return false
	}

	fd.steps = append(fd.steps, "a report renames a node whose login is being stored")

	return true
}

// loginBetween reports whether another login of the device of login o was let in after p
// and before o, in the order that is tried.
func (fd *frontDoor) loginBetween(p, o *op) bool {
	from, to := slices.Index(fd.beside, p), slices.Index(fd.beside, o)
	if from < 0 || to < from {
		return false
	}

	return slices.ContainsFunc(fd.beside[from+1:to], func(q *op) bool {
		return q.login != nil && q.login.told != nil &&
			q.login.client.MachineKey() == o.login.client.MachineKey()
	})
}

// beforeRename has login o decide, in the orders tried so, while user u still has the
// name from before a rename that ran beside it: the server judges the tags and the
// routes of a login before it takes the node, and what came between saw the rename.
func (fd *frontDoor) beforeRename(o *op, u uint, decides func()) {
	i := slices.IndexFunc(fd.renamed, func(r fdRenamed) bool {
		return r.user == u && !r.by.before(o)
	})
	now, there := fd.w.Topology.User(u)

	if !fd.meanwhile || i < 0 || !there {
		decides()

		return
	}

	fd.steps = append(fd.steps, "a login decides before the rename of its user")

	fd.editModel(policymodel.RenameUser{ID: u, Name: fd.renamed[i].was})
	decides()
	fd.editModel(policymodel.RenameUser{ID: u, Name: now.Name})
}

// beforeRetag is what login o decides, in the orders tried so, while nodes still are as
// before an administrator's tags that came beside it, if it then takes none of those: its
// row is stored before memory has it, and tags that come between name their node by its ID,
// so they are as good as after it. One that takes such a node takes it as it is.
func (fd *frontDoor) beforeRetag(o *op, decides func() loginOutcome) loginOutcome {
	out := decides()
	if !fd.meanwhile {
		return out
	}

	now, was := fd.w, map[types.NodeID]bool{}
	defer func() { fd.w = now }()

	fd.w.Topology.Nodes = slices.Clone(now.Topology.Nodes)

	for i, n := range fd.w.Topology.Nodes {
		at := slices.IndexFunc(fd.retagged, func(r fdRetagged) bool {
			return r.was.ID == n.ID && !r.by.before(o)
		})
		if at >= 0 {
			was[n.ID] = true
			fd.w.Topology.Nodes[i].User = fd.retagged[at].was.User
			fd.w.Topology.Nodes[i].Tags = fd.retagged[at].was.Tags
		}
	}

	then := decides()
	if then.refused || then.id == out.id || was[then.id] {
		return out
	}

	fd.steps = append(fd.steps, "a login decides before the tags of another node")

	return then
}

// settlesName gives node id the name got, if it is one that a login without an answer
// may have left it: the server gives the name once it has read that the login is
// stored, and a name that was held before can be free by then.
func (fd *frontDoor) settlesName(id types.NodeID, got string) {
	if nd := fd.nodes[id]; nd.settles != "" && nd.settles == nd.name &&
		fd.uniqueName(id, nd.host) == got {
		nd.name = got
	}
}

// describes has the client say to m of node id what near's does.
func (l *loginOp) describes(m *frontDoor, id types.NodeID) {
	n, _ := m.w.Topology.Node(id)
	if n.Client != l.near.Client {
		m.editModel(policymodel.SetClient{ID: id, Client: l.near.Client})
	}

	m.editModel(policymodel.Announce{
		ID:        id,
		Routes:    l.near.Announced,
		Withdrawn: policymodel.Without(n.Announced, l.near.Announced),
	})
}

// reports is the client's report after a login in a browser, which tells the
// server its host name, system and tags alone: the rest comes only now, and
// only while the node is still this client's.
func (l *loginOp) reports(m *frontDoor) func(*frontDoor) string {
	// The server finds the node by its key and then hears it. Between the two another
	// login took that key, so nobody was heard; the client asks again.
	if l.turnedAway() &&
		slices.ContainsFunc(m.moved, func(o *loginOp) bool {
			return o != l && o.holding() == l.holding() &&
				!o.op.before(l.op.then) && !l.op.then.before(o.op)
		}) {
		m.steps = append(m.steps, "a report whose node key is taken meanwhile")

		m.called(l.op.node)

		return func(*frontDoor) string { return "" }
	}

	// Of the node that has its node key by now, which another login may have taken.
	n, held := l.holder(m)
	id := n.ID
	// If a start finds the report lost, it was still of this node, whoever has the key then.
	m.reported = append(m.reported, fdReported{l.op.then, cmp.Or(id, l.op.node)})
	going := m.goesBeside(l.op.then, cmp.Or(id, l.op.node))

	if held {
		l.describes(m, id)
		m.rehosted(l.op.then, id, l.host)
		m.heardOf(id)
		m.asks(id, l.tags, l.op.then.at)
		m.keys[id] = fdKeys{node: m.keys[id].node, disco: l.client.discoKey}
	} else if l.turnedAway() && l.takenBeside(m) {
		m.called(l.op.node)
	}

	return func(*frontDoor) string {
		if excuse := going.tells(l.err); excuse != "" {
			m.steps = append(m.steps, excuse+"a login's report")

			return ""
		}

		if (l.err == nil) != held ||
			l.err != nil && !strings.Contains(l.err.Error(), "404") {
			return fmt.Sprintf(
				"%s: its report answers %v, its node there %t",
				l.op.name,
				l.err,
				held,
			)
		}

		return ""
	}
}

// fdReported is a report of an order, and the node that it came to.
type fdReported struct {
	by *op
	to types.NodeID
}

// callsHolder has the report break off once it came: to the node that has its node key by
// then, whichever login gave it.
func (l *loginOp) callsHolder(m *frontDoor) {
	for _, r := range m.reported {
		if r.by == l.op.then {
			m.called(r.to)

			return
		}
	}

	id := l.op.node
	if n, held := l.holder(m); held {
		id = n.ID
	}

	m.called(id)
}

// holder is the node of the login's device that has the node key which its client was
// told. One of another device that took the key since is not the client's to speak for.
func (l *loginOp) holder(m *frontDoor) (policymodel.Node, bool) {
	n, held := m.holder(l.told.PrivateNodeKey.Public())
	if !held || m.nodes[n.ID].tc == nil {
		return n, held
	}

	tc := m.nodes[n.ID].tc

	return n, tc == l.client || tc.MachineKey() == l.client.MachineKey()
}

// takenBeside reports whether another login takes l's node while l's client reports: the
// server may have found the node by its key before.
func (l *loginOp) takenBeside(m *frontDoor) bool {
	return slices.ContainsFunc(m.beside, func(p *op) bool {
		return p.login != nil && p != l.op && p.node == l.op.node &&
			!p.before(l.op.then) && !l.op.then.before(p)
	})
}

// turnedAway reports whether the login was answered and its first report then found
// its node gone or under another key, which stores nothing of what it says.
func (l *loginOp) turnedAway() bool {
	return l.told != nil && l.err != nil &&
		strings.Contains(l.err.Error(), "initial fetch failed 404")
}

func (l *loginOp) heals() {
	// It got a node all the same, and its client does not know which.
	if lostAnswer(l.err) {
		l.fd.writesAll()
	}

	if l.told == nil || l.err != nil {
		return
	}

	// The node may be gone by now, or another's.
	l.fd.writesOf(l.client)
}

// called has a report of node id that broke off leave the address it came from, if the
// server got that far: it notes that first, in a write of its own.
func (fd *frontDoor) called(id types.NodeID) {
	nv, ok := fd.srv.State().GetNodeByID(id)
	if nd := fd.nodes[id]; ok && nd != nil && nv.LastControlAddress().Valid() {
		nd.arrived(false)
	}
}

// reportsAgain has the client send the report that never arrived once more.
func (l *loginOp) reportsAgain(at string) {
	fd, id := l.fd, l.op.node
	if fd.nodes[id] == nil || fd.nodes[id].tc != l.client || fd.nodes[id].loggedOut ||
		!fd.holds(id, l.told.PrivateNodeKey.Public()) {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	from := time.Now()

	err := l.client.report(ctx)
	if err != nil {
		fd.t.Fatalf("%s: n%d reports again: %v", at, id, err)
	}

	fd.rehosted(nil, id, l.host)
	l.describes(fd, id)
	fd.heardOf(id)
	fd.asks(id, l.tags, statemodel.Window{From: from, To: time.Now()})
	fd.keys[id] = fdKeys{node: fd.keys[id].node, disco: l.client.discoKey}
}

// heardOf notes a map request of node id's client.
func (fd *frontDoor) heardOf(id types.NodeID) {
	fd.nodes[id].arrived(true)
	fd.spoke[id] = true
}

// judgeRefused is what is wrong with how a login ended that the model refuses: held is
// whether another device has its node key, gone whether its user is.
func (l *loginOp) judgeRefused(held, gone bool) string {
	// Of a login the server forgot the client starts over.
	forgotten := l.wait != nil && l.wait.lost
	if l.told != nil || l.err == nil ||
		errors.Is(l.err, errLoginStartedOver) && !forgotten {
		return fmt.Sprintf("%s is let in, not refused: %v", l.op.name, l.err)
	}

	// The page that refuses it says why.
	page, ok := errors.AsType[*pageRefusedError](l.err)
	if ok &&
		(page.why != pageKeyInUse || !held) && (page.why != pageUserGone || !gone) {
		return fmt.Sprintf(
			"%s is refused for no reason that it has: %v",
			l.op.name,
			l.err,
		)
	}

	// A person is to see what is wrong with the key.
	if l.mistyped != nil && !strings.Contains(l.err.Error(), "invalid pre auth key") {
		return fmt.Sprintf("%s with a mistyped key: %v", l.op.name, l.err)
	}

	return ""
}

// losesKey reports whether l was stored, as the person who approved it was told, and its
// client then refused, as another device has its node key. One that nobody approved is
// refused at once, and its node keeps the client that it had.
func (l *loginOp) losesKey() bool {
	return l.told == nil && l.approved && l.err != nil &&
		strings.Contains(l.err.Error(), errOtherMachine)
}

// judge holds what the client was told to the login it made, which took or
// made node id: whom it is logged in as, or, once another operation took the
// node or its key, that it must start over. was is what it could be told, by the
// moments at which the node was this client's, expired whether its key had ended.
func (l *loginOp) judge(
	m *frontDoor,
	id types.NodeID,
	seen *loginSeen,
) string {
	gone := seen.collected(m, id)
	name := fmt.Sprintf("%s as u%d", l.op.name, l.user.ID)

	switch {
	case l.told == nil && errors.Is(l.err, errLoginStartedOver):
		if !seen.left && !seen.expired && !gone {
			return name + " is told to start over, and nothing overtook it"
		}

		return ""
	// Once it is stored, its client asks who has its node key.
	case l.losesKey() && seen.elsewhere:
		m.steps = append(m.steps, fdExcuse+"a stored login loses its node key")

		return ""
	case l.told == nil:
		return fmt.Sprintf("%s fails: %v", name, l.err)
	case l.err != nil && !seen.rekeyed && !gone && l.op.then == nil:
		return fmt.Sprintf("%s is let in and then turned away: %v", name, l.err)
	}

	return l.saidOne(append(seen.was, l.before...))
}

// saidOne is how what the client was told is none of was, or "".
func (l *loginOp) saidOne(was []loginAnswer) string {
	//nolint:gosec // small
	got := loginAnswer{registerAnswer: l.said, user: uint(l.told.UserProfile.ID)}
	if !slices.Contains(was, got) {
		return fmt.Sprintf(
			"%s as u%d is told %+v, and its node was %+v; of device n%d %s with node "+
				"key %s, sent %s, its key had ended %t, others had it as %+v",
			l.op.name,
			l.user.ID,
			got,
			was,
			l.near.Machine(),
			l.client.MachineKey().ShortString(),
			l.holding().ShortString(),
			l.held.ShortString(),
			l.lapsed,
			l.before,
		)
	}

	return ""
}

// loginAnswer is what a login is told: of the node, and as which user it is
// logged in.
type loginAnswer struct {
	registerAnswer

	user uint
}

// askedInVain is how what a device was told of a destination that is not its own
// differs from any refusal, or "".
func askedInVain(name string, action *tailcfg.SSHAction, err error) string {
	if err == nil && checkAnswer(action) == "accept" {
		return name + ": accept, for a node that is not the device's"
	}

	return ""
}

// TestErasedKeysAreAlike: whether an administrator ended a key before its user was
// deleted with it no read shows and no later step goes by.
func TestErasedKeysAreAlike(t *testing.T) {
	keys := func(gone, ended bool) *frontDoor {
		k := fdKey{gone: gone, used: true}
		if ended {
			k.over = statemodel.Window{From: time.Unix(1, 0), To: time.Unix(2, 0)}
		}

		return &frontDoor{authKeys: map[string]*fdKey{"6": &k}}
	}

	assert.Empty(t, keys(true, true).differs(keys(true, false)))
	assert.Contains(t, keys(false, true).differs(keys(false, false)), "auth key 6 over")
	assert.NotEmpty(t, keys(true, true).differs(keys(false, true)))
}

// TestAskedInVain: no device that is not the destination any more is let in.
func TestAskedInVain(t *testing.T) {
	hold := &tailcfg.SSHAction{HoldAndDelegate: "https://headscale/ssh"}

	assert.NotEmpty(t, askedInVain("a check", &tailcfg.SSHAction{Accept: true}, nil))
	assert.Empty(t, askedInVain("a check", hold, nil))
	assert.Empty(t, askedInVain("a check", nil, errNotDone))
}

// checkRight reports whether got answers a check of which the model wants want.
// itsOwn: its source has the owner and login it had; atOnce: its key expired at
// the instant it was asked, at which a key works.
func checkRight(got, want string, itsOwn, atOnce bool) bool {
	switch {
	case got == want:
		return true
	case itsOwn:
		return atOnce && got == "accept" && want == "hold"
	}

	// The server reads the rule and then the source, which may have left the
	// rule by the write that gave it another owner, or took it: a person is
	// asked again, and nobody is let in.
	return got == "hold" && want == "refuse"
}

// checkAnswer is what a says of a connection.
func checkAnswer(a *tailcfg.SSHAction) string {
	switch {
	case a.Accept:
		return "accept"
	case a.HoldAndDelegate != "":
		return "hold"
	}

	return "refuse"
}

// openCheck has dst ask for a check of p, and leaves it open. It reports false if
// nobody has to be asked.
func (fd *frontDoor) openCheck(
	at string,
	p sshPair,
	dst types.NodeID,
) (types.AuthID, bool) {
	asked := fd.sshPoll(at, p.src.ID, dst, p.login, "check before a race")
	if asked.HoldAndDelegate == "" {
		return "", false
	}

	auth, err := authIDOfHoldURL(asked.HoldAndDelegate)
	if err != nil {
		fd.t.Fatalf("%s: n%d's check of n%d: %v", at, p.src.ID, dst, err)
	}

	return auth, true
}

// checkable draws a source and a destination whose check rule holds the one's
// login to the other, writing the rule when the policy has none.
func (fd *frontDoor) checkable(at string) (sshPair, policymodel.Node, bool) {
	dst, ok := fd.sshDst()
	if !ok {
		return sshPair{}, dst, false
	}

	pairs := func() []sshPair {
		var rules []*tailcfg.SSHRule
		if p := fd.nodes[dst.ID].tc.Netmap().SSHPolicy; p != nil {
			rules = p.Rules
		}

		covered, _ := fd.checkPairs(rules)

		return covered
	}

	covered := pairs()
	if len(covered) == 0 && fd.makeCheckPair(dst) {
		fd.settle(at)

		covered = pairs()
	}

	if len(covered) == 0 {
		return sshPair{}, dst, false
	}

	return fd.checkedPair(covered), dst, true
}

// fdWait is what a client asked for and a person has to answer: an SSH check, or
// a login in a browser. It may stay open over steps, whatever they do to what it
// is about; op has the person answer it, and its client see the end.
type fdWait struct {
	op     *op
	opened time.Time
	// nodes must be there still for op to be drawn; client speaks for it.
	nodes  []types.NodeID
	client *TestClient
	// lost: the server restarted since, at lostAt, and forgot it.
	lost   bool
	lostAt time.Time
	// shared is its client's node key, which another client may come under.
	shared key.NodePrivate
	// draws, if set, draws what the answer needs, when it comes.
	draws func()
	// notBy is the user who does not answer it, 0 for none.
	notBy uint
	// login is the login it waits for, if it is one.
	login *loginOp
	// old is the node key that it is to replace, zero for none, and turn how many asked
	// for a new one by then: the server takes the newest.
	old  key.NodePublic
	turn int
	// had is old as its client held it.
	had key.NodePrivate
	// refused is why expiry off could not finish it, which its client is told each time
	// that it asks.
	refused string
	// hears is that its client waits for the answer already.
	hears *fdHears
}

// sharedKey is the node key of the login that w waits for, zero for none.
func (w *fdWait) sharedKey() key.NodePublic {
	if w == nil || w.lost || w.shared.IsZero() {
		return key.NodePublic{}
	}

	return w.shared.Public()
}

// loginWait has a new client of n's device ask for a login in a browser, and
// leaves it open. Who the person logs in as is drawn once they answer. keyed: it has a
// node key already.
func (fd *frontDoor) loginWait(at string, n policymodel.Node, keyed bool) *fdWait {
	// Another client can come under its node key meanwhile ([frontDoor.oneNodeKey]).
	p, kind := fd.drawLink(fd.nodes[n.ID], keyed)

	return fd.opensLink(at, n, p, kind)
}

// opensLink is [frontDoor.loginWait] for a client that has p, a link of that kind.
func (fd *frontDoor) opensLink(
	at string,
	n policymodel.Node,
	p persist.Persist,
	kind string,
) *fdWait {
	nd := fd.nodes[n.ID]
	l := &loginOp{
		fd: fd, near: n, host: nd.host, client: fd.sibling(nd.tc, p), fresh: true,
		tags: fd.linkTags(n),
	}

	if kind == fdLinks[3] {
		l.client.machineKey = key.NewMachine()
		l.near = policymodel.Node{Client: n.Client, Announced: n.Announced}
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	url, err := l.client.openLogin(ctx, fd.loginHostinfo(n, l.tags))
	if err != nil || url == "" {
		fd.t.Fatalf("%s: a login on n%d's device: %q, %v", at, n.ID, url, err)
	}

	l.url, l.authID = url, path.Base(url)

	fd.run.tally.step("a login left open, the link is " + kind)

	l.is("a login left open")

	if !p.PrivateNodeKey.IsZero() {
		l.shares, l.held, l.op.begins = true, p.PrivateNodeKey.Public(), l.begins
	}

	l.wait = &fdWait{
		op: l.op, opened: time.Now(), nodes: []types.NodeID{n.ID}, client: l.client,
		login:  l,
		shared: p.PrivateNodeKey,
		turn:   len(fd.asksMade.after(0)),
	}

	if !p.OldPrivateNodeKey.IsZero() {
		l.names = p.OldPrivateNodeKey.Public()
		l.replaces = n.ID
		l.wait.old, l.wait.had = l.names, p.OldPrivateNodeKey
	}

	l.op.canRun = func() bool {
		return slices.ContainsFunc(fd.w.Topology.Users, fd.loginUser)
	}
	l.wait.draws = func() {
		us := slices.DeleteFunc(
			slices.Clone(fd.w.Topology.Users),
			func(u policymodel.User) bool {
				return !fd.loginUser(u) || u.ID == l.wait.notBy
			},
		)
		l.user = us[uniform(fd.t, len(us), "the open login as")]
		l.op.user = l.user.ID
		fd.raceUsers = append(fd.raceUsers, l.user)

		if !l.user.OIDC() {
			l.approvedBy()
		}
	}

	return l.wait
}

// linkTags draws the tags that a login left open on n's device asks for, mostly some that
// the user of n may give.
func (fd *frontDoor) linkTags(n policymodel.Node) []int {
	if !fd.linkRefused && uniform(fd.t, 2, "the link asks for tags") == 0 {
		return nil
	}

	all := make([]int, len(policymodel.Tags))
	for i := range all {
		all[i] = i
	}

	not := fd.mayNotGive(n.User, all)
	if fd.linkRefused && len(not) > 0 {
		return []int{not[uniform(fd.t, len(not), "the tag that it may not have")]}
	}

	tags := policymodel.Without(all, not)
	if len(tags) == 0 || uniform(fd.t, 4, "tags that it may not have") == 0 {
		tags = all
	}

	one := tags[uniform(fd.t, len(tags), "the tag")]
	if uniform(fd.t, 3, "one more tag") > 0 {
		return []int{one}
	}

	// One that its user may not give spoils the others, and is named alone.
	return slices.Compact(slices.Sorted(slices.Values(
		[]int{one, all[uniform(fd.t, len(all), "the other tag")]},
	)))
}

// unanswered is what a login failed with before its client was told who it is:
// once told, a client is logged in, and what then fails is its report.
func (l *loginOp) unanswered() error {
	if l.told != nil || refusesSooner(l.err) {
		return nil
	}

	return l.err
}

// fdWaits bounds how many are open at once, and fdWaitAge how old one may get:
// the server gives up on one after a quarter of an hour.
const (
	fdWaits   = 3
	fdWaitAge = 10 * time.Minute
)

// takes reports whether err is how the server answers a person's approval: it
// refuses that of a wait it forgot.
func (w *fdWait) takes(err error) bool {
	return w.lost && refused(err) || !w.lost && err == nil
}

// answerable takes a wait whose end can be drawn now, and forgets those whose
// end no longer can. It returns nil for none.
func (fd *frontDoor) answerable() *fdWait {
	fd.waits = slices.DeleteFunc(fd.waits, func(w *fdWait) bool {
		over := time.Since(w.opened) > fdWaitAge ||
			slices.ContainsFunc(
				w.nodes,
				func(id types.NodeID) bool { return fd.nodes[id] == nil },
			)
		if over && !w.lost {
			fd.closesLinks(fd.at, []*op{w.op})
		}

		return over
	})

	// First the login that takes the node key of another client's node.
	slices.SortStableFunc(fd.waits, func(a, b *fdWait) int {
		takes := func(w *fdWait) int {
			if _, held := fd.holder(w.sharedKey()); held {
				return 0
			}

			return 1
		}

		return cmp.Compare(takes(a), takes(b))
	})

	for i, w := range fd.waits {
		if w.op.canRun == nil || w.op.canRun() {
			fd.waits = slices.Delete(slices.Clone(fd.waits), i, i+1)

			return w
		}
	}

	return nil
}

// streamsUnder reports whether the client of a node streams under node key k.
func (fd *frontDoor) streamsUnder(k key.NodePrivate) bool {
	if k.IsZero() {
		return false
	}

	n, ok := fd.holder(k.Public())

	return ok && fd.nodes[n.ID].tc.Polling()
}

// checkOp opens an SSH check, which a person then approves and its destination
// asks after, in a race. It returns its source too, nil for no pair.
//
//nolint:gocyclo // the closures of one operation, one branch per answer
func (fd *frontDoor) checkOp(at string) (*fdWait, policymodel.Node) {
	var none policymodel.Node

	p, dst, ok := fd.checkable(at)
	if !ok {
		return nil, none
	}

	auth, ok := fd.openCheck(at, p, dst.ID)
	if !ok {
		return nil, none
	}

	var (
		tc           = fd.nodes[dst.ID].tc
		pair         = fdSSHPair{p.src.ID, dst.ID}
		owner        = sshOwner(p.src)
		srcKey       = fd.keys[p.src.ID].node
		late         = fd.expired(p.src)
		action       *tailcfg.SSHAction
		answer, wait error
	)

	w := &fdWait{opened: time.Now(), nodes: []types.NodeID{p.src.ID, dst.ID}, client: tc}
	writes := fd.policyWrites

	// The destination asks and waits before the approval comes, or asks after it.
	waits := rapid.Bool().Draw(fd.t, "the destination waits for the approval")

	o := &op{
		name:     "an approved ssh check",
		client:   tc,
		memory:   true,
		approves: true,
	}
	path, body := fd.verdict("approve", auth)
	o.run = func() {
		until := time.Now().Add(fdHang)

		// A person whose approval met a connection that broke, or a database that did,
		// approves again: the destination asks for as long as nobody has answered.
		approve := func() {
			answer = fd.send(http.MethodPost, path, body, nil)

			// The next one can find a connection that is broken already.
			for again := answer; o.lostWith(again) && time.Now().Before(until); {
				again = fd.send(http.MethodPost, path, body, nil)
				if o.lostWith(again) {
					<-time.After(time.Second)
				}
			}
		}

		ctx, cancel := context.WithDeadline(context.Background(), until)
		defer cancel()

		ask := func() {
			action, wait = tc.SSHAction(ctx, p.src.ID, dst.ID, p.login, auth.Raw())
		}

		if !waits {
			approve()
			ask()

			return
		}

		var asked sync.WaitGroup

		asked.Go(ask)

		// A person takes a moment, in which the others are done: what was so
		// before the approval lets nobody in.
		<-time.After(time.Millisecond)

		from, sent := time.Now(), o.turn.Add(1)

		approve()
		asked.Wait()

		if action != nil && action.Accept {
			o.at.From, o.sent = from, sent
		}
	}

	o.canRun = func() bool { return fd.nodes[dst.ID].tc == tc && tc.Polling() }
	// Whether the server noted the approval no read tells: it stays in doubt.
	// Either request may lose its answer, whatever the other was told.
	o.failed = func() error { return o.firstLost(answer, wait) }
	o.happened = func() bool { return true }

	o.apply = func(m *frontDoor) func(*frontDoor) string {
		o.node, o.machine = p.src.ID, p.src.Machine()

		// The owner and the login it was asked for, and no key that lapsed
		// since, let it in; else a person is asked again, whatever else was
		// approved of the pair: a follow-up is about its own check alone.
		src, there := m.w.Topology.Node(p.src.ID)
		g, _ := policymodel.RefOf(m.w).SSH(p.src.ID, dst.ID, p.login)

		// A server that restarted knows of no check, and asks anew.
		itsOwn := !w.lost && there && m.holds(p.src.ID, srcKey) && sshOwner(src) == owner

		want := "hold"

		switch {
		case !there || !g.Check:
			want = "refuse"
		case itsOwn && (late || !m.expired(src)):
			want = "accept"
		}

		// A key works at the instant it expires, at which a bubble's clock may
		// stand: then either answer is right, and what stands is in doubt.
		atOnce := there && m.expired(src) && m.endsAt(p.src.ID, o.at.From)

		if !m.approvesUnder(writes, o.at) && want == "accept" {
			m.outdated = maps.Clone(m.outdated)
			if m.outdated == nil {
				m.outdated = map[fdSSHPair]string{}
			}

			m.outdated[pair] = p.login
		}

		if m.approvesUnder(writes, o.at) &&
			(want == "accept" && !m.expired(src) || itsOwn && atOnce) {
			if m.approvals == nil {
				m.approvals = map[fdSSHPair]fdApproval{}
			}

			m.approvals[pair] = fdApproval{
				from: o.at.From, to: o.at.To, owner: owner, login: p.login,
				unknown: atOnce || o.lost || m.policyRaces(o.at) ||
					answer == nil && wait == nil && checkAnswer(action) == "hold",
			}
		}

		// A destination that is another device's now, or nobody's, asks in vain. The
		// request says no node key, so one that a login of the device replaced since is
		// the destination still, of the owner and tags that the login left it.
		nd := m.nodes[dst.ID]
		asks := nd != nil && nd.tc.MachineKey() == tc.MachineKey()

		o.saw = want
		if !asks {
			o.saw = "of a node that is not the device's"
		}

		return func(*frontDoor) string {
			switch {
			case !w.takes(answer):
				return fmt.Sprintf("%s: the approval answers %v", o.name, answer)
			case !asks:
				return askedInVain(o.name, action, wait)
			case wait != nil:
				return fmt.Sprintf("%s fails: %v", o.name, wait)
			}

			got := checkAnswer(action)
			if !checkRight(got, want, itsOwn, atOnce) {
				return fmt.Sprintf("%s: %s, not %s", o.name, got, want)
			}

			return ""
		}
	}

	w.op = o

	return w, p.src
}

// endsAt reports whether node id's key has an end no earlier than at.
func (fd *frontDoor) endsAt(id types.NodeID, at time.Time) bool {
	e := fd.nodes[id].life.Expiry

	return e.Set && !e.At.To.Before(at)
}

// userOp renames or deletes u: "delete" refuses a user who has nodes.
func (fd *frontDoor) userOp(u policymodel.User) *op {
	if !u.OIDC() && rapid.Bool().Draw(fd.t, "renamed") {
		return fd.userRename(u)
	}

	return fd.userEndOp(u, rapid.Bool().Draw(fd.t, "with the nodes"))
}

// userEndOp deletes u, with the nodes or if u has none. One that the server did not do, as
// it could not tell what the user has, is asked for once more after the race.
func (fd *frontDoor) userEndOp(u policymodel.User, nodes bool) *op {
	path := fmt.Sprintf("/api/v1/user/%d", u.ID)

	exists := func(m *frontDoor) bool {
		_, there := m.w.Topology.User(u.ID)

		return there
	}

	o := fd.admin(fdUserEnds, func() error {
		return fd.send(http.MethodDelete, path, nil, nil)
	}, func(m *frontDoor) bool {
		return exists(m) && len(m.ownedBy(u.ID)) == 0
	}, func(m *frontDoor, _ statemodel.Window) { m.userEnds(u.ID) },
		refusal{exists, http.StatusBadRequest})

	if nodes {
		path = fmt.Sprintf("/api/headscale/v0/users/%d?withNodes=true", u.ID)
		o = fd.admin(fdUserEndsNodes, func() error {
			return fd.send(http.MethodDelete, path, nil, nil)
		}, exists, func(m *frontDoor, _ statemodel.Window) {
			for _, id := range m.ownedBy(u.ID) {
				m.forget(id)
			}

			m.userEnds(u.ID)
		})
		o.all = true
	}

	o.user, o.holdsOwners = u.ID, true
	o.again = func(at string) {
		if !exists(fd) {
			return
		}

		fd.run.tally.step("a user's end again: nodes left " +
			strconv.FormatBool(len(fd.ownedBy(u.ID)) > 0))

		o := fd.userEndOp(u, nodes)
		o.run()

		d := o.apply(fd)(fd)
		if d != "" {
			fd.t.Fatalf("%s: once more: %s", at, d)
		}

		fd.quiet(at)
	}

	return o
}

// fdTags is the name of an administrator's write of the tags of a node.
const fdTags = "tags"

// fdUserEnds starts the name of a user's deletion.
const fdUserEnds = "a user's end"

// fdUserEndsNodes is the name of one with the user's nodes.
const fdUserEndsNodes = fdUserEnds + " with the nodes"

// fdUserRename is the name of a user's rename.
const fdUserRename = "a user's rename"

// fdUserShows is the name of a change of what a user is shown as.
const fdUserShows = "a user is shown as another"

// writesUser reports whether o changes or ends a user, or makes one.
func (o *op) writesUser() bool {
	return strings.HasPrefix(o.name, fdUserEnds) ||
		o.name == fdUserRename || o.name == fdUserShows ||
		o.login != nil && o.login.claims != nil
}

// userRename renames u, who is no OIDC user.
func (fd *frontDoor) userRename(u policymodel.User) *op {
	name := fmt.Sprintf("raced%d", rapid.IntRange(0, 2).Draw(fd.t, "raced name"))
	exists := func(m *frontDoor) bool {
		_, there := m.w.Topology.User(u.ID)

		return there
	}

	var o *op

	o = fd.admin(fdUserRename, func() error {
		return fd.send(
			http.MethodPost,
			fmt.Sprintf("/api/v1/user/%d/rename/%s", u.ID, name),
			nil,
			nil,
		)
	}, func(m *frontDoor) bool {
		return exists(m) && !slices.ContainsFunc(
			m.w.Topology.Users,
			func(o policymodel.User) bool {
				return !o.OIDC() && o.ID != u.ID && o.Name == name
			},
		)
	}, func(m *frontDoor, _ statemodel.Window) {
		was, _ := m.w.Topology.User(u.ID)
		m.renamed = append(
			slices.Clone(m.renamed),
			fdRenamed{user: u.ID, was: was.Name, by: o},
		)
		m.editModel(policymodel.RenameUser{ID: u.ID, Name: name})
	}, refusal{exists, http.StatusConflict})
	o.user = u.ID

	return o
}

// userShows gives u another display name, which leaves the rest of u as it is.
func (fd *frontDoor) userShows(u policymodel.User) *op {
	name := fdDisplayNames[uniform(fd.t, len(fdDisplayNames), "raced display name")]

	o := fd.admin(fdUserShows, func() error {
		return fd.send(
			http.MethodPatch,
			fmt.Sprintf("/api/headscale/v0/users/%d", u.ID),
			map[string]any{"displayName": name},
			nil,
		)
	}, func(m *frontDoor) bool {
		_, there := m.w.Topology.User(u.ID)

		return there
	}, func(m *frontDoor, _ statemodel.Window) {
		m.editModel(policymodel.SetDisplayName{ID: u.ID, Name: name})
	})
	o.user = u.ID

	return o
}

// makers are the users who made the key of a node that is there.
func (fd *frontDoor) makers() []policymodel.User {
	return slices.DeleteFunc(
		slices.Clone(fd.w.Topology.Users),
		func(u policymodel.User) bool {
			for _, nd := range fd.nodes {
				k := fd.authKeys[strconv.FormatUint(nd.life.AuthKey, 10)]
				if k != nil && k.maker == u.ID {
					return false
				}
			}

			return true
		},
	)
}

// ownedBy are the nodes that user u owns.
func (fd *frontDoor) ownedBy(u uint) []types.NodeID {
	var out []types.NodeID

	for _, n := range fd.w.Topology.Nodes {
		if !n.Tagged() && n.User == u {
			out = append(out, n.ID)
		}
	}

	return out
}

// userEnds takes user u, who owns no node, from the model, with the user's keys.
func (fd *frontDoor) userEnds(u uint) {
	fd.editModel(policymodel.DeleteUser{ID: u})
	fd.userRemoved(u)

	for _, nd := range fd.nodes {
		if nd.KeyUser == u && !nd.Tagged {
			nd.Key = ""
		}
	}
}

// policyNext draws one edit of the policy.
func (fd *frontDoor) policyNext() policymodel.Policy {
	return fd.w.Apply(policymodel.DrawPolicyEdit(
		fd.t,
		fd.w,
		rapid.Bool().Draw(fd.t, "raced policy: access"),
	)).Policy
}

// policyOp writes the whole policy, with one edit against the one in force
// before the race.
func (fd *frontDoor) policyOp() *op {
	next := fd.policyNext()

	switch {
	case fd.policyFile != "" && rapid.Bool().Draw(fd.t, "past the policy file"):
		return fd.policyPastFile(next)
	case fd.policyFile == "" && uniform(fd.t, 3, "if the policy is the one read") > 0:
		return fd.policyWriteIf(next)
	}

	return fd.policyWrite(next)
}

// fdPolicyForm is a write of a policy through an API, and what a server answers it whose
// policy is a file.
type fdPolicyForm struct {
	method, path string
	body         any
	status       int
}

func fdPastPolicyFile(doc string) []fdPolicyForm {
	wrapped := map[string]any{"policy": doc}

	return []fdPolicyForm{
		{
			http.MethodPut,
			"/api/v1/policy",
			wrapped,
			http.StatusBadRequest,
		},
		{
			http.MethodPost,
			"/api/v2/tailnet/-/acl",
			json.RawMessage(doc),
			http.StatusBadRequest,
		},
		{
			http.MethodPut,
			fdPolicyPath,
			wrapped,
			http.StatusConflict,
		},
	}
}

// refusesPastFile has every API refuse a policy while the policy is a file. That it stays
// the one in force is held after each step.
func (fd *frontDoor) refusesPastFile() {
	for _, form := range fdPastPolicyFile("{}") {
		err := fd.sendIf("", form.method, form.path, form.body, nil)

		var r *fdRefusalError
		if !errors.As(err, &r) || r.status != form.status {
			fd.t.Fatalf(
				"%s %s past the policy file: %v, not refused with %d",
				form.method,
				form.path,
				err,
				form.status,
			)
		}
	}
}

// policyPastFile writes next through an API while the policy is a file, which refuses it
// and changes nothing.
func (fd *frontDoor) policyPastFile(next policymodel.Policy) *op {
	form := rapid.SampledFrom(fdPastPolicyFile(string(next.HuJSON()))).
		Draw(fd.t, "past the policy file through")

	o := fd.admin(
		"a policy past its file",
		func() error { return fd.sendIf("", form.method, form.path, form.body, nil) },
		func(*frontDoor) bool { return false },
		nil,
		refusal{func(*frontDoor) bool { return true }, form.status},
	)
	o.all = true

	return o
}

// fdPolicyTag is the ETag that path gave the policy it served, doc, which the server
// had taken as its write number writes.
type fdPolicyTag struct {
	path, etag, doc string
	writes          int
}

// readsPolicy is the policy in force now, as v0 or v2 serves and tags it.
func (fd *frontDoor) readsPolicy() *fdPolicyTag {
	tag := &fdPolicyTag{
		path: rapid.SampledFrom([]string{
			fdPolicyPath, "/api/v2/tailnet/-/acl",
		}).Draw(fd.t, "the policy read through"),
		doc:    fd.policyDoc,
		writes: fd.policyStores,
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fd.srv.URL+tag.path, nil)
	if err != nil {
		fd.t.Fatal(err)
	}

	req.Header.Set("Authorization", "Bearer "+fd.apiKey)

	resp, err := fd.http.Do(req)
	if err != nil {
		fd.t.Fatalf("reading the policy: %v", err)
	}
	defer resp.Body.Close()

	tag.etag, err = strconv.Unquote(resp.Header.Get("ETag"))
	if err != nil || resp.StatusCode != http.StatusOK {
		fd.t.Fatalf("GET %s: %s, ETag %v: %v", tag.path, resp.Status, resp.Header, err)
	}

	return tag
}

// is reports whether the tag still names the policy in force, for a write that was
// answered with err. v2 tags the text alone; v0 the time of the write too, so there the
// same text written again is another policy, unless both writes had one instant of a
// bubble, which only the answer tells.
func (tag *fdPolicyTag) is(m *frontDoor, err error) bool {
	r, ok := errors.AsType[*fdRefusalError](err)
	stale := ok && r.status == http.StatusPreconditionFailed

	return m.policyDoc == tag.doc &&
		(tag.path != fdPolicyPath || m.policyStores == tag.writes || !stale)
}

// policyWriteIf writes next on the condition that the policy in force is the one that a
// read gave, now or in an earlier step: of two who read one, the second is refused. A
// stale tag is refused before the policy is judged
// (testdata/saas-acl-preconditions.json).
func (fd *frontDoor) policyWriteIf(next policymodel.Policy) *op {
	tag := fd.policyTag
	if tag == nil || !rapid.Bool().Draw(fd.t, "a policy read before") {
		tag = fd.readsPolicy()
	}

	fd.policyTag = tag

	doc := string(next.HuJSON())
	method, body := tag.write(doc)

	var err error

	invalid := http.StatusBadRequest
	if tag.path == fdPolicyPath {
		invalid = http.StatusUnprocessableEntity
	}

	o := fd.admin("a policy if it is the one read", func() error {
		err = fd.sendIf(tag.etag, method, tag.path, body, nil)

		return err
	}, func(m *frontDoor) bool {
		return tag.is(m, err) && fits(m, next)
	}, func(m *frontDoor, during statemodel.Window) {
		m.w.Policy = next
		m.policyRaced(doc, during)
	},
		refusal{
			func(m *frontDoor) bool { return !tag.is(m, err) },
			http.StatusPreconditionFailed,
		},
		refusal{func(*frontDoor) bool { return true }, invalid},
	)
	o.all = true

	fd.run.tally.step(fmt.Sprintf(
		"a policy if it is the one read: through %s, stale %t",
		tag.path,
		tag.writes != fd.policyStores,
	))

	return o
}

// triesPolicyTag writes the policy on the condition that it is one read before, which it
// is not any more, and reads it again.
func (fd *frontDoor) triesPolicyTag(at string) {
	tag := fd.policyTag
	if tag == nil || tag.doc == fd.policyDoc {
		return
	}

	method, body := tag.write(fd.policyDoc)

	err := fd.sendIf(tag.etag, method, tag.path, body, nil)

	r, ok := errors.AsType[*fdRefusalError](err)
	if !ok || r.status != http.StatusPreconditionFailed {
		fd.t.Fatalf(
			"%s: a policy if it is the one read, of %s, which it is not: %v",
			at,
			tag.path,
			err,
		)
	}

	fd.run.tally.step("a policy if it is the one read: not any more, through " + tag.path)
	fd.policyTag = fd.readsPolicy()
}

// write is the request to the API of the tag that writes doc.
func (tag *fdPolicyTag) write(doc string) (string, any) {
	if tag.path == fdPolicyPath {
		return http.MethodPut, map[string]any{"policy": doc}
	}

	return http.MethodPost, json.RawMessage(doc)
}

// fits reports whether m takes policy next: a user of a name that it uses may have
// come meanwhile.
func fits(m *frontDoor, next policymodel.Policy) bool {
	w := m.w
	w.Policy = next

	return len(policymodel.NewView(w).AmbiguousRefs()) == 0
}

// policyWrite writes next, a whole policy.
func (fd *frontDoor) policyWrite(next policymodel.Policy) *op {
	doc := string(next.HuJSON())

	o := fd.admin("a policy", fd.through(
		http.MethodPut,
		"/api/v1/policy",
		map[string]any{"policy": doc},
	), func(m *frontDoor) bool { return fits(m, next) }, func(
		m *frontDoor,
		during statemodel.Window,
	) {
		m.w.Policy = next
		m.policyRaced(doc, during)
	}, refusal{func(*frontDoor) bool { return true }, http.StatusBadRequest})
	o.all = true

	return o
}

// backfills reports whether the address backfill changes n.
func (fd *frontDoor) backfills(n policymodel.Node) bool {
	return n.V6.IsValid() == fd.onlyIPv4
}

// fdBackfill is the name of the address backfill.
const fdBackfill = "the address backfill"

// backfillOp gives every node an IPv6 address, or takes it, after prefixes.v6 was
// turned. Which address is the server's choice, and its answer says so.
func (fd *frontDoor) backfillOp() *op {
	var (
		err error
		out struct{ Changes []string }
	)

	answer := `^(assigned|removing) IPv6 "([^"]+)" (?:to|from) Node\((\d+)\)`
	change := regexp.MustCompile(answer)

	o := fd.admin(fdBackfill, func() error {
		err = fd.send(
			http.MethodPost,
			"/api/v1/node/backfillips?confirmed=true",
			nil,
			&out,
		)

		return err
	}, func(*frontDoor) bool { return true }, func(m *frontDoor, _ statemodel.Window) {
		given := map[types.NodeID]netip.Addr{}

		for _, c := range out.Changes {
			is := change.FindStringSubmatch(c)
			if is == nil {
				fd.t.Fatalf("the address backfill answers %q", c)
			}

			id, _ := strconv.ParseUint(is[3], 10, 64)
			if is[1] == "assigned" {
				given[types.NodeID(id)] = netip.MustParseAddr(is[2])
			}
		}

		for _, n := range m.w.Topology.Nodes {
			if !fd.backfills(n) {
				continue
			}

			addr := given[n.ID]
			// Nobody was told which.
			nv, ok := fd.srv.State().GetNodeByID(n.ID)
			if err != nil && ok && !fd.onlyIPv4 {
				addr = nv.IPv6().Get()
			}

			m.editModel(policymodel.SetAddr{ID: n.ID, Family: 6, Addr: addr})
		}
	})
	o.all = true

	apply := o.apply
	o.apply = func(m *frontDoor) func(*frontDoor) string {
		answers := apply(m)

		left := slices.IndexFunc(m.w.Topology.Nodes, fd.backfills)
		if err == nil && left >= 0 {
			id := m.w.Topology.Nodes[left].ID

			return func(*frontDoor) string {
				return fmt.Sprintf("the address backfill leaves n%d out", id)
			}
		}

		return answers
	}

	return o
}

// keyOp ends auth key id: it is revoked, or v1 has it expire, or removes it.
func (fd *frontDoor) keyOp(id string) *op {
	return fd.keyEnds(id, rapid.SampledFrom([]string{"revoked", "removed", "expired"}).
		Draw(fd.t, "how a key ends"))
}

// keyEnds is [frontDoor.keyOp] in the way that how says.
func (fd *frontDoor) keyEnds(id, how string) *op {
	fd.run.tally.step("a key's end: " + how)

	send := map[string]func() error{
		"revoked": func() error {
			return fd.send(http.MethodDelete, "/api/headscale/v0/auth-keys/"+id, nil, nil)
		},
		"expired": func() error {
			return fd.send(
				http.MethodPost,
				"/api/v1/preauthkey/expire",
				map[string]any{"id": id},
				nil,
			)
		},
		"removed": func() error {
			return fd.send(http.MethodDelete, "/api/v1/preauthkey?id="+id, nil, nil)
		},
	}[how]

	o := fd.admin("a key's end", send, func(m *frontDoor) bool {
		return !m.authKeys[id].gone || !m.authKeys[id].revoked.From.IsZero()
	}, func(m *frontDoor, during statemodel.Window) {
		k := m.authKeys[id]

		// CHANGELOG: v1 revokes an ephemeral key a node refers to, and removes any
		// other.
		refers := false
		for _, nd := range m.nodes {
			refers = refers || nd.life.AuthKey == keyID(id)
		}

		switch {
		case how == "expired":
			// One that has ended keeps its end.
			if k.over.From.IsZero() &&
				(k.expiry.IsZero() || k.expiry.After(during.From)) {
				k.over = during
			}
		case how == "removed" && (!k.ephemeral || !refers):
			k.gone, k.revoked = true, statemodel.Window{}

			m.keyRemoved(id)
		case k.revoked.From.IsZero():
			k.gone, k.revoked = true, during
		}

		m.keyEnded(id)
	})
	o.key, o.holdsOwners = id, how == "removed"

	return o
}

// joinsRace has most operations of a race be logins of new profiles with tagged keys,
// and two reads or more look on: a soak runs the front door with it.
var joinsRace = envknob.Bool("HEADSCALE_TEST_JOINS_RACE")

// race runs two to four operations at once, mostly on one device.
func (fd *frontDoor) race(at string) {
	ops, focus := fd.raceOps(at)
	if len(ops) == 0 {
		fd.faults = nil

		return
	}

	fewest := 0
	if joinsRace {
		fewest = 2
	}

	looks := fd.looks != nil
	if looks {
		fewest = max(fewest, 1)
	}

	reads := make([]int, rapid.IntRange(fewest, 3).Draw(fd.t, "reads"))
	for i := range reads {
		// A client that polls asks the same again.
		if i > 0 && rapid.Bool().Draw(fd.t, "the same read") {
			reads[i] = reads[i-1]
		} else {
			reads[i] = rapid.IntRange(0, len(fdReads)-1).Draw(fd.t, "read")
		}

		// One that lists the nodes comes first, and says what was decided.
		for i == 0 && looks && !fdReads[reads[i]].tells(fd.looks) {
			reads[i] = (reads[i] + 1) % len(fdReads)
		}

		if fdReads[reads[i]].v2 {
			fd.v2Token()
		}
	}

	// Which one leads is a draw of its own, so each order is as likely.
	if i := uniform(fd.t, len(ops), "leads"); i > 0 {
		ops[0], ops[i] = ops[i], ops[0]
	}

	fd.oneInside(ops, len(reads) > 0)
	fd.looksBeforeReports(ops)

	held := map[types.NodeID]*TestClient{}

	for id, nd := range fd.nodes {
		if fd.breaks && nd.tc.Polling() {
			held[id] = nd.tc
		}
	}

	fd.orders(at, ops, reads, focus.ID)

	fd.afterRace(at, ops, held)

	// What broke the connections was the server's end, half the time. One whose
	// database failed starts again as often.
	unsure := fd.faultMet()
	fd.keptAt = fd.lastKept()
	fd.failedAt, fd.faults = fd.lastFailure(), nil

	if (unsure || fd.breaks) && rapid.Bool().Draw(fd.t, "it was a restart") {
		fd.settle(at)
		fd.restart(at, false)
	}

	fd.breaks = false
}

// contested is a node of a device of which one user may take several, made so if
// none is; else focus, false once that is gone.
func (fd *frontDoor) contested(
	at string,
	focus policymodel.Node,
) (policymodel.Node, bool) {
	several := func(n policymodel.Node, _ *fdNode) bool {
		return len(fd.contenders(n.Machine())) > 0
	}

	n, some := fd.pick("contested", several)
	if !some {
		fd.contest(at)

		n, some = fd.pick("contested", several)
	}

	if some {
		fd.run.tally.step("race on a contested device")

		return n, true
	}

	return fd.w.Topology.Node(focus.ID)
}

// racerDraw is the node the next operation of a race on focus is on.
func (fd *frontDoor) racerDraw(focus policymodel.Node) policymodel.Node {
	n := focus

	// Most are on the device of the race: apart they seldom meet.
	switch uniform(fd.t, 8, "op on") {
	case 0:
		n, _ = fd.pick(
			"another",
			func(policymodel.Node, *fdNode) bool { return true },
		)
	case 1, 2:
		n, _ = fd.pick("a sibling", func(o policymodel.Node, _ *fdNode) bool {
			return o.Machine() == focus.Machine()
		})
	}

	return n
}

// keyAgain draws a key made before, whatever became of it since: as often as not
// one of the race, for which its logins then compete; nil for none.
func (fd *frontDoor) keyAgain() *fdNode {
	if len(fd.raceKeys) > 0 && rapid.Bool().Draw(fd.t, "a key of the race") {
		return fd.raceKeys[uniform(fd.t, len(fd.raceKeys), "raced key")]
	}

	ids := slices.Sorted(maps.Keys(fd.authKeys))
	if len(ids) == 0 {
		return nil
	}

	id := ids[uniform(fd.t, len(ids), "a key")]
	k := fd.authKeys[id]

	is := "good"

	switch {
	case k.gone:
		is = "ended"
	case k.expired():
		is = "expired"
	case k.used && !k.reusable:
		is = "used up"
	case k.makerGone:
		is = "its maker gone"
	case k.token:
		is = "a token's"
	}

	fd.run.tally.step("a key again: " + is)

	nd := &fdNode{
		Method: util.RegisterMethodAuthKey, Key: k.secret, KeyUser: k.maker,
		Tagged: len(k.tags) > 0,
		keyID:  id, reusable: k.reusable, keyTags: k.tags, keyMinted: k.made.To,
		keyEphemeral: k.ephemeral,
	}
	fd.raceKeys = append(fd.raceKeys, nd)

	return nd
}

// racingOpDraw draws an operation on n, or a login with a key made before: one
// key for several devices, as `reusable` is for; a single-use one lets in one of
// them.
func (fd *frontDoor) racingOpDraw(at string, n policymodel.Node) (*op, policymodel.Node) {
	// Clients report all the time, also while the server does not know what is
	// stored of their device.
	if nd := fd.nodes[n.ID]; fd.faults != nil && fd.faults.loses && !nd.loggedOut &&
		uniform(fd.t, 4, "a client reports") == 0 {
		return fd.reportOp(n.ID, nd.tc, fd.keys[n.ID].node), n
	}

	if joinsRace && uniform(fd.t, 4, "a profile joins") > 0 &&
		len(fd.w.Topology.Users) > 0 {
		if t, defined := fd.definedTag(); defined {
			k := fd.mint(at, fd.loginUserDraw(n), fd.keyTagsDraw(t))

			return fd.loginOf(at, n, k, true).op, n
		}
	}

	if uniform(fd.t, 3, "a key again") > 0 {
		return fd.opDraw(at, n), n
	}

	k := fd.keyAgain()
	if k == nil {
		return fd.opDraw(at, n), n
	}

	if rapid.Bool().Draw(fd.t, "on any device") {
		if on, some := fd.pick(
			"key on", func(policymodel.Node, *fdNode) bool { return true },
		); some {
			n = on
		}
	}

	return fd.loginDraw(at, n, k), n
}

// tallies counts a read of the race that failed.
func (f *fdFaults) tallies(t *fdTally) {
	if f != nil && f.unread.Load() {
		t.step(
			fmt.Sprintf(
				"a read fails in a race: of a login %t, after a write that failed %t",
				f.unreadOfLogin.Load(),
				f.readAfter,
			),
		)
	}
}

// drawFault has one write of the race fail, or the answer to one COMMIT be lost
// with the connection to a database that cannot be asked for it either, or both
// in turn. The clients' connections have no part in it: they may break in the
// same race or stand.
func (fd *frontDoor) drawFault() {
	fd.faults = nil

	if !fd.patient || uniform(fd.t, 3, "the database fails") > 0 {
		return
	}

	f := &fdFaults{}
	fd.faults = f

	if uniform(fd.t, 3, "a read fails") == 0 {
		reads := 16

		switch uniform(fd.t, 3, "whose read") {
		case 0:
		case 1:
			f.readBack, reads = true, 4
		default:
			f.readOfLogin, reads = true, 6
		}

		f.reads.Store(int64(1 + uniform(fd.t, reads, "which read")))

		return
	}

	kind := 0
	if fd.forgetful {
		kind = uniform(fd.t, 4, "what fails")
	}

	f.fails, f.loses = kind <= 1, kind >= 1

	if f.fails {
		// Most writes are of keys and users; what a login gets besides its row is
		// a second write of the node.
		f.failsNodes = rapid.Bool().Draw(fd.t, "a write of a node")
		f.writes.Store(int64(1 + uniform(fd.t, 12, "which write")))

		if f.failsNodes {
			f.writes.Store(int64(1 + uniform(fd.t, 4, "which write of a node")))
			f.servedFirst = rapid.Bool().Draw(fd.t, "one that is served first")
		}
	}

	if f.loses {
		f.late = fd.drawLate()
		f.answers.Store(int64(1 + uniform(fd.t, 6, "which COMMIT")))
	}

	// What the server then asks of the database is mostly what became of it.
	if uniform(fd.t, 3, "a read fails too") == 0 {
		f.readAfter = true
		f.reads.Store(int64(1 + uniform(fd.t, 4, "which read after it")))
	}
}

// fdCheckWaits is an SSH check that a person approves in the race or later.
const fdCheckWaits = "an ssh check waits"

// fdStaysInDoubt is a login whose COMMIT got no answer, and what comes before the server knows.
const fdStaysInDoubt = "a device stays in doubt"

// fdAims are the races of a kind that a case can aim at: each is rare among the others, and
// what it is there for rarer still. in says in which cases it can come, and weight how
// often: more for those that must hit a moment within a login.
var fdAims = []struct {
	race   string
	weight int
	in     func(fd *frontDoor) bool
}{
	{
		"names cross",
		3,
		nil,
	},
	{
		"one node key",
		2,
		nil,
	},
	{
		"a node goes as it starts again",
		1,
		nil,
	},
	{
		fdGoesWithOwner,
		3,
		nil,
	},
	{
		fdUserWritesMeet,
		1,
		func(fd *frontDoor) bool { return fd.patient },
	},
	{
		fdKeyLosesUser,
		2,
		func(fd *frontDoor) bool { return fd.forgetful },
	},
	{
		"the operator comes",
		1,
		nil,
	},
	{
		"a key ends as its client asks",
		1,
		nil,
	},
	{
		fdCheckWaits,
		3,
		nil,
	},
	{
		fdChangesMany,
		4,
		nil,
	},
	{
		fdTagsAgain,
		6,
		nil,
	},
	{
		fdComesBack,
		4,
		nil,
	},
	{
		fdKeyLeaves,
		4,
		nil,
	},
	{
		fdNewsBeside,
		4,
		nil,
	},
	{
		fdUserEndFails,
		1,
		func(fd *frontDoor) bool { return fd.patient },
	},
	{
		fdSeveralGo,
		3,
		nil,
	},
	{
		fdFinishes,
		5,
		nil,
	},
	{
		fdNewerAnswered,
		2,
		nil,
	},
	{
		"a join is decided on again",
		1,
		func(fd *frontDoor) bool { return fd.approval },
	},
	{
		"a row fails, then another write",
		1,
		func(fd *frontDoor) bool { return fd.patient },
	},
	{
		fdBehindDoubt,
		5,
		func(fd *frontDoor) bool { return fd.forgetful },
	},
	{
		"a write is lost",
		5,
		func(fd *frontDoor) bool { return fd.forgetful },
	},
	{
		fdStaysInDoubt,
		4,
		func(fd *frontDoor) bool { return fd.forgetful },
	},
	{
		"the removal of a key is lost",
		1,
		func(fd *frontDoor) bool { return fd.patient },
	},
}

// drawAim draws the kinds of race that half of the races of the case are. Of one kind a
// short run would miss most.
func (fd *frontDoor) drawAim() {
	var can []string

	for _, a := range fdAims {
		if a.in == nil || a.in(fd) {
			can = append(can, slices.Repeat([]string{a.race}, a.weight)...)
		}
	}

	fd.aimsAt = nil
	for range 3 {
		fd.aimsAt = append(
			fd.aimsAt,
			can[uniform(fd.t, len(can), "the case aims at")],
		)
	}

	// Names cross for good only where a row fails, and a doubt lasts only where nobody asks
	// of it in vain: a patient case has both. In one a client is away for long enough too.
	fd.patient = fd.patient || slices.Contains(fd.aimsAt, "names cross") ||
		slices.Contains(fd.aimsAt, fdStaysInDoubt) ||
		slices.Contains(fd.aimsAt, fdBehindDoubt) ||
		slices.Contains(fd.aimsAt, fdComesBack)
}

// comes draws whether a race is of kind, as one in n is, or all that are aimed at it.
func (fd *frontDoor) comes(n int, kind string) bool {
	if fd.aims {
		return fd.aim == kind
	}

	return uniform(fd.t, n, kind) == 0
}

// raceOps draws the operations of a race, and the node most of them are on.
//
//nolint:gocyclo // one draw after another, and their order is the race
func (fd *frontDoor) raceOps(at string) ([]*op, policymodel.Node) {
	fd.run.tally.steps[stepNames[stepRace]]++
	fd.model()
	fd.readNodes()

	focus, ok := fd.pick("racer", func(policymodel.Node, *fdNode) bool { return true })
	if !ok {
		fd.run.tally.steps[stepNames[stepRace]+" (no node)"]++

		return nil, focus
	}

	if uniform(fd.t, 3, "a contested device") == 0 {
		focus, ok = fd.contested(at, focus)
		if !ok {
			return nil, focus
		}
	}

	fd.raceKeys, fd.raceUsers = nil, nil
	fd.provided = nil
	fd.between.Store(nil)
	fd.looks = nil
	fd.looked.Store(false)

	if fd.opens != "" {
		fd.aims, fd.aim, fd.opens = true, fd.opens, ""
	} else if fd.aims = rapid.Bool().Draw(fd.t, "aimed"); fd.aims {
		fd.aim = fd.aimsAt[uniform(fd.t, len(fd.aimsAt), "aimed at")]
	}

	// So a login under a new node key loses a route.
	if uniform(fd.t, 3, "the approvers of a racer") == 0 {
		fd.approversLeave(at, focus)
		fd.quiet(at)
		fd.elect()
	}

	// An edit takes time, and the collector the node.
	if n, ok := fd.w.Topology.Node(focus.ID); ok {
		fd.asksForExpiry(at, n)
	}

	if n, ok := fd.w.Topology.Node(focus.ID); ok {
		fd.asksForTags(at, n)
	}

	if n, ok := fd.w.Topology.Node(focus.ID); ok {
		fd.comesFirst(at, n)
	}

	fd.rests(at)

	// The time that passed may have ended it.
	focus, ok = fd.w.Topology.Node(focus.ID)
	if !ok {
		return nil, focus
	}

	var ops []*op

	// A session that ends for good is offline only once the reconnect grace is
	// over, which a patient case waits for.
	fd.breaks = fd.patient && uniform(fd.t, 6, "the connections break") == 0
	if fd.breaks {
		ops = append(ops, fd.breakOp())
	}

	fd.faults = nil
	if !fd.breaks {
		if ops, n := fd.afterLostEnd(); len(ops) > 0 {
			return ops, n
		}

		if ops, n := fd.changesMany(); len(ops) > 0 {
			return ops, n
		}

		if ops, n := fd.tagsMeet(at); len(ops) > 0 {
			return ops, n
		}

		if ops, n := fd.comesBack(at); len(ops) > 0 {
			return ops, n
		}

		if ops, n := fd.keyLeaves(at); len(ops) > 0 {
			return ops, n
		}

		if ops, n := fd.newsBeside(at); len(ops) > 0 {
			return ops, n
		}

		if ops, n := fd.userEndFails(); len(ops) > 0 {
			return ops, n
		}

		if ops, n := fd.severalGo(at); len(ops) > 0 {
			return ops, n
		}

		if ops, n := fd.expiryOffMeets(at); len(ops) > 0 {
			return ops, n
		}

		if ops, n := fd.newerAnswered(at); len(ops) > 0 {
			return ops, n
		}

		if ops, n := fd.goesWithOwner(); len(ops) > 0 {
			return ops, n
		}

		if ops, n := fd.userWritesMeet(); len(ops) > 0 {
			return ops, n
		}

		if ops, n := fd.keyLosesUser(at); len(ops) > 0 {
			return ops, n
		}

		if ops, n := fd.doubted(at); len(ops) > 0 {
			return ops, n
		}

		if ops, n := fd.behindDoubt(at); len(ops) > 0 {
			return ops, n
		}

		if ops, n := fd.refusedThen(at); len(ops) > 0 {
			return ops, n
		}

		if ops := fd.lostWrite(at, focus); len(ops) > 0 {
			return ops, focus
		}

		if ops, n := fd.lostKey(at); len(ops) > 0 {
			return ops, n
		}
	}

	// What it aims at may have a fault of its own.
	fd.faults = nil
	if !fd.aims || rapid.Bool().Draw(fd.t, "a fault of any kind") {
		fd.drawFault()
	}

	// The collector's timer fires for a node whose client went away, and may
	// come back just then, or be back already: a session that ends can arm the
	// timer after the next one cancelled it.
	collected := false

	var device types.NodeID

	if n, ok := fd.pick("collected", func(_ policymodel.Node, nd *fdNode) bool {
		return nd.Ephemeral
	}); ok && !fd.aims && uniform(fd.t, 4, "the collector comes") == 0 {
		// Its client goes away first, half the time, if the case waits for it.
		if fd.patient && !n.Offline && !n.Expired && n.Deadline.IsZero() &&
			fd.nodes[n.ID].tc.Polling() && rapid.Bool().Draw(fd.t, "its client goes") {
			fd.setOnline(at, "end", policymodel.SetOnline{ID: n.ID, Online: false})
			fd.quiet(at)
			fd.model()

			n, ok = fd.w.Topology.Node(n.ID)
		}

		if !ok {
			return nil, focus
		}

		ops, focus = append(ops, fd.collectorOp(n, &collected)), n
		device = n.Machine()
	}

	// What the race aims at comes first.
	if !fd.aims || fd.aim == fdCheckWaits {
		var waits []*op

		waits, focus = fd.raceWaits(at, focus)
		ops = append(ops, waits...)
	}

	if !fd.aims && len(ops) < orderLimit &&
		slices.ContainsFunc(fd.w.Topology.Nodes, fd.backfills) &&
		uniform(fd.t, 3, "the addresses are backfilled") == 0 {
		ops = append(ops, fd.backfillOp())
	}

	// Two write on the condition of one read.
	if !fd.aims && len(ops) == 0 && fd.policyFile == "" &&
		uniform(fd.t, 6, "two write the policy") == 0 {
		ops = append(ops, fd.policyWriteIf(fd.policyNext()), fd.policyOp())
	}

	if len(ops) == 0 {
		if o, n := fd.operatorComes(at); o != nil {
			ops, focus = append(ops, o), n
		}
	}

	if len(ops) == 0 {
		if asks, n := fd.asksAsItEnds(); len(asks) > 0 {
			ops, focus = asks, n
		}
	}

	if len(ops) == 0 {
		if goes, n := fd.goesAsItRestarts(at); len(goes) > 0 {
			ops, focus = goes, n
		}
	}

	if len(ops) == 0 {
		if join, n := fd.joinRedecided(at); len(join) > 0 {
			ops, focus = join, n
		}
	}

	if len(ops) == 0 {
		if pair, n := fd.oneNodeKey(at); len(pair) > 0 {
			ops, focus = pair, n
		}
	}

	if len(ops) == 0 {
		if crossed, n := fd.namesCross(at, focus); len(crossed) > 0 {
			ops, focus = crossed, n
		}
	}

	if o := fd.losesItsKey(ops); o != nil && len(ops) < orderLimit {
		ops = append(ops, o)
	}

	for range rapid.IntRange(min(max(1, 2-len(ops)), orderLimit-len(ops)), orderLimit-len(ops)).Draw(fd.t, "ops at once") {
		n := fd.racerDraw(focus)

		// A draw before may have taken time, and the collector the node.
		if _, there := fd.w.Topology.Node(n.ID); !there {
			fd.run.tally.steps[stepNames[stepRace]+": left out"]++

			continue
		}

		o, n := fd.racingOpDraw(at, n)
		if o == nil || o.client != nil &&
			slices.ContainsFunc(ops, func(p *op) bool { return p.client == o.client }) {
			fd.run.tally.steps[stepNames[stepRace]+": left out"]++

			continue
		}

		if !o.all && (o.user == 0 || o.key != "" || o.client != nil) {
			o.machine, o.node = n.Machine(), n.ID
		}

		ops = append(ops, o)
	}

	if len(ops) < orderLimit && slices.ContainsFunc(ops, (*op).mayJoin) &&
		!slices.ContainsFunc(ops, func(o *op) bool { return o.name == newDeletion }) &&
		uniform(fd.t, 3, "the new node is deleted") == 0 {
		ops = append(ops, fd.newDeletionOp())
	}

	// The server reads all users again when one changes, also while it deletes
	// another.
	ends := slices.IndexFunc(
		ops,
		func(o *op) bool { return strings.HasPrefix(o.name, fdUserEnds) },
	)
	if ends >= 0 && len(ops) < orderLimit &&
		rapid.Bool().Draw(fd.t, "another user changes") {
		others := slices.DeleteFunc(
			slices.Clone(fd.w.Topology.Users),
			func(u policymodel.User) bool { return u.OIDC() || u.ID == ops[ends].user },
		)
		if len(others) > 0 {
			ops = append(
				ops,
				fd.userRename(others[uniform(fd.t, len(others), "who changes")]),
			)
		}
	}

	// A client's own request may end the session of its node, or a deletion, or
	// its connection breaks.
	collected = fd.breaks || slices.ContainsFunc(ops, func(o *op) bool {
		return o.machine == device && (o.client != nil || o.name == "a deletion")
	})

	return ops, focus
}

// operatorComes has a client on another's tagged device log in with a key of the
// operator, whose the device is not: one that a token's key made, one that a
// person logged in since, or any.
func (fd *frontDoor) operatorComes(at string) (*op, policymodel.Node) {
	t, defined := fd.definedTag()
	if !defined || len(fd.w.Topology.Users) == 0 ||
		!fd.comes(5, "the operator comes") {
		return nil, policymodel.Node{}
	}

	kind := uniform(fd.t, 3, "to whose device")

	n, ok := fd.pick("another's", func(n policymodel.Node, nd *fdNode) bool {
		k := fd.authKeys[strconv.FormatUint(nd.life.AuthKey, 10)]

		switch {
		case !n.Tagged():
			return false
		case kind == 0:
			return k != nil && k.token
		case kind == 1:
			return k != nil && len(k.tags) > 0 && nd.life.Login != 0
		}

		return true
	})
	if !ok {
		return nil, n
	}

	fd.run.tally.step("the operator comes to another's device")

	o := fd.loginDraw(at, n, fd.mint(at, policymodel.User{}, []int{t}))
	o.machine, o.node = n.Machine(), n.ID

	return o, n
}

// asksAsItEnds has a client ask for an expiry while an administrator ends its key. The
// server may find the key live as the request comes, and ended as it writes.
func (fd *frontDoor) asksAsItEnds() ([]*op, policymodel.Node) {
	if !fd.comes(8, "a key ends as its client asks") {
		return nil, policymodel.Node{}
	}

	n, some := fd.pick("asks", func(n policymodel.Node, nd *fdNode) bool {
		return !nd.loggedOut && !n.Expired
	})
	if !some {
		return nil, n
	}

	nd := fd.nodes[n.ID]
	ops := []*op{
		fd.soonerOp(n.ID, fd.sibling(nd.tc, nd.tc.Persist()), fd.keys[n.ID].node),
		fd.deadlineIn(n.ID, -time.Minute),
	}

	for _, o := range ops {
		o.machine, o.node = n.Machine(), n.ID
	}

	fd.run.tally.step("a key ends as its client asks")

	return ops, n
}

// goesAsItRestarts has a client start again with a user's key while its node is deleted,
// alone or with its user. The server then finds that it is a login after all.
func (fd *frontDoor) goesAsItRestarts(at string) ([]*op, policymodel.Node) {
	if !fd.comes(6, "a node goes as it starts again") {
		return nil, policymodel.Node{}
	}

	n, some := fd.pick("starts again", func(n policymodel.Node, nd *fdNode) bool {
		_, owned := fd.w.Topology.User(n.User)

		return owned && !n.Tagged() && !nd.loggedOut
	})
	if !some {
		return nil, n
	}

	u, _ := fd.w.Topology.User(n.User)
	o := fd.restartOp(at, n, u)

	goes := fd.userEndOp(u, true)
	if uniform(fd.t, 3, "its user goes too") > 0 {
		goes = fd.deletionOp(n.ID)
		goes.machine, goes.node = n.Machine(), n.ID

		if rapid.Bool().Draw(fd.t, "it starts before memory lost its node") {
			fd.comesBetween(goes, o, o.isOver)
		}
	}

	fd.run.tally.step("a restart as its node goes: " + goes.name)

	return []*op{o, goes}, n
}

// fdChangesMany is a change of several nodes, one of which has lost its row and is served
// still. Who reads after the answer sees it on all that are left.
const fdChangesMany = "a change of many nodes as one goes"

// changesMany deletes a node, and changes what it shares with another node before memory
// loses it: the decision on their device, the name of their user or the key they came by.
// Or it changes one of the two alone.
func (fd *frontDoor) changesMany() ([]*op, policymodel.Node) {
	if !fd.comes(6, fdChangesMany) {
		return nil, policymodel.Node{}
	}

	var (
		what  = uniform(fd.t, 7, "what they share")
		key   = func(n policymodel.Node) string { return fd.nodes[n.ID].keyID }
		share = func(n, o policymodel.Node) bool { return n.Machine() == o.Machine() }
	)

	switch {
	case what < 2:
		share = func(n, o policymodel.Node) bool {
			u, there := fd.w.Topology.User(n.User)

			// The provider alone names its own.
			return there && !u.OIDC() && !n.Tagged() && !o.Tagged() && n.User == o.User
		}
	case what == 2:
		share = func(n, o policymodel.Node) bool {
			return fd.authKeys[key(n)] != nil && key(n) == key(o)
		}
	}

	var stays policymodel.Node

	goes, some := fd.pick(
		"goes as many change",
		func(n policymodel.Node, _ *fdNode) bool {
			return slices.ContainsFunc(
				fd.w.Topology.Nodes,
				func(o policymodel.Node) bool {
					return o.ID != n.ID && share(n, o)
				},
			)
		},
	)
	if !some {
		return nil, goes
	}

	for _, o := range fd.w.Topology.Nodes {
		if o.ID != goes.ID && share(goes, o) {
			stays = o
		}
	}

	on := stays
	if uniform(fd.t, 3, "it is asked of the one that goes") == 0 {
		on = goes
	}

	var o *op

	u, _ := fd.w.Topology.User(goes.User)

	switch {
	case what < 2:
		o = fd.userRename(u)
	case what == 2:
		o = fd.keyEnds(
			key(goes),
			rapid.SampledFrom([]string{"revoked", "expired", "removed"}).
				Draw(fd.t, "their key is"),
		)
	case what < 6:
		o = fd.decisionOp(on)
	default:
		o = []func() *op{
			func() *op { return fd.patchOp(on.ID) },
			func() *op { return fd.deadlineOp(on.ID) },
			func() *op { return fd.noExpiryOp(on.ID) },
			func() *op { return fd.renameOp(on.ID, fd.nodeName("raced node name")) },
		}[uniform(fd.t, 4, "one alone changes")]()
	}

	if o.user == 0 && o.key == "" {
		o.machine, o.node = on.Machine(), on.ID
	}

	deletion := fd.deletionOp(goes.ID)
	deletion.machine, deletion.node = goes.Machine(), goes.ID

	fd.comesBetween(deletion, o, fd.looked.Load)
	fd.looks = o

	fd.run.tally.step(fdChangesMany + ": " + o.name)

	return []*op{deletion, o}, stays
}

// restartOp has n's client start again with a good key of u.
func (fd *frontDoor) restartOp(at string, n policymodel.Node, u policymodel.User) *op {
	o := fd.restartOf(at, n, fd.mint(at, u, nil)).op
	o.machine, o.node = n.Machine(), n.ID

	return o
}

// restartOf has n's client start again with k, nil for a drawn one, which is good.
func (fd *frontDoor) restartOf(at string, n policymodel.Node, k *fdNode) *loginOp {
	fd.goodKey, fd.restarts = true, true
	defer func() { fd.goodKey, fd.restarts = false, false }()

	return fd.loginOf(at, n, k, false)
}

// keptKey reports whether the login's client last asked under the node key it had.
func (l *loginOp) keptKey() bool {
	last := ""

	for _, r := range l.client.RegisterAttempts() {
		// What went wrong is noted without a key.
		last = cmp.Or(r.NodeKey, last)
	}

	return !l.held.IsZero() && last == l.held.ShortString()
}

// fdKeepsKey is a login under the node key that its node has, whose COMMIT got no answer.
const fdKeepsKey = "a login that keeps its node key gets no answer"

// joinRedecided has a new profile join an approved device while the only node of
// that is deleted, or after, and another node takes the name that the new one is
// to get.
// The server then decides on the join again, and stores that in a second write.
func (fd *frontDoor) joinRedecided(at string) ([]*op, policymodel.Node) {
	if !fd.approval || len(fd.w.Topology.Users) == 0 ||
		!fd.comes(4, "a join is decided on again") {
		return nil, policymodel.Node{}
	}

	n, some := fd.pick("the only node", func(n policymodel.Node, _ *fdNode) bool {
		return !n.Pending && !slices.ContainsFunc(
			fd.w.Topology.Nodes,
			func(o policymodel.Node) bool {
				return o.ID != n.ID && o.Machine() == n.Machine()
			},
		)
	})
	if !some {
		return nil, n
	}

	namer, some := fd.pick(
		"who takes the name",
		func(o policymodel.Node, _ *fdNode) bool {
			return o.Machine() != n.Machine()
		},
	)
	if !some {
		return nil, n
	}

	l := fd.loginOf(at, n, nil, true)
	l.op.machine, l.op.node = n.Machine(), n.ID

	gone := fd.deletionOp(n.ID)
	gone.machine, gone.node = n.Machine(), n.ID

	// A device whose last node is gone is new again: once the deletion is answered,
	// its approval is no more.
	what := "a join is decided on again"

	if rapid.Bool().Draw(fd.t, "once it is gone") {
		gone.over = make(chan struct{})
		l.op.after = gone
		what = "a device joins again once its last node is gone"
	}

	rename := fd.renameOp(namer.ID, fd.uniqueName(0, l.host))
	rename.machine, rename.node = namer.Machine(), namer.ID

	// When it fails, the rows have a decision that the server took back.
	if fd.patient && fd.faults == nil &&
		rapid.Bool().Draw(fd.t, "its second write fails") {
		fd.faults = &fdFaults{fails: true, failsNodes: true}
		fd.faults.writes.Store(int64(1 + uniform(fd.t, 2, "which write of a node")))
	}

	fd.run.tally.step(what)

	return []*op{l.op, gone, rename}, n
}

const (
	fdTagOwnerEnds = "the end of who may give its tag"
	fdDecides      = "a decision on it"
	fdDecidesJoin  = "a decision on it while a join is unknown"
)

// doubtMeets are what a device in doubt meets ([frontDoor.doubted]), which a deep run
// on PostgreSQL must have had each of.
var doubtMeets = []string{
	"a policy",
	"a deletion",
	"a logout",
	fdDecidesJoin,
	fdDecides,
	fdTagOwnerEnds,
	"the end of its old key",
	"the end of its new key",
	"the same login",
	"a change of its user",
	"a deletion of another profile",
}

// doubted has a login get no answer to its COMMIT, and what it depended on change or
// go before the server can read whether it is stored ([fdFaults]). [frontDoor.recovers]
// then holds memory to the rows.
func (fd *frontDoor) doubted(at string) ([]*op, policymodel.Node) {
	if !fd.forgetful || !fd.patient || len(fd.w.Topology.Users) == 0 ||
		!fd.comes(3, fdStaysInDoubt) {
		return nil, policymodel.Node{}
	}

	// Only the time of its row says that such a login was stored.
	keeps := rapid.Bool().Draw(fd.t, "it keeps its node key")
	// Memory takes over another auth key at the end of the doubt, and stores the node as
	// it has it.
	own := keeps && uniform(fd.t, 4, "a key of any kind") > 0

	n, some := fd.pick("in doubt", func(n policymodel.Node, nd *fdNode) bool {
		return !keeps || !nd.loggedOut && !fd.keys[n.ID].node.IsZero() &&
			(!own || nd.Key != "")
	})
	if !some {
		return nil, n
	}

	var l *loginOp

	if keeps {
		// Its client makes a new one for a key that ended, but if it asks for an expiry.
		if !fd.expired(n) && uniform(fd.t, 4, "its key ends first") == 0 {
			fd.edit(at, policymodel.SetExpired{ID: n.ID, Expired: true}, nil)
			fd.quiet(at)
			fd.elect()
			fd.model()

			n, some = fd.w.Topology.Node(n.ID)
			if !some {
				return nil, n
			}
		}

		var k *fdNode
		if own {
			k = fd.nodes[n.ID].ownKey()
		}

		l = fd.restartOf(at, n, k)
		// Else it says no more than that it is there.
		if l.asks.IsZero() {
			l.asks = fd.expiryAsked(n.ID)
		}
	} else {
		l = fd.loginOf(at, n, nil, rapid.Bool().Draw(fd.t, "a new profile in doubt"))
	}

	l.op.machine, l.op.node = n.Machine(), n.ID

	var meets fdMeets

	may := meets.may

	may("a policy", fd.policyOp)
	may("a deletion", func() *op { return fd.deletionOp(n.ID) })

	may(fdDecides, func() *op { return fd.decisionOp(n) })

	if nd := fd.nodes[n.ID]; !nd.loggedOut {
		may("a logout", func() *op {
			tc := fd.sibling(nd.tc, nd.tc.Persist())

			return fd.logoutOp(
				"a stale logout",
				n.ID,
				tc,
				fd.keys[n.ID].node,
				tc.LogoutAndDisconnect,
			)
		})
	}

	if len(l.tags) > 0 {
		may(fdTagOwnerEnds, func() *op {
			return fd.policyWrite(fd.w.Apply(policymodel.SetTagOwners{
				Tag: l.tags[0], Defined: true,
			}).Policy)
		})
	}

	if nd := fd.nodes[n.ID]; nd.keyID != "" && nd.Key != "" &&
		(l.key == nil || l.key.keyID != nd.keyID) {
		may("the end of its old key", func() *op { return fd.keyOp(nd.keyID) })
	}

	if l.key != nil {
		may("the end of its new key", func() *op { return fd.keyOp(l.key.keyID) })
		may("the same login", l.again)
	}

	if u, there := fd.w.Topology.User(l.user.ID); there {
		may("a change of its user", func() *op { return fd.userOp(u) })
	}

	for _, o := range fd.w.Topology.Nodes {
		if o.Machine() == n.Machine() && o.ID != n.ID {
			may(
				"a deletion of another profile",
				func() *op { return fd.deletionOp(o.ID) },
			)

			break
		}
	}

	// A later write of the row covers it too.
	if keeps && rapid.Bool().Draw(fd.t, "and meets nothing") {
		meets.names = nil
	}

	return fd.unsureThen(l.op, n, "(*State).HandleNodeFrom", fdInDoubt, meets), n
}

// fdMeets are the operations that can come while the server does not know what is
// stored, by name.
type fdMeets struct {
	names []string
	draws map[string]func() *op
}

func (m *fdMeets) may(name string, draw func() *op) {
	if m.draws == nil {
		m.draws = map[string]func() *op{}
	}

	m.names, m.draws[name] = append(m.names, name), draw
}

// unsureThen has first, which is on n's device, get no answer to the COMMIT that it
// asks for within call, and some of meets come before the server can read whether it is
// stored. counts begins the name that each is counted by.
func (fd *frontDoor) unsureThen(
	first *op,
	n policymodel.Node,
	call, counts string,
	meets fdMeets,
) []*op {
	fd.faults = &fdFaults{loses: true, doubt: true, in: call}
	fd.faults.answers.Store(1)

	fd.faults.late = fd.drawLate()

	ops, what := append(make([]*op, 0, orderLimit), first), meets.names

	most := min(orderLimit-1, len(what))

	for range rapid.IntRange(min(1, most), most).Draw(fd.t, "what it meets") {
		i := uniform(fd.t, len(what), "it meets")

		// Few logins ask for a tag.
		if t := slices.Index(what, fdTagOwnerEnds); t >= 0 &&
			rapid.Bool().Draw(fd.t, "its tag's owner") {
			i = t
		}

		if t := slices.Index(what, "a logout"); t >= 0 &&
			rapid.Bool().Draw(fd.t, "its client logs out") {
			i = t

			// The server tries it again until the COMMIT arrived.
			if l := fd.faults.late; l != nil {
				tries := []int64{0, 1, 3, math.MaxInt64}
				l.outlasts.Store(
					tries[uniform(fd.t, len(tries), "tries that it outlasts")],
				)
			}
		}

		name := what[i]
		what = slices.Delete(what, i, i+1)

		o := meets.draws[name]()
		o.after = ops[0]

		// One by one, or at once.
		if len(ops) > 1 && rapid.Bool().Draw(fd.t, "in turn") {
			o.after = ops[len(ops)-1]
		}

		// A client makes one request at a time.
		for _, p := range ops {
			if p.client != nil && p.client == o.client {
				o.after = p
			}
		}

		o.after.over = cmp.Or(o.after.over, make(chan struct{}))

		if !o.all && (o.user == 0 || o.key != "" || o.client != nil) {
			o.machine, o.node = n.Machine(), n.ID
		}

		ops, fd.faults.meets = append(ops, o), append(fd.faults.meets, counts+name)
	}

	return ops
}

// fdBehindDoubt is what [frontDoor.behindDoubt] draws.
const fdBehindDoubt = "a stop with one node in doubt and others behind"

// behindDoubt has the database refuse the rows of changes that memory serves first, then
// give no answer to a write of another node, which is still on its way as the server stops.
// What of the changes that write does not hold must be stored: of another profile of the
// machine too, and also beside a row that it does hold.
func (fd *frontDoor) behindDoubt(at string) ([]*op, policymodel.Node) {
	if !fd.forgetful || !fd.patient || !fd.comes(8, fdBehindDoubt) {
		return nil, policymodel.Node{}
	}

	if !slices.ContainsFunc(fd.w.Topology.Nodes, fd.besides) {
		fd.contest(at)
	}

	var profiles, others []policymodel.Node

	o, some := fd.pick("which is in doubt", func(o policymodel.Node, _ *fdNode) bool {
		return len(fd.w.Topology.Nodes) > 1 &&
			(fd.besides(o) || !slices.ContainsFunc(fd.w.Topology.Nodes, fd.besides))
	})
	if !some {
		return nil, o
	}

	unsure, call := fd.unsureWrite(at, o)
	unsure.machine, unsure.node = o.Machine(), o.ID

	for _, n := range fd.w.Topology.Nodes {
		switch {
		case n.ID == o.ID:
		case n.Machine() == o.Machine():
			profiles = append(profiles, n)
		default:
			others = append(others, n)
		}
	}

	var ops []*op

	for range 1 + uniform(fd.t, orderLimit-1, "more fall behind") {
		of := &others
		if len(others) == 0 || len(profiles) > 0 && len(ops) == 0 {
			of = &profiles
		}

		if len(*of) == 0 {
			break
		}

		i := uniform(fd.t, len(*of), "which falls behind")
		n := (*of)[i]
		*of = slices.Delete(*of, i, i+1)

		b := fd.patchOp(n.ID)
		if rapid.Bool().Draw(fd.t, "by a rename") {
			b = fd.renameOp(n.ID, fmt.Sprintf(
				"behind%d-%d",
				time.Now().UnixMilli(),
				len(ops),
			))
		}

		b.machine, b.node, b.over = n.Machine(), n.ID, make(chan struct{})
		if len(ops) > 0 {
			b.after = ops[len(ops)-1]
		}

		ops = append(ops, b)
	}

	if len(ops) == 0 {
		return nil, o
	}

	unsure.after = ops[len(ops)-1]

	late := newFDLate(0)
	late.waitForStart()
	fd.tb.Cleanup(late.arrive)

	// The doubt of a write that the stop waits for is over by then.
	late.outlasts.Store(math.MaxInt64)

	if uniform(fd.t, 4, "the stop reads what became of it") == 0 {
		fd.drawOutlasts(late)
	}

	fd.faults = &fdFaults{
		fails: true, failsNodes: true, servedFirst: true,
		loses: true, in: call, late: late,
	}
	fd.faults.writes.Store(1)
	// The server soon tries again.
	fd.faults.more.Store(math.MaxInt64)
	fd.faults.answers.Store(1)

	return append(ops, unsure), o
}

// besides reports whether n's machine has another profile.
func (fd *frontDoor) besides(n policymodel.Node) bool {
	return slices.ContainsFunc(fd.w.Topology.Nodes, func(o policymodel.Node) bool {
		return o.ID != n.ID && o.Machine() == n.Machine()
	})
}

// unsureWrite draws a write of n whose COMMIT is to get no answer, and the call that it is
// in: of its row alone, of all rows of its device, or of all that joined with its key.
func (fd *frontDoor) unsureWrite(at string, n policymodel.Node) (*op, string) {
	nd := fd.nodes[n.ID]

	switch uniform(fd.t, 7, "what is in doubt") {
	case 0:
		if len(fd.w.Topology.Users) > 0 {
			return fd.loginOf(at, n, nil, false).op, "(*State).HandleNodeFrom"
		}
	case 1, 2:
		return fd.decisionOp(n), "(*State).SetNodeApproval("
	case 3:
		if k := fd.authKeys[nd.keyID]; k != nil && nd.Key != "" && !k.gone {
			return fd.keyEnds(nd.keyID, "removed"), "(*State).DeletePreAuthKey("
		}
	}

	return fd.deletionOp(n.ID), "(*State).deleteRowLocked("
}

// refusedThen has the database refuse the row of a change that memory serves first, and
// may have another write of the node come after it, whose row may be refused as well: what
// a stop leaves of the change tells whether the one or the other stored it. Or another
// device wants the name that memory gave the node, and gets the next one, stop or not.
func (fd *frontDoor) refusedThen(at string) ([]*op, policymodel.Node) {
	if !fd.patient || !fd.comes(4, "a row fails, then another write") {
		return nil, policymodel.Node{}
	}

	// The end of a session stores the row.
	offline := uniform(fd.t, 4, "it has a session") > 0

	n, some := fd.pick("whose row fails", func(n policymodel.Node, _ *fdNode) bool {
		return n.Offline == offline
	})
	if !some {
		return nil, n
	}

	if ops := fd.refusedThenLogout(n); ops != nil {
		return ops, n
	}

	draws := []func() *op{
		func() *op { return fd.renameOp(n.ID, fd.nodeName("raced node name")) },
		func() *op { return fd.patchOp(n.ID) },
	}
	ops := []*op{draws[uniform(fd.t, len(draws), "what is refused")]()}

	others := slices.DeleteFunc(
		slices.Clone(fd.w.Topology.Nodes),
		func(o policymodel.Node) bool { return o.Machine() == n.Machine() },
	)
	wanted := len(others) > 0 && len(fd.w.Topology.Users) > 0 &&
		uniform(fd.t, 3, "another device wants its name") == 0

	switch {
	case wanted:
		name := fmt.Sprintf("refused%d", time.Now().UnixMilli())
		o := others[uniform(fd.t, len(others), "who wants it")]

		l := fd.sureLogin(at, o, fd.loginUserDraw(o))
		l.host = name
		l.op.machine, l.op.node = o.Machine(), o.ID

		ops[0] = fd.renameOp(n.ID, name)
		ops[0].over, l.op.after = make(chan struct{}), ops[0]
		ops = append(ops, l.op)

		fd.run.tally.step("a row fails: another device wants the name")
	case uniform(fd.t, 3, "nothing comes after it") > 0:
		draws = append(draws, func() *op { return fd.decisionOp(n) })

		// An expiry has a write of its own.
		if rapid.Bool().Draw(fd.t, "an expiry") {
			draws = []func() *op{
				func() *op { return fd.deadlineOp(n.ID) },
				func() *op { return fd.noExpiryOp(n.ID) },
			}
		}

		o := draws[uniform(fd.t, len(draws), "what comes after it")]()
		ops[0].over, o.after = make(chan struct{}), ops[0]
		ops = append(ops, o)
	}

	for _, o := range ops {
		if o.node == 0 {
			o.machine, o.node = n.Machine(), n.ID
		}
	}

	fd.faults = &fdFaults{
		fails: true, failsNodes: true, servedFirst: true, stops: true,
	}
	fd.faults.writes.Store(1)
	fd.faults.more.Store(int64(uniform(fd.t, 2, "the next row fails too")))

	return ops, n
}

// refusedThenLogout has the database refuse the end that an administrator gives n's key,
// which memory has, and then n's client log out: one that is answered stays logged out,
// also when the server stops at once.
func (fd *frontDoor) refusedThenLogout(n policymodel.Node) []*op {
	nd, k := fd.nodes[n.ID], fd.keys[n.ID].node
	if nd == nil || k.IsZero() || nd.loggedOut || n.Expired ||
		uniform(fd.t, 3, "its client logs out") > 0 {
		return nil
	}

	ends := fd.deadlineIn(n.ID, -time.Minute)
	tc := fd.sibling(nd.tc, nd.tc.Persist())
	out := fd.logoutOp("a stale logout", n.ID, tc, k, tc.LogoutAndDisconnect)
	ends.over, out.after = make(chan struct{}), ends

	for _, o := range []*op{ends, out} {
		o.machine, o.node = n.Machine(), n.ID
	}

	fd.faults = &fdFaults{fails: true, failsNodes: true, stops: true}
	fd.faults.writes.Store(1)
	fd.run.tally.step("a row fails: an expiry, then its client logs out")

	return []*op{ends, out}
}

// lostWrite has the write of a policy or of a user get no answer to its COMMIT, nil for
// none: what every start reads, and no device waits for. The end of a user meets a login of
// focus with a key of that user: it is stored without the locks that it held, so also
// between two reads of the login.
func (fd *frontDoor) lostWrite(at string, focus policymodel.Node) []*op {
	if !fd.forgetful || !fd.comes(4, "a write is lost") {
		return nil
	}

	loses := func(call string, late *fdLate) {
		fd.faults = &fdFaults{loses: true, in: call, late: late}
		fd.faults.answers.Store(1)
	}

	var (
		users = fd.w.Topology.Users
		local = slices.DeleteFunc(slices.Clone(users), policymodel.User.OIDC)
	)

	switch what := uniform(fd.t, 10, "which write"); {
	case what < 6 && len(users) > 0:
		// One whose nodes are on several devices can leave in part, and one with none
		// has nothing that stays.
		if uniform(fd.t, 4, "any user") > 0 {
			for _, least := range []int{2, 1} {
				of := slices.DeleteFunc(
					slices.Clone(users),
					func(u policymodel.User) bool {
						return fd.devicesOf(u) < least
					},
				)
				if len(of) > 0 {
					users = of

					break
				}
			}
		}

		u := users[uniform(fd.t, len(users), "the user ended")]

		// The server cannot tell a COMMIT that was refused from one without an answer.
		refused := uniform(fd.t, 3, "its end is not stored") == 0

		// What meets one of its nodes while the server does not know finds the row gone,
		// and who looks then still sees the others.
		looks := !refused && rapid.Bool().Draw(fd.t, "its end stays unknown")
		if looks {
			what = 5
		}

		var late *fdLate

		meets := fd.nodeEndsToo(u)
		if meets != nil {
			late = fd.drawLate()
		} else {
			meets, late = fd.meetsUserEnd(at, focus, u, what), fd.drawLateInLogin()
		}

		loses("(*State).DeleteUserIf(", late)

		if refused {
			fd.faults = &fdFaults{fails: true, in: fd.faults.in}
			fd.faults.writes.Store(1)
			fd.endLost = u.ID
		}

		end := fd.userEndOp(u, true)
		if refused {
			// Nobody asks again, so the user and the nodes stay.
			end.again = nil
		}

		end.over, meets.after = make(chan struct{}), end

		if looks {
			meets.over = make(chan struct{})
			fd.faults.doubt, fd.looks = true, meets
		}

		return []*op{end, meets}
	case what < 8 && len(local) > 0:
		u := local[uniform(fd.t, len(local), "the user written")]

		loses("(*State).writeUser(", fd.drawLateForStart())

		return []*op{fd.userRename(u)}
	}

	loses("(*State).writePolicyLocked(", fd.drawLateForStart())

	return []*op{fd.policyOp()}
}

// fdDeletedTwice is what [frontDoor.afterLostEnd] draws.
const fdDeletedTwice = "a node of a user who outlived a lost end is deleted twice"

// afterLostEnd deletes a node twice at once whose user outlived an end lost at its COMMIT:
// what the server knows since then tells the later one that nothing is in doubt.
func (fd *frontDoor) afterLostEnd() ([]*op, policymodel.Node) {
	user := fd.endLost
	fd.endLost = 0

	if user == 0 || uniform(fd.t, 6, "a node of the user who stays is not deleted") == 0 {
		return nil, policymodel.Node{}
	}

	n, some := fd.pick("deleted twice", func(n policymodel.Node, _ *fdNode) bool {
		return !n.Tagged() && n.User == user
	})
	if !some {
		return nil, n
	}

	ops := []*op{fd.deletionOp(n.ID), fd.deletionOp(n.ID)}
	for _, o := range ops {
		o.machine, o.node = n.Machine(), n.ID
	}

	// The later one finds no row, and memory has the node.
	if uniform(fd.t, 4, "at any time") > 0 {
		fd.comesBetween(ops[0], ops[1], ops[1].isOver)
	}

	fd.run.tally.step(fdDeletedTwice)

	return ops, n
}

// devicesOf is how many devices have nodes of u.
func (fd *frontDoor) devicesOf(u policymodel.User) int {
	on := map[types.NodeID]bool{}

	for _, id := range fd.ownedBy(u.ID) {
		n, _ := fd.w.Topology.Node(id)
		on[n.Machine()] = true
	}

	return len(on)
}

// nodeEndsToo is the end of one node of u, for whose end it comes, by an administrator or
// the collector, or nil.
func (fd *frontDoor) nodeEndsToo(u policymodel.User) *op {
	if uniform(fd.t, 3, "a node of the user ends too") > 0 {
		return nil
	}

	n, some := fd.pick("which ends too", func(n policymodel.Node, _ *fdNode) bool {
		return !n.Tagged() && n.User == u.ID
	})
	if !some {
		return nil
	}

	o := fd.deletionOp(n.ID)
	if nd := fd.nodes[n.ID]; nd.Ephemeral && !nd.tc.Polling() {
		o = fd.collectorOp(n, new(bool))
	}

	o.machine, o.node = n.Machine(), n.ID

	fd.run.tally.step("the lost end of a user meets " + o.name + " of one of its nodes")

	return o
}

// meetsUserEnd is a login with a key of u, for whose end it comes, on focus. Or it is a
// restart: of a node that goes with the user, which turns out to be a login, or of a
// tagged one, which stays and starts again whatever becomes of the key.
func (fd *frontDoor) meetsUserEnd(
	at string,
	focus policymodel.Node,
	u policymodel.User,
	what int,
) *op {
	tagged := what < 5

	n, some := fd.pick(
		"which starts again",
		func(n policymodel.Node, nd *fdNode) bool {
			return !nd.loggedOut && n.Tagged() == tagged && (tagged || n.User == u.ID)
		},
	)
	if what == 0 || !some {
		fd.run.tally.step("the lost end of a user meets a login with a key of the user")

		return fd.loginDraw(at, focus, fd.mint(at+": its user ends", u, nil))
	}

	fd.run.tally.step(fmt.Sprintf(
		"the lost end of a user meets a restart, of a tagged node %t",
		tagged,
	))

	return fd.restartOp(at, n, u)
}

// lostKeyMeets are what the removal of a key meets whose COMMIT got no answer
// ([frontDoor.lostKey]).
var lostKeyMeets = []string{
	"the same removal",
	"a login with the key",
	"a report of its node",
	"a change of its node",
	"a deletion of its node",
}

// lostKey has the removal of the key that a node joined with get no answer to its
// COMMIT, and the node or the key be used before the server can read whether it is
// stored. Nobody has to ask again for the node to forget the key, nor to start the
// server: [frontDoor.recovers] holds memory to the rows. On a database that loses no
// answer the read after the COMMIT fails.
func (fd *frontDoor) lostKey(at string) ([]*op, policymodel.Node) {
	if !fd.patient || len(fd.w.Topology.Users) == 0 ||
		!fd.comes(6, "the removal of a key is lost") {
		return nil, policymodel.Node{}
	}

	// One that is ephemeral is revoked, and its nodes keep it.
	n, some := fd.pick("its key removed", func(_ policymodel.Node, nd *fdNode) bool {
		k := fd.authKeys[nd.keyID]

		return k != nil && nd.Key != "" && nd.life.AuthKey == keyID(nd.keyID) &&
			!k.gone && !k.ephemeral
	})
	if !some {
		return nil, n
	}

	nd := fd.nodes[n.ID]
	removal := fd.keyEnds(nd.keyID, "removed")
	removal.machine, removal.node = n.Machine(), n.ID

	draws := []func() *op{
		func() *op { return fd.keyEnds(nd.keyID, "removed") },
		func() *op { return fd.loginDraw(at, n, nd.ownKey()) },
		func() *op { return fd.reportOp(n.ID, nd.tc, fd.keys[n.ID].node) },
		func() *op { return fd.decisionOp(n) },
		func() *op { return fd.deletionOp(n.ID) },
	}

	var meets fdMeets

	for i, name := range lostKeyMeets {
		// Its client makes one request at a time, and one that logged out none.
		if name != "a report of its node" || !nd.loggedOut {
			meets.may(name, draws[i])
		}
	}

	ops := fd.unsureThen(removal, n, "(*State).DeletePreAuthKey(", fdKeyLost, meets)

	// A database that says how each COMMIT ended fails the read after it: the server
	// then does not know which nodes forget the key.
	if !fd.forgetful {
		fd.faults = &fdFaults{readBack: true}
		fd.faults.reads.Store(1)
		fd.run.tally.step("the removal of a key is not read back")
	}

	return ops, n
}

// again is the same login once more, with its key.
func (l *loginOp) again() *op {
	c := *l
	c.held, c.lapsed, c.asks = key.NodePublic{}, false, time.Time{}
	c.is(l.op.name + " again").begins = c.begins
	c.op.user, c.op.key = l.op.user, l.op.key

	return c.op
}

// raceWaits answers a check or login that waits, and opens others. It returns
// the operations a race gets of it, and the node the race is then on.
//
//nolint:gocyclo // one draw after another, and their order is the race
func (fd *frontDoor) raceWaits(
	at string,
	focus policymodel.Node,
) ([]*op, policymodel.Node) {
	var (
		ops []*op
		// takes is the one answered.
		takes *fdWait
	)

	w := fd.answerable()
	_, held := fd.holder(w.sharedKey())

	if w != nil && (held || rapid.Bool().Draw(fd.t, "a wait ends")) {
		// Of a check either end: what becomes of the destination decides too.
		on := w.nodes[uniform(fd.t, len(w.nodes), "the end it is on")]
		n, _ := fd.w.Topology.Node(on)
		ops, focus = append(ops, fd.answersWait(w, n)), n

		fd.run.tally.step(
			fmt.Sprintf("a wait ends: %s, forgotten %t", w.op.kind(), w.lost),
		)

		takes = w
	} else if w != nil {
		fd.waits = append(fd.waits, w)
	}

	if len(fd.waits) < fdWaits && uniform(fd.t, 6, "a login waits") == 0 {
		fd.waits = append(fd.waits, fd.loginWait(at, focus, false))
	}

	if fd.comes(6, fdCheckWaits) {
		w, src := fd.checkOp(at)

		switch {
		case w == nil:
		case len(fd.waits) < fdWaits && rapid.Bool().Draw(fd.t, "it stays open"):
			fd.waits = append(fd.waits, w)
		default:
			ops, focus = append(ops, w.op), src
			if rapid.Bool().Draw(fd.t, "on the destination") {
				focus, _ = fd.w.Topology.Node(w.nodes[1])
			}
		}
	}

	approves := slices.ContainsFunc(ops, func(o *op) bool { return o.approves })

	// An approval under another policy than the check was asked under lets in once, and
	// is not remembered.
	if approves && uniform(fd.t, 3, "the policy moves before the approval") > 0 {
		fd.edit(at, policymodel.DrawPolicyEdit(fd.t, fd.w, false), nil)
		fd.quiet(at)
		fd.run.tally.step("the policy moves before an ssh check is approved")
	}

	// The rule that asks for the check may end before the person approves, alone or
	// with those that let the source in as well.
	if rules := fd.w.Policy.SSH; len(rules) > 0 && approves &&
		rapid.Bool().Draw(fd.t, "an ssh rule ends") {
		var left []policymodel.SSHRule

		if rapid.Bool().Draw(fd.t, "one alone") {
			i := uniform(fd.t, len(rules), "the ssh rule that ends")
			left = slices.Delete(slices.Clone(rules), i, i+1)
		}

		ops = append(
			ops,
			fd.policyWrite(fd.w.Apply(policymodel.SetSSH{Rules: left}).Policy),
		)
	}

	// The login takes the node key from the stream, and the same user's next one on the
	// device gives the node that it is of another: nobody has the key of the stream.
	if takes != nil && len(ops) == 1 && fd.streamsUnder(takes.shared) &&
		rapid.Bool().Draw(fd.t, "its user logs in once more") {
		// An update now has the stream wait before its next: it then sees both at once.
		if n, ok := fd.holder(takes.shared.Public()); ok {
			name := fmt.Sprintf("before-%d", time.Now().UnixMilli())
			fd.mustAPI(
				at,
				http.MethodPost,
				fmt.Sprintf("/api/v1/node/%d/rename/%s", n.ID, name),
				nil,
				nil,
			)
			fd.nodes[n.ID].name = name
			fd.quiet(at)
		}

		k := fd.mint(at, takes.login.user, nil)
		ops = append(ops, fd.loginOf(at, focus, k, true).op)

		fd.run.tally.step("a wait ends: its user logs in once more")
	}

	// The user of the stream's node logs in too, with another client: the stream goes on
	// if that is first, whoever has its key then.
	first := false

	if takes != nil && !takes.lost && len(ops) == 1 && fd.streamsUnder(takes.shared) {
		n, _ := fd.holder(takes.shared.Public())
		if u, ok := fd.w.Topology.User(n.User); ok && !n.Tagged() {
			first = rapid.Bool().Draw(fd.t, "that is first")
			own := fd.sureLogin(at, n, u).op
			ops = append(ops, own)

			if first {
				own.over = make(chan struct{})
				takes.op.after = own
			}

			fd.run.tally.step(fmt.Sprintf(
				"a wait ends: the user of the stream logs in too, first %t, as another %t",
				first,
				takes.login != nil && takes.login.user.ID != u.ID,
			))
		}
	}

	// The node that takes the key of another is gone at once. A stream that goes on under
	// that key meanwhile shows only while the node is there.
	if held && !first && len(ops) < orderLimit &&
		rapid.Bool().Draw(fd.t, "what it makes is deleted") {
		ops = append(ops, fd.newDeletionOp())

		// What the login changed of the other node may be stored after it.
		if fd.patient && fd.faults == nil &&
			rapid.Bool().Draw(fd.t, "the row of the other node fails") {
			fd.faults = &fdFaults{fails: true, failsNodes: true, servedFirst: true}
			fd.faults.writes.Store(int64(1 + uniform(fd.t, 2, "which row")))
		}
	}

	return ops, focus
}

// followedUp starts the timer of an ephemeral node anew whose node key a login left open
// has, if its client left without an answer: the server takes the follow-up as the start
// of that node, by the end of the race at the latest.
func (fd *frontDoor) followedUp(ops []*op) {
	for _, o := range ops {
		l := o.login
		if l == nil || l.url == "" || l.told != nil {
			continue
		}

		n, held := fd.holder(l.held)
		if !held || n.Machine() != l.near.Machine() ||
			fd.expired(n) && !fd.endsAt(n.ID, o.at.From) {
			continue
		}

		if arm, seen := fd.armed[n.ID]; seen {
			arm.at = time.Now()
			fd.armed[n.ID] = arm
		}
	}
}

// afterRace has every client go on as it would: one whose node another took
// ends, and those that logged in poll, as do those of held, whose streams broke.
func (fd *frontDoor) afterRace(
	at string,
	ops []*op,
	held map[types.NodeID]*TestClient,
) {
	// A request whose answer was lost, and the end of a stream that broke, the
	// server takes in its own time.
	if fd.breaks || fd.faultMet() {
		for id := range fd.nodes {
			fd.speaks(id)
		}
	}

	fd.closesLinks(at, ops)
	fd.followedUp(ops)

	for _, o := range ops {
		for ; o != nil; o = o.then {
			if (o.skipped || o.lostAtStop) && o.again != nil {
				o.again(at)
			}
		}
	}

	// A stream may have opened and ended inside the race: the ledger asks.
	for _, o := range ops {
		if o.streams && fd.nodes[o.node] != nil {
			fd.live[o.node] = true
		}
	}

	if len(fd.keyless)+len(fd.onward) > 0 {
		fd.quiet(at)
	}

	d := fd.streamsEnd()
	if d != "" {
		fd.t.Fatalf("%s: %s", at, d)
	}

	fd.goOn(at)

	fd.keyless, fd.onward = nil, nil

	for id, nd := range fd.nodes {
		for _, tc := range nd.extras {
			tc.cleanupOnce()
			fd.speaks(id)
		}

		nd.extras = nil
	}

	fd.quiet(at)
	fd.sessions()

	in := fd.letsIn(at)

	for _, was := range fd.w.Topology.Nodes {
		// The quiet after another's stream may have had the collector take it.
		n, there := fd.w.Topology.Node(was.ID)
		if !there {
			continue
		}

		nd := fd.nodes[n.ID]
		if n.Offline && !n.Expired && !nd.loggedOut && !nd.tc.Polling() &&
			(held[n.ID] == nd.tc || slices.Contains(in, nd.tc) || slices.ContainsFunc(
				ops, func(o *op) bool { return o.client == nd.tc },
			)) {
			// Refused, it may hold a key it has yet to use.
			if k := fd.authKeys[nd.keyID]; k != nil && !k.gone && k.used {
				fd.keyFirstUsed(at, n.ID)
			}

			fd.connect(at, n.ID)
			fd.apply(policymodel.SetOnline{ID: n.ID, Online: true})
			fd.quiet(at)

			if !nd.tc.Polling() {
				fd.t.Fatalf(
					"%s: n%d's client logged in, and its stream ends: %v",
					at,
					n.ID,
					nd.tc.PollErr(),
				)
			}
		}
	}

	for _, pair := range sshPairs(fd.outdated) {
		fd.repoll(at, pair, fd.outdated[pair], "poll after an outdated approval")
	}

	fd.outdated = nil
}

// opDraw draws an operation of any kind on n, its device or a key.
func (fd *frontDoor) opDraw(at string, n policymodel.Node) *op {
	if rapid.Bool().Draw(fd.t, "a login races") {
		return fd.loginDraw(at, n, nil)
	}

	if k := fd.nodes[n.ID]; k.keyID != "" && k.Key != "" &&
		uniform(fd.t, 6, "its key") == 0 {
		return fd.keyOp(k.keyID)
	}

	if uniform(fd.t, 6, "a key ends") == 0 {
		if k := fd.keyAgain(); k != nil {
			return fd.keyOp(k.keyID)
		}
	}

	if uniform(fd.t, 6, "the policy") == 0 {
		return fd.policyOp()
	}

	if fd.nodes[n.ID].life.NoExpiry && uniform(fd.t, 6, "expiry on") == 0 {
		return fd.expiryOnOp(n.ID)
	}

	if uniform(fd.t, 8, "a v0 write") == 0 {
		return fd.patchOp(n.ID)
	}

	if uniform(fd.t, 12, "the sweep") == 0 {
		return fd.sweepOp()
	}

	if uniform(fd.t, 12, "what it serves beside nodes") == 0 {
		if rapid.Bool().Draw(fd.t, "the DERP map") {
			return fd.refreshOp()
		}

		return fd.recordsOp()
	}

	if us := fd.w.Topology.Users; len(us) > 0 && uniform(fd.t, 6, "a user") == 0 {
		if len(fd.raceUsers) > 0 &&
			rapid.IntRange(0, 3).Draw(fd.t, "a user who logs in") > 0 {
			us = fd.raceUsers
		} else if makers := fd.makers(); len(makers) > 0 {
			us = makers
		}

		return fd.userOp(us[uniform(fd.t, len(us), "user")])
	}

	if nd := fd.nodes[n.ID]; !nd.loggedOut &&
		uniform(fd.t, 8, "an expiry that is over") == 0 {
		return fd.overOp(n, fd.keys[n.ID].node)
	}

	ops := fd.nodeOps(n)

	return ops[uniform(fd.t, len(ops), "op")]()
}

// TestALoginByNameHoldsTheUser: the server looks up the name an administrator
// approves a login by, and lets in whom it found: another user of the name does not
// matter from then on, and one who is deleted is let in nowhere.
func TestALoginByNameHoldsTheUser(t *testing.T) {
	alice, another := policymodel.User{ID: 1, Name: "alice"}, policymodel.User{
		ID: 3, Name: "alice", Provider: "https://idp/3",
	}

	fd := &frontDoor{}
	fd.w.Topology.Users = []policymodel.User{alice}

	l := &loginOp{user: alice, op: &op{}}
	l.approvedBy()
	l.op.first(fd)

	fd.w.Topology.Users = []policymodel.User{alice, another}
	assert.False(t, l.nobody(fd))
	assert.Equal(t, alice.ID, l.as)

	fd.w.Topology.Users = []policymodel.User{another}
	assert.True(t, l.nobody(fd))

	fd.w.Topology.Users = []policymodel.User{alice, another}
	l.op.first(fd)
	assert.True(t, l.nobody(fd), "the name reaches two")
}

// TestAFaultExcusesWhomItMet: a request that the server fails while a fault met
// another is not excused by it.
func TestAFaultExcusesWhomItMet(t *testing.T) {
	failed := func(client bool, began, ended int64, err error) *op {
		o := &op{
			name: "an op", began: began, ended: ended, lost: true,
			failed: func() error { return err },
		}
		if client {
			o.client = &TestClient{}
		}

		return o
	}
	internal := &fdRefusalError{status: http.StatusInternalServerError}
	doubt := &fdRefusalError{
		status: http.StatusServiceUnavailable, msg: []byte("device_unsure"),
	}
	api := fdStrike{turn: 5, api: true, request: true}
	served := fdStrike{turn: 5, api: true, request: true, refused: true, served: true}
	logsOut := func(began, ended int64) *op {
		o := failed(true, began, ended, doubt)
		o.settles = true

		return o
	}
	write := func(name string, node types.NodeID) *op {
		o := failed(false, 3, 6, internal)
		o.name, o.node, o.machine = name, node, node

		return o
	}
	userEnds := func(began, ended int64, err error) *op {
		o := failed(false, began, ended, err)
		o.name, o.user = fdUserEnds, 1

		return o
	}

	for _, tt := range []struct {
		name     string
		struck   []fdStrike
		noAnswer bool
		ops      []*op
		want     int
	}{
		{
			"its own",
			[]fdStrike{api},
			false,
			[]*op{failed(false, 1, 9, internal)},
			-1,
		},
		{
			"none",
			nil,
			false,
			[]*op{failed(false, 1, 9, internal)},
			0,
		},
		{
			"before it",
			[]fdStrike{api},
			false,
			[]*op{failed(false, 6, 9, internal)},
			0,
		},
		{
			"after it",
			[]fdStrike{api},
			false,
			[]*op{failed(false, 1, 4, internal)},
			0,
		},
		{
			"another beside",
			[]fdStrike{api},
			false,
			[]*op{failed(false, 1, 7, internal), failed(false, 2, 8, internal)},
			1,
		},
		{
			"another beside one that names it",
			[]fdStrike{api},
			false,
			[]*op{failed(false, 1, 7, internal), failed(false, 2, 8, errCommitAnswer)},
			0,
		},
		{
			"two for two",
			[]fdStrike{api, {turn: 6, request: true}},
			true,
			[]*op{failed(false, 1, 7, internal), failed(true, 2, 8, internal)},
			-1,
		},
		{
			"a client's, and one that names its own",
			[]fdStrike{{turn: 5, request: true}, {turn: 6}},
			false,
			[]*op{failed(true, 1, 7, internal), failed(false, 2, 8, errCommitAnswer)},
			-1,
		},
		{
			"a client's",
			[]fdStrike{{turn: 5, request: true}},
			false,
			[]*op{failed(false, 1, 9, internal)},
			0,
		},
		{
			"nobody's",
			[]fdStrike{{turn: 5}},
			false,
			[]*op{failed(true, 1, 9, internal)},
			0,
		},
		{
			"in doubt",
			[]fdStrike{api},
			true,
			[]*op{failed(false, 6, 9, doubt), failed(true, 6, 9, doubt)},
			-1,
		},
		{
			"a logout in doubt",
			[]fdStrike{api},
			true,
			[]*op{logsOut(6, 9)},
			0,
		},
		{
			"a logout in doubt whose question fails",
			[]fdStrike{{turn: 7, request: true, read: true}},
			true,
			[]*op{logsOut(6, 9)},
			-1,
		},
		{
			"in no doubt",
			[]fdStrike{api},
			false,
			[]*op{failed(false, 6, 9, doubt)},
			0,
		},
		{
			"a user's end over tags not stored",
			[]fdStrike{served},
			false,
			[]*op{write(fdTags, 7), userEnds(1, 9, doubt)},
			-1,
		},
		{
			"a user's end over tags whose write failed a read",
			[]fdStrike{{turn: 5, api: true, request: true, read: true, served: true}},
			false,
			[]*op{write(fdTags, 7), userEnds(1, 9, doubt)},
			-1,
		},
		{
			"a user's end before the tags",
			[]fdStrike{served},
			false,
			[]*op{write(fdTags, 7), userEnds(1, 4, doubt)},
			1,
		},
		{
			"a user's end over tags that were refused",
			[]fdStrike{{turn: 5, api: true, request: true, refused: true}},
			false,
			[]*op{write(fdTags, 7), userEnds(1, 9, doubt)},
			1,
		},
		{
			"a user's end that fails over tags not stored",
			[]fdStrike{served},
			false,
			[]*op{write(fdTags, 7), userEnds(1, 9, internal)},
			1,
		},
		{
			"a user's end over nothing",
			nil,
			false,
			[]*op{userEnds(1, 9, doubt)},
			0,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &fdFaults{struck: tt.struck}
			f.unsaid.Store(tt.noAnswer)

			var want *op
			if tt.want >= 0 {
				want = tt.ops[tt.want]
			}

			assert.Same(t, want, f.unexcused(tt.ops))
		})
	}
}

// TestAFailedReadLeavesADeviceInDoubt: as a read fails the API may say that a device is in
// doubt, if a COMMIT of that device got no answer, now or a moment ago.
func TestAFailedReadLeavesADeviceInDoubt(t *testing.T) {
	const device, another = 1, 2

	now := time.Now()
	read := fdStrike{turn: 5, api: true, request: true, read: true}
	commit := fdStrike{turn: 2, request: true}
	refused := fdStrike{turn: 2, request: true, refused: true}

	for _, tt := range []struct {
		name   string
		struck []fdStrike
		doubts map[types.NodeID]time.Time
		of     types.NodeID
		told   string
		want   bool
		// ends is the user whom the COMMIT deletes.
		ends uint
		// known is the turn at which the server learned what became of it.
		known int64
	}{
		{
			"a COMMIT",
			[]fdStrike{commit, read},
			nil,
			device,
			"",
			true,
			0,
			0,
		},
		{
			"its user's end",
			[]fdStrike{commit, read},
			nil,
			0,
			"",
			true,
			1,
			0,
		},
		{
			"its user's end, known before",
			[]fdStrike{commit, read},
			nil,
			0,
			"",
			false,
			1,
			3,
		},
		{
			"another user's end",
			[]fdStrike{commit, read},
			nil,
			0,
			"",
			false,
			2,
			0,
		},
		{
			"another's COMMIT",
			[]fdStrike{commit, read},
			nil,
			another,
			"",
			false,
			0,
			0,
		},
		{
			"a write refused",
			[]fdStrike{refused, read},
			nil,
			device,
			"",
			false,
			0,
			0,
		},
		{
			"no other fault",
			[]fdStrike{read},
			nil,
			device,
			"",
			false,
			0,
			0,
		},
		{
			"told to its client",
			[]fdStrike{read},
			nil,
			another,
			errLoginUnsure.Error(),
			false,
			0,
			0,
		},
		{
			"told to its client after a COMMIT",
			[]fdStrike{commit, read},
			nil,
			device,
			errLoginUnsure.Error(),
			true,
			0,
			0,
		},
		{
			"since before",
			[]fdStrike{read},
			map[types.NodeID]time.Time{device: now.Add(time.Second)},
			another,
			"",
			true,
			0,
			0,
		},
		{
			"over",
			[]fdStrike{read},
			map[types.NodeID]time.Time{device: now.Add(-time.Second)},
			another,
			"",
			false,
			0,
			0,
		},
		{
			"told of the read",
			[]fdStrike{read},
			nil,
			another,
			"a read failed",
			true,
			0,
			0,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lost := &op{
				name: "a logout", client: &TestClient{}, machine: tt.of,
				began: 1, ended: 3, lost: true,
				failed: func() error { return errServerFailed },
			}
			if tt.ends != 0 {
				lost.name, lost.user = fdUserEndsNodes, tt.ends
			}

			asks := &op{
				name: "a login", client: &TestClient{}, machine: device,
				at: statemodel.Window{From: now}, began: 4, ended: 6, lost: true,
				failed: func() error {
					return &fdRefusalError{
						status: http.StatusServiceUnavailable,
						msg:    []byte(cmp.Or(tt.told, state.ErrDeviceUnsure.Error())),
					}
				},
			}
			fd := &frontDoor{faults: &fdFaults{struck: tt.struck}, doubts: tt.doubts}
			fd.w.Topology.Nodes = []policymodel.Node{{ID: device, User: 1}}
			fd.faults.known.Store(tt.known)

			var want *op
			if !tt.want {
				want = asks
			}

			assert.Same(t, want, fd.unsureOfNothing([]*op{lost, asks}))
		})
	}
}

// TestWhatWaitsForAUsersEnd: while the server does not know whether a user was deleted it
// may be unsure of each node of that user and of every backfill, in a later race too, and
// of nothing else or once it knows.
func TestWhatWaitsForAUsersEnd(t *testing.T) {
	const alice, bob, phone, server = 1, 2, 7, 8

	now := time.Now()
	fails := func(told string) func() error {
		return func() error {
			return &fdRefusalError{
				status: http.StatusServiceUnavailable, msg: []byte(told),
			}
		}
	}
	unsure, later := state.ErrDeviceUnsure.Error(), state.ErrStoredLater.Error()

	for _, tt := range []struct {
		name, op string
		machine  types.NodeID
		told     string
		// known is when the server knew, after the start of the operation, 0 for never.
		known time.Duration
		want  bool
	}{
		{"a node of the user", "a rename", phone, unsure, 0, true},
		{"a write under way", "a rename", phone, later, 0, true},
		{"it learns meanwhile", "a rename", phone, unsure, time.Second, true},
		{"it knew before", "a rename", phone, unsure, -time.Second, false},
		{"a node of another user", "a rename", server, unsure, 0, false},
		{"another fault", "a rename", phone, "the database is away", 0, false},
		{"a user", "a rename", phone, state.ErrUserUnsure.Error(), 0, false},
		{"a backfill", fdBackfill, 0, unsure, 0, true},
		{"a backfill that is stored", fdBackfill, 0, later, 0, false},
		{"a backfill, it knew before", fdBackfill, 0, unsure, -time.Second, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := &op{
				name: tt.op, machine: tt.machine, at: statemodel.Window{From: now},
				began: 4, ended: 6, lost: true, failed: fails(tt.told),
			}
			end := &op{
				name: fdUserEndsNodes, user: alice, began: 1, ended: 3, lost: true,
				failed: fails("internal"),
			}
			fd := &frontDoor{faults: &fdFaults{
				struck: []fdStrike{{turn: 2, refused: true, commit: true}},
			}}
			fd.w.Topology.Nodes = []policymodel.Node{
				{ID: phone, User: alice}, {ID: server, User: bob},
			}

			if tt.known < 0 {
				fd.faults.known.Store(3)
			}

			assert.Equal(t, tt.want, fd.waitsForEnd(o, []*op{end, o}), "in one race")

			e := &fdUserEnd{user: alice}
			if tt.known != 0 {
				e.known.Store(now.Add(tt.known).UnixNano())
			}

			fd.faults, fd.userEndsLost = nil, []*fdUserEnd{e}
			assert.Equal(t, tt.want, fd.waitsForEnd(o, []*op{o}), "in a later race")

			if tt.want {
				o.waitsForEnd = true
				assert.Nil(t, fd.faults.unexcused([]*op{o}))
			}
		})
	}
}

// TestAFailedRaceSaysWhy: a race that fails while a COMMIT is on its way has it arrive, as
// what waits for it would keep the case from ending.
func TestAFailedRaceSaysWhy(t *testing.T) {
	late := newFDLate(1)
	fd := &frontDoor{faults: &fdFaults{late: late}}

	for i, o := range fd.arrivesOnFailure([]func(){func() {}, func() { panic("it fails") }}) {
		if i == 0 {
			o()
			assert.False(t, late.arrived.Load())

			continue
		}

		assert.PanicsWithValue(t, "it fails", o)
		assert.True(t, late.arrived.Load())
	}
}

// TestAUserStaysForTagsNotStored: the server may keep a user only while a node of that
// user has tags in memory and not in its row, whichever operation brought them.
func TestAUserStaysForTagsNotStored(t *testing.T) {
	const alice, bob, id = 1, 2, 7

	right := func(*frontDoor) string { return "" }
	edits := func(edit func(n *policymodel.Node)) func(*frontDoor) func(*frontDoor) string {
		return func(m *frontDoor) func(*frontDoor) string {
			n := m.w.Topology.Nodes[0]
			edit(&n)
			m.w.Topology.Nodes = []policymodel.Node{n}

			return right
		}
	}
	nothing := func(*policymodel.Node) {}
	tagged := func(n *policymodel.Node) { n.Tags = []int{0} }
	brings := func(name string, edit func(*policymodel.Node)) *op {
		return &op{
			name: name, node: id, sent: 3, began: 3, answered: math.MaxInt64, ended: 6,
			lost: true, inForce: true, apply: edits(edit),
			failed: func() error {
				return &fdRefusalError{status: http.StatusInternalServerError}
			},
		}
	}
	ends := func(sent int64) *op {
		return &op{
			name: fdUserEnds, user: alice, sent: sent, began: sent,
			answered: math.MaxInt64, ended: 12, lost: true, apply: edits(nothing),
			failed: func() error {
				return &fdRefusalError{
					status: http.StatusServiceUnavailable, msg: []byte("device_unsure"),
				}
			},
		}
	}
	stores := &op{
		name: "a rename", node: id, sent: 7, began: 7, answered: 8, ended: 8,
		retry: func() error { return nil }, apply: edits(nothing),
	}
	joins := &op{
		name: "a login", sent: 1, began: 1, answered: 2, ended: 2,
		apply: edits(func(n *policymodel.Node) { n.User = alice }),
	}

	for _, tt := range []struct {
		name  string
		owner uint
		ops   []*op
		want  bool
	}{
		{"an administrator's tags", alice, []*op{brings(fdTags, tagged), ends(2)}, true},
		{"tags of a report", alice, []*op{brings("a report", tagged), ends(2)}, true},
		{"a rename", alice, []*op{brings("a rename", nothing), ends(2)}, false},
		{"another's node", bob, []*op{brings(fdTags, tagged), ends(2)}, false},
		{"a node since", bob, []*op{joins, brings(fdTags, tagged), ends(3)}, true},
		{"stored since", alice, []*op{brings(fdTags, tagged), stores, ends(9)}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fd := &frontDoor{
				run:   &fdRun{tally: newFDTally()},
				nodes: map[types.NodeID]*fdNode{id: {}},
				keys:  map[types.NodeID]fdKeys{},
				faults: &fdFaults{struck: []fdStrike{
					{turn: 5, api: true, request: true, refused: true, served: true},
				}},
			}
			fd.w.Topology.Nodes = []policymodel.Node{{ID: id, User: tt.owner}}

			require.Nil(t, fd.faults.unexcused(tt.ops))

			m, _, diffs := fd.explain(tt.ops, nil, func(
				*frontDoor, []func(*frontDoor) string,
			) string {
				return ""
			})
			assert.Equal(t, tt.want, m != nil, "%v", diffs)
		})
	}
}

// TestALogoutIsInDoubtTillTheCommitArrives: a logout may be told that the server does not
// know what is stored while a COMMIT is on its way, not once it has arrived.
func TestALogoutIsInDoubtTillTheCommitArrives(t *testing.T) {
	doubt := &fdRefusalError{
		status: http.StatusServiceUnavailable, msg: []byte("device_unsure"),
	}
	o := &op{
		began: 6, ended: 9, lost: true, settles: true,
		failed: func() error { return doubt },
	}
	f := &fdFaults{late: newFDLate(1)}
	f.unsaid.Store(true)
	assert.True(t, f.leavesInDoubt(o), "on its way")

	f.late.over.Store(7)
	assert.True(t, f.leavesInDoubt(o), "it arrived meanwhile")

	f.late.over.Store(5)
	assert.False(t, f.leavesInDoubt(o), "it arrived before")

	f.late = nil
	assert.False(t, f.leavesInDoubt(o), "none is on its way")
}

// TestALoginIsInDoubtTillTheServerKnows: a login may be told that the server does not know
// what is stored until it has learned that, and it has not while the request whose COMMIT
// got no answer can go on.
func TestALoginIsInDoubtTillTheServerKnows(t *testing.T) {
	o := &op{began: 6, ended: 9, lost: true, failed: func() error {
		return &fdRefusalError{
			status: http.StatusServiceUnavailable, msg: []byte("device_unsure"),
		}
	}}
	f := &fdFaults{}
	f.unsaid.Store(true)
	assert.True(t, f.leavesInDoubt(o), "nobody can tell")

	f.known.Store(7)
	assert.True(t, f.leavesInDoubt(o), "it learned meanwhile")

	f.known.Store(5)
	assert.False(t, f.leavesInDoubt(o), "it knew before")

	errClosed := errors.New("EOF") //nolint:err113
	ended := &op{}
	broke := &op{failed: func() error { return errClosed }}

	for _, tt := range []struct {
		name string
		own  bool
		may  []*op
		want bool
	}{
		{"its request is answered", false, []*op{ended}, true},
		{"another can be the one", false, []*op{ended, {}}, false},
		{"its connection broke", false, []*op{broke}, false},
		{"the server's own", true, []*op{ended}, false},
		{"one that came later", false, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &fdFaults{own: tt.own, may: map[*op]bool{}}
			for _, o := range tt.may {
				f.may[o] = true
			}

			last := ended
			if len(tt.may) > 0 {
				last = tt.may[0]
			}

			assert.Equal(t, tt.want, f.lastOfCommit(last, last))
		})
	}
}

// TestARefusedWriteWasNotMade: a write that the database refused was not made, unless it
// was of a change served first: that one was. One whose COMMIT got no answer may have been.
func TestARefusedWriteWasNotMade(t *testing.T) {
	refused := fdStrike{turn: 5, request: true, refused: true}
	served := refused
	served.served = true
	unanswered := fdStrike{turn: 6, request: true}

	//nolint:err113
	internal, cut := errors.New("http 500"), errors.New("unexpected EOF")
	both := []fdStrike{refused, unanswered}
	not, done, either := []bool{false}, []bool{true}, []bool{true, false}

	for _, tt := range []struct {
		name   string
		struck []fdStrike
		err    error
		want   []bool
	}{
		{"refused", []fdStrike{refused}, internal, not},
		{"refused, and says so", both, errWriteFails, not},
		{"unanswered", []fdStrike{unanswered}, internal, either},
		{"unanswered, and says so", both, errCommitAnswer, either},
		{"one or the other", both, internal, either},
		{"served first", []fdStrike{served}, internal, done},
		{"served first, or refused", []fdStrike{served, refused}, internal, either},
		{"served first, or unanswered", []fdStrike{served, unanswered}, internal, either},
		{"cut off", []fdStrike{refused}, cut, either},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := &op{
				client: &TestClient{}, began: 1, ended: 9, lost: true,
				answered: math.MaxInt64,
				failed:   func() error { return tt.err },
			}
			(&fdFaults{struck: tt.struck}).judges(o)

			assert.Equal(
				t,
				tt.want,
				o.done(nil, nil),
			)
			assert.Equal(
				t,
				slices.Equal(tt.want, done),
				o.before(&op{sent: 10}),
				"only what memory had first was there by its answer",
			)
		})
	}
}

// TestAStartTakesBackWhatNoRowHas: a change that memory had first is gone after a start if
// its row was not written, as the database refused it or failed a read of that write.
func TestAStartTakesBackWhatNoRowHas(t *testing.T) {
	for _, tt := range []struct {
		name string
		s    fdStrike
		want bool
	}{
		{"the row is refused", fdStrike{refused: true, served: true}, true},
		{"a read of its write fails", fdStrike{read: true, served: true}, true},
		{"another read fails", fdStrike{read: true}, false},
		{"another write is refused", fdStrike{refused: true}, false},
		{"its COMMIT has no answer", fdStrike{served: true}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.s.turn, tt.s.api = 5, true
			o := &op{
				node: 7, began: 1, ended: 9, lost: true,
				failed: func() error { return errors.New("http 500") }, //nolint:err113
			}

			assert.Equal(
				t,
				tt.want,
				(&fdFaults{struck: []fdStrike{tt.s}}).takesBack(o, []*op{o}),
			)
		})
	}
}

// Only a later write of the row that was done brings what the row lacked: one that
// is refused wrote nothing, though its client is well answered.
func TestARefusedExpiryStoresNoRow(t *testing.T) {
	for _, nothing := range []bool{false, true} {
		later := &op{
			node:         7,
			sent:         11,
			failed:       func() error { return nil },
			retry:        func() error { return nil },
			wroteNothing: nothing,
		}

		assert.Equal(t, !nothing, (&op{node: 7, ended: 9}).storedBy(later))
	}
}

// TestAChangeInForceWasMade: a report that is told so counts, though its status is that
// of one that changed nothing.
func TestAChangeInForceWasMade(t *testing.T) {
	for _, tt := range []struct {
		told error
		want bool
	}{
		{state.ErrStoredLater, true},
		{state.ErrDeviceUnsure, false},
	} {
		o := &op{lost: true, failed: func() error {
			return fmt.Errorf("initial fetch failed 503: %w", tt.told)
		}}
		assert.Equal(t, []bool{tt.want}, o.done(nil, nil), "%v", tt.told)
	}
}

// TestAReportThatIsNotStoredWasHeard: memory has what a map request says before its row
// is written, so one that got a 500 for the row was heard, and one that broke off may
// have been.
func TestAReportThatIsNotStoredWasHeard(t *testing.T) {
	for text, want := range map[string][]bool{
		"initial fetch failed 500: internal server error": {true},
		"unexpected EOF": {true, false},
	} {
		//nolint:err113
		o := &op{lost: true, failed: func() error { return errors.New(text) }}
		assert.Equal(t, want, o.done(nil, nil), text)
	}
}

// TestAnUnknownNodeKeyIsAnAnswer: so it is also while a COMMIT is in doubt.
func TestAnUnknownNodeKeyIsAnAnswer(t *testing.T) {
	o := &op{unsure: new(atomic.Bool)}
	o.unsure.Store(true)

	//nolint:err113
	assert.False(t, o.lostWith(errors.New("initial fetch failed 404: node not found")))
	//nolint:err113
	assert.False(t, o.lostWith(errors.New("SSHAction(n1): 404: dst node not found")))
	//nolint:err113
	assert.True(t, o.lostWith(errors.New("initial fetch failed 500: a fault")))

	// So is that a login is to start over, unless its approval failed.
	assert.False(t, o.lostWith(errLoginStartedOver))
	assert.False(t, o.lostWith(hsdb.ErrNodeNotFoundRegistrationCache))
	assert.False(t, o.lostWith(&state.TagsNotPermittedError{Tags: []string{"tag:b"}}))
	assert.False(t, o.lostWith(fmt.Errorf("Login(n1): %w", state.ErrNodeKeyInUse)))
	assert.True(t, o.lostWith(
		fmt.Errorf("%w, and %w: %w", errLoginStartedOver, errNotApproved, errWriteFails),
	))
}

// TestAPageThatRefusesSaysWhy: the confirmation page refuses a login for a reason that
// it has, which is an answer also while a COMMIT is in doubt.
func TestAPageThatRefusesSaysWhy(t *testing.T) {
	for _, tt := range []struct {
		why              string
		held, gone, fine bool
	}{
		{why: pageKeyInUse, held: true, fine: true},
		{why: pageKeyInUse, gone: true},
		{why: pageUserGone, gone: true, fine: true},
		{why: pageUserGone, held: true},
		{why: pageChanged, held: true},
	} {
		err := fmt.Errorf("Login(n1): %w", &pageRefusedError{why: tt.why})

		o := &op{unsure: new(atomic.Bool)}
		o.unsure.Store(true)
		assert.False(t, o.lostWith(err))

		says := (&loginOp{op: o, err: err}).judgeRefused(tt.held, tt.gone)
		assert.Equal(t, tt.fine, says == "", "%+v: %s", tt, says)
	}
}

// TestARefusedLoginIsAnswered: while a COMMIT is in doubt, an error of the server
// leaves open whether a login was done, and a refusal with a reason does not: a key
// that is "already used" was taken by the login before it, whose answer was lost.
func TestARefusedLoginIsAnswered(t *testing.T) {
	const id = "1"

	at := func(s int64) statemodel.Window {
		return statemodel.Window{From: time.Unix(s, 0), To: time.Unix(s, 0)}
	}
	login := func(sent int64, err error) *op {
		l := &loginOp{key: &fdNode{keyID: id}, err: err}
		l.op = &op{
			name: "a login", at: at(sent), sent: sent, answered: sent + 1,
			failed: l.unanswered, unsure: new(atomic.Bool),
		}
		l.op.unsure.Store(true)

		l.op.lost = l.op.lostWith(err)
		if l.op.lost {
			l.op.answered = math.MaxInt64
		}

		l.op.apply = func(m *frontDoor) func(*frontDoor) string {
			if m.authKeys[id].used {
				return func(*frontDoor) string { return "" }
			}

			l.used(m)

			return func(*frontDoor) string {
				if l.op.lost {
					return ""
				}

				return "let in, not refused"
			}
		}

		return l.op
	}

	first := login(1, errors.New("register request: http 500")) //nolint:err113
	again := login(3, fmt.Errorf(
		"servertest: Login(n2): %w",
		vizerror.New("authkey already used"),
	))

	assert.True(t, first.lost)
	assert.False(t, again.lost)

	fd := &frontDoor{
		run:      &fdRun{tally: newFDTally()},
		nodes:    map[types.NodeID]*fdNode{},
		keys:     map[types.NodeID]fdKeys{},
		authKeys: map[string]*fdKey{id: {}},
	}
	m, _, diffs := fd.explain([]*op{first, again}, nil, func(
		m *frontDoor,
		judges []func(*frontDoor) string,
	) string {
		for _, judge := range judges {
			if d := judge(m); d != "" {
				return d
			}
		}

		return map[bool]string{false: "the key is used"}[m.authKeys[id].used]
	})
	require.NotNil(t, m, "%v", diffs)
	assert.Equal(t, first.at, m.authKeys[id].firstUse)
	assert.Empty(t, m.undecided)
}

// TestALoginThatTookNoKeyIsNoOrder: a login whose write is refused may count as done, but
// not while the server has the node still under the key it would have taken.
func TestALoginThatTookNoKeyIsNoOrder(t *testing.T) {
	srv := NewServer(t)
	c := NewClient(t, srv, "had", WithUser(srv.CreateUser(t, "alice")))
	id := srv.State().ListNodes().At(0).ID()
	has := c.Persist().PrivateNodeKey.Public()

	for _, tt := range []struct {
		name        string
		takes, want key.NodePublic
	}{
		{"the server has it under the key still", has, key.NodePublic{}},
		{"the server gave it another", key.NewNode().Public(), has},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &frontDoor{
				srv:   srv,
				nodes: map[types.NodeID]*fdNode{id: {tc: c}},
				keys:  map[types.NodeID]fdKeys{id: {node: tt.takes}},
			}
			l := &loginOp{
				fd: m, op: &op{}, shares: true, held: tt.takes, left: &TestClient{},
			}

			l.takesKey(m, id+1)

			assert.Equal(t, tt.want, m.keys[id].node)
			assert.Equal(t, []*TestClient{c}, m.keyless)
		})
	}
}

// TestWhoseStreamGoesOn: a stream under a node key that its node left by its own login goes
// on when another takes that key, and ends when another takes the one that is live.
func TestWhoseStreamGoesOn(t *testing.T) {
	const id types.NodeID = 1

	ended := make(chan struct{})
	close(ended)

	srv, live, left := NewServer(t), key.NewNode().Public(), key.NewNode().Public()
	streams := func() *TestClient { return &TestClient{pollDone: make(chan struct{})} }

	for name, tt := range map[string]struct {
		takes, under  key.NodePublic
		onward, taken bool
	}{
		"the key it left":                {takes: left, under: left, onward: true},
		"the live key":                   {takes: live, under: left},
		"the live key, under it as well": {takes: live, under: live, taken: true},
	} {
		t.Run(name, func(t *testing.T) {
			tc, old := streams(), streams()
			m := &frontDoor{
				srv:      srv,
				nodes:    map[types.NodeID]*fdNode{id: {tc: tc}},
				keys:     map[types.NodeID]fdKeys{id: {node: live}},
				streamed: map[*TestClient]key.NodePublic{old: tt.under},
				onward:   map[*TestClient]types.NodeID{old: id},
			}
			l := &loginOp{
				fd: m, op: &op{}, shares: true, held: tt.takes, left: &TestClient{},
			}

			l.takesKey(m, id+1)

			assert.Equal(t, tt.onward, m.onward[old] == id)
			assert.Equal(t, tt.taken, slices.Contains(m.keyless, old))

			if tt.onward {
				assert.Empty(t, m.streamsEnd())

				old.pollDone = ended

				assert.Contains(t, m.streamsEnd(), "whose own login alone")
			}
		})
	}
}

// TestEitherLoginIsAKeysFirst: two orders that explain a race may have two logins be
// the first with a key, and a later read may show either.
func TestEitherLoginIsAKeysFirst(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 1, 0, time.UTC)
	used := func(at time.Time) *frontDoor {
		return &frontDoor{
			authKeys: map[string]*fdKey{
				"1": {used: true, firstUse: statemodel.Window{From: at, To: at}},
			},
		}
	}

	won, other := used(at.Add(time.Millisecond)), used(at)
	won.firstEither(other.authKeys)

	assert.Equal(
		t,
		statemodel.Window{From: at, To: at.Add(time.Millisecond)},
		won.authKeys["1"].firstUse,
	)
	assert.Empty(t, won.differs(other))

	other.authKeys["1"].used = false
	assert.Contains(t, won.differs(other), "used", "whether it was used counts")
}

// TestAKeyWorksAtTheInstantItExpires: a login sent at that instant may be let in or
// refused, a later one may not be let in.
func TestAKeyWorksAtTheInstantItExpires(t *testing.T) {
	at := time.Unix(1, 0)
	k := &fdKey{over: statemodel.Window{From: at, To: at}}
	expired := vizerror.New("authkey expired")

	assert.True(t, k.worksAt(at, nil))
	assert.False(t, k.worksAt(at, expired))
	assert.False(t, k.worksAt(at.Add(1), nil))
	assert.False(t, (&fdKey{}).worksAt(at, nil))
}

// TestAKeyThatEndedForTagsIsExpired: its end is a day back, so its client is told that it
// expired and not that its ask is too late, though it asked before the key ended.
func TestAKeyThatEndedForTagsIsExpired(t *testing.T) {
	const id types.NodeID = 7

	sent := time.Unix(100_000, 0)
	past := sent.Add(-fdAskExpires)
	nd := &fdNode{}
	nd.life.Expired(statemodel.Window{From: past, To: past})

	n := policymodel.Node{ID: id, User: 1, Expired: true}
	fd := &frontDoor{nodes: map[types.NodeID]*fdNode{id: nd}}
	fd.w.Topology.Nodes = []policymodel.Node{n}

	assert.False(t, fd.asksExpiry(n, sent.Add(time.Hour), sent, true))
}

// TestOrdersExplainReads: one order must explain every write and read. A GET
// that no longer finds a node and a later one that shows it again have none; the
// reverse has.
func TestOrdersExplainReads(t *testing.T) {
	const id types.NodeID = 7

	w := policymodel.World{}
	w.Topology.Users = []policymodel.User{{ID: 1, Name: "alice"}}
	w.Topology.Nodes = []policymodel.Node{{ID: id, User: 1}}

	fd := &frontDoor{
		w: w, nodes: map[types.NodeID]*fdNode{id: {name: "web"}},
		run:  &fdRun{tally: newFDTally()},
		keys: map[types.NodeID]fdKeys{},
	}

	kind := fdReads[slices.IndexFunc(
		fdReads, func(k fdReadKind) bool { return k.name == "v0 node" },
	)]
	there := func(name string) *fdRead {
		return &fdRead{kind: kind, id: id, nodes: map[types.NodeID]fdShown{
			id: {"name": name},
		}}
	}
	gone := &fdRead{kind: kind, id: id}

	deletion := func(sent, answered int64) *op {
		return &op{
			name: "a deletion", sent: sent, answered: answered,
			apply: func(m *frontDoor) func(*frontDoor) string {
				m.w = m.w.Apply(policymodel.Leave{ID: id})

				return func(*frontDoor) string { return "" }
			},
		}
	}
	rename := func(sent, answered int64) *op {
		return &op{
			name: "a rename", sent: sent, answered: answered,
			apply: func(m *frontDoor) func(*frontDoor) string {
				if nd := m.nodes[id]; nd != nil {
					nd.name = "db"
				}

				return func(*frontDoor) string { return "" }
			},
		}
	}
	read := func(sent, answered int64, r *fdRead) *op {
		return &op{name: "a read", sent: sent, answered: answered, read: r}
	}

	// A deletion under way from 1 to 9 is stored, for who is refused at 3 knew of
	// it, and no read needs to show it before its answer.
	late := func(more ...*op) []*op {
		refused := &op{
			name: "refused", sent: 2, answered: 3,
			apply: func(m *frontDoor) func(*frontDoor) string {
				_, there := m.w.Topology.Node(id)
				m.unsent = map[bool]string{true: "refused with nothing deleted"}[there]

				return func(*frontDoor) string { return "" }
			},
		}

		return append([]*op{deletion(1, 9), refused}, more...)
	}
	alicia := &op{
		name: "a user's rename", sent: 4, answered: 5,
		apply: func(m *frontDoor) func(*frontDoor) string {
			m.editModel(policymodel.RenameUser{ID: 1, Name: "alicia"})

			return func(*frontDoor) string { return "" }
		},
	}
	// Who is told of the name db needs the rename before it; the next name of the
	// node can then not be shown before db was.
	renames := []*op{
		rename(1, 9),
		{
			name:     "told db",
			sent:     2,
			answered: 3,
			apply: func(m *frontDoor) func(*frontDoor) string {
				m.unsent = strings.TrimPrefix(m.nodes[id].name, "db")

				return func(*frontDoor) string { return "" }
			},
		},
		{
			name:     "another name",
			sent:     4,
			answered: 5,
			apply: func(m *frontDoor) func(*frontDoor) string {
				m.nodes[id].name = "n7"

				return func(*frontDoor) string { return "" }
			},
		},
	}
	of := func(user string) *fdRead {
		return &fdRead{kind: kind, id: id, nodes: map[types.NodeID]fdShown{
			id: {"name": "web", "owner": "user 1 " + user},
		}}
	}

	// Two give one name at once; the second finds it stored and answers.
	twice := func(status error, r ...*op) []*op {
		second := rename(4, 5)
		second.confirms, second.failed = true, func() error { return status }

		return append(renames[:2:2], append(r, second)...)
	}
	// One gives the name back that the node has not lost yet in memory.
	back := func(r ...*op) []*op {
		first := rename(2, 3)
		first.name = "the name it has"
		first.apply = func(m *frontDoor) func(*frontDoor) string {
			m.unsent = strings.TrimPrefix(m.nodes[id].name, "web")
			m.nodes[id].name = "web"

			return func(*frontDoor) string { return "" }
		}
		first.confirms, first.failed = true, func() error { return nil }

		return append([]*op{rename(1, 9), first}, r...)
	}
	// One that memory answers with the name the node has there.
	asked := func(sent, answered int64, name string, does func(*frontDoor)) *op {
		return &op{
			name: "a check", sent: sent, answered: answered, memory: true,
			apply: func(m *frontDoor) func(*frontDoor) string {
				differs := m.nodes[id].name != name

				does(m)

				return func(*frontDoor) string {
					return map[bool]string{true: "another name"}[differs]
				}
			},
		}
	}
	told := func(more ...*op) []*op { return append(renames[:2:2], more...) }
	nothing := func(*frontDoor) {}
	expires := func(m *frontDoor) {
		m.editModel(policymodel.SetExpired{ID: id, Expired: true})
	}
	// A decision under way from 1 to 9, stored before one refused for it at 3.
	decided := func(more ...*op) []*op {
		decision := rename(1, 9)
		decision.apply = func(m *frontDoor) func(*frontDoor) string {
			m.editModel(policymodel.SetPending{ID: id, Pending: true})

			return func(*frontDoor) string { return "" }
		}
		refused := rename(2, 3)
		refused.apply = func(m *frontDoor) func(*frontDoor) string {
			n, _ := m.w.Topology.Node(id)
			m.unsent = map[bool]string{true: "refused before it"}[!n.Pending]

			return func(*frontDoor) string { return "" }
		}

		return append([]*op{decision, refused}, more...)
	}
	approved := func(name string) *fdRead {
		return &fdRead{kind: kind, id: id, nodes: map[types.NodeID]fdShown{
			id: {"name": name, "approved": "true"},
		}}
	}
	collected := map[types.NodeID]bool{id: true}

	for _, tt := range []struct {
		name string
		ops  []*op
		want bool
	}{
		{"late, before one that gives the same", twice(nil, read(6, 7, there("db"))), true},
		{"late, after one that gives the same", twice(nil, read(6, 7, there("web"))), false},
		{"late, beside one that gives the same", twice(nil, read(4, 5, there("web"))), true},
		{"late, after one refused", twice(errNotDone, read(6, 7, there("web"))), true},
		{"the name it had, given again", back(read(4, 5, there("web"))), true},
		{"late", late(read(4, 5, there("web"))), true},
		{"late, once it is answered", late(read(10, 11, there("web"))), false},
		{"late, a name nobody gave", late(read(4, 5, there("n7"))), false},
		{"late, twice", late(read(4, 5, there("web")), read(6, 7, there("web"))), true},
		{"shown, then late", late(read(4, 5, gone), read(6, 7, there("web"))), false},
		{"late, after another write", late(alicia, read(6, 7, of("alicia"))), true},
		{"late, after one it misses", late(alicia, read(6, 7, of("alice"))), false},
		{"a later name", append(renames, read(6, 7, there("n7"))), true},
		{"the name before both", append(renames, read(6, 7, there("web"))), false},
		{"gone, then there", []*op{deletion(1, 9), read(2, 3, gone), read(4, 5, there("web"))}, false},
		{"there, then gone", []*op{deletion(1, 9), read(2, 3, there("web")), read(4, 5, gone)}, true},
		{"gone before it was asked to go", []*op{read(1, 2, gone), deletion(3, 4)}, false},
		{"there after it went", []*op{deletion(1, 2), read(3, 4, there("web"))}, false},
		{"a new name, then the old", []*op{rename(1, 9), read(2, 3, there("db")), read(4, 5, there("web"))}, false},
		{"the old name, then the new", []*op{rename(1, 9), read(2, 3, there("web")), read(4, 5, there("db"))}, true},
		{"late, beside one sent before its answer", []*op{rename(1, 5), alicia, read(2, 9, of("alicia"))}, true},
		{"late, beside one sent after its answer", []*op{rename(1, 3), alicia, read(2, 9, of("alicia"))}, false},
		{"a name nobody gave", []*op{rename(1, 9), read(2, 3, there("n7"))}, false},
		{"answered late", told(asked(4, 5, "web", nothing)), true},
		{"answered late, a name nobody gave", told(asked(4, 5, "n7", nothing)), false},
		{"answered late, once it is answered", told(asked(10, 11, "web", nothing)), false},
		{"shown, then answered late", told(read(4, 5, there("db")), asked(6, 7, "web", nothing)), false},
		{"answered late, then shown late", told(asked(4, 5, "web", nothing), read(6, 7, there("web"))), true},
		{"answered late, and writes", told(asked(4, 5, "web", expires)), false},
		{"decided late, the name shown", decided(rename(4, 5), read(6, 7, approved("db"))), true},
		{"decided late, the name late", decided(rename(4, 5), read(6, 7, approved("web"))), false},
		{"decided late, once it is answered", decided(rename(4, 5), read(10, 11, approved("db"))), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, order, diffs := fd.explain(
				tt.ops,
				nil,
				func(m *frontDoor, judges []func(*frontDoor) string) string {
					for _, judge := range judges {
						m.unsent = cmp.Or(m.unsent, judge(m))
					}

					return m.unsent
				},
			)
			assert.Equal(t, tt.want, order != nil, "%v", diffs)
		})
	}

	// A login whose answer is lost and that writes twice is done, or its first
	// write is, or nothing is.
	t.Run("halves", func(t *testing.T) {
		var ends []string

		first, rest := rename(1, 9), *alicia
		rest.lost, rest.answered = true, math.MaxInt64
		rest.first = func(m *frontDoor) { first.apply(m) }

		fd.explain(
			[]*op{&rest},
			nil,
			func(m *frontDoor, _ []func(*frontDoor) string) string {
				u, _ := m.w.Topology.User(1)
				ends = append(ends, m.nodes[id].name+" of "+u.Name)

				return "another"
			},
		)

		assert.ElementsMatch(
			t,
			[]string{"db of alicia", "web of alice", "db of alice"},
			slices.Compact(slices.Sorted(slices.Values(ends))),
		)
	})

	// Two names given at once, and nobody looked which one stayed.
	t.Run("undecided", func(t *testing.T) {
		end := func(*frontDoor, []func(*frontDoor) string) string { return "" }
		other := renames[2]

		m, _, _ := fd.explain([]*op{rename(1, 9), other}, nil, end)
		assert.Contains(t, m.undecided, "name")

		m, _, _ = fd.explain([]*op{rename(1, 2), other}, nil, end)
		assert.Empty(t, m.undecided, "in turn")
	})

	// The collector takes the node in the race, as no operation says.
	for _, tt := range []struct {
		name string
		ops  []*op
		want bool
	}{
		{"there, then collected", []*op{read(1, 2, there("web")), read(3, 4, gone)}, true},
		{"collected, then there", []*op{read(1, 2, gone), read(3, 4, there("web"))}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, order, diffs := fd.explain(
				tt.ops,
				collected,
				func(*frontDoor, []func(*frontDoor) string) string { return "" },
			)
			assert.Equal(t, tt.want, order != nil, "%v", diffs)
		})
	}
}

// TestOrdersLeaveApprovalInDoubt: an SSH check beside the write that lifts the
// expiry of its source is noted or not, and both explain the race.
func TestOrdersLeaveApprovalInDoubt(t *testing.T) {
	const id types.NodeID = 7

	pair := fdSSHPair{src: id, dst: id}
	fd := &frontDoor{
		run:   &fdRun{tally: newFDTally()},
		nodes: map[types.NodeID]*fdNode{id: {name: "web"}},
		keys:  map[types.NodeID]fdKeys{},
	}
	fd.w.Topology.Nodes = []policymodel.Node{{ID: id, User: 1, Expired: true}}

	pass := func(*frontDoor) string { return "" }

	for _, tt := range []struct {
		name           string
		sent, answered int64
		want           map[bool]bool
	}{
		{"beside it", 2, 9, map[bool]bool{true: true}},
		{"before it", 0, 1, map[bool]bool{false: true}},
		{"after it", 5, 6, map[bool]bool{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			check := &op{
				name: "a check", sent: 3, answered: 4, approves: true,
				apply: func(m *frontDoor) func(*frontDoor) string {
					if n, _ := m.w.Topology.Node(id); !n.Expired {
						m.approvals = map[fdSSHPair]fdApproval{pair: {owner: "user 1"}}
					}

					return pass
				},
			}
			lifted := &op{
				name: "no expiry", sent: tt.sent, answered: tt.answered,
				apply: func(m *frontDoor) func(*frontDoor) string {
					m.editModel(policymodel.SetExpired{ID: id})

					return pass
				},
			}

			for _, ops := range [][]*op{{check, lifted}, {lifted, check}} {
				m, _, diffs := fd.explain(
					ops,
					nil,
					func(*frontDoor, []func(*frontDoor) string) string { return "" },
				)
				require.NotNil(t, m, "%v", diffs)

				got := map[bool]bool{}
				for _, a := range m.approvals {
					got[a.unknown] = true
				}

				assert.Equal(t, tt.want, got)
			}
		})
	}
}

// TestAStartLosesEachModelOnce: changes that a start may have lost are tried together in
// every way that leaves another model, and in no other: else a race of some logins whose
// writes all failed is played for hours.
func TestAStartLosesEachModelOnce(t *testing.T) {
	const id = 1

	fd := &frontDoor{
		keys:  map[types.NodeID]fdKeys{id: {}},
		nodes: map[types.NodeID]*fdNode{id: {name: "web"}},
	}
	fd.w.Topology.Nodes = []policymodel.Node{{ID: id}}

	changes := []func(){
		func() { fd.nodes[id].name = "db" },
		func() {},
		func() { fd.w = fd.w.Apply(policymodel.SetExpired{ID: id, Expired: true}) },
	}
	order := make([]*op, 0, len(changes))
	rows := make([]fdRow, 0, len(changes))

	for _, does := range changes {
		o := &op{lost: true, node: id}
		was := fd.fork()

		does()

		order = append(order, o)
		rows = append(rows, fd.changes(o, was)...)
	}

	assert.Equal(t, []int{0b001, 0b100, 0b101}, fd.losses(order, rows, order))
	assert.Equal(t, "db", fd.nodes[id].name, "it only looks")
	assert.True(t, fd.w.Topology.Nodes[0].Expired, "it only looks")
}

// TestAnOrderSearchThatIsCutFails: a race with too many orders fails, and says that some
// were not tried.
func TestAnOrderSearchThatIsCutFails(t *testing.T) {
	fd := &frontDoor{run: &fdRun{tally: newFDTally()}}

	ops := make([]*op, 9)
	for i := range ops {
		ops[i] = &op{
			answered: math.MaxInt64,
			apply: func(*frontDoor) func(*frontDoor) string {
				return func(*frontDoor) string { return "" }
			},
		}
	}

	m, _, diffs := fd.explain(ops, nil, func(
		*frontDoor, []func(*frontDoor) string,
	) string {
		return "another"
	})
	assert.Nil(t, m)
	assert.True(t, fd.cut)
	require.NotEmpty(t, diffs)
	assert.Contains(t, diffs[0], fdCut)
	assert.Contains(t, diffs[1], "another")
}

// TestStartTakesBackAFailedChange: a server that crashes at once loses a change that memory
// had and the database refused, if it said so. One that it said is done stays, and so does
// one that a later write of the node stored, or the stop.
func TestStartTakesBackAFailedChange(t *testing.T) {
	const route = 0

	for name, tt := range map[string]struct {
		// refuses has the database refuse the row, and answers what the server says.
		refuses bool
		answers error
		// logout has a client end its key, not an administrator take a route. other is
		// that the row was another request's.
		logout, other, fits bool
		// inOrder is how the model has the server stop, later that it has a deadline
		// answered well after the change; kept that the server did so.
		// again is that the database refused the row again then.
		inOrder, later, kept, again bool
		// onItsWay is that it stopped with a COMMIT on its way, of the device or, with
		// others, of another.
		onItsWay, others bool
	}{
		"refused": {
			refuses: true,
			answers: fmt.Errorf("500: %w", errWriteFails),
			fits:    true,
		},
		"a logout refused": {
			refuses: true,
			answers: errServerFailed,
			logout:  true,
			fits:    true,
		},
		"a logout done, and gone": {
			refuses: true,
			logout:  true,
		},
		"done": {
			fits: true,
		},
		"done, and gone": {
			refuses: true,
		},
		"done, stopped in order, and gone": {
			refuses: true,
			inOrder: true,
		},
		"another's row refused": {
			refuses: true,
			answers: errNotDone,
			other:   true,
			// Nobody knows then whether it was done.
			fits: true,
		},
		"put off by a doubt": {
			refuses: true,
			answers: state.ErrStoredLater,
			other:   true,
			fits:    true,
		},
		"refused, stopped in order": {
			refuses: true,
			answers: errWriteFails,
			inOrder: true,
			kept:    true,
			fits:    true,
		},
		"refused, stopped in order, and gone": {
			refuses: true,
			answers: errWriteFails,
			inOrder: true,
		},
		"refused, then another write": {
			refuses: true,
			answers: errWriteFails,
			later:   true,
			kept:    true,
			fits:    true,
		},
		"refused, then another write, and gone": {
			refuses: true,
			answers: errWriteFails,
			later:   true,
		},
		"refused, then another write, the row refused again": {
			refuses: true,
			answers: errWriteFails,
			later:   true,
			again:   true,
			fits:    true,
		},
		"refused, a COMMIT of the device on its way": {
			refuses:  true,
			answers:  errWriteFails,
			onItsWay: true,
			fits:     true,
		},
		"refused, a COMMIT of another device on its way, and gone": {
			refuses:  true,
			answers:  errWriteFails,
			onItsWay: true,
			others:   true,
		},
		"refused, the start keeps it": {
			answers: errWriteFails,
			fits:    true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			var fails atomic.Bool

			srv := NewServer(t, OnBoot(func(tb testing.TB, s *state.State) {
				tb.Helper()

				err := statemodel.Points(s, func(point string) error {
					if point == "update nodes" && fails.Load() {
						return errWriteFails
					}

					return nil
				}, nil)
				if err != nil {
					tb.Fatalf("points: %v", err)
				}
			}))
			user := srv.CreateUser(t, "alice")
			secret := srv.CreatePreAuthKey(t, types.UserID(user.ID))
			// Without a session: its end stores the row once more.
			nv, err := srv.State().HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					NodeKey:  key.NewNode().Public(),
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: secret},
					Hostinfo: &tailcfg.Hostinfo{Hostname: "web"},
				},
				key.NewMachine().Public(),
			)
			require.NoError(t, err)

			id := nv.ID()
			routes := []netip.Prefix{policymodel.Prefixes[route]}

			_, err = srv.State().SetApprovedRoutes(id, routes)
			require.NoError(t, err)

			before := &frontDoor{
				srv:     srv,
				run:     &fdRun{tally: newFDTally()},
				keys:    map[types.NodeID]fdKeys{},
				nodes:   map[types.NodeID]*fdNode{id: {name: "web", host: "web"}},
				faults:  &fdFaults{},
				stopped: true,
				loses:   !tt.inOrder,

				losesDoubted: tt.onItsWay,
				heldAtStop:   map[types.NodeID]bool{id: !tt.others},
			}
			before.w.Topology.Nodes = []policymodel.Node{
				{ID: id, User: user.ID, Approved: []int{route}},
			}

			fails.Store(tt.refuses)

			if tt.logout {
				_, err = srv.State().SetNodeExpiry(id, new(time.Now()))
			} else {
				_, err = srv.State().SetApprovedRoutes(id, nil)
			}

			assert.Equal(t, tt.refuses, err != nil)
			fails.Store(false)

			if tt.later && tt.kept {
				_, err = srv.State().SetNodeExpiry(id, new(time.Now().Add(time.Hour)))
				require.NoError(t, err)
			}

			if !tt.inOrder || !tt.kept {
				srv.State().CrashForTest()
			}

			srv.RestartWith(t, func(*types.Config) {})

			nv = srv.State().ListNodes().At(0)
			has := nv.ApprovedRoutes().Len() == 1 && !nv.IsExpired()
			require.Equal(t, tt.refuses && !tt.kept, has, "what the row has")

			if tt.refuses {
				struck := fdStrike{
					turn: 2, api: !tt.logout, request: true, refused: true, served: true,
				}
				if tt.other {
					struck.turn = 4
				}

				before.faults.struck = []fdStrike{struck}
			}

			if tt.again {
				struck := before.faults.struck[0]
				struck.turn = 5
				before.faults.struck = append(before.faults.struck, struck)
			}

			o := &op{
				name:     "routes",
				node:     id,
				machine:  id,
				sent:     1,
				answered: 3,
				began:    1,
				ended:    3,
				lost:     tt.answers != nil,
				failed:   func() error { return tt.answers },
				apply: func(m *frontDoor) func(*frontDoor) string {
					if tt.logout {
						m.editModel(policymodel.SetExpired{ID: id, Expired: true})

						return func(*frontDoor) string { return "" }
					}

					m.editModel(policymodel.Unapprove{ID: id, Routes: []int{route}})

					return func(*frontDoor) string { return "" }
				},
			}

			if tt.logout {
				o.name, o.client = "a logout", &TestClient{}
			}

			ops := []*op{o}
			if tt.later {
				ops = append(ops, &op{
					name:     "a deadline",
					node:     id,
					sent:     4,
					answered: 6,
					began:    4,
					ended:    6,
					retry:    func() error { return nil },
					apply: func(*frontDoor) func(*frontDoor) string {
						return func(*frontDoor) string { return "" }
					},
				})
			}

			m, _, diffs := before.explain(ops, nil, func(
				m *frontDoor, _ []func(*frontDoor) string,
			) string {
				nv, _ := srv.State().GetNodeByID(id)
				n, _ := m.w.Topology.Node(id)

				if len(n.Approved) != nv.ApprovedRoutes().Len() ||
					n.Expired != nv.IsExpired() {
					return "other routes, or another expiry"
				}

				return ""
			})
			assert.Equal(t, tt.fits, m != nil, "%v", diffs)
		})
	}
}

// TestARefusedChangeLeavesItsExpiry: of a change that the database refused, and an expiry
// that was answered well while it refused the row again, a crash leaves the expiries. A
// decision on the device in the place of that expiry leaves nothing.
func TestARefusedChangeLeavesItsExpiry(t *testing.T) {
	t.Run("then no expiry", func(t *testing.T) { refusedChange(t, false) })
	t.Run("then a decision", func(t *testing.T) { refusedChange(t, true) })
}

func refusedChange(t *testing.T, decides bool) {
	t.Helper()

	// The first write of the node is refused, and the one that brings the row what it
	// lacks: a decision stores itself before that.
	again := int64(2)
	if decides {
		again++
	}

	var writes atomic.Int64

	srv := NewServer(t, OnBoot(func(tb testing.TB, s *state.State) {
		tb.Helper()

		err := statemodel.Points(s, func(point string) error {
			if point == "update nodes" {
				if n := writes.Add(1); n == 1 || n == again {
					return errWriteFails
				}
			}

			return nil
		}, nil)
		if err != nil {
			tb.Fatalf("points: %v", err)
		}
	}))
	user := srv.CreateUser(t, "alice")
	// What makes the node is not counted.
	writes.Store(again)

	secret := srv.CreatePreAuthKey(t, types.UserID(user.ID))
	nv, err := srv.State().HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			NodeKey:  key.NewNode().Public(),
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: secret},
			Hostinfo: &tailcfg.Hostinfo{Hostname: "web"},
		},
		key.NewMachine().Public(),
	)
	require.NoError(t, err)

	id := nv.ID()
	past := time.Now().Add(-time.Hour).UTC().Truncate(time.Microsecond)

	writes.Store(0)

	_, err = srv.State().PatchNode(
		id,
		"",
		state.NodePatch{Name: new("db"), Expiry: &past},
	)
	require.Error(t, err)

	if decides {
		_, err = srv.State().SetNodeApproval(id, "", false)
	} else {
		_, err = srv.State().SetNodeKeyExpiryDisabled(id, true)
	}

	require.NoError(t, err)

	srv.State().CrashForTest()
	srv.RestartWith(t, func(*types.Config) {})

	nv = srv.State().ListNodes().At(0)
	require.Equal(t, "web", nv.GivenName())
	require.Equal(t, decides, !nv.Expiry().Valid())

	before := &frontDoor{
		srv: srv, run: &fdRun{tally: newFDTally()}, keys: map[types.NodeID]fdKeys{},
		nodes: map[types.NodeID]*fdNode{id: {name: "web", host: "web"}},
		faults: &fdFaults{struck: []fdStrike{
			{turn: 2, api: true, request: true, refused: true, served: true},
			{turn: 5, api: true, request: true, refused: true, served: true},
		}},
		stopped: true, loses: true,
	}
	before.w.Topology.Nodes = []policymodel.Node{{ID: id, User: user.ID}}

	judge := func(*frontDoor) string { return "" }
	refused := &op{
		name: "a v0 write of a node", node: id, sent: 1, answered: 3, began: 1, ended: 3,
		lost: true, failed: func() error { return errWriteFails },
		apply: func(m *frontDoor) func(*frontDoor) string {
			m.nodes[id].name = "db"
			m.nodes[id].life.Expired(statemodel.Window{From: past, To: past})

			return judge
		},
	}
	never := &op{
		name: "no expiry", node: id, sent: 4, answered: 6, began: 4, ended: 6,
		retry: func() error { return nil },
		apply: func(m *frontDoor) func(*frontDoor) string {
			m.nodes[id].life.NeverExpires()

			return judge
		},
	}

	if decides {
		never.name, never.retry = fdDecision, nil
		never.apply = func(*frontDoor) func(*frontDoor) string { return judge }
	}

	end := func(m *frontDoor, _ []func(*frontDoor) string) string {
		nd := m.nodes[id]
		if nd.name != nv.GivenName() || nd.life.NoExpiry != nv.KeyExpiryDisabled() {
			return "another name, or another switch"
		}

		return nd.life.Expiry.Diff(nv.Expiry().Clone())
	}

	m, _, diffs := before.explain([]*op{refused, never}, nil, end)
	assert.NotNil(t, m, "%v", diffs)

	// The expiry of the write is no guess: a row without it is not explained.
	other := &types.Node{GivenName: "web", KeyExpiryDisabled: !decides}
	if decides {
		other.Expiry = &past
	}

	nv = other.View()

	m, _, _ = before.explain([]*op{refused, never}, nil, end)
	assert.Nil(t, m)
}

// TestAReportTakenBackWasSeen: a report whose row is refused is in memory, and so a write
// that names the revision before it is refused. Then a crash takes the report back.
func TestAReportTakenBackWasSeen(t *testing.T) {
	var refuses atomic.Bool

	srv := NewServer(t, OnBoot(func(tb testing.TB, s *state.State) {
		tb.Helper()

		err := statemodel.Points(s, func(point string) error {
			if point == "update nodes" && refuses.Load() {
				return errWriteFails
			}

			return nil
		}, nil)
		if err != nil {
			tb.Fatalf("points: %v", err)
		}
	}))
	user := srv.CreateUser(t, "alice")
	tc := NewClient(t, srv, "web", WithUser(user), WithoutPoll())
	st := srv.State()

	nv, ok := st.GetNodeByNodeKey(tc.Persist().PrivateNodeKey.Public())
	require.True(t, ok)

	id, revision, was := nv.ID(), nv.Revision(), nv.DiscoKey()
	is := key.NewDisco().Public()

	refuses.Store(true)

	err := st.UpdateNodeFromMapRequest(t.Context(), id, tailcfg.MapRequest{
		Version:  tailcfg.CurrentCapabilityVersion,
		NodeKey:  nv.NodeKey(),
		DiscoKey: is,
		Hostinfo: &tailcfg.Hostinfo{Hostname: "db"},
	})
	require.Error(t, err)

	_, err = st.PatchNode(id, revision, state.NodePatch{Name: new("app")})
	require.ErrorIs(t, err, state.ErrNodeRevisionChanged)

	st.CrashForTest()
	refuses.Store(false)
	srv.RestartWith(t, func(*types.Config) {})

	nv, ok = srv.State().GetNodeByID(id)
	require.True(t, ok)
	require.Equal(t, "web", nv.Hostname())
	require.Equal(t, was, nv.DiscoKey())

	explains := func(host string, disco key.DiscoPublic, strikes ...fdStrike) bool {
		before := &frontDoor{
			srv: srv, run: &fdRun{tally: newFDTally()},
			keys:    map[types.NodeID]fdKeys{id: {disco: was}},
			nodes:   map[types.NodeID]*fdNode{id: {name: "web", host: "web"}},
			faults:  &fdFaults{struck: strikes},
			stopped: true, loses: true,
		}
		before.w.Topology.Nodes = []policymodel.Node{{ID: id, User: user.ID}}

		report := &op{
			name: "a report", node: id, sent: 1, answered: 3, began: 1, ended: 3,
			lost: true, failed: func() error { return errWriteFails },
			apply: func(m *frontDoor) func(*frontDoor) string {
				m.nodes[id].host, m.keys[id] = "db", fdKeys{disco: is}

				return func(*frontDoor) string { return "" }
			},
		}
		write := &op{
			name:     "a v0 write of a node",
			node:     id,
			sent:     4,
			answered: 6,
			began:    4,
			ended:    6,
			apply: func(m *frontDoor) func(*frontDoor) string {
				seen := m.nodes[id].host

				return func(*frontDoor) string {
					if seen != "db" {
						return "refused for a revision that the node has"
					}

					return ""
				}
			},
		}

		m, _, _ := before.explain([]*op{report, write}, nil, func(
			m *frontDoor, judges []func(*frontDoor) string,
		) string {
			if m.nodes[id].host != host || m.keys[id].disco != disco {
				return "another report"
			}

			for _, judge := range judges {
				if d := judge(m); d != "" {
					return d
				}
			}

			return ""
		})

		return m != nil
	}

	refused := fdStrike{turn: 2, request: true, refused: true, served: true}
	assert.True(t, explains(nv.Hostname(), nv.DiscoKey(), refused))
	assert.False(t, explains("web", was), "no row was refused")
	assert.False(t, explains("web", is, refused), "half of the report")
}

var (
	errNotDone      = errors.New("not done")
	errServerFailed = errors.New("register request: http 500")
)

// TestAChangeInMemoryLosesItsNode: a change that memory had first is told that its node is
// gone if that went before the answer, and only then.
func TestAChangeInMemoryLosesItsNode(t *testing.T) {
	const id types.NodeID = 7

	for _, tt := range []struct {
		name  string
		sent  int64
		first bool
		want  bool
	}{
		{"before its answer", 4, true, true},
		{"after its answer", 9, true, false},
		{"of a change that is stored first", 4, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &frontDoor{}
			m.w.Topology.Nodes = []policymodel.Node{{ID: id}}

			o := m.admin(
				"a write",
				func() error { return &fdRefusalError{status: http.StatusNotFound} },
				func(m *frontDoor) bool { return len(m.w.Topology.Nodes) > 0 },
				func(*frontDoor, statemodel.Window) {},
			)
			if tt.first {
				o.stores(m, id)
			}

			o.node, o.sent, o.answered = id, 3, 8
			o.run()

			judge := o.apply(m)

			m.w.Topology.Nodes = nil
			for _, see := range m.watch {
				see(&op{sent: tt.sent, answered: tt.sent + 1})
			}

			got := judge(m)
			assert.Equal(t, tt.want, got == "", got)
		})
	}
}

// TestAChangeTakenBackWasSeen: a node that is made beside a rename that is in memory alone
// gets the next name, and keeps it when a crash takes the rename back.
func TestAChangeTakenBackWasSeen(t *testing.T) {
	var refuses atomic.Bool

	srv := NewServer(t, OnBoot(func(tb testing.TB, s *state.State) {
		tb.Helper()

		err := statemodel.Points(s, func(point string) error {
			if point == "update nodes" && refuses.Load() {
				return errWriteFails
			}

			return nil
		}, nil)
		if err != nil {
			tb.Fatalf("points: %v", err)
		}
	}))
	user := srv.CreateUser(t, "alice")
	joins := func(host string) types.NodeID {
		nv, err := srv.State().HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				NodeKey: key.NewNode().Public(),
				Auth: &tailcfg.RegisterResponseAuth{
					AuthKey: srv.CreatePreAuthKey(t, types.UserID(user.ID)),
				},
				Hostinfo: &tailcfg.Hostinfo{Hostname: host},
			},
			key.NewMachine().Public(),
		)
		require.NoError(t, err)

		return nv.ID()
	}
	name := func(id types.NodeID) string {
		nv, ok := srv.State().GetNodeByID(id)
		require.True(t, ok)

		return nv.GivenName()
	}

	renamed := joins("web")

	refuses.Store(true)

	_, err := srv.State().RenameNode(renamed, "db")
	require.Error(t, err)

	refuses.Store(false)

	made := joins("db")
	require.Equal(t, "db-1", name(made))

	had := map[types.NodeID]string{renamed: name(renamed), made: name(made)}

	srv.State().CrashForTest()
	srv.RestartWith(t, func(*types.Config) {})
	require.Equal(t, "web", name(renamed))
	require.Equal(t, "db-1", name(made))

	before := &frontDoor{
		srv: srv, run: &fdRun{tally: newFDTally()}, keys: map[types.NodeID]fdKeys{},
		nodes: map[types.NodeID]*fdNode{renamed: {name: "web", host: "web"}},
		faults: &fdFaults{struck: []fdStrike{
			{turn: 2, api: true, request: true, refused: true, served: true},
		}},
		stopped: true, loses: true, had: had,
	}
	before.w.Topology.Nodes = []policymodel.Node{{ID: renamed, User: user.ID}}

	judge := func(*frontDoor) string { return "" }
	rename := &op{
		name: "a rename", node: renamed, sent: 1, answered: 3, began: 1, ended: 3,
		lost: true, failed: func() error { return errWriteFails },
	}
	rename.apply = func(m *frontDoor) func(*frontDoor) string {
		m.renames(rename, renamed, "db")

		return judge
	}
	joined := &op{name: "a join", node: made, sent: 4, answered: 6, began: 4, ended: 6}
	joined.apply = func(m *frontDoor) func(*frontDoor) string {
		m.w.Topology.Nodes = append(
			slices.Clone(m.w.Topology.Nodes),
			policymodel.Node{ID: made, User: user.ID},
		)
		m.nodes[made] = &fdNode{host: "db", name: m.nameFor(joined, made, "db")}

		return judge
	}

	explains := func(is, other string) bool {
		m, _, _ := before.explain([]*op{rename, joined}, nil, func(
			m *frontDoor, _ []func(*frontDoor) string,
		) string {
			if m.nodes[renamed].name != is || m.nodes[made].name != other {
				return "other names"
			}

			return ""
		})

		return m != nil
	}

	assert.True(t, explains(name(renamed), name(made)))
	assert.False(t, explains("web", "db"), "a name that a row may have")
}

// TestAUserEndsOnceTagsAreStored: a user stays while the row of a node that got tags is
// the user's still, and goes after that without the node.
func TestAUserEndsOnceTagsAreStored(t *testing.T) {
	var refuses atomic.Bool

	srv := NewServer(t, OnBoot(func(tb testing.TB, s *state.State) {
		tb.Helper()

		err := statemodel.Points(s, func(point string) error {
			if point == "update nodes" && refuses.Load() {
				return errWriteFails
			}

			return nil
		}, nil)
		if err != nil {
			tb.Fatalf("points: %v", err)
		}
	}))
	user := srv.CreateUser(t, "alice")
	NewClient(
		t,
		srv,
		"web",
		WithAuthKey(srv.CreatePreAuthKey(t, types.UserID(user.ID))),
	).Disconnect(t)

	_, err := srv.State().SetPolicy([]byte(`{"tagOwners": {"tag:a": ["alice@"]}}`))
	require.NoError(t, err)

	id := srv.State().ListNodes().At(0).ID()

	refuses.Store(true)

	_, err = srv.State().SetNodeTags(id, []string{"tag:a"})
	require.ErrorIs(t, err, errWriteFails)

	ends := func() error {
		_, err := srv.State().DeleteUserIf(types.UserID(user.ID), true, false, "")

		return err
	}
	require.ErrorIs(t, ends(), state.ErrDeviceUnsure)

	refuses.Store(false)

	_, err = srv.State().RenameNode(id, "db")
	require.NoError(t, err)
	require.NoError(t, ends())

	nv, ok := srv.State().GetNodeByID(id)
	require.True(t, ok)
	assert.Equal(t, []string{"tag:a"}, nv.Tags().AsSlice())

	for _, u := range srv.State().Snapshot().Users() {
		assert.NotEqual(t, user.ID, u.ID)
	}
}

// TestALoginSettlesOnANameThatIsRefused: a login is stored under web-1, as the row of
// another node still has web, and shown as web, which is free by then. The database
// refuses the second row, and the start after a stop has web-1.
func TestALoginSettlesOnANameThatIsRefused(t *testing.T) {
	var (
		refuses atomic.Bool
		stored  atomic.Pointer[func()]
	)

	srv := NewServer(t, OnBoot(func(tb testing.TB, s *state.State) {
		tb.Helper()

		err := statemodel.Points(s, func(point string) error {
			if point == "update nodes" && refuses.Load() {
				return errWriteFails
			}

			if then := stored.Load(); point == "committed" && then != nil {
				stored.Store(nil)
				(*then)()
			}

			return nil
		}, nil)
		if err != nil {
			tb.Fatalf("points: %v", err)
		}
	}))
	user := srv.CreateUser(t, "alice")
	device := key.NewMachine().Public()
	joins := func(machine key.MachinePublic, host string, then func()) types.NodeID {
		secret := srv.CreatePreAuthKey(t, types.UserID(user.ID))

		if then != nil {
			stored.Store(&then)
		}

		nv, err := srv.State().HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				NodeKey:  key.NewNode().Public(),
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: secret},
				Hostinfo: &tailcfg.Hostinfo{Hostname: host},
			},
			machine,
		)
		require.NoError(t, err)

		return nv.ID()
	}
	name := func(id types.NodeID) string {
		nv, ok := srv.State().GetNodeByID(id)
		require.True(t, ok)

		return nv.GivenName()
	}

	renamed := joins(key.NewMachine().Public(), "web", nil)
	made := joins(device, "app", nil)

	refuses.Store(true)

	_, err := srv.State().RenameNode(renamed, "db")
	require.Error(t, err)

	refuses.Store(false)

	require.Equal(t, made, joins(device, "web", func() {
		done := make(chan error)

		go func() {
			_, err := srv.State().RenameNode(renamed, "db")
			done <- err
		}()

		assert.NoError(t, <-done)
		refuses.Store(true)
	}))
	require.Equal(t, "web", name(made))

	had := map[types.NodeID]string{renamed: name(renamed), made: name(made)}

	srv.State().CrashForTest()
	refuses.Store(false)
	srv.RestartWith(t, func(*types.Config) {})
	require.Equal(t, "db", name(renamed))
	require.Equal(t, "web-1", name(made))

	explains := func(is string, strikes ...fdStrike) bool {
		before := &frontDoor{
			srv: srv, run: &fdRun{tally: newFDTally()}, keys: map[types.NodeID]fdKeys{},
			nodes:   map[types.NodeID]*fdNode{renamed: {name: "web", host: "web"}},
			faults:  &fdFaults{struck: strikes},
			stopped: true, loses: true, had: had,
		}
		before.w.Topology.Nodes = []policymodel.Node{{ID: renamed, User: user.ID}}

		judge := func(*frontDoor) string { return "" }
		rename := &op{
			name: "a rename", node: renamed, sent: 1, answered: 3, began: 1, ended: 3,
			lost: true, failed: func() error { return errWriteFails },
		}
		rename.apply = func(m *frontDoor) func(*frontDoor) string {
			m.renames(rename, renamed, "db")

			return judge
		}
		joined := &op{
			name: "a join", node: made, sent: 4, answered: 6, began: 4, ended: 6,
			client: &TestClient{}, login: &loginOp{},
		}
		joined.apply = func(m *frontDoor) func(*frontDoor) string {
			m.w.Topology.Nodes = append(
				slices.Clone(m.w.Topology.Nodes),
				policymodel.Node{ID: made, User: user.ID},
			)
			m.nodes[made] = &fdNode{host: "web", name: m.nameFor(joined, made, "web")}
			m.chose = append(
				m.chose,
				fdNamed{node: made, name: m.nodes[made].name, by: joined},
			)

			return judge
		}

		m, _, _ := before.explain([]*op{rename, joined}, nil, func(
			m *frontDoor, _ []func(*frontDoor) string,
		) string {
			if m.nodes[made].name != is || m.nodes[renamed].name != "db" {
				return "another name"
			}

			return ""
		})

		return m != nil
	}

	first := fdStrike{turn: 2, api: true, request: true, refused: true, served: true}
	refused := fdStrike{turn: 5, request: true, refused: true, served: true}
	assert.True(t, explains("web-1", first, refused))
	assert.False(t, explains("web-2", first, refused), "no row had web-1")
	assert.False(t, explains("web-1", first), "no row was refused")
}

// TestARowTakenBackLeavesWhatCameSince: the start takes back a report, beside which the
// node logged in with another host name, or its client became another node or logged out.
// What the report alone said is gone, and the rest is not.
func TestARowTakenBackLeavesWhatCameSince(t *testing.T) {
	const id = 3

	was, now := &TestClient{Name: "was"}, &TestClient{Name: "now"}
	said := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641")}

	for _, since := range []string{"", "another client", "a logout"} {
		before := &frontDoor{
			keys:  map[types.NodeID]fdKeys{},
			nodes: map[types.NodeID]*fdNode{id: {name: "web", host: "web", tc: was}},
		}
		before.w.Topology.Nodes = []policymodel.Node{{ID: id}}

		m := before.fork()
		report := &op{node: id}
		m.nodes[id].name, m.nodes[id].host = "db", "db"
		m.nodes[id].life.Endpoints = said
		rows := m.changes(report, before)
		require.Len(t, rows, 1)

		name, tc := "web", was
		if since == "another client" {
			name, tc = "app", now
			m.nodes[id].name, m.nodes[id].host = name, name
			m.nodes[id].tc = now
		}

		m.nodes[id].loggedOut = since != ""

		m.takeBack(rows[0], []*op{report})
		assert.Equal(t, name, m.nodes[id].name)
		assert.Equal(t, name, m.nodes[id].host)
		assert.Empty(t, m.nodes[id].life.Endpoints)
		assert.Same(t, tc, m.nodes[id].tc)
		assert.Equal(t, since != "", m.nodes[id].loggedOut, since)
	}
}

// TestReadsLagBehindAStoredLogin holds the gap that [fdStored] allows.
// Red means the server closed it: then delete both.
func TestReadsLagBehindAStoredLogin(t *testing.T) {
	srv := NewServer(t)
	st := srv.State()
	user := srv.CreateUser(t, "alice")
	key := srv.CreatePreAuthKey(t, types.UserID(user.ID))

	keys, err := st.ListPreAuthKeys()
	if err != nil || len(keys) != 1 {
		t.Fatalf("the key: %d, %v", len(keys), err)
	}

	seen := -1

	st.SetNodeInsertedHookForTesting(func() {
		err := st.RevokePreAuthKey(keys[0].ID)
		if err != nil {
			t.Errorf("revoking the key: %v", err)
		}

		seen = st.ListNodes().Len()
	})
	t.Cleanup(func() { st.SetNodeInsertedHookForTesting(nil) })

	NewClient(t, srv, "node", WithAuthKey(key))

	if seen != 0 {
		t.Errorf(
			"after the end of a key that let a node in, %d nodes are listed, want 0",
			seen,
		)
	}
}

// TestNameHeld: a name that no node shows is refused to a rename, and gives a login a
// suffix, only while the server may hold it. That of a login without an answer is taken.
func TestNameHeld(t *testing.T) {
	const id, other types.NodeID = 7, 8

	refused := &fdRefusalError{status: http.StatusBadRequest}
	unwritten := &fdFaults{struck: []fdStrike{{turn: 2, refused: true, served: true}}}

	for name, tt := range map[string]struct {
		// login is one of host "db" that the order has done or not; gave is a node that
		// had the name until that.
		login, gave *op
		done        bool
		faults      *fdFaults
		strict      bool
		held        bool
	}{
		"nobody": {},
		"a login beside it": {
			login: &op{began: 1, ended: 4},
			held:  true,
		},
		"a login beside it, strict": {
			login:  &op{began: 1, ended: 4},
			strict: true,
		},
		"a login before it": {
			login: &op{began: 1, ended: 2},
		},
		"a refused login before it": {
			login: &op{began: 1, ended: 2, lost: true, refused: true},
		},
		"a login before it whose COMMIT was refused": {
			login: &op{began: 1, ended: 2, lost: true, refused: true, untold: true},
			held:  true,
		},
		"a login that is open still": {
			login: &op{began: 1, ended: 2, lost: true},
			held:  true,
		},
		"a login that is stored, open still": {
			login:  &op{began: 1, ended: 2, lost: true},
			done:   true,
			strict: true,
			held:   true,
		},
		"a rename beside it": {
			gave: &op{began: 1, ended: 4},
			held: true,
		},
		"a rename before it": {
			gave: &op{began: 1, ended: 2},
		},
		"a rename before it, whose row was refused": {
			gave:   &op{began: 1, ended: 3},
			faults: unwritten,
			held:   true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := &frontDoor{
				run:  &fdRun{tally: newFDTally()},
				keys: map[types.NodeID]fdKeys{},
				nodes: map[types.NodeID]*fdNode{
					id:    {name: "web", host: "web"},
					other: {name: "n8", host: "n8"},
				},
				faults: tt.faults,
				lag:    &fdLag{on: !tt.strict},
			}
			m.w.Topology.Nodes = []policymodel.Node{{ID: id}, {ID: other}}

			if tt.login != nil {
				tt.login.login = &loginOp{host: "db"}
				m.beside = []*op{tt.login}
			}

			if tt.done {
				m.nodes[other].name = "db"
			}

			if tt.gave != nil {
				m.gave = []fdNamed{{node: other, name: "db", by: tt.gave}}
			}

			for _, err := range []error{nil, refused} {
				o := m.renameOp(id, "db")
				o.began, o.ended, o.failed = 3, 5, func() error { return err }

				assert.Equal(
					t,
					err == nil && !tt.done || !tt.held,
					m.canName(o, id, "db"),
				)
			}

			assert.True(
				t,
				m.canName(&op{began: 3, ended: 5}, other, "n8"),
				"the name that it has",
			)
		})
	}
}

// TestNameHeldForAnother: a login holds the name that was free as it chose, whatever is
// free by now, and one that lost its connection asks for its name later than it ended.
func TestNameHeldForAnother(t *testing.T) {
	const gone, id types.NodeID = 7, 8

	was := &frontDoor{
		run:  &fdRun{tally: newFDTally()},
		keys: map[types.NodeID]fdKeys{},
		nodes: map[types.NodeID]*fdNode{
			gone: {name: "web", host: "web"}, id: {name: "db", host: "db"},
		},
	}
	was.w.Topology.Nodes = []policymodel.Node{{ID: gone}, {ID: id}}

	now := was.fork()
	now.forget(gone)

	deletion := &op{sent: 2, answered: 4}
	stored := fdStored{by: deletion, was: was, nodes: []types.NodeID{gone}}
	now.lag = &fdLag{on: true, stored: []fdStored{stored}}

	login := &op{sent: 1, began: 1, ended: 9, login: &loginOp{host: "web"}}
	now.beside = []*op{login}
	asks := &op{sent: 5, began: 5, ended: 6}
	assert.True(t, now.nameHeld(asks, id, "web"), "chosen after the deletion")
	assert.True(t, now.nameHeld(asks, id, "web-1"), "chosen before the deletion")
	assert.False(t, now.nameHeld(asks, id, "web-2"), "no login chose it")

	login.sent = 5

	assert.False(t, now.nameHeld(asks, id, "web-1"), "sent after the deletion")

	login.began, login.ended = 7, 9

	assert.False(t, now.nameHeld(asks, id, "web"), "a login after it")

	asks.failed = func() error { return errors.New("EOF") } //nolint:err113
	assert.True(t, now.nameHeld(asks, id, "web"), "its connection broke")

	// A login that leaves its node the name that a report gave it is stored with its own.
	report := &op{began: 1, ended: 3, renames: true}
	now.meanwhile, now.beside = true, nil
	now.renames(report, id, "said")
	now.nodes[id].host = "said"
	now.rehosted(&op{began: 2, ended: 4, login: &loginOp{}}, id, "web")
	assert.Equal(t, "said", now.nodes[id].name)
	assert.True(t, now.nameHeld(&op{began: 3, ended: 5}, gone, "web"))
	assert.False(t, now.nameHeld(&op{began: 5, ended: 6}, gone, "web"))

	// The next login of the device is stored after the report.
	tc := &TestClient{machineKey: key.NewMachine()}
	first := &op{
		began: 2,
		ended: 4,
		login: &loginOp{client: tc, told: &persist.Persist{}},
	}
	next := &op{began: 2, ended: 6, login: &loginOp{client: tc}}
	now.beside = []*op{report, first, next}

	assert.True(t, now.keepsHost(first, id))
	assert.False(t, now.keepsHost(next, id))

	first.login.told = nil

	assert.True(t, now.keepsHost(next, id), "the first was not let in")

	// So is one that was under way as the first login's own report came.
	first.login.op, first.login.told = first, &persist.Persist{}
	first.turn, first.login.fd = &atomic.Int64{}, was
	first.login.thenReports()

	own := first.then
	own.began, own.ended = 4, 5
	now.gave, now.beside = nil, []*op{first, own, next}
	now.nodes[id].name = "web"

	assert.False(t, now.keepsHost(next, id), "no report renamed it")

	now.renames(own, id, "said")
	assert.True(t, now.keepsHost(next, id), "a login's own report")

	next.began = 5
	assert.False(t, now.keepsHost(next, id), "it began after the report")
}

// TestALoginDecidesBeforeARename: under the name that its user had when it was sent, and
// under no other: not where the rename was over by then, nor where no order needs it.
func TestALoginDecidesBeforeARename(t *testing.T) {
	const alice = 1

	rename := &op{sent: 2, answered: 4}
	fd := &frontDoor{renamed: []fdRenamed{{user: alice, was: "alice", by: rename}}}
	fd.w.Topology.Users = []policymodel.User{{ID: alice, Name: "raced0"}}

	for _, tt := range []struct {
		name      string
		sent      int64
		user      uint
		meanwhile bool
		want      string
	}{
		{"beside it", 1, alice, true, "alice"},
		{"after it", 5, alice, true, "raced0"},
		{"in the other orders", 1, alice, false, "raced0"},
		{"of another user", 1, 2, true, "raced0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			fd.meanwhile = tt.meanwhile
			fd.beforeRename(&op{sent: tt.sent}, tt.user, func() {
				got = fd.w.Topology.Users[0].Name
			})
			assert.Equal(t, tt.want, got)
			assert.Equal(t, "raced0", fd.w.Topology.Users[0].Name)
		})
	}
}

// TestALoginDecidesBeforeTags: a login takes no node that an administrator gave tags
// beside it, if it would have taken another before. It judges nothing else as before.
func TestALoginDecidesBeforeTags(t *testing.T) {
	tagged := &op{sent: 2, answered: 4}
	was := policymodel.Node{ID: 2, User: 3}

	for _, tt := range []struct {
		name      string
		sent      int64
		meanwhile bool
		// takes is the node that alice takes before the tags, 0 for a new one.
		takes, want types.NodeID
	}{
		{"beside them", 1, true, 5, 5},
		{"beside them, with a new node", 1, true, 0, 0},
		{"after them", 5, true, 5, 2},
		{"in the other orders", 1, false, 5, 2},
		{"of the node that she takes anyway", 1, true, 2, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fd := &frontDoor{
				meanwhile: tt.meanwhile,
				retagged:  []fdRetagged{{was: was, by: tagged}},
			}
			fd.w.Topology.Nodes = []policymodel.Node{{ID: 2, Tags: []int{0}}}

			out := fd.beforeRetag(&op{sent: tt.sent}, func() loginOutcome {
				if n, _ := fd.w.Topology.Node(2); n.Tagged() {
					return loginOutcome{id: 2, tags: n.Tags}
				}

				return loginOutcome{id: tt.takes}
			})
			n, _ := fd.w.Topology.Node(2)

			assert.Equal(t, tt.want, out.id)
			assert.Equal(t, out.id == 2, len(out.tags) > 0, "as the node is now")
			assert.True(t, n.Tagged(), "the node keeps the tags")
		})
	}
}

// TestAFailedCollectionStartsTheTimerAgain: the server waits the whole timeout again
// after a deletion that failed, from then on and not for one that it did not ask for.
func TestAFailedCollectionStartsTheTimerAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := NewServer(t, ForSynctest(), WithEphemeralTimeout(time.Hour))
		c := NewClient(t, srv, "n", WithEphemeral())
		id := srv.State().ListNodes().At(0).ID()

		require.NoError(t, srv.State().DB().DB.Callback().Delete().Before("gorm:delete").
			Register("no-delete", func(tx *gorm.DB) { _ = tx.AddError(errWriteFails) }))

		fd := &frontDoor{srv: srv, armed: map[types.NodeID]fdArm{id: {}}}
		fd.nodes = map[types.NodeID]*fdNode{id: {tc: c}}
		collects := func() *op {
			o := fd.collectorOp(policymodel.Node{ID: id}, new(bool))
			o.turn = &atomic.Int64{}
			o.starts()
			o.run()
			o.ends()
			o.undone(fd)

			return o
		}

		require.NoError(t, collects().err(), "its session goes on")
		assert.Zero(t, fd.armed[id].at)

		c.Disconnect(t)
		time.Sleep(time.Minute) //nolint:forbidigo // the bubble's clock

		o := collects()
		require.ErrorIs(t, o.err(), errWriteFails)
		assert.Equal(t, o.at.To, fd.armed[id].at)
	})
}

// TestAFollowUpStartsTheTimerAgain: a client whose login no person ends leaves a follow-up
// with the server, which takes it as the start of the node that has its node key.
func TestAFollowUpStartsTheTimerAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = time.Hour

		srv := NewServer(t, ForSynctest(), WithEphemeralTimeout(timeout))
		first := NewClient(t, srv, "n")
		user := types.UserID(srv.CreateUser(t, "alice").ID)

		hi := &tailcfg.Hostinfo{BackendLogID: "n", Hostname: "n"}
		p := persist.Persist{PrivateNodeKey: key.NewNode()}
		held := p.PrivateNodeKey.Public()
		waits, err := idleClient(t, srv, "waits", first, p, hi)
		require.NoError(t, err)
		url, err := waits.openLogin(t.Context(), hi)
		require.NoError(t, err)

		// Another client of the device comes under the same node key, and never polls.
		other, err := idleClient(t, srv, "other", first, p, hi)
		require.NoError(t, err)

		other.silent = true
		require.NoError(t, other.login(
			t.Context(),
			p,
			srv.CreateEphemeralPreAuthKey(t, user),
			controlclient.LoginDefault,
			hi,
			nil,
			false,
		))

		made, there := srv.State().GetNodeByNodeKey(held)
		require.True(t, there)

		id := made.ID()

		srv.App.StartEphemeralGCForTest(t)
		time.Sleep(timeout / 2) //nolint:forbidigo // the bubble's clock

		err = waits.resumeLogin(t.Context(), url, func(string) error {
			synctest.Wait()

			return errWriteFails
		})
		require.ErrorIs(t, err, errWriteFails)

		fd := &frontDoor{
			srv: srv, armed: map[types.NodeID]fdArm{id: {}},
			nodes: map[types.NodeID]*fdNode{id: {tc: other}},
			keys:  map[types.NodeID]fdKeys{id: {node: held}},
		}
		fd.w.Topology.Nodes = []policymodel.Node{{ID: id}}
		near := fd.w.Topology.Nodes[0]

		for name, l := range map[string]*loginOp{
			"another node key": {url: "u", near: near, held: key.NewNode().Public()},
			"no node key":      {url: "u", near: near},
			"another device":   {url: "u", near: policymodel.Node{ID: id + 1}, held: held},
			"not left open":    {near: near, held: held},
			"told":             {url: "u", near: near, held: held, told: new(persist.Persist)},
		} {
			fd.followedUp([]*op{{login: l}, {}})
			assert.Zero(t, fd.armed[id].at, name)
		}

		fd.followedUp([]*op{{login: &loginOp{url: "u", near: near, held: held}}})
		assert.Equal(t, time.Now(), fd.armed[id].at)

		// The timer before it would have run out.
		time.Sleep(timeout - time.Second) //nolint:forbidigo // the bubble's clock

		_, there = srv.State().GetNodeByID(id)
		assert.True(t, there)

		time.Sleep(2 * time.Second) //nolint:forbidigo // the bubble's clock
		synctest.Wait()

		_, there = srv.State().GetNodeByID(id)
		assert.False(t, there)
	})
}

// TestLoginAvoidsNameFreeSince: a login names its node on what memory holds, which
// can be a node that is deleted already, until that is answered.
func TestLoginAvoidsNameFreeSince(t *testing.T) {
	srv := NewServer(t)
	user := srv.CreateUser(t, "alice")
	key := srv.CreatePreAuthKey(t, types.UserID(user.ID))
	NewClient(t, srv, "web", WithAuthKey(key))

	made := srv.State().ListNodes().At(0)
	_, err := srv.State().RenameNode(made.ID(), "web-1")
	require.NoError(t, err)

	const gone types.NodeID = 7

	was := &frontDoor{
		srv: srv, run: &fdRun{tally: newFDTally()}, keys: map[types.NodeID]fdKeys{},
		nodes: map[types.NodeID]*fdNode{gone: {name: "web"}},
	}
	was.w.Topology.Nodes = []policymodel.Node{{ID: gone}}

	now := was.fork()
	now.forget(gone)

	deletion := &op{sent: 1, answered: 3}
	stored := fdStored{by: deletion, was: was, nodes: []types.NodeID{gone}}
	now.lag = &fdLag{on: true, stored: []fdStored{stored}}

	assert.Equal(t, "web-1", now.nameFor(&op{sent: 2}, made.ID(), "web"), "beside it")
	assert.Equal(t, "web", now.nameFor(&op{sent: 4}, made.ID(), "web"), "after it")
	assert.Equal(t, "db", now.nameFor(&op{sent: 2}, made.ID(), "db"), "another name")

	// The row of a node that got another name has the old one until it is stored.
	rename := &op{began: 1, ended: 3}
	now.lag.stored, now.gave = nil, []fdNamed{{node: gone, name: "web", by: rename}}
	beside, after := &op{began: 2, ended: 4}, &op{began: 4, ended: 5}
	assert.Equal(t, "web-1", now.nameFor(beside, made.ID(), "web"), "beside a rename")
	assert.Equal(t, "web", now.nameFor(after, made.ID(), "web"), "after a rename")

	// Of a node that is deleted since, only a read of the race has the name.
	const since types.NodeID = 9

	assert.Equal(t, "web", now.nameFor(beside, since, "web"), "no read shows it")

	now.beside = []*op{{read: &fdRead{
		nodes: map[types.NodeID]fdShown{since: {"name": "web-1"}},
	}}}
	assert.Equal(t, "web-1", now.nameFor(beside, since, "web"), "a read shows it")
	assert.Equal(t, "web", now.nameFor(after, since, "web"), "after a rename")

	// What its client said of its host in the browser goes with the name.
	nd := &fdNode{host: "old", name: "given", bare: &tailcfg.Hostinfo{Hostname: "old"}}
	now.nodes[made.ID()] = nd
	now.rehosted(&op{sent: 4}, made.ID(), "web")
	assert.Equal(t, "web", nd.bare.Hostname)
	assert.Equal(t, "given", nd.name)
}

// TestWhoseNodeIsWhose: each login has the node that the server stored for it, whoever
// took that since, and one that made none has a number that no node had.
func TestWhoseNodeIsWhose(t *testing.T) {
	const next types.NodeID = 5

	device, nodeKey, other := key.NewMachine(), key.NewNode().
		Public(),
		key.NewNode().
			Public()
	alice, bob := uint(1), uint(2)

	client := func(sent ...key.NodePublic) *TestClient {
		c := &TestClient{machineKey: device}
		for _, k := range sent {
			c.registers = append(
				c.registers,
				testcapture.RegisterAttempt{NodeKey: k.ShortString()},
			)
		}

		return c
	}

	row := func(id types.NodeID, k key.NodePublic) types.Node {
		return types.Node{ID: id, MachineKey: device.Public(), NodeKey: k}
	}
	ofUser := func(n types.Node, u uint) types.Node { n.UserID = &u; return n }
	ofKey := func(n types.Node, k uint64) types.Node { n.AuthKeyID = &k; return n }

	aliceLogsIn := &loginOp{client: client(nodeKey), user: policymodel.User{ID: alice}}
	bobLogsIn := &loginOp{client: client(nodeKey), user: policymodel.User{ID: bob}}
	withKey := &loginOp{client: client(nodeKey), key: &fdNode{keyID: "37"}}
	withKeyToo := &loginOp{client: client(other), key: &fdNode{keyID: "37"}}

	for _, tt := range []struct {
		name   string
		rows   []types.Node
		there  []types.NodeID
		logins []*loginOp
		want   []types.NodeID
	}{
		{
			"one auth key",
			[]types.Node{ofKey(row(8, other), 37), ofKey(row(9, nodeKey), 37)},
			[]types.NodeID{8, 9},
			[]*loginOp{withKey, withKeyToo},
			[]types.NodeID{9, 8},
		},
		{
			"one node key, two users",
			[]types.Node{ofUser(row(8, nodeKey), bob), ofUser(row(9, nodeKey), alice)},
			[]types.NodeID{8, 9},
			[]*loginOp{aliceLogsIn, bobLogsIn},
			[]types.NodeID{9, 8},
		},
		{
			"one node key, a user and an auth key",
			[]types.Node{ofKey(row(8, nodeKey), 37), ofUser(row(9, nodeKey), alice)},
			[]types.NodeID{8, 9},
			[]*loginOp{aliceLogsIn, withKey},
			[]types.NodeID{9, 8},
		},
		{
			"gone since",
			[]types.Node{ofUser(row(8, nodeKey), alice), ofKey(row(9, other), 37)},
			[]types.NodeID{9},
			[]*loginOp{aliceLogsIn, withKeyToo},
			[]types.NodeID{8, 9},
		},
		{
			"sent again after a row that was not stored",
			[]types.Node{ofUser(row(8, nodeKey), alice), ofUser(row(9, nodeKey), alice)},
			[]types.NodeID{9},
			[]*loginOp{aliceLogsIn},
			[]types.NodeID{9},
		},
		{
			"the number of a row that was not stored",
			[]types.Node{ofUser(row(8, nodeKey), alice), ofKey(row(8, other), 37)},
			[]types.NodeID{8},
			[]*loginOp{aliceLogsIn, withKeyToo},
			[]types.NodeID{next, 8},
		},
		{
			"none made",
			[]types.Node{ofKey(row(next, other), 37)},
			[]types.NodeID{next},
			[]*loginOp{aliceLogsIn, withKey, withKeyToo},
			[]types.NodeID{next + 1, next + 2, next},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fd := &frontDoor{}
			fd.w.Topology.NextID = next
			m := &frontDoor{new: tt.there, firstRows: tt.rows}

			for i, l := range tt.logins {
				l.fd = fd
				assert.Equal(t, tt.want[i], l.newID(m), "login %d", i+1)
			}

			assert.Empty(t, m.new)
		})
	}
}

// TestAKeyInDoubt: a login is refused for the node key of another device's that got no
// answer, and for nothing else.
func TestAKeyInDoubt(t *testing.T) {
	srv := NewServer(t)
	user := srv.CreateUser(t, "alice")
	one, two := NewClient(
		t,
		srv,
		"one",
		WithUser(user),
	), NewClient(
		t,
		srv,
		"two",
		WithUser(user),
	)
	shared := key.NewNode().Public()

	for name, tt := range map[string]struct {
		other *TestClient
		lost  bool
		began int64
		err   error
		want  bool
	}{
		"no answer":           {one, true, 1, state.ErrNodeKeyInUse, true},
		"answered":            {one, false, 1, state.ErrNodeKeyInUse, false},
		"later":               {one, true, 5, state.ErrNodeKeyInUse, false},
		"of its own device":   {two, true, 1, state.ErrNodeKeyInUse, false},
		"refused for another": {one, true, 1, errServerFailed, false},
	} {
		t.Run(name, func(t *testing.T) {
			l := &loginOp{
				client: two, held: shared, err: tt.err, op: &op{began: 2, ended: 3},
			}
			other := &op{
				lost: tt.lost, began: tt.began, ended: tt.began + 1,
				login: &loginOp{client: tt.other, held: shared},
			}

			assert.Equal(t, tt.want, l.keyInDoubt(&frontDoor{beside: []*op{other, l.op}}))
		})
	}
}

// TestBesidesSaysWhatLoginsDid: a node that no login of the model made comes with
// what each login was told and what the model had it do.
func TestBesidesSaysWhatLoginsDid(t *testing.T) {
	fd := &frontDoor{
		new:      []types.NodeID{25},
		nodes:    map[types.NodeID]*fdNode{1: {}},
		authKeys: map[string]*fdKey{"3": {used: true, maker: 1, user: 1}},
	}
	fd.w.Topology.Users = []policymodel.User{{ID: 1}}
	fd.w.Topology.Nodes = []policymodel.Node{{ID: 1, User: 1}}

	l := &loginOp{near: fd.w.Topology.Nodes[0], key: &fdNode{keyID: "3"}}
	l.op = &op{name: "a login with a key", saw: "let in true"}

	_ = l.apply(fd)
	fd.notes(&op{name: "a restart", saw: "let in false"}, "not done")
	fd.notes(&op{name: "a user's rename"}, "not done")

	assert.Equal(
		t,
		"the server made [25] besides: "+
			"a login with a key (let in true): refused, key 3 is used up; "+
			"a restart (let in false): not done",
		fd.fits(nil),
	)
}

// TestLoginOutlivesItsTags shows the gap that [fdStored] allows: a login
// takes a node for the tags its user owned when it chose, though a list showed
// before it that they own them no more.
func TestLoginOutlivesItsTags(t *testing.T) {
	var stored atomic.Pointer[func()]

	srv := NewServer(t, OnBoot(func(tb testing.TB, s *state.State) {
		tb.Helper()

		require.NoError(tb, statemodel.Points(s, func(point string) error {
			if point == "committed" {
				if f := stored.Swap(nil); f != nil {
					(*f)()
				}
			}

			return nil
		}, nil))
	}))
	st := srv.State()
	alice, bob := srv.CreateUser(t, "alice"), srv.CreateUser(t, "bob")

	_, err := st.SetPolicy([]byte(`{"tagOwners": {"tag:b": ["alice@", "bob@"]}}`))
	require.NoError(t, err)

	tagged := srv.CreateTaggedPreAuthKey(t, types.UserID(bob.ID), []string{"tag:b"})
	c := NewClient(t, srv, "node", WithAuthKey(tagged))
	node := st.ListNodes().At(0)
	own := srv.CreatePreAuthKey(t, types.UserID(alice.ID))

	shown := false
	rename := func() {
		done := make(chan bool, 1)

		go func() {
			_, err := st.RenameUser(types.UserID(alice.ID), "alicia")
			if err != nil {
				t.Errorf("renaming alice: %v", err)
			}

			nv, _ := st.GetNodeByID(node.ID())

			user, _ := st.GetUserByID(types.UserID(alice.ID))
			done <- user != nil && user.Name == "alicia" &&
				nv.NodeKey() == node.NodeKey()
		}()

		// Without the gap the rename waits for the login.
		select {
		case shown = <-done:
		case <-time.After(5 * time.Second):
		}
	}
	stored.Store(&rename)

	NewClient(
		t,
		srv,
		"again",
		WithUser(alice),
		WithAuthKey(own),
		WithMachineOf(c),
	)

	nv, _ := st.GetNodeByID(node.ID())

	assert.True(t, shown, "the rename is shown before the login")
	assert.NotEqual(t, node.NodeKey(), nv.NodeKey(), "the login took the node")

	// The rename is sent at 2 and answered at 3, the login answered at 9.
	kind := fdReads[slices.IndexFunc(
		fdReads, func(k fdReadKind) bool { return k.name == "v0 node" },
	)]

	for _, tt := range []struct {
		name  string
		sent  int64
		owner int
		want  bool
	}{
		{name: "a login under way", sent: 1, want: true},
		{name: "a login sent after the answer", sent: 4},
		{name: "a user who never owned the tag", sent: 1, owner: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			user := policymodel.User{ID: alice.ID, Name: "alice"}
			fd := &frontDoor{
				srv:      srv,
				run:      &fdRun{tally: newFDTally()},
				keys:     map[types.NodeID]fdKeys{},
				nodes:    map[types.NodeID]*fdNode{node.ID(): {name: "web"}},
				authKeys: map[string]*fdKey{"1": {maker: alice.ID, reusable: true}},
			}
			fd.w.Topology.Users = []policymodel.User{user}
			fd.w.Topology.Nodes = []policymodel.Node{{ID: node.ID(), Tags: []int{1}}}
			fd.w.Policy.TagOwners[1] = []policymodel.Sel{
				{Kind: policymodel.SelUser, I: tt.owner},
			}

			nothing := func(*frontDoor) string { return "" }
			ops := []*op{
				{
					name:     "a user's rename",
					sent:     2,
					answered: 3,
					apply: func(m *frontDoor) func(*frontDoor) string {
						m.editModel(policymodel.RenameUser{ID: alice.ID, Name: "alicia"})

						return nothing
					},
				},
				{
					name:     "a read",
					sent:     5,
					answered: 6,
					read: &fdRead{
						kind: kind,
						id:   node.ID(),
						nodes: map[types.NodeID]fdShown{
							node.ID(): {"name": "web"},
						},
					},
				},
			}

			l := &loginOp{near: fd.w.Topology.Nodes[0]}
			l.op = &op{
				name: "a login with a key", sent: tt.sent, answered: 9,
				apply: func(m *frontDoor) func(*frontDoor) string {
					k := m.authKeys["1"]
					out := m.loginOutcome(node.ID(), l.user, k, nil)
					m.nodes[node.ID()].name = "taken"

					return func(*frontDoor) string {
						if out.id != node.ID() {
							return "it took another"
						}

						return ""
					}
				},
			}

			_, order, _ := fd.explain(
				append(ops, l.op),
				nil,
				func(m *frontDoor, judges []func(*frontDoor) string) string {
					for _, judge := range judges {
						if d := judge(m); d != "" {
							return d
						}
					}

					return ""
				},
			)
			assert.Equal(t, tt.want, order != nil, orderName(order))
		})
	}
}

// TestLoginAnswersEnd: what an operation does that was sent once a login had its
// answer does not explain that answer.
func TestLoginAnswersEnd(t *testing.T) {
	const id types.NodeID = 7

	held := key.NewNode()

	for _, tt := range []struct {
		name string
		sent int64
		want []loginAnswer
	}{
		{
			"during the login",
			2,
			[]loginAnswer{
				{user: 1},
				{authorized: true, user: 1},
			},
		},
		{
			"after its answer",
			4,
			[]loginAnswer{{user: 1}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tc := &TestClient{}
			l := &loginOp{
				op:     &op{sent: 1, answered: 3},
				client: tc, told: &persist.Persist{PrivateNodeKey: held},
			}

			m := &frontDoor{
				nodes: map[types.NodeID]*fdNode{id: {tc: tc}},
				keys:  map[types.NodeID]fdKeys{id: {node: held.Public()}},
			}
			m.w.Topology.Nodes = []policymodel.Node{{ID: id, User: 1, Pending: true}}

			seen := l.answers(m, id)
			m.watch[0](l.op)
			m.editModel(policymodel.SetPending{ID: id})
			m.watch[0](&op{sent: tt.sent})

			assert.Equal(t, tt.want, seen.was)
		})
	}
}

// TestAStoredLoginLosesItsNodeKey: the client of a login that was stored is refused only
// if another device had its node key before it was answered.
func TestAStoredLoginLosesItsNodeKey(t *testing.T) {
	const own, other types.NodeID = 7, 8

	k := key.NewNode().Public()

	for _, tt := range []struct {
		name     string
		approved bool
		sent     int64
		device   types.NodeID
		err      string
		want     bool
	}{
		{"before its answer", true, 4, 2, errOtherMachine, true},
		{"approved by nobody", false, 4, 2, errOtherMachine, false},
		{"after its answer", true, 9, 2, errOtherMachine, false},
		{"to its own device", true, 4, 1, errOtherMachine, false},
		{"and another error", true, 4, 2, "500: internal server error", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &frontDoor{
				keys:  map[types.NodeID]fdKeys{own: {node: k}},
				nodes: map[types.NodeID]*fdNode{own: {}, other: {}},
			}
			m.w.Topology.Nodes = []policymodel.Node{
				{ID: own, User: 1, Device: 1}, {ID: other, User: 3, Device: tt.device},
			}

			l := &loginOp{
				held: k, near: m.w.Topology.Nodes[0], approved: tt.approved,
				op:  &op{sent: 3, answered: 8},
				err: errors.New(tt.err), //nolint:err113
			}

			seen := l.answers(m, own)
			m.watch[0](l.op)

			m.keys = map[types.NodeID]fdKeys{other: {node: k}}
			m.watch[0](&op{sent: tt.sent, answered: tt.sent + 1})

			got := l.judge(m, own, seen)
			assert.Equal(t, tt.want, got == "", got)
		})
	}
}

// TestALoginThatLostItsKeyIsLoggedOut: the node of a login that was stored, and whose key
// another took, has no client that is logged in.
func TestALoginThatLostItsKeyIsLoggedOut(t *testing.T) {
	const own, other types.NodeID = 7, 8

	srv, k := NewServer(t), key.NewNode().Public()
	left := &TestClient{}
	m := &frontDoor{
		srv:   srv,
		spoke: map[types.NodeID]bool{},
		keys:  map[types.NodeID]fdKeys{own: {node: key.NewNode().Public()}},
		nodes: map[types.NodeID]*fdNode{own: {tc: &TestClient{}}, other: {}},
	}
	refused := &loginOp{
		fd: m, op: &op{}, shares: true, approved: true, held: k,
		client: NewClient(t, srv, "refused"),
		err:    errors.New(errOtherMachine), //nolint:err113
	}

	refused.holds(m, own)
	assert.Equal(t, k, m.keys[own].node)
	assert.False(t, m.nodes[own].loggedOut)

	taker := &loginOp{fd: m, op: &op{}, shares: true, held: k, left: left}
	taker.takesKey(m, other)

	assert.True(t, m.nodes[own].loggedOut)
	assert.Same(t, left, m.nodes[own].tc)
}

// TestAWaitingLoginIsToldOfTheHolder: a login left open is answered as the node that
// has its node key, also when that key has ended since. It is not for a key that had ended
// or another client had before, nor for a node of another device.
func TestAWaitingLoginIsToldOfTheHolder(t *testing.T) {
	const id types.NodeID = 7

	held := key.NewNode().Public()
	now := time.Now()

	for _, tt := range []struct {
		name string
		ends time.Time
		has  key.NodePublic
		near types.NodeID
		want []loginAnswer
	}{
		{
			"has not ended",
			now.Add(time.Hour),
			held,
			id,
			[]loginAnswer{{authorized: true, user: 3}},
		},
		{
			"ended since",
			now.Add(-time.Minute),
			held,
			id,
			[]loginAnswer{{authorized: true, user: 3}},
		},
		{
			"ended before",
			now.Add(-time.Hour),
			held,
			id,
			nil,
		},
		{
			"lost before",
			now.Add(time.Hour),
			key.NewNode().Public(),
			id,
			nil,
		},
		{
			"of another device",
			now.Add(time.Hour),
			held,
			id + 1,
			nil,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &frontDoor{
				nodes: map[types.NodeID]*fdNode{id: {}},
				keys:  map[types.NodeID]fdKeys{id: {node: tt.has}},
			}
			m.nodes[id].life.Expiry = statemodel.ExpiryAt(&tt.ends)
			m.w.Topology.Nodes = []policymodel.Node{{ID: id, User: 3, Deadline: tt.ends}}

			l := &loginOp{
				near:   policymodel.Node{ID: tt.near},
				shares: true, held: held, op: &op{},
			}
			l.op.at.From = now.Add(-2 * time.Minute)
			l.begins(m)

			assert.Equal(t, tt.want, l.before)
		})
	}
}

// TestDecidedAsTheRevision: a node that a program read before the model knew how the server
// cut its expiry is still as it was read.
func TestDecidedAsTheRevision(t *testing.T) {
	asked := time.Date(2026, 1, 1, 0, 1, 7, 789, time.UTC)

	decided := func(ends time.Time) string {
		m := &frontDoor{nodes: map[types.NodeID]*fdNode{1: {}}}
		m.nodes[1].life.Expiry = statemodel.ExpiryAt(&ends)
		m.w.Topology.Nodes = []policymodel.Node{{ID: 1}}

		return m.decided(1)
	}

	assert.Equal(t, decided(asked), decided(fdMicro(asked)))
	assert.NotEqual(t, decided(asked), decided(asked.Add(time.Microsecond)))
}

// TestARejectedLoginOfAHolder: a client whose login a person rejects is let in only as
// the node that another login of its device got under its node key, and as that login's
// user; without one it is told of the refusal.
func TestARejectedLoginOfAHolder(t *testing.T) {
	for _, held := range []bool{true, false} {
		t.Run(fmt.Sprintf("held %t", held), func(t *testing.T) {
			srv := NewServer(t)
			alice, bob := srv.CreateUser(t, "alice"), srv.CreateUser(t, "bob")
			st := srv.State()
			first := NewClient(t, srv, "first", WithUser(alice))
			hi := &tailcfg.Hostinfo{Hostname: "one", OS: "linux", BackendLogID: "one"}
			shared := persist.Persist{PrivateNodeKey: key.NewNode()}

			waits, err := idleClient(t, srv, "waits", first, shared, hi)
			require.NoError(t, err)

			url, err := waits.openLogin(t.Context(), hi)
			require.NoError(t, err)

			if held {
				other, err := idleClient(t, srv, "other", first, shared, hi)
				require.NoError(t, err)
				require.NoError(t, other.login(
					t.Context(),
					shared,
					srv.CreatePreAuthKey(t, types.UserID(bob.ID)),
					controlclient.LoginDefault,
					hi,
					nil,
					false,
				))
			}

			nodes := st.ListNodes().Len()

			err = waits.resumeLogin(t.Context(), url, func(id string) error {
				authID, err := types.AuthIDFromString(id)
				if err != nil {
					return err
				}

				return st.AnswerAuthRequest(t.Context(), authID, nil, false)
			})

			assert.Equal(t, nodes, st.ListNodes().Len())

			nv, ok := st.GetNodeByNodeKey(shared.PrivateNodeKey.Public())
			require.Equal(t, held, ok)

			if !held {
				require.ErrorContains(t, err, state.ErrAuthRequestRejected.Error())
				assert.Nil(t, waits.told)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, bob.ID, nv.UserID().Get())
			//nolint:gosec // small
			assert.Equal(t, tailcfg.UserID(bob.ID), waits.told.UserProfile.ID)
		})
	}
}

// TestARejectedLoginIsJudged: the model lets a rejected login in only as the holder of
// its node key on its own device, and only with what that node is.
func TestARejectedLoginIsJudged(t *testing.T) {
	const id types.NodeID = 7

	held := key.NewNode()

	for _, tt := range []struct {
		name string
		has  key.NodePublic
		near types.NodeID
		user uint
		fine bool
	}{
		{"as the holder", held.Public(), id, 3, true},
		{"as another user", held.Public(), id, 1, false},
		{"without a holder", key.NewNode().Public(), id, 3, false},
		{"as the node of another device", held.Public(), id + 1, 3, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tc := &TestClient{machineKey: key.NewMachine()}
			l := &loginOp{
				op:     &op{sent: 1, answered: 2, then: &op{sent: 3, answered: 4}},
				client: tc, near: policymodel.Node{ID: tt.near},
				shares: true, held: held.Public(), rejects: true, opened: true,
				told: &persist.Persist{PrivateNodeKey: held},
				said: registerAnswer{authorized: true},
			}
			//nolint:gosec // small
			l.told.UserProfile.ID = tailcfg.UserID(tt.user)

			m := &frontDoor{
				order: true,
				nodes: map[types.NodeID]*fdNode{id: {tc: tc}},
				keys:  map[types.NodeID]fdKeys{id: {node: tt.has}},
				spoke: map[types.NodeID]bool{},
				armed: map[types.NodeID]fdArm{},
			}
			m.w.Topology.Nodes = []policymodel.Node{{ID: id, User: 3}}
			m.w.Topology.Users = []policymodel.User{{ID: 1}, {ID: 3}}

			judge := l.outcome(m)
			for _, see := range m.watch {
				see(l.op)
			}

			says := judge(m)
			assert.Equal(t, tt.fine, says == "", says)
		})
	}
}

// TestAPolicyTagIsOfOnePolicy: v2 tags the text, v0 the write.
func TestAPolicyTagIsOfOnePolicy(t *testing.T) {
	stale := error(&fdRefusalError{status: http.StatusPreconditionFailed})

	for _, tt := range []struct {
		name, path, doc string
		writes          int
		err             error
		is              bool
	}{
		{"v0", fdPolicyPath, "a", 1, stale, true},
		{"v0, another text", fdPolicyPath, "b", 2, nil, false},
		{"v0, the text again", fdPolicyPath, "a", 2, stale, false},
		{"v0, the text again at one instant", fdPolicyPath, "a", 2, nil, true},
		{"v2, another text", "/acl", "b", 2, nil, false},
		{"v2, the text again", "/acl", "a", 2, stale, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tag := &fdPolicyTag{path: tt.path, doc: "a", writes: 1}
			m := &frontDoor{policyDoc: tt.doc, policyStores: tt.writes}
			assert.Equal(t, tt.is, tag.is(m, tt.err))
		})
	}
}

// TestAStartThatAsksForOtherTags: a client that starts under a live node key is
// answered as the node it was, with the expiry that it asks for, whatever tags it asks
// for too: those the report after it brings, which ends the key of a tagged node that
// asks for none.
func TestAStartThatAsksForOtherTags(t *testing.T) {
	const id types.NodeID = 7

	held, tc := key.NewNode(), &TestClient{}
	now := time.Now()
	soon := now.Add(time.Minute).Truncate(time.Microsecond)

	l := &loginOp{
		op: &op{sent: 1, answered: 2, then: &op{sent: 3, answered: 4}}, client: tc,
		key: &fdNode{}, held: held.Public(), retags: true, asks: soon,
		told: &persist.Persist{PrivateNodeKey: held},
		said: registerAnswer{authorized: true},
	}
	//nolint:gosec // G115: a constant that fits
	l.told.UserProfile.ID = tailcfg.UserID(types.TaggedDevices.ID)
	l.op.at = statemodel.Window{From: now, To: now}
	l.op.then.at = l.op.at

	n := policymodel.Node{ID: id, Tags: []int{0}}
	m := &frontDoor{
		order: true,
		nodes: map[types.NodeID]*fdNode{id: {tc: tc, asked: []int{0}}},
		keys:  map[types.NodeID]fdKeys{id: {node: held.Public()}},
		spoke: map[types.NodeID]bool{},
		armed: map[types.NodeID]fdArm{},
	}
	m.w.Topology.Nodes = []policymodel.Node{n}

	judge := l.wakes(m, n)
	m.watch[0](l.op)

	n, _ = m.w.Topology.Node(id)
	assert.False(t, n.Expired)
	assert.Equal(t, soon, n.Deadline)

	assert.Empty(t, l.reports(m)(m))
	m.watch[0](l.op.then)

	n, _ = m.w.Topology.Node(id)
	assert.True(t, n.Expired)
	assert.Empty(t, judge(m))
}

// TestAStartSaysWhatItsClientIs: a client that starts under the node key of a login whose
// answer was lost is that node's client, and says so. One that was not answered says
// nothing.
func TestAStartSaysWhatItsClientIs(t *testing.T) {
	const id types.NodeID = 7

	held := key.NewNode()
	near := policymodel.Node{
		ID: 3, Client: policymodel.AppConnector, Announced: []int{0},
	}

	for _, told := range []bool{false, true} {
		l := &loginOp{
			op: &op{}, client: &TestClient{}, held: held.Public(), near: near,
			host: "web", tags: []int{0}, err: errNotDone,
		}
		if told {
			l.told, l.err = &persist.Persist{PrivateNodeKey: held}, nil
		}

		m := &frontDoor{
			order: true,
			nodes: map[types.NodeID]*fdNode{id: {tc: l.client, host: "old", name: "old"}},
			keys:  map[types.NodeID]fdKeys{id: {node: held.Public()}},
			spoke: map[types.NodeID]bool{},
			armed: map[types.NodeID]fdArm{},
		}
		n := policymodel.Node{ID: id, Client: policymodel.Unknown}
		m.w.Topology.Nodes = []policymodel.Node{n}

		l.wakes(m, n)

		n, _ = m.w.Topology.Node(id)
		assert.Equal(t, told, n.Client == near.Client)
		assert.Equal(t, told, slices.Equal(near.Announced, n.Announced))
		assert.Equal(t, told, slices.Equal(l.tags, m.nodes[id].asked))
		assert.Equal(t, told, m.nodes[id].host == l.host)
	}
}

// TestAStartWithAnAuthKeySaysItsHost: the server takes what such a request says of the
// client before its first report. A start without a key brings nothing of it.
func TestAStartWithAnAuthKeySaysItsHost(t *testing.T) {
	const id types.NodeID = 7

	held := key.NewNode()

	for _, keyed := range []bool{false, true} {
		l := &loginOp{
			op: &op{then: &op{}}, client: &TestClient{}, held: held.Public(),
			host: "web", told: &persist.Persist{PrivateNodeKey: held},
		}
		if keyed {
			l.key = &fdNode{}
		}

		m := &frontDoor{
			order: true,
			nodes: map[types.NodeID]*fdNode{id: {tc: l.client, host: "old", name: "old"}},
			keys:  map[types.NodeID]fdKeys{id: {node: held.Public()}},
			spoke: map[types.NodeID]bool{},
			armed: map[types.NodeID]fdArm{},
		}
		n := policymodel.Node{ID: id}
		m.w.Topology.Nodes = []policymodel.Node{n}

		l.wakes(m, n)

		assert.Equal(t, keyed, m.nodes[id].host == l.host)
		assert.False(t, m.spoke[id], "its report is yet to come")
	}
}

// TestAReportMissesItsNodeKey: a report is told that it has no node if a login took the
// key while it ran, and not for one that was over before, came later or took another.
func TestAReportMissesItsNodeKey(t *testing.T) {
	const id types.NodeID = 7

	held := key.NewNode()

	for _, tt := range []struct {
		name           string
		sent, answered int64
		took           key.NodePublic
		fine           bool
	}{
		{"before", 1, 2, held.Public(), false},
		{"meanwhile", 1, 5, held.Public(), true},
		{"after", 7, 8, held.Public(), false},
		{"another key", 1, 5, key.NewNode().Public(), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tc := &TestClient{}
			l := &loginOp{
				fd: &frontDoor{srv: NewServer(t)},
				op: &op{then: &op{sent: 4, answered: 6}}, client: tc,
				told: &persist.Persist{PrivateNodeKey: held},
				//nolint:err113
				err: errors.New("initial fetch failed 404: node not found"),
			}
			m := &frontDoor{
				srv:   l.fd.srv,
				nodes: map[types.NodeID]*fdNode{id: {tc: tc}},
				keys:  map[types.NodeID]fdKeys{id: {node: held.Public()}},
				moved: []*loginOp{{
					op:   &op{sent: tt.sent, answered: tt.answered},
					held: tt.took,
				}},
				spoke: map[types.NodeID]bool{},
			}
			m.w.Topology.Nodes = []policymodel.Node{{ID: id, User: 1}}

			says := l.reports(m)(m)
			assert.Equal(t, tt.fine, says == "", says)
		})
	}
}

// TestALogoutUnderTheKeyOfAnotherDevice: it is refused, and ends no node. A device whose
// own key it is gets no such answer.
func TestALogoutUnderTheKeyOfAnotherDevice(t *testing.T) {
	const own, other types.NodeID = 7, 8

	k := key.NewNode().Public()
	refusal := errors.New(errOtherMachine) //nolint:err113
	c := &TestClient{machineKey: key.NewMachine()}

	for _, tt := range []struct {
		name    string
		of      *TestClient
		answers error
		fine    bool
	}{
		{"refused", &TestClient{machineKey: key.NewMachine()}, refusal, true},
		{"ended", &TestClient{machineKey: key.NewMachine()}, nil, false},
		{"its own", c, refusal, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &frontDoor{
				nodes: map[types.NodeID]*fdNode{own: {tc: c}, other: {tc: tt.of}},
				keys:  map[types.NodeID]fdKeys{other: {node: k}},
			}
			m.w.Topology.Nodes = []policymodel.Node{{ID: own}, {ID: other}}

			o := m.logoutOp("a logout", own, c, k, func(context.Context) error {
				return tt.answers
			})
			o.run()
			says := o.apply(m)(m)
			assert.Equal(t, tt.fine, says == "", says)
			assert.True(t, m.nodes[own].loggedOut, "its client forgets its login")
			assert.Equal(t, tt.of == c, m.w.Topology.Nodes[1].Expired)
			assert.Equal(t, tt.of != c, o.wroteNothing, "of a row that lacks something")

			// Another login has the key since.
			m.keys = nil
			o.apply(m)
			assert.True(t, o.wroteNothing, "no node has the key")
		})
	}
}

// TestAnEarlierExpiryUnderTheKeyOfAnotherDevice is
// [TestALogoutUnderTheKeyOfAnotherDevice] for an earlier expiry.
func TestAnEarlierExpiryUnderTheKeyOfAnotherDevice(t *testing.T) {
	const own, other types.NodeID = 7, 8

	k, at := key.NewNode().Public(), time.Now().Add(time.Minute)
	refusal := errors.New(errOtherMachine) //nolint:err113
	c := &TestClient{machineKey: key.NewMachine()}

	for _, tt := range []struct {
		name    string
		of      *TestClient
		answers error
		fine    bool
	}{
		{"refused", &TestClient{machineKey: key.NewMachine()}, refusal, true},
		{"taken", &TestClient{machineKey: key.NewMachine()}, nil, false},
		{"its own", c, refusal, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &frontDoor{
				nodes: map[types.NodeID]*fdNode{own: {tc: c}, other: {tc: tt.of}},
				keys:  map[types.NodeID]fdKeys{other: {node: k}},
			}
			m.w.Topology.Nodes = []policymodel.Node{
				{ID: own, User: 1, Device: 1},
				{ID: other, User: 1, Device: 2},
			}

			o := m.soonerAt(own, c, k, at, func(context.Context) error {
				return tt.answers
			})
			o.run()
			says := o.apply(m)(m)
			assert.Equal(t, tt.fine, says == "", says)
			assert.True(t, o.wroteNothing, "its node does not have the key")

			// In an order where its node still has the key it is no answer.
			m.keys = map[types.NodeID]fdKeys{own: {node: k}}
			says = o.apply(m)(m)
			assert.Equal(t, tt.answers == nil, says == "", says)
			assert.False(t, o.wroteNothing, "its node has the key")
		})
	}
}

// TestAReportWhoseKeyIsTaken: a report may say that no node has its node key, though one
// has it, if a login took that key while the report ran. It then changed nothing.
func TestAReportWhoseKeyIsTaken(t *testing.T) {
	const id, winner types.NodeID = 7, 8

	srv, k := NewServer(t), key.NewNode().Public()

	for _, tt := range []struct {
		name           string
		sent, answered int64
		answer         string
		pending, fine  bool
	}{
		{"meanwhile", 1, 5, "404: node not found", false, true},
		{"meanwhile, by a pending device", 1, 5, "404: node not found", true, true},
		{"meanwhile, another error", 1, 5, "500: internal server error", false, false},
		{"before", 1, 2, "404: node not found", false, false},
		{"after", 7, 8, "404: node not found", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &frontDoor{
				srv:   srv,
				nodes: map[types.NodeID]*fdNode{id: {}, winner: {}},
				keys:  map[types.NodeID]fdKeys{winner: {node: k}},
				spoke: map[types.NodeID]bool{},
				moved: []*loginOp{{
					op:   &op{sent: tt.sent, answered: tt.answered},
					held: k,
				}},
			}
			m.w.Topology.Nodes = []policymodel.Node{
				{ID: id, User: 1, Device: 1},
				{ID: winner, User: 2, Device: 1, Pending: tt.pending},
			}

			heard := false
			o := m.saysOp("a report", id, &TestClient{}, k, func() {},
				func(*frontDoor, types.NodeID, statemodel.Window) { heard = true })
			o.sent, o.answered = 4, 6
			//nolint:err113 // what the server answers
			o.failed = func() error { return errors.New(tt.answer) }

			says := o.apply(m)(m)
			assert.Equal(t, tt.fine, says == "", says)
			assert.Equal(t, !tt.fine, heard)
		})
	}
}

// TestAnAskDropsTheApprovalsOfALapsedKey: a report that asks for other tags leaves the
// approvals of a source whose key has ended at its deadline in doubt, and no others.
func TestAnAskDropsTheApprovalsOfALapsedKey(t *testing.T) {
	const id types.NodeID = 7

	pair := fdSSHPair{src: id, dst: 8}

	for _, tt := range []struct {
		name    string
		ends    time.Duration
		asked   []int
		unknown bool
	}{
		{"lapsed", -time.Minute, nil, true},
		{"lapsed, the same tags", -time.Minute, []int{0}, false},
		{"good", time.Hour, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Now()
			m := &frontDoor{
				order:     true,
				nodes:     map[types.NodeID]*fdNode{id: {asked: tt.asked}},
				approvals: map[fdSSHPair]fdApproval{pair: {to: now}},
			}
			m.w.Topology.Nodes = []policymodel.Node{
				{ID: id, Tags: []int{0}, Deadline: now.Add(tt.ends)},
			}

			// The tags it has: they change nothing of the node.
			m.asks(id, []int{0}, statemodel.Window{From: now, To: now})

			assert.Equal(t, tt.unknown, m.approvals[pair].unknown)
		})
	}
}

// TestAWaitingLoginAmongHolders: the client of a login left open has a node key that
// another user's login gets meanwhile, as another profile of the device or on another
// device. The approval gives it the key and its user, whatever it was told before.
func TestAWaitingLoginAmongHolders(t *testing.T) {
	for _, tt := range []struct {
		name string
		// far has the other login come from another device, whose node is then
		// deleted, and late has it lose the key before the client asks.
		far, late bool
		// told is whether the client is told of the other user first.
		told bool
	}{
		// Asked again after the refusal, as tailscaled does, it is let in.
		{name: "on another device", far: true},
		{name: "on its device", told: true},
		{name: "on its device, gone before it asks", late: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := NewServer(t)
			alice, bob := srv.CreateUser(t, "alice"), srv.CreateUser(t, "bob")
			st := srv.State()
			first := NewClient(t, srv, "first", WithUser(alice))
			hi := &tailcfg.Hostinfo{Hostname: "one", OS: "linux", BackendLogID: "one"}
			shared := persist.Persist{PrivateNodeKey: key.NewNode()}

			holder := func() types.NodeView {
				nv, ok := st.GetNodeByNodeKey(shared.PrivateNodeKey.Public())
				require.True(t, ok)

				return nv
			}

			waits, err := idleClient(t, srv, "waits", first, shared, hi)
			require.NoError(t, err)

			if tt.far {
				waits.machineKey = key.NewMachine()
			}

			url, err := waits.openLogin(t.Context(), hi)
			require.NoError(t, err)

			other, err := idleClient(t, srv, "other", first, shared, hi)
			require.NoError(t, err)
			require.NoError(t, other.login(
				t.Context(),
				shared,
				srv.CreatePreAuthKey(t, types.UserID(bob.ID)),
				controlclient.LoginDefault,
				hi,
				nil,
				false,
			))
			require.Equal(t, bob.ID, holder().UserID().Get())

			if tt.late {
				require.NoError(t, st.DeleteNode(holder()))
			}

			answered := make(chan struct{})
			waits.onFollowup = sync.OnceFunc(func() { close(answered) })

			require.NoError(t, waits.resumeLogin(
				t.Context(),
				url,
				func(id string) error {
					// The server has answered the client before the person does.
					if !tt.late {
						select {
						case <-answered:
						case <-time.After(10 * time.Second):
							t.Error("the client has no answer")
						}
					}

					if tt.far {
						require.NoError(t, st.DeleteNode(holder()))
					}

					authID, err := types.AuthIDFromString(id)
					require.NoError(t, err)

					_, err = st.HandleNodeFromAuthPath(
						authID,
						types.UserID(alice.ID),
						nil,
						util.RegisterMethodCLI,
					)

					return err
				},
			))

			told := alice.ID
			if tt.told {
				told = bob.ID
			}

			//nolint:gosec // small
			assert.Equal(t, tailcfg.UserID(told), waits.told.UserProfile.ID)
			assert.Equal(t, waits.machineKey.Public(), holder().MachineKey())
			assert.Equal(t, alice.ID, holder().UserID().Get())

			// Its next map says who it is.
			waits.startPoll(t)

			nm := waits.WaitForUpdate(t, 10*time.Second)
			//nolint:gosec // small
			assert.Equal(t, tailcfg.UserID(alice.ID), nm.User())
			//nolint:gosec // small
			assert.Equal(t, tailcfg.UserID(alice.ID), waits.Persist().UserProfile.ID)
		})
	}
}

// TestLoginSentAway: a login or a restart that is turned away needs a reason from
// before its answer.
func TestLoginSentAway(t *testing.T) {
	const id types.NodeID = 7

	held := key.NewNode().Public()

	for _, judge := range []struct {
		name string
		err  error
		of   func(l *loginOp, m *frontDoor) func(*frontDoor) string
	}{
		{
			"a login",
			errLoginStartedOver,
			func(l *loginOp, m *frontDoor) func(*frontDoor) string {
				seen := l.answers(m, id)

				return func(m *frontDoor) string { return l.judge(m, id, seen) }
			},
		},
		{
			"a restart",
			errNotDone,
			func(l *loginOp, m *frontDoor) func(*frontDoor) string {
				n, _ := m.w.Topology.Node(id)

				return l.wakes(m, n)
			},
		},
	} {
		for _, tt := range []struct {
			name string
			do   func(m *frontDoor)
		}{
			{
				"deleted",
				func(m *frontDoor) { m.forget(id) },
			},
			{
				"expired",
				func(m *frontDoor) {
					m.editModel(policymodel.SetExpired{ID: id, Expired: true})
				},
			},
			{
				"taken",
				func(m *frontDoor) {
					m.nodes[id].tc, m.keys[id] = &TestClient{}, fdKeys{}
				},
			},
		} {
			for sent, fine := range map[int64]bool{2: true, 4: false} {
				t.Run(
					fmt.Sprintf("%s, %s at %d", judge.name, tt.name, sent),
					func(t *testing.T) {
						tc := &TestClient{}
						l := &loginOp{
							op:     &op{sent: 1, answered: 3},
							client: tc, held: held, err: judge.err,
						}
						m := &frontDoor{
							nodes: map[types.NodeID]*fdNode{id: {tc: tc}},
							keys:  map[types.NodeID]fdKeys{id: {node: held}},
						}
						m.w.Topology.Nodes = []policymodel.Node{{ID: id, User: 1}}

						says := judge.of(l, m)
						m.watch[0](l.op)
						tt.do(m)
						m.watch[0](&op{sent: sent})

						assert.Equal(t, fine, says(m) == "", says(m))
					},
				)
			}
		}
	}
}

// TestALoginWithoutAnAnswerGetsItsNameLate: the name of a node whose login got no answer
// is chosen among those that are free once the server has read it.
func TestALoginWithoutAnAnswerGetsItsNameLate(t *testing.T) {
	const id, holder types.NodeID = 7, 8

	for _, tt := range []struct {
		name               string
		settles, got, want string
		left               bool
	}{
		{"its holder left", "web-1", "web", "web", true},
		{"its holder is there", "web-1", "web", "web-1", false},
		{"renamed since", "web-2", "web", "web-1", true},
		{"a login that was answered", "", "web", "web-1", true},
		{"a name of nothing", "web-1", "db", "web-1", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &frontDoor{nodes: map[types.NodeID]*fdNode{
				id:     {name: "web-1", host: "web", settles: tt.settles},
				holder: {name: "web", host: "web"},
			}}
			m.w.Topology.Nodes = []policymodel.Node{{ID: id}, {ID: holder}}

			if tt.left {
				delete(m.nodes, holder)
				m.w.Topology.Nodes = m.w.Topology.Nodes[:1]
			}

			m.settlesName(id, tt.got)
			assert.Equal(t, tt.want, m.nodes[id].name)
		})
	}
}

// TestARaceSettlesNamesAfterTheCollector: a login that lost its answer gets the name of a
// node that the collector took while the server did not know whether it is stored.
func TestARaceSettlesNamesAfterTheCollector(t *testing.T) {
	srv := NewServer(t)
	tc := NewClient(t, srv, "web", WithUser(srv.CreateUser(t, "alice")))
	id := srv.State().ListNodes().At(0).ID()
	gone := id + 1

	model := func(name string) *frontDoor {
		m := &frontDoor{srv: srv, nodes: map[types.NodeID]*fdNode{
			id:   {tc: tc, name: name, host: "web", settles: name},
			gone: {tc: &TestClient{}, name: "web", host: "web"},
		}}
		m.w.Topology.Nodes = []policymodel.Node{{ID: id, User: 1}, {ID: gone, User: 1}}

		return m
	}

	for name, there := range map[string]bool{"web": false, "web-1": true} {
		t.Run(fmt.Sprintf("there %t", there), func(t *testing.T) {
			fd, m := model("web-1"), model("web-1")
			if !there {
				fd.forget(gone)
			}

			// The race is judged no further.
			m.new = []types.NodeID{gone + 1}

			assert.NotEmpty(t, fd.endsAs(model("web-1"), m, nil, true, false))
			assert.Equal(t, name, m.nodes[id].name)
			assert.Equal(t, there, m.nodes[gone] != nil)
		})
	}
}

// TestAReportIsOfWhoHoldsTheKey: beside a login under the same node key the report of a
// login counts apart, and one that broke off came to the node of its device that has the
// key by then.
func TestAReportIsOfWhoHoldsTheKey(t *testing.T) {
	k, other := key.NewNode(), key.NewNode()

	logins := func(held ...key.NodePublic) []*op {
		var out []*op
		for _, h := range held {
			out = append(out, &op{login: &loginOp{held: h}})
		}

		return append(out, &op{})
	}

	for _, tt := range []struct {
		ops  []*op
		want bool
	}{
		{logins(k.Public(), k.Public()), true},
		{logins(k.Public(), other.Public()), false},
		{logins(key.NodePublic{}, key.NodePublic{}), false},
		{logins(k.Public()), false},
	} {
		reportsApart(tt.ops)
		assert.Equal(t, tt.want, tt.ops[0].login.parts)
	}

	const restarted types.NodeID = 99

	srv := NewServer(t)
	NewClient(t, srv, "first", WithUser(srv.CreateUser(t, "alice")))
	id := srv.State().ListNodes().At(0).ID()

	m := &frontDoor{
		srv: srv, keys: map[types.NodeID]fdKeys{id: {node: k.Public()}},
		nodes: map[types.NodeID]*fdNode{id: {}, restarted: {}},
	}
	m.w.Topology.Nodes = []policymodel.Node{{ID: id, User: 1}, {ID: restarted, User: 1}}

	l := &loginOp{
		op: &op{node: restarted}, held: k.Public(),
		told: &persist.Persist{PrivateNodeKey: k},
	}
	l.callsHolder(m)

	assert.True(t, m.nodes[id].called)
	assert.False(t, m.nodes[restarted].called)

	// One that a start finds lost came to the node that had the key at its turn, though a
	// login gave the key to another later.
	NewClient(t, srv, "second", WithUser(srv.CreateUser(t, "bob")))
	later := srv.State().ListNodes().At(1).ID()
	require.NotEqual(t, id, later)

	l.op.then = &op{apply: l.reports, undone: l.callsHolder, lost: true}
	m.nodes = map[types.NodeID]*fdNode{id: {}, later: {}}
	m.reported = []fdReported{{l.op.then, id}}
	m.keys = map[types.NodeID]fdKeys{id: {}, later: {node: k.Public()}}
	m.w.Topology.Nodes = []policymodel.Node{{ID: id, User: 1}, {ID: later, User: 2}}
	m.startsWithout(map[*op]bool{l.op.then: true}, nil, []*op{l.op.then})

	assert.True(t, m.nodes[id].called)
	assert.False(t, m.nodes[later].called)

	m.reported = nil
	m.keys = map[types.NodeID]fdKeys{id: {node: k.Public()}}

	// One of another device that took the key is not spoken for.
	l.client = &TestClient{machineKey: key.NewMachine()}
	m.nodes[id].tc = l.client

	_, held := l.holder(m)
	assert.True(t, held)

	m.nodes[id].tc = &TestClient{machineKey: key.NewMachine()}

	_, held = l.holder(m)
	assert.False(t, held)
}

// TestAnOperationSendsTheKeyOfItsClient: a login of the same client may come before it and
// change the key. One drawn with another key keeps that while the client's is the same, and
// so does one whose client logged out.
func TestAnOperationSendsTheKeyOfItsClient(t *testing.T) {
	srv := NewServer(t)
	user := srv.CreateUser(t, "alice")
	tc := NewClient(t, srv, "n", WithUser(user))
	k := key.NewNode().Public()
	drawn := k
	sends := sentAs(tc, &k)

	sends()
	assert.Equal(t, drawn, k)

	require.NoError(t, tc.Relogin(
		t.Context(),
		srv.CreatePreAuthKey(t, types.UserID(user.ID)),
		true,
		&tailcfg.Hostinfo{BackendLogID: "n", Hostname: "n"},
	))
	sends()

	now := tc.Persist().PrivateNodeKey.Public()
	assert.Equal(t, now, k)

	require.NoError(t, tc.LogoutAndDisconnect(t.Context()))
	sends()
	assert.Equal(t, now, k)
}

// TestALostLoginUnderASharedKey: another client has the node key of a login that got no
// answer, so the model knows it, and that client's login is a start of the node. One that
// was told that this key has ended sent a new one, which only it knows.
func TestALostLoginUnderASharedKey(t *testing.T) {
	const id types.NodeID = 7

	srv := NewServer(t)
	first := NewClient(t, srv, "first", WithUser(srv.CreateUser(t, "alice")))
	k := key.NewNode()

	for _, tt := range []struct{ shares, renews bool }{
		{true, false}, {true, true}, {false, false},
	} {
		m := &frontDoor{
			tb:   &caseTB{T: t, ctx: t.Context()},
			srv:  srv,
			keys: map[types.NodeID]fdKeys{},
		}
		tc := m.sibling(first, persist.Persist{PrivateNodeKey: k})
		m.nodes = map[types.NodeID]*fdNode{id: {tc: tc}}
		m.w.Topology.Nodes = []policymodel.Node{{ID: id, User: 1}}

		l := &loginOp{
			fd: m, client: tc, shares: tt.shares, held: k.Public(), op: &op{lost: true},
		}

		tc.registers = []testcapture.RegisterAttempt{{NodeKey: l.held.ShortString()}}
		if tt.renews {
			tc.registers = append(tc.registers, testcapture.RegisterAttempt{
				NodeKey: key.NewNode().Public().ShortString(),
			})
		}

		l.lapsed = true
		assert.Equal(t, tt.renews, l.rekeyed(m), "a login, also if the key is good again")

		l.holds(m, id)

		_, known := m.holder(k.Public())
		assert.Equal(t, tt.shares && !tt.renews, known)
		assert.Equal(t, !known, m.nodes[id].unknownKey)

		// The node that had it until then loses it only to one that sent it.
		const before types.NodeID = 6

		m.nodes[before] = &fdNode{tc: first}
		m.keys[before] = fdKeys{node: k.Public()}
		l.takesKey(m, id)
		assert.Equal(t, tt.shares && !tt.renews, m.nodes[before].madeKey)
	}
}

// TestALostLoginJudgesTheRoutesAgain: a login without an answer that sent a new node key
// has the routes judged again that only the policy approved: they go once two users have
// the approver's name, and stay while one has. One under the node's own key, or one that
// the database refused, changes none.
func TestALostLoginJudgesTheRoutesAgain(t *testing.T) {
	const route = 1

	id := types.NodeID(7)

	srv := NewServer(t)
	first := NewClient(t, srv, "first", WithUser(srv.CreateUser(t, "alice")))
	k := key.NewNode()

	for _, tt := range []struct {
		name                    string
		namesakes, renews, lost bool
		want                    []int
	}{
		{"a new key, two of the name", true, true, true, nil},
		{"a new key, one of the name", false, true, true, []int{route}},
		{"its own key, two of the name", true, false, true, []int{route}},
		{"a new key and an answer, two of the name", true, true, false, nil},
		{"a new key and an answer, one of the name", false, true, false, []int{route}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			alice := policymodel.User{ID: 1, Name: "alice"}
			m := &frontDoor{
				tb:   &caseTB{T: t, ctx: t.Context()},
				srv:  srv,
				keys: map[types.NodeID]fdKeys{id: {node: k.Public()}},
			}
			tc := m.sibling(first, persist.Persist{PrivateNodeKey: k})
			m.nodes = map[types.NodeID]*fdNode{id: {tc: tc}}

			m.w.Topology.Users = []policymodel.User{alice}
			if tt.namesakes {
				m.w.Topology.Users = append(
					m.w.Topology.Users,
					policymodel.User{ID: 2, Name: "alice", Provider: "https://idp/2"},
				)
			}

			m.w.Topology.Nodes = []policymodel.Node{
				{
					ID:      id,
					User:    alice.ID,
					Expired: true,
					V4:      netip.MustParseAddr("100.64.0.7"),
					Announced: []int{
						route,
					},
					Approved:     []int{route},
					AutoApproved: []int{route},
				},
			}
			m.w.Policy.AutoApprovers.Routes = []policymodel.RouteApproval{
				{Route: route, By: []policymodel.Sel{{Kind: policymodel.SelUser, I: 0}}},
			}

			l := &loginOp{
				fd: m, client: tc, user: alice, held: k.Public(), op: &op{lost: tt.lost},
			}

			tc.registers = []testcapture.RegisterAttempt{{NodeKey: l.held.ShortString()}}

			if tt.renews {
				now := key.NewNode()
				tc.registers = append(tc.registers, testcapture.RegisterAttempt{
					NodeKey: now.Public().ShortString(),
				})

				if !tt.lost {
					l.told = &persist.Persist{PrivateNodeKey: now}
				}
			}

			l.renew(m, loginOutcome{id: id})

			n, ok := m.w.Topology.Node(id)
			require.True(t, ok)
			assert.ElementsMatch(t, tt.want, n.Approved)
			assert.ElementsMatch(t, tt.want, n.AutoApproved)
		})
	}

	refused := &op{lost: true, refused: true}
	assert.Equal(t, []bool{false}, refused.done(nil, nil), "the database refused it")
}

// TestALinkIsKnownOnceItsNodeWasTaken: a link that nobody waits on, finished by expiry off,
// is known also if another login gave its node another node key since.
func TestALinkIsKnownOnceItsNodeWasTaken(t *testing.T) {
	srv := NewServer(t)
	tc := NewClient(t, srv, "first", WithUser(srv.CreateUser(t, "alice")))
	nv, ok := srv.State().GetNodeByNodeKey(tc.Persist().PrivateNodeKey.Public())
	require.True(t, ok)

	id, old, gave := nv.ID(), key.NewNode().Public(), key.NewNode().Public()

	fd := &frontDoor{
		srv:   srv,
		nodes: map[types.NodeID]*fdNode{id: {tc: tc}},
		asksMade: &fdAsks{all: []fdAsk{
			// It got no answer.
			{client: tc, old: old.ShortString(), key: gave.ShortString(), nth: 9},
		}},
		gotKeys: &fdGotKeys{},
	}
	fd.w.Topology.Nodes = []policymodel.Node{{ID: id}}

	assert.Nil(t, fd.givenLink(id, old, 0), "it never had that key")

	fd.gotKeys.keys = map[types.NodeID][]key.NodePublic{id: {old, gave}}

	left := fd.givenLink(id, old, 0)
	require.NotNil(t, left)
	assert.Equal(t, gave.ShortString(), left.key)

	assert.Nil(t, fd.givenLink(id, gave, 0), "nobody asked to replace that one")

	other := &TestClient{}
	assert.False(t, fd.finishesKey(other, gave), "no expiry goes off")

	fd.beside = []*op{{name: fdLetsIn}}
	assert.True(t, fd.finishesKey(other, gave))
	assert.False(t, fd.finishesKey(tc, gave), "its own client asked for it")
	assert.False(t, fd.finishesKey(other, old), "nobody asked for it")
}

// TestALinkThatAPersonAnsweredIsOver: expiry off then finishes the older link that nobody
// waits on, also if the client with the newer one asked twice for the same node key.
func TestALinkThatAPersonAnsweredIsOver(t *testing.T) {
	srv := NewServer(t)
	tc := NewClient(t, srv, "first", WithUser(srv.CreateUser(t, "alice")))
	nv, ok := srv.State().GetNodeByNodeKey(tc.Persist().PrivateNodeKey.Public())
	require.True(t, ok)

	old := key.NewNode().Public()
	link := func(id string) testcapture.RegisterAttempt {
		return testcapture.RegisterAttempt{
			AuthURL: "https://headscale.test/register/" + id,
		}
	}
	gone := &TestClient{machineKey: tc.machineKey}
	gone.registers = []testcapture.RegisterAttempt{link("older")}
	twice := &TestClient{machineKey: tc.machineKey}
	twice.registers = []testcapture.RegisterAttempt{{}, link("newer"), link("newest")}

	fd := &frontDoor{
		srv:   srv,
		nodes: map[types.NodeID]*fdNode{nv.ID(): {tc: tc}},
		asksMade: &fdAsks{all: []fdAsk{
			{client: gone, old: old.ShortString(), key: "a"},
			{client: twice, old: old.ShortString(), key: "b", nth: 1},
			{client: twice, old: old.ShortString(), key: "b", nth: 2},
			{client: twice, old: old.ShortString(), key: "c", nth: 3},
		}},
	}
	fd.w.Topology.Nodes = []policymodel.Node{{ID: nv.ID()}}

	left := func() string {
		a := fd.leftLink(nv.ID(), old, 0, func(a fdAsk) bool { return a.key != "c" })
		if a == nil {
			return ""
		}

		return a.authID()
	}

	lost := fd.asksMade.all[3]
	assert.Empty(t, lost.authID(), "its answer was lost")
	assert.False(t, fd.asksMade.over(lost))
	fd.asksMade.answers(lost.link(), nil)
	assert.True(t, fd.asksMade.over(lost), "expiry off finished it")

	for _, want := range []string{"newest", "newer", "older"} {
		assert.Equal(t, want, left())
		fd.asksMade.answers(want, nil)
	}

	assert.Empty(t, left())
}

// TestAStartForgetsLinksFromThenOn: a login that waits is unknown to a server that started
// again, but was known to what a race did before that.
func TestAStartForgetsLinksFromThenOn(t *testing.T) {
	old, started := key.NewNode().Public(), time.Now()
	near := policymodel.Node{ID: 1}
	asks := key.NewNode()
	l := &loginOp{near: near, wait: &fdWait{
		old:    old,
		opened: started.Add(-time.Minute),
		shared: asks,
	}}
	l.wait.login = l

	for _, tt := range []struct {
		name  string
		lost  bool
		at    time.Duration
		known bool
	}{
		{"no start", false, time.Second, true},
		{"before the start", true, -time.Second, true},
		{"as it starts", true, 0, false},
		{"after the start", true, time.Second, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l.wait.lost, l.wait.lostAt = tt.lost, started
			m := &frontDoor{waits: []*fdWait{l.wait}, asOf: started.Add(tt.at)}

			assert.Equal(t, tt.known, m.linkFor(old, near.Machine()) == l)
			assert.Equal(t, asks.Public(), l.newKey())
		})
	}
}

// TestALoginStartedOverBringsItsOwnKey: a login that is told to start over, once another
// login of the race took its node, does not give the node that one's key: that one does,
// and an order without it is wrong. A key that nobody sent is wrong in any.
func TestALoginStartedOverBringsItsOwnKey(t *testing.T) {
	srv := NewServer(t)
	first := NewClient(t, srv, "first", WithUser(srv.CreateUser(t, "alice")))
	now := first.Persist().PrivateNodeKey.Public()
	nv, ok := srv.State().GetNodeByNodeKey(now)
	require.True(t, ok)

	id := nv.ID()

	for _, tt := range []struct {
		name         string
		sent, itsOwn bool
		node         key.NodePublic
		wrong        string
	}{
		{"another's", true, false, key.NodePublic{}, "no login gave it that"},
		{"its own", true, true, now, ""},
		{"nobody's", false, false, now, "no client of the race sent"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &frontDoor{
				tb:     &caseTB{T: t, ctx: t.Context()},
				srv:    srv,
				nodes:  map[types.NodeID]*fdNode{id: {tc: first}},
				keys:   map[types.NodeID]fdKeys{id: {node: key.NewNode().Public()}},
				spoke:  map[types.NodeID]bool{},
				racers: map[*TestClient]int{},
			}

			l := &loginOp{fd: m, client: first, err: errLoginStartedOver, op: &op{}}
			if !tt.itsOwn {
				l.client = m.sibling(first, persist.Persist{})
			}

			if tt.sent {
				m.racers[first] = 0
			}

			l.holds(m, id)

			assert.Equal(t, tt.node, m.keys[id].node)

			if tt.wrong != "" {
				assert.Contains(t, m.fits(nil), tt.wrong)
			}
		})
	}
}

// TestALoginTurnedAwayReportsNothing: a login that is let in, and whose node another
// took before its first map request, told the server no disco key and no version.
func TestALoginTurnedAwayReportsNothing(t *testing.T) {
	const id types.NodeID = 7

	srv := NewServer(t)
	tc := NewClient(t, srv, "first", WithUser(srv.CreateUser(t, "alice")))
	was, k := key.NewDisco().Public(), key.NewNode()

	for _, away := range []bool{true, false} {
		m := &frontDoor{
			srv:   srv,
			nodes: map[types.NodeID]*fdNode{id: {tc: tc}},
			keys:  map[types.NodeID]fdKeys{id: {disco: was}},
			spoke: map[types.NodeID]bool{},
		}
		l := &loginOp{
			fd: m, client: tc, told: &persist.Persist{PrivateNodeKey: k}, op: &op{},
		}

		if away {
			l.err = errors.New("initial fetch failed 404: node not found") //nolint:err113
		}

		l.holds(m, id)

		assert.Equal(t, k.Public(), m.keys[id].node)
		assert.Equal(t, away, m.keys[id].disco == was)
		assert.Equal(t, away, m.nodes[id].life.CapVer == 0)
		assert.Equal(t, away, !m.nodes[id].mapped)
	}
}

// TestAKeyTakenIsGivenBack: a read may show the key that the server made a node whose
// key a login took, though its own login gave it the old one back since. After that
// login no read may, and an order without it is wrong.
func TestAKeyTakenIsGivenBack(t *testing.T) {
	srv := NewServer(t)
	first := NewClient(t, srv, "first", WithUser(srv.CreateUser(t, "alice")))
	held := first.Persist().PrivateNodeKey
	nv, ok := srv.State().GetNodeByNodeKey(held.Public())
	require.True(t, ok)

	id := nv.ID()

	for _, back := range []bool{true, false} {
		t.Run(fmt.Sprintf("given back %t", back), func(t *testing.T) {
			m := &frontDoor{
				tb:     &caseTB{T: t, ctx: t.Context()},
				srv:    srv,
				keys:   map[types.NodeID]fdKeys{id: {node: held.Public()}},
				nodes:  map[types.NodeID]*fdNode{id: {tc: first}},
				spoke:  map[types.NodeID]bool{},
				racers: map[*TestClient]int{first: 0},
			}
			m.w.Topology.Nodes = []policymodel.Node{{ID: id}}

			shows := func(k key.NodePublic) string {
				r := &fdRead{
					id:    id,
					nodes: map[types.NodeID]fdShown{id: {"node key": k.String()}},
				}
				r.kind.one = true

				return m.readDiffers(r, nil)
			}
			made := key.NewNode().Public()

			(&loginOp{fd: m, shares: true, held: held.Public(), op: &op{}}).
				takesKey(m, id+1)

			assert.Empty(t, shows(made))
			assert.NotEmpty(t, shows(held.Public()))

			if !back {
				assert.Contains(t, m.fits(nil), "no login gave it that")

				return
			}

			(&loginOp{
				fd:     m,
				client: first,
				told:   &persist.Persist{PrivateNodeKey: held},
				op:     &op{},
			}).holds(m, id)

			assert.NotContains(t, m.fits(nil), "no login gave it that")
			assert.NotEmpty(t, shows(made))
			assert.Empty(t, shows(held.Public()))
		})
	}
}

// TestAKeyTakenKeepsTheClientLeft: a login that expiry off had let in on another node
// before leaves that one a new client, which is not a second session of it: those are
// closed after the race.
func TestAKeyTakenKeepsTheClientLeft(t *testing.T) {
	const id types.NodeID = 1

	held := key.NewNode().Public()
	srv := NewServer(t)

	for _, had := range []bool{true, false} {
		was, left := &TestClient{}, &TestClient{}
		if had {
			was = left
		}

		m := &frontDoor{
			srv:   srv,
			keys:  map[types.NodeID]fdKeys{id: {node: held}},
			nodes: map[types.NodeID]*fdNode{id: {tc: was}},
		}

		(&loginOp{fd: m, shares: true, held: held, left: left, op: &op{}}).
			takesKey(m, id+1)

		assert.Same(t, left, m.nodes[id].tc)
		assert.Equal(t, !had, slices.Contains(m.nodes[id].extras, was))
		assert.False(t, slices.Contains(m.nodes[id].extras, left))
	}
}

// TestAKeyTakenIsNotTheNextLogins: a node whose key a login takes has one that the
// server makes, not yet the one that a later login of the race brings: under that the
// later one is a login, not a start.
func TestAKeyTakenIsNotTheNextLogins(t *testing.T) {
	srv := NewServer(t)
	first := NewClient(t, srv, "first", WithUser(srv.CreateUser(t, "alice")))
	now := first.Persist().PrivateNodeKey.Public()
	nv, ok := srv.State().GetNodeByNodeKey(now)
	require.True(t, ok)

	id, taken := nv.ID(), key.NewNode().Public()

	for _, sent := range []bool{true, false} {
		m := &frontDoor{
			tb:     &caseTB{T: t, ctx: t.Context()},
			srv:    srv,
			keys:   map[types.NodeID]fdKeys{id: {node: taken}},
			nodes:  map[types.NodeID]*fdNode{id: {tc: first}},
			racers: map[*TestClient]int{first: len(first.RegisterAttempts())},
		}
		if sent {
			m.racers[first] = 0
		}

		l := &loginOp{fd: m, shares: true, held: taken, op: &op{}}
		l.takesKey(m, id+1)

		_, known := m.holder(now)
		assert.True(t, m.nodes[id].madeKey)
		assert.Equal(t, sent, m.keys[id].node.IsZero())
		assert.False(t, known && sent)

		if sent {
			assert.Contains(t, m.fits(nil), "no login gave it that")
		}
	}

	// A read may have shown it before it was deleted, with a key that nobody knows.
	const gone types.NodeID = 99

	m := &frontDoor{
		tb:    &caseTB{T: t, ctx: t.Context()},
		srv:   srv,
		keys:  map[types.NodeID]fdKeys{gone: {node: taken}},
		nodes: map[types.NodeID]*fdNode{gone: {tc: first}},
	}
	l := &loginOp{fd: m, shares: true, held: taken, op: &op{}}
	l.takesKey(m, gone+1)

	assert.True(t, m.nodes[gone].madeKey)
	assert.Zero(t, m.keys[gone].node)

	// One that a client sent, before the race too, is not one that the server made.
	m.racers = map[*TestClient]int{first: len(first.RegisterAttempts())}

	assert.True(t, m.anyKey(now.String()))
	assert.False(t, m.anyKey(key.NewNode().Public().String()))
}

// TestAReconnectBetweenTwoLogins: a client that asks for its stream while no node has its
// node key is told so, though a later login gives the node that key again. It is wrong
// where the node had the key all the while, and any other answer is.
func TestAReconnectBetweenTwoLogins(t *testing.T) {
	const id types.NodeID = 7

	k := key.NewNode().Public()

	for _, tt := range []struct {
		name         string
		before, lost bool
		answer       string
		fine         bool
	}{
		{"before it", true, false, "404: node not found", true},
		{"after it", false, true, "404: node not found", false},
		{"after it, refused", false, true, "503: the node changed", true},
		{"after it, ended", false, true, "unexpected EOF", true},
		{"never", false, false, "404: node not found", false},
		{"never, ended", false, false, "unexpected EOF", false},
		{"with another error", true, false, "500: internal error", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			//nolint:err113 // what the server answers
			tc := &TestClient{pollErr: errors.New(tt.answer)}
			m := &frontDoor{
				nodes: map[types.NodeID]*fdNode{id: {tc: tc}},
				keys:  map[types.NodeID]fdKeys{id: {node: k}},
				spoke: map[types.NodeID]bool{},
			}
			m.w.Topology.Nodes = []policymodel.Node{{ID: id}}

			o := m.reconnectOp(id, tc, k)

			if tt.before {
				m.keys[id] = fdKeys{}
			}

			judge := o.apply(m)

			if tt.lost {
				m.keys[id] = fdKeys{}
				m.watch[0](o)
			}

			m.keys[id] = fdKeys{node: k}

			assert.Equal(t, tt.fine, judge(m) == "", judge(m))
		})
	}
}

// TestWhatAReconnectIsTold: one that was let in, and overtaken by a login before it had a
// session, is told that the node changed, and one that comes later that there is none.
func TestWhatAReconnectIsTold(t *testing.T) {
	assert.Equal(t, []string{"404", "503"}, reconnectEnds(false, false, true))
	assert.Equal(t, []string{"404"}, reconnectEnds(false, false, false))
	assert.Equal(t, []string{"503", "EOF"}, reconnectEnds(true, true, false))
	assert.Empty(t, reconnectEnds(true, false, true))
}

// TestAReportOfAnotherNodesKey: a client whose node key another login of the device got
// speaks of that login's node, and of none when the key went to another device.
func TestAReportOfAnotherNodesKey(t *testing.T) {
	const id, other types.NodeID = 7, 8

	k := key.NewNode().Public()

	for _, tt := range []struct {
		name  string
		holds types.NodeID
		far   bool
		heard types.NodeID
	}{
		{"its own", id, false, id},
		{"another node's of its device", other, false, other},
		{"another device's", other, true, 0},
		{"nobody's", 0, false, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &frontDoor{
				order: true,
				nodes: map[types.NodeID]*fdNode{
					id: {host: "one", name: "one"}, other: {host: "two", name: "two"},
				},
				keys:  map[types.NodeID]fdKeys{},
				spoke: map[types.NodeID]bool{},
			}
			m.w.Topology.Nodes = []policymodel.Node{
				{ID: id, User: 1, Device: 1}, {ID: other, User: 2, Device: 1},
			}

			if tt.far {
				m.w.Topology.Nodes[1].Device = 2
			}

			if tt.holds != 0 {
				m.keys[tt.holds] = fdKeys{node: k}
			}

			heard := types.NodeID(0)
			o := m.saysOp(
				"a report", id, &TestClient{}, k,
				func() {},
				func(_ *frontDoor, on types.NodeID, _ statemodel.Window) { heard = on },
			)
			says := o.apply(m)(m)

			assert.Equal(t, tt.heard, heard)
			assert.Equal(t, tt.heard == 0, says != "", says)

			if tt.heard == other {
				assert.Equal(t, "one", m.nodes[other].host)
			}
		})
	}
}

// TestALoginIsToldOfThePresentHolder: a login under a node key that another client has
// too is told of the node of its device that has the key as it asks, also when another
// login gave it that key after its own, and not of one that got it after the answer.
func TestALoginIsToldOfThePresentHolder(t *testing.T) {
	const own, other types.NodeID = 7, 8

	k := key.NewNode().Public()

	for _, tt := range []struct {
		name   string
		sent   int64
		device types.NodeID
		want   bool
	}{
		{"before its answer", 4, 1, true},
		{"after its answer", 9, 1, false},
		{"on another device", 4, 2, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &frontDoor{
				keys:  map[types.NodeID]fdKeys{},
				nodes: map[types.NodeID]*fdNode{own: {}, other: {}},
			}
			m.w.Topology.Nodes = []policymodel.Node{
				{ID: own, User: 15, Device: 1}, {ID: other, User: 3, Device: tt.device},
			}

			l := &loginOp{
				shares: true, held: k, near: m.w.Topology.Nodes[0],
				op: &op{sent: 3, answered: 8},
			}
			l.begins(m)

			m.keys[own] = fdKeys{node: k}
			m.watch[0](l.op)

			m.keys = map[types.NodeID]fdKeys{other: {node: k}}
			m.watch[0](&op{sent: tt.sent, answered: tt.sent + 1})

			told := slices.ContainsFunc(
				l.before,
				func(a loginAnswer) bool { return a.user == 3 },
			)
			assert.Equal(t, tt.want, told)
		})
	}
}

// TestEveryCleanupOfACaseRuns: also when one of them fails the case.
func TestEveryCleanupOfACaseRuns(t *testing.T) {
	c := &caseTB{T: t}
	ran := 0

	c.Cleanup(func() { ran++ })
	c.Cleanup(func() { panic("one fails") })
	c.Cleanup(func() { ran++ })

	assert.Panics(t, c.end)
	assert.Equal(t, 2, ran)
}

// TestAStreamUnderAnotherNodesKey: a client whose node key another login got opens a
// stream of that login's node, which keeps that one online and not its old one.
func TestAStreamUnderAnotherNodesKey(t *testing.T) {
	const id, other types.NodeID = 7, 8

	k := key.NewNode().Public()

	for _, taken := range []bool{true, false} {
		tc := &TestClient{}
		m := &frontDoor{
			nodes: map[types.NodeID]*fdNode{id: {tc: tc}, other: {}},
			keys:  map[types.NodeID]fdKeys{id: {node: k}},
			spoke: map[types.NodeID]bool{},
		}
		m.w.Topology.Nodes = []policymodel.Node{
			{ID: id, Device: 1}, {ID: other, Device: 1},
		}
		o := m.reconnectOp(id, tc, k)

		if taken {
			m.nodes[id].tc, m.nodes[id].extras = &TestClient{}, []*TestClient{tc}
			m.keyless = []*TestClient{tc}
			m.keys = map[types.NodeID]fdKeys{other: {node: k}}
		}

		o.apply(m)

		assert.Empty(t, m.keyless)
		assert.Empty(t, m.nodes[id].extras)
		assert.Equal(t, taken, slices.Contains(m.nodes[other].extras, tc))
	}
}

// TestAReportSpendsTheLoginsHostinfo: two orders of a race that differ only in what a
// login said of a host that has reported since leave the same.
func TestAReportSpendsTheLoginsHostinfo(t *testing.T) {
	model := func(bare *tailcfg.Hostinfo, reported bool) *frontDoor {
		nd := &fdNode{bare: bare}
		if reported {
			nd.arrived(true)
		}

		m := &frontDoor{nodes: map[types.NodeID]*fdNode{7: nd}}
		m.w.Topology.Nodes = []policymodel.Node{{ID: 7}}

		return m
	}
	bare := &tailcfg.Hostinfo{Hostname: "web"}

	assert.Empty(t, model(bare, true).differs(model(nil, true)))
	assert.Contains(t, model(bare, false).differs(model(nil, false)), "bare")
}

// TestTheLaterContactCounts: two orders of a race that differ only in when a client was
// last there leave the same, with the later time.
func TestTheLaterContactCounts(t *testing.T) {
	now := time.Now()
	model := func(at time.Time) *frontDoor {
		m := &frontDoor{nodes: map[types.NodeID]*fdNode{7: {contact: at}}}
		m.w.Topology.Nodes = []policymodel.Node{{ID: 7}}

		return m
	}

	for _, other := range []time.Time{now.Add(-time.Second), now.Add(time.Second)} {
		won, o := model(now), model(other)
		won.contactEither(o.nodes)

		assert.Empty(t, won.differs(o))
		assert.False(t, won.nodes[7].contact.Before(now))
		assert.False(t, won.nodes[7].contact.Before(other))
	}
}

// TestAKeyThatIsOverIsNotDue: two orders of a race that differ only in whether a key that
// is over ended on the clock or by a request leave the same, and not if the time that is
// stored differs, or if the key still works.
func TestAKeyThatIsOverIsNotDue(t *testing.T) {
	due := time.Now()
	model := func(expired bool, deadline, stored time.Time) *frontDoor {
		nd := &fdNode{}
		nd.life.Expired(statemodel.Window{From: stored, To: stored})

		m := &frontDoor{nodes: map[types.NodeID]*fdNode{7: nd}}
		m.w.Topology.Nodes = []policymodel.Node{
			{ID: 7, Expired: expired, Deadline: deadline},
		}

		return m
	}

	over := model(true, due, due)
	assert.Empty(t, over.differs(model(true, time.Time{}, due)))
	assert.Contains(t, over.differs(model(true, due, due.Add(1))), "Expiry")

	lives := model(false, due, due)
	assert.Contains(t, lives.differs(model(false, time.Time{}, due)), "Deadline")
}

// TestAFailedReportIsNotSentAgainAtOnce: a report whose write failed is not sent again
// before the race is judged, for it would speak after what the race heard since. Sent
// again after it, it must be done: a server that loses it then does not fit.
func TestAFailedReportIsNotSentAgainAtOnce(t *testing.T) {
	eps := fdEndpoints[0]

	for _, lost := range []bool{false, true} {
		srv := NewServer(t)
		tc := NewClient(t, srv, "one", WithUser(srv.CreateUser(t, "alice")))
		k := tc.Persist().PrivateNodeKey.Public()
		nv, ok := srv.State().GetNodeByNodeKey(k)
		require.True(t, ok)

		id := nv.ID()
		fd := &frontDoor{
			srv:   srv,
			nodes: map[types.NodeID]*fdNode{id: {tc: tc}},
			keys:  map[types.NodeID]fdKeys{id: {node: k}},
			spoke: map[types.NodeID]bool{},
		}
		fd.w.Topology.Nodes = []policymodel.Node{{ID: id}}

		said := 0
		o := fd.saysOp(
			"a report", id, tc, k,
			func() {
				said++

				if said > 1 && !lost {
					tc.Direct().SetEndpoints(eps)
				}
			},
			func(m *frontDoor, id types.NodeID, _ statemodel.Window) {
				m.nodes[id].life.Endpoints = addrPorts(eps)
			},
		)

		o.run()
		require.NoError(t, o.retry())
		assert.Equal(t, 1, said)

		o.again("after the race")
		assert.Equal(t, 2, said)

		nv, _ = srv.State().GetNodeByID(id)
		n, _ := fd.w.Topology.Node(id)
		fd.nodes[id].life.Host = &tailcfg.Hostinfo{}
		differs := statemodel.NodeDiff(
			nv.AsStruct(),
			fd.w,
			n,
			statemodel.Joined{},
			&fd.nodes[id].life,
		)
		assert.Equal(t, lost, strings.Contains(differs, "endpoints"), differs)
	}
}

// TestAReportWithoutAnAnswerIsHeardOrNot: the tags that the server last heard asked for
// tell whether it was, where the tags of the node are the same.
func TestAReportWithoutAnAnswerIsHeardOrNot(t *testing.T) {
	srv := NewServer(t)
	tc := NewClient(t, srv, "one", WithUser(srv.CreateUser(t, "alice")))
	nv, ok := srv.State().GetNodeByNodeKey(tc.Persist().PrivateNodeKey.Public())
	require.True(t, ok)

	id := nv.ID()
	asks := func(asked []int) *frontDoor {
		return &frontDoor{srv: srv, nodes: map[types.NodeID]*fdNode{id: {asked: asked}}}
	}
	assert.Empty(t, asks(nil).lastAsked(id))
	assert.NotEmpty(t, asks([]int{0}).lastAsked(id))

	hi := nv.Hostinfo().AsStruct()
	hi.RequestTags = tagNames([]int{0})
	tc.says(hi)
	require.NoError(t, tc.Direct().SendUpdate(t.Context()))

	assert.NotEmpty(t, asks(nil).lastAsked(id))
	assert.Empty(t, asks([]int{0}).lastAsked(id))
}

// TestAnApprovalHoldsForThePolicyItWasAskedUnder: one that comes after a change of the
// policy is not noted, and one beside it may be.
func TestAnApprovalHoldsForThePolicyItWasAskedUnder(t *testing.T) {
	now := time.Now()
	window := func(from, to time.Duration) statemodel.Window {
		return statemodel.Window{From: now.Add(from), To: now.Add(to)}
	}

	m := &frontDoor{policyDoc: "{}"}
	writes := m.policyWrites

	m.policyRaced("{}", window(0, time.Second))
	assert.True(t, m.approvesUnder(writes, window(time.Minute, time.Minute)), "the same")

	m.policyRaced(`{"acls": []}`, window(0, time.Second))
	assert.True(t, m.approvesUnder(writes, window(0, time.Minute)), "beside it")
	assert.False(t, m.approvesUnder(writes, window(time.Minute, time.Minute)), "after it")
	assert.True(
		t,
		m.approvesUnder(m.policyWrites, window(time.Minute, time.Minute)),
		"asked after it",
	)
}

// TestUsersThatDiffer: a user of the rows that is not served is one, in any order.
func TestUsersThatDiffer(t *testing.T) {
	a, b := types.User{Name: "a"}, types.User{Name: "b"}
	a.ID, b.ID = 1, 2

	assert.Empty(t, usersDiffer([]types.User{a, b}, []types.User{b, a}))
	assert.NotEmpty(t, usersDiffer([]types.User{a, b}, []types.User{a}))
}

// TestALateCommitOutlivesTheStop: only one that got no answer and is still on its way
// does, and only where the case has it so.
func TestALateCommitOutlivesTheStop(t *testing.T) {
	for _, tt := range []struct{ after, unanswered, arrived, want bool }{
		{after: true, unanswered: true, want: true},
		{after: true},
		{unanswered: true},
		{after: true, unanswered: true, arrived: true},
	} {
		l, f := newFDLate(1), &fdFaults{}
		l.afterStart = tt.after
		f.noAnswer.Store(tt.unanswered)
		l.arrived.Store(tt.arrived)

		assert.Equal(t, tt.want, l.waitsForStart(f), "%+v", tt)
	}
}

// TestTimesThatReadAlike: two orders that leave a node one end, but for what no read
// shows of it, are as good as each other.
func TestTimesThatReadAlike(t *testing.T) {
	type held struct{ at, At time.Time }

	text := func(at time.Time) string {
		h := held{at, at}

		return asRead(fmt.Sprintf("%+v %+v", h, reflect.ValueOf(h).Field(0)))
	}
	at := time.Date(2026, 1, 1, 1, 2, 3, 122059134, time.UTC)

	assert.Equal(t, text(at), text(at.Truncate(time.Microsecond)))
	assert.Equal(t, text(at), text(at.In(time.FixedZone("UTC", 0))))
	assert.NotEqual(t, text(at), text(at.Add(time.Microsecond)))
	assert.NotEqual(t, text(at), text(at.Add(time.Second)))
}

// TestALogoutIsTriedAgain: only the end of the server's tries lets it tell a logout that
// its device is in doubt.
func TestALogoutIsTriedAgain(t *testing.T) {
	told := fmt.Errorf("%w: ", errLoginUnsure)

	for _, tt := range []struct {
		name   string
		asksOn bool
		err    error
		took   time.Duration
		want   bool
	}{
		{"at once", true, state.ErrDeviceUnsure, time.Second, true},
		{"as its client is told", true, told, 0, true},
		{"after its tries", true, state.ErrDeviceUnsure, fdAsksOn, false},
		{"another refusal", true, errWriteFails, time.Second, false},
		{"not a logout", false, state.ErrDeviceUnsure, time.Second, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := &op{asksOn: tt.asksOn, failed: func() error { return tt.err }}
			assert.Equal(t, tt.want, o.gaveUp(tt.took))
		})
	}
}
