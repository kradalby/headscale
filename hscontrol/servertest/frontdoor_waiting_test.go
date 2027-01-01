package servertest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
)

// An administrator who turns key expiry off for an expired device of a user finishes the
// login in a browser that is to replace the node key it has, as if its user did it: the
// login takes the node that this user's login takes, with the tags it asks for. A login
// that names no such key may be another person's, and one of another machine is not the
// device's: both wait on.

// fdLinkFor is how long the server keeps a login that waits for a person.
const fdLinkFor = 15 * time.Minute

// fdLetIn is a login that key expiry which was turned off finished, and the node that it
// is of; op is the write, nil for one that ran alone.
type fdLetIn struct {
	login *loginOp
	node  types.NodeID
	op    *op
	// was is what its client could be told since it was finished: one that waits then hears
	// one of it, whatever another operation does to the node behind it.
	was *[]loginAnswer
}

// What becomes of a login that waits as key expiry goes off, and of the routes of its node.
const (
	fdOlderLink    = "expiry off finishes a login whose newer one a person answers beside it"
	fdLinkOfNobody = "expiry off finishes a login that nobody waits on"
	fdClientGone   = "a client was gone as expiry off finished its login"
	fdRoutesJudged = "expiry off, a login finished "
	fdNoApprover   = "a route has no approver any more"
	fdNewApprover  = "a route has an approver since"
	fdByAdminAlone = "a route that only an administrator approves"

	fdFinishesElsewhere = "expiry off finishes a login on an older node, whose client runs "
	fdChangedLate       = "expiry off finishes a login of a node that changed as it did"
	fdFinishesTagged    = "expiry off finishes a login that asks for tags"
	fdFinishesAsked     = "expiry off finishes a login that asks for an expiry"
	fdLeavesTaken       = "expiry off leaves a login: a node has its key, an older one waits "
	fdRefusesLink       = "expiry off leaves a login: its user may not give the tags"
	fdHearsNo           = "a client hears why expiry off did not finish its login"
)

// fdLinks are the kinds of a login that is left open beside a device.
var fdLinks = []string{
	"a new profile's", "with a node key", "for the key it has",
	"for the key it has, of another machine",
}

// drawLink draws the login that a new client of nd's device, or one of another machine,
// brings to a link. It returns the kind of it too.
func (fd *frontDoor) drawLink(nd *fdNode, keyed bool) (persist.Persist, string) {
	var p persist.Persist

	has := nd.tc.Persist().PrivateNodeKey

	kinds := fdLinks
	if has.IsZero() {
		kinds = kinds[:2]
	}

	// Half of them are the device's own.
	i := uniform(fd.t, 2*len(kinds), "the link is")
	if i >= len(kinds) {
		i = min(2, len(kinds)-1)
	}

	if keyed && i == 0 {
		i = 1
	}

	if i > 0 {
		p.PrivateNodeKey = key.NewNode()
	}

	// On the wire it is what a client sends that logs in again: a new node key, and the
	// one it is for.
	if i > 1 {
		p.OldPrivateNodeKey = has
	}

	return p, kinds[i]
}

// linkFor is the newest login without an answer that is to replace node key k on
// machine, nil for none. In an order that is every one that no operation before it
// answered.
func (fd *frontDoor) linkFor(k key.NodePublic, machine types.NodeID) *loginOp {
	var newest *loginOp

	if k.IsZero() {
		return nil
	}

	// A race is judged after the server has started again: it still knew the login then.
	forgotten := func(w *fdWait) bool { return w.lost && !fd.now().Before(w.lostAt) }

	sees := func(l *loginOp) {
		if l == nil || l.wait == nil || forgotten(l.wait) || l.wait.old != k ||
			l.near.Machine() != machine || fd.isOver(l) ||
			fd.now().Sub(l.wait.opened) >= fdLinkFor {
			return
		}

		if newest == nil || newest.wait.turn < l.wait.turn {
			newest = l
		}
	}

	for _, w := range fd.waits {
		sees(w.login)
	}

	for _, o := range fd.beside {
		if o.by == nil {
			sees(o.login)
		}
	}

	return newest
}

// isOver reports whether the login l was answered in this model.
func (fd *frontDoor) isOver(l *loginOp) bool {
	_, finished := fd.letIn(l)

	return finished || slices.Contains(fd.over, l)
}

// readsLinks has an administrator look at each login that is left open. Two orders of a
// race can end with the same nodes, and one of them has finished such a login.
func (fd *frontDoor) readsLinks(at string) map[*loginOp]bool {
	over := map[*loginOp]bool{}

	for _, w := range fd.waits {
		if w.login == nil || w.lost || time.Since(w.opened) >= fdLinkFor {
			continue
		}

		err := fd.send(
			http.MethodGet,
			"/api/headscale/v0/auth-requests/"+w.login.authID,
			nil,
			nil,
		)
		if err != nil && !notFound(err) {
			fd.t.Fatalf("%s: a login left open is read: %v", at, err)
		}

		over[w.login] = err != nil
	}

	return over
}

// linksDiffer is what is wrong with this model if over says which logins left open are.
func (fd *frontDoor) linksDiffer(over map[*loginOp]bool) string {
	for l, is := range over {
		if fd.isOver(l) != is {
			return fmt.Sprintf(
				"the login left open on n%d's device, asking for %v, is over %t, the model %t",
				l.near.ID,
				tagNames(l.tags),
				is,
				!is,
			)
		}
	}

	return ""
}

// asksLinks has the client of each login ask that over says is open. A login that was
// refused leaves the nodes as one does that was dropped, as its node changed before. If none
// of ops can have finished one, nobody asks.
func (fd *frontDoor) asksLinks(ops []*op, over map[*loginOp]bool) map[*loginOp]string {
	if !slices.ContainsFunc(ops, func(o *op) bool { return o.next != nil }) {
		return nil
	}

	refused := map[*loginOp]string{}

	for _, w := range fd.waits {
		if is, read := over[w.login]; !read || is {
			continue
		}

		// Under the node key of a node it is that one, whatever waits.
		_, held := fd.srv.State().GetNodeByNodeKey(w.sharedKey())
		if held {
			continue
		}

		var err error

		if w.hears != nil {
			select {
			case err = <-w.hears.ended:
				w.hears.ended <- err
			default:
			}
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
			err = fd.hearsEnd(ctx, w.login)

			cancel()
		}

		refused[w.login] = ""
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			refused[w.login] = err.Error()
		}
	}

	return refused
}

// refusalsDiffer is what is wrong with this model if refused is what the clients of the
// logins left open are told.
func (fd *frontDoor) refusalsDiffer(refused map[*loginOp]string) string {
	for l, is := range refused {
		want := l.wait.refused

		for _, r := range fd.toldNo {
			if r.login == l {
				want = r.why
			}
		}

		if (is == "") != (want == "") || !strings.Contains(is, want) {
			return fmt.Sprintf(
				"the client of the login left open on n%d's device is told %q, the model %q",
				l.near.ID,
				is,
				want,
			)
		}
	}

	return ""
}

// hearAlready is what each client that waited through the race for a login was told of it.
func (fd *frontDoor) hearAlready() map[*loginOp]loginAnswer {
	heard := map[*loginOp]loginAnswer{}

	for _, w := range fd.waits {
		if w.login == nil || w.hears == nil {
			continue
		}

		select {
		case err := <-w.hears.ended:
			w.hears.ended <- err

			if c := w.login.client; err == nil && c.told != nil {
				heard[w.login] = loginAnswer{
					registerAnswer: answeredSince(c, w.hears.attempts),
					user:           uint(c.told.UserProfile.ID), //nolint:gosec // small
				}
			}
		default:
		}
	}

	return heard
}

// heardDiffers is what is wrong with this model if heard is what the clients of logins that
// were finished were told.
func (fd *frontDoor) heardDiffers(heard map[*loginOp]loginAnswer) string {
	for _, f := range fd.finished {
		got, told := heard[f.login]
		if told && !slices.Contains(*f.was, got) {
			return fmt.Sprintf(
				"the client of the login finished on n%d is told %+v, the model %+v",
				f.node,
				got,
				*f.was,
			)
		}
	}

	return ""
}

// TestOrdersDifferInWhatAFinishedLoginHears: the client of a login that was finished tells
// whether its node was approved then, which another operation can change after.
func TestOrdersDifferInWhatAFinishedLoginHears(t *testing.T) {
	t.Parallel()

	l := &loginOp{}
	yes := loginAnswer{authorized: true, user: 1}
	no := loginAnswer{user: 1}
	refused := &frontDoor{finished: []fdLetIn{{login: l, was: &[]loginAnswer{no}}}}
	between := &frontDoor{finished: []fdLetIn{{login: l, was: &[]loginAnswer{yes, no}}}}

	assert.NotEmpty(t, refused.heardDiffers(map[*loginOp]loginAnswer{l: yes}))
	assert.Empty(t, between.heardDiffers(map[*loginOp]loginAnswer{l: yes}))
	assert.Empty(t, refused.heardDiffers(map[*loginOp]loginAnswer{l: no}))
	assert.Empty(t, refused.heardDiffers(nil), "it did not wait")
}

// TestOrdersDifferInWhichLoginIsRefused: what the client of a login left open is told
// tells two orders apart that end with the same nodes.
func TestOrdersDifferInWhichLoginIsRefused(t *testing.T) {
	t.Parallel()

	l := &loginOp{near: policymodel.Node{ID: 7}, wait: &fdWait{}}
	dropped := &frontDoor{}
	refused := &frontDoor{toldNo: []fdToldNo{{login: l, why: "not a"}}}

	assert.Empty(t, dropped.refusalsDiffer(map[*loginOp]string{l: ""}))
	assert.NotEmpty(t, dropped.refusalsDiffer(map[*loginOp]string{l: "it is not a"}))
	assert.Empty(t, refused.refusalsDiffer(map[*loginOp]string{l: "it is not a"}))
	assert.NotEmpty(t, refused.refusalsDiffer(map[*loginOp]string{l: "it is not b"}))
	assert.NotEmpty(t, refused.refusalsDiffer(map[*loginOp]string{l: ""}))
	assert.Empty(t, refused.refusalsDiffer(nil), "nobody asked")

	l.wait.refused = "not a"
	assert.Empty(
		t,
		dropped.refusalsDiffer(map[*loginOp]string{l: "it is not a"}),
		"before",
	)
}

// TestOrdersDifferInWhichLoginIsOver: what an administrator reads of a login left open
// tells two orders apart that end with the same nodes.
func TestOrdersDifferInWhichLoginIsOver(t *testing.T) {
	t.Parallel()

	l := &loginOp{near: policymodel.Node{ID: 7}}
	open, answered := &frontDoor{}, &frontDoor{over: []*loginOp{l}}
	letIn := &frontDoor{finished: []fdLetIn{{login: l, node: 7}}}

	for _, over := range []*frontDoor{answered, letIn} {
		assert.Empty(t, over.linksDiffer(map[*loginOp]bool{l: true}))
		assert.NotEmpty(t, over.linksDiffer(map[*loginOp]bool{l: false}))
	}

	assert.Empty(t, open.linksDiffer(map[*loginOp]bool{l: false}))
	assert.NotEmpty(t, open.linksDiffer(map[*loginOp]bool{l: true}))
	assert.Empty(t, open.linksDiffer(nil), "nobody read it")
}

// letIn is how key expiry that was turned off finished the login l, if it did.
func (fd *frontDoor) letIn(l *loginOp) (fdLetIn, bool) {
	i := slices.IndexFunc(fd.finished, func(f fdLetIn) bool { return f.login == l })
	if i < 0 {
		return fdLetIn{}, false
	}

	return fd.finished[i], true
}

// fdTurnedOff is a write that turned the key expiry of node id off, with the login that is
// to be finished next: link, or left, which its client does not wait on, or neither.
type fdTurnedOff struct {
	id   types.NodeID
	user uint
	// was is the node before.
	was policymodel.Node
	// has is the node key that the node had, and how names the login.
	has  key.NodePublic
	link *loginOp
	left *fdAsk
	how  string
	// made is how many had asked for a new node key as link was opened.
	made int
}

// neverExpires has o, nil for a write that runs alone, turn the key expiry of node id
// off. The login that its client waits on is finished by a write of its own, which others
// can come before ([frontDoor.finishesNext]).
func (fd *frontDoor) neverExpires(o *op, id types.NodeID) {
	n, _ := fd.w.Topology.Node(id)
	off := fdTurnedOff{
		id: id, user: n.User, was: n, has: fd.keys[id].node, how: "of a link",
	}
	ended := fd.expired(n) && !n.Tagged()

	off.link = fd.linkFor(off.has, n.Machine())
	if !ended && off.link != nil {
		fd.counts(fmt.Sprintf(
			"expiry off leaves a login: tagged %t, expired %t",
			n.Tagged(),
			fd.expired(n),
		))
	}

	if ended {
		fd.choosesLink(&off, n.Machine())
	}

	fd.editModel(policymodel.SetExpired{ID: id, Expired: false})
	fd.nodes[id].life.NeverExpires()

	if !ended || off.link == nil && off.left == nil {
		if ended {
			fd.judgesRoutes(id, false)
		}

		return
	}

	if o == nil {
		fd.finishesNext(fd.finishingOp(nil, id), off)
		fd.gotKeys.forget()

		return
	}

	fd.turnedOff = maps.Clone(fd.turnedOff)
	if fd.turnedOff == nil {
		fd.turnedOff = map[*op]fdTurnedOff{}
	}

	fd.turnedOff[o] = off
}

// choosesLink has off be of the login that is newest on machine, off.link that of those a
// person has yet to answer.
func (fd *frontDoor) choosesLink(off *fdTurnedOff, machine types.NodeID) {
	if off.link != nil {
		off.made = off.link.wait.turn
	}

	// Of those that a person answers in the same race only the client knows which came
	// too late for them.
	i := slices.IndexFunc(fd.beside, func(p *op) bool {
		return p.by == nil && p.login != nil && p.login.wait == nil &&
			p.login.tooLate() && p.login.names == off.has && !fd.isOver(p.login)
	})
	if i >= 0 {
		off.link, off.how = fd.beside[i].login, "that a person answers"

		return
	}

	left := fd.givenLink(machine, off.has, off.made)
	if left != nil {
		off.link, off.left = nil, left

		return
	}

	if off.link == nil {
		return
	}

	// Nobody is told that the tags of a newer one were refused: that the older one was not
	// finished says so.
	newer := fd.leftLink(machine, off.has, off.made, func(a fdAsk) bool {
		return !a.at.Before(fd.restarted) && time.Since(a.at) < fdLinkFor &&
			len(fd.mayNotGive(off.user, a.tags)) > 0
	})
	if _, given := fd.keyGiven(off.link.newKey().ShortString()); newer != nil && !given {
		fd.counts("expiry off leaves a login: a newer one of nobody is refused")

		off.link = nil
	}
}

// givenLink is [frontDoor.leftLink] of those whose node key the server gave a node.
func (fd *frontDoor) givenLink(machine types.NodeID, k key.NodePublic, n int) *fdAsk {
	return fd.leftLink(machine, k, n, func(a fdAsk) bool {
		k, given := fd.keyGiven(a.key)
		// One that a node has in this model already was finished before.
		_, before := fd.holder(k)

		return given && !before
	})
}

// keyGiven is the node key that a client logs as k, if the server gave it a node.
func (fd *frontDoor) keyGiven(k string) (key.NodePublic, bool) {
	keys := fd.gotKeys.all(fd.srv.State())

	i := slices.IndexFunc(
		keys,
		func(has key.NodePublic) bool { return has.ShortString() == k },
	)
	if i < 0 {
		return key.NodePublic{}, false
	}

	return keys[i], true
}

// mayNotGive are those of tags that user u may not give a device.
func (fd *frontDoor) mayNotGive(u uint, tags []int) []int {
	v := policymodel.NewView(fd.w)

	return slices.DeleteFunc(slices.Clone(tags), func(t int) bool {
		return fd.w.Policy.DefinesTag(t) && v.UserOwnsTag(u, t)
	})
}

// fdLetsIn is the name of the write that finishes a login for key expiry that is off.
const fdLetsIn = "the login that no expiry finishes"

// finishingOp is the write that finishes the login which waits on the device that o turned
// the key expiry of off. Nobody is told how it ended but the client of the login.
func (fd *frontDoor) finishingOp(o *op, id types.NodeID) *op {
	n, _ := fd.w.Topology.Node(id)
	next := &op{name: fdLetsIn, by: o, then: &op{}, machine: n.Machine()}
	next.at = statemodel.Window{From: time.Now(), To: time.Now()}
	next.begins = func(*frontDoor) { next.login, next.node = nil, 0 }
	next.apply = func(m *frontDoor) func(*frontDoor) string {
		off, ok := m.turnedOff[o]

		// The write claims the login before the switch and until the login is finished, so a
		// person answers it before both or after.
		between := ok && !next.lost && off.link != nil && m.isOver(off.link)
		if ok && !between {
			m.finishesNext(next, off)
		}

		return func(*frontDoor) string {
			if between {
				return "the login that expiry off is to finish is answered between its writes"
			}

			return ""
		}
	}

	return next
}

// finishesNext has o finish the login of off, as one of the user of the node: it takes the
// node that this login takes, also one whose client runs, which that logs out, adds none and
// approves none. It is dropped if the node is not as off left it, or if another node has the
// node key by now.
//
// The server holds the row of the node that the login takes. If that is another one, the
// switched node can change after the server looked at it and before the login is stored:
// then that the node key was given says that the login came through.
func (fd *frontDoor) finishesNext(o *op, off fdTurnedOff) {
	n, there := fd.w.Topology.Node(off.id)
	changed := !there || n.Tagged() || n.User != off.user ||
		fd.keys[off.id].node != off.has || !fd.nodes[off.id].life.NoExpiry

	if off.link != nil && fd.isOver(off.link) ||
		changed && (!fd.cameThrough(off) || !fd.changedLate(o)) {
		fd.counts("expiry off leaves a login: the node changed since")

		return
	}

	if changed {
		fd.counts(fdChangedLate)
	}

	if there {
		off.was = n
	}

	n = off.was

	u, there := fd.w.Topology.User(off.user)
	if !there {
		return
	}

	l := fd.finishedAs(o, off, u)
	if _, taken := fd.holder(l.newKey()); taken {
		fd.counts(fmt.Sprintf(
			"%s%t",
			fdLeavesTaken,
			slices.ContainsFunc(fd.waits, func(w *fdWait) bool {
				return w.login != nil && w.login != off.link && w.old == off.has &&
					!fd.isOver(w.login)
			}),
		))

		return
	}

	if not := fd.mayNotGive(u.ID, l.tags); len(not) > 0 {
		fd.counts(fdRefusesLink)

		if off.link != nil {
			fd.toldNo = append(
				slices.Clone(fd.toldNo),
				fdToldNo{login: off.link, why: tagsNotPermitted(not)},
			)
		}

		return
	}

	var out loginOutcome

	fd.beforeRename(o, u.ID, func() {
		out = fd.beforeRetag(o, func() loginOutcome {
			return fd.loginOutcome(n.Machine(), u, nil, l.tags)
		})
	})

	if out.refused || out.id == 0 || changed && out.id == off.id {
		return
	}

	if changed {
		fd.counts("expiry off finishes a login on another node: the switched one changed")
	}

	fd.countsFinished(off, out)

	if was, _ := fd.w.Topology.Node(out.id); was.Tagged() {
		out.method = util.RegisterMethodOIDC
	}

	o.login, o.node, o.user, o.machine = l, out.id, u.ID, n.Machine()

	fd.judgesRoutes(out.id, true)
	fd.beforeRename(o, u.ID, func() { l.renew(fd, out) })

	fd.usedUp = append(slices.Clone(fd.usedUp), l.authID)

	if off.left != nil {
		// The server knew the link, and gives the node its key, which no client has, unless
		// it is the one that the node had.
		nd := fd.nodes[out.id]
		nd.loggedOut = nd.loggedOut || fd.keys[out.id].node != l.held
		nd.asked, nd.unknownKey, nd.madeKey = l.tags, false, false
		fd.keys[out.id] = fdKeys{node: l.held, disco: fd.keys[out.id].disco}
	} else {
		fd.finished = append(
			slices.Clone(fd.finished),
			fdLetIn{login: off.link, node: out.id, op: o},
		)

		if !fd.order {
			fd.streamed = nil
		}

		l.holds(fd, out.id)

		n, _ := fd.w.Topology.Node(out.id)
		was := &[]loginAnswer{answerOf(n)}
		fd.finished[len(fd.finished)-1].was = was

		fd.watch = append(fd.watch, func(*op) {
			if n, there := fd.w.Topology.Node(out.id); there {
				*was = append(*was, answerOf(n))
			}
		})
	}

	l.deadline(fd, out.id)
	fd.speaks(out.id)
	fd.nodes[out.id].contact = fd.now()
}

// cameThrough reports whether the server gave a node the node key of the login of off.
func (fd *frontDoor) cameThrough(off fdTurnedOff) bool {
	if off.left != nil {
		return true
	}

	_, given := fd.keyGiven(off.link.newKey().ShortString())

	return given
}

// changedLate reports whether what came before o, in the order that is tried, had not all
// been answered as the server looked whether the switched node is as it left it. If it was,
// the server saw the change, and the login should have stopped.
func (fd *frontDoor) changedLate(o *op) bool {
	looked := fd.gotKeys.looked.Load()

	return looked == 0 || slices.ContainsFunc(
		fd.beside[:max(0, slices.Index(fd.beside, o))],
		func(p *op) bool { return p != o.by && p.ended > looked },
	)
}

// finishedAs is the login of off as o finishes it for u.
func (fd *frontDoor) finishedAs(o *op, off fdTurnedOff, u policymodel.User) *loginOp {
	l := &loginOp{fd: fd, near: off.was}

	if off.left != nil {
		l.held, _ = fd.keyGiven(off.left.key)
		l.client, l.host, l.tags = off.left.client, off.left.host, off.left.tags
		l.asks, l.authID = off.left.wants, off.left.link()
	} else {
		*l = *off.link
		// Nobody logs in at the provider for it: no token says when its key ends.
		l.person, l.claims = nil, nil

		if l.told == nil {
			l.told = &persist.Persist{PrivateNodeKey: l.wait.shared}
		}
	}

	l.op, l.user, l.as, l.named, l.unseen = o, u, u.ID, nil, true

	return l
}

// countsFinished counts what the login of off does that out says.
func (fd *frontDoor) countsFinished(off fdTurnedOff, out loginOutcome) {
	if off.left != nil {
		fd.counts(fdLinkOfNobody)

		if !off.left.wants.IsZero() {
			fd.counts(fdFinishesAsked)
		}
	} else {
		fd.counts(fmt.Sprintf(
			"expiry off finishes a login %s, at once %t",
			off.how,
			slices.ContainsFunc(
				fd.beside,
				func(p *op) bool { return p.by == nil && p.login == off.link },
			),
		))
	}

	if out.id != off.id {
		n, _ := fd.w.Topology.Node(out.id)
		fd.counts(fmt.Sprintf("%s%t", fdFinishesElsewhere, !n.Offline))
	}

	if len(out.tags) > 0 {
		fd.counts(fdFinishesTagged)
	}

	if slices.ContainsFunc(fd.beside, func(p *op) bool {
		return p.by == nil && p.login != nil && p.login.wait != nil &&
			p.login.wait.old == off.has && p.login.wait.turn > off.made &&
			slices.Contains(fd.over, p.login)
	}) {
		fd.counts(fdOlderLink)
	}
}

// fdToldNo is a login that waits on, whose client is told why it was not finished, each
// time it asks, until a person answers.
type fdToldNo struct {
	login *loginOp
	why   string
}

// hearNo has the clients whose logins could not be finished ask how they stand.
func (fd *frontDoor) hearNo(at string) {
	told := fd.toldNo
	fd.toldNo = nil

	for _, r := range told {
		w := r.login.wait
		if w != nil {
			w.refused = r.why
		}

		if w == nil || w.lost || !slices.Contains(fd.waits, w) || fd.isOver(r.login) ||
			time.Since(w.opened) >= fdLinkFor {
			continue
		}

		// Under the node key of a node it is that one, whatever waits.
		if _, held := fd.holder(w.sharedKey()); held {
			continue
		}

		ctx, cancel := context.WithTimeout(context.Background(), fdHang)
		defer cancel()

		waited := w.hears != nil
		err := fd.hearsEnd(ctx, r.login)

		if err == nil || !strings.Contains(err.Error(), r.why) {
			fd.t.Fatalf(
				"%s: the client of a login that expiry off could not finish is told %v, "+
					"want %q",
				at,
				err,
				r.why,
			)
		}

		fd.run.tally.step(fdHearsNo)

		if waited {
			fd.run.tally.step(fdHearsNo + fdAsItWaits)
		}
	}
}

// fdAsItWaits ends the name of what a client is told that waited for the answer before it
// was there.
const fdAsItWaits = ", as it waits"

// fdHears is a client that waits for the answer to its login while a race runs.
type fdHears struct {
	ended    chan error
	stop     func()
	since    time.Time
	attempts int
}

// waitsNow has the client of w wait for the answer from now on.
func (fd *frontDoor) waitsNow(w *fdWait) {
	ctx, cancel := context.WithCancel(context.Background())
	fd.tb.Cleanup(cancel)

	c := w.login.client
	h := &fdHears{
		ended: make(chan error, 1), stop: cancel, since: time.Now(),
		attempts: len(c.RegisterAttempts()),
	}
	w.hears, c.silent = h, true

	go func() {
		h.ended <- c.resumeLogin(ctx, w.login.url, func(string) error { return nil })
	}()

	time.Sleep(time.Millisecond) //nolint:forbidigo // the bubble's clock
}

// hearsEnd is how l ends for its client, which waits for it already or asks now.
func (fd *frontDoor) hearsEnd(ctx context.Context, l *loginOp) error {
	h := l.wait.hears
	l.wait.hears = nil

	defer func() { l.client.silent = false }()

	if h != nil {
		defer h.stop()

		select {
		case err := <-h.ended:
			// A server that ends takes the answer along.
			if err == nil || !fd.restarted.After(h.since) {
				return err
			}
		case <-ctx.Done():
			h.stop()

			return errors.Join(ctx.Err(), <-h.ended)
		}
	}

	l.client.silent = true

	return l.client.resumeLogin(ctx, l.url, func(string) error { return nil })
}

// stopsWaiting has the clients go that wait for the answer to one of waits still, which
// nobody may have told of an end of theirs if it is open.
func (fd *frontDoor) stopsWaiting(at string, over, open []*fdWait) {
	for i, w := range slices.Concat(over, open) {
		h := w.hears
		if h == nil {
			continue
		}

		h.stop()

		err := <-h.ended
		w.hears, w.login.client.silent = nil, false

		if !errors.Is(err, context.Canceled) && !w.lost && i >= len(over) &&
			!fd.restarted.After(h.since) && time.Since(w.opened) < fdLinkFor {
			fd.t.Fatalf("%s: a client is told %v of its login, which is open", at, err)
		}
	}
}

// judgesRoutes counts what the policy of now says of the announced routes of node id, whose
// login is finished, as any login with a new node key has it say, or is not.
func (fd *frontDoor) judgesRoutes(id types.NodeID, finished bool) {
	was, _ := fd.w.Topology.Node(id)
	judged := fd.w.Apply(policymodel.Rekey{ID: id})
	is, _ := judged.Topology.Node(id)

	routes := fmt.Sprintf("%s%t: ", fdRoutesJudged, finished)

	left := func(of, by []int) bool {
		return slices.ContainsFunc(
			of,
			func(r int) bool { return !slices.Contains(by, r) },
		)
	}

	if left(was.AutoApproved, is.AutoApproved) {
		fd.counts(routes + fdNoApprover)
	}

	if left(is.AutoApproved, was.AutoApproved) {
		fd.counts(routes + fdNewApprover)
	}

	v := policymodel.NewView(fd.w)
	if slices.ContainsFunc(was.Approved, func(r int) bool {
		return !slices.Contains(was.AutoApproved, r) &&
			slices.Contains(was.Announced, r) &&
			!v.Approvable(was, r)
	}) {
		fd.counts(routes + fdByAdminAlone)
	}
}

// newKey is the node key that the login's client asks for, zero if only its requests
// say it. A start that forgot the login since does not change it: linkFor knows the time.
func (l *loginOp) newKey() key.NodePublic {
	switch {
	case l.told != nil:
		return l.told.PrivateNodeKey.Public()
	case l.unseen:
		return l.held
	case l.wait != nil && !l.wait.shared.IsZero():
		return l.wait.shared.Public()
	}

	return key.NodePublic{}
}

// tooLate reports whether the client was let in though the person who answered the login
// was told that it is over.
func (l *loginOp) tooLate() bool { return l.told != nil && l.person != nil }

// comesTooLate reports whether the person who answers the login authID, and is told err,
// finds it finished already: its client then has its answer.
func (l *loginOp) comesTooLate(authID string, err error) bool {
	if err == nil || l.op.lostWith(err) || l.names.IsZero() {
		return false
	}

	s := l.fd.srv.State()

	id, bad := types.AuthIDFromString(authID)
	if bad != nil {
		return false
	}

	if _, open := s.AuthRequest(id); open {
		return false
	}

	// It can be of another node of the device, and another login may have that by now.
	return slices.ContainsFunc(l.fd.gotKeys.all(s), l.askedFor)
}

// askedFor reports whether the login's client asked for node key k.
func (l *loginOp) askedFor(k key.NodePublic) bool {
	return slices.ContainsFunc(
		l.client.RegisterAttempts(),
		func(r testcapture.RegisterAttempt) bool { return r.NodeKey == k.ShortString() },
	)
}

// fdAsk is a request for a new node key that is to replace another: its client, and the
// two as it logs them. It may leave a link ([fdAsk.left]).
type fdAsk struct {
	client *TestClient
	old    string
	key    string
	// host and tags are what the client says of itself with it, wants the expiry that it
	// asks for, or none, and at when.
	host  string
	tags  []int
	wants time.Time
	at    time.Time
	// nth is which registration of its client it is, and keyed that it brings an auth key.
	nth   int
	keyed bool
}

// left reports whether a left a link: its client was given one. Where no answer came, the
// server made one unless the request brought an auth key, as that is let in or refused.
func (a fdAsk) left() bool {
	rs := a.client.RegisterAttempts()
	if a.nth >= len(rs) {
		return !a.keyed
	}

	// An error is noted after the request that it is of.
	refused := a.nth+1 < len(rs) &&
		strings.Contains(rs[a.nth+1].Err, "register request: http ")
	lost := rs[a.nth].NodeKeyExpired == nil && !refused

	return rs[a.nth].AuthURL != "" || lost && !a.keyed
}

// authID is what the link names that the client got for it, empty for none.
func (a fdAsk) authID() string {
	if rs := a.client.RegisterAttempts(); a.nth < len(rs) && rs[a.nth].AuthURL != "" {
		return path.Base(rs[a.nth].AuthURL)
	}

	return ""
}

// link names the link of a, also one whose client was never told of it.
func (a fdAsk) link() string {
	if id := a.authID(); id != "" {
		return id
	}

	return fmt.Sprintf("of request %d of %p", a.nth, a.client)
}

// fdAsks are the requests of a case, in turn.
type fdAsks struct {
	mu  sync.Mutex
	all []fdAsk
	// answered are the links that a person said yes or no to, or that expiry off
	// finished. One whose answer was refused stays open.
	answered map[string]bool
}

// answers notes that a person answered the link that names authID, unless err refused the
// answer.
func (a *fdAsks) answers(authID string, err error) {
	if err != nil {
		return
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if a.answered == nil {
		a.answered = map[string]bool{}
	}

	a.answered[authID] = true
}

// over reports whether a person answered the link of ask.
func (a *fdAsks) over(ask fdAsk) bool {
	id := ask.link()

	a.mu.Lock()
	defer a.mu.Unlock()

	return a.answered[id]
}

// asksForKeys notes what the clients of the case ask for: a login that got no answer, and
// a client that asked for an expiry, leave a link that nobody waits on.
func (fd *frontDoor) asksForKeys() {
	asks := fd.asksMade
	fd.srv.onRegister = func(tc *TestClient, r testcapture.RegisterAttempt) {
		if r.Followup || r.OldNodeKey == "" || r.OldNodeKey == r.NodeKey {
			return
		}

		asks.mu.Lock()
		defer asks.mu.Unlock()

		asks.all = append(
			asks.all,
			fdAsk{
				client: tc,
				old:    r.OldNodeKey,
				key:    r.NodeKey,
				host:   tc.saysOfItself.Hostname,
				tags:   tagsNamed(tc.saysOfItself.RequestTags),
				wants:  fdMicro(tc.wantsExpiry),
				at:     time.Now(),
				// Its client has its lock and noted this one last.
				nth:   len(tc.registers) - 1,
				keyed: tc.authKey != "",
			},
		)
	}
}

// TestWhatLeavesALink: a request whose client was given one, and one without an auth key
// that got no answer.
func TestWhatLeavesALink(t *testing.T) {
	asks := testcapture.RegisterAttempt{OldNodeKey: "[a]", NodeKey: "[b]"}
	given, alone := asks, asks
	given.NodeKeyExpired, given.AuthURL = new(false), "https://hs.test/register/1"
	alone.NodeKeyExpired = new(true)

	for name, tt := range map[string]struct {
		authKey string
		then    []testcapture.RegisterAttempt
		left    bool
	}{
		"given a link": {
			"",
			[]testcapture.RegisterAttempt{given},
			true,
		},
		"told that its key expired": {
			"",
			[]testcapture.RegisterAttempt{alone},
			false,
		},
		"no answer": {
			"",
			[]testcapture.RegisterAttempt{asks},
			true,
		},
		"the connection broke": {
			"",
			[]testcapture.RegisterAttempt{asks, {Err: "register request: EOF"}},
			true,
		},
		"refused": {
			"",
			[]testcapture.RegisterAttempt{asks, {Err: "register request: http 503: x"}},
			false,
		},
		"with an auth key": {
			"used up",
			[]testcapture.RegisterAttempt{asks},
			false,
		},
	} {
		fd := &frontDoor{srv: &TestServer{}, asksMade: &fdAsks{}}
		fd.asksForKeys()

		tc := &TestClient{
			saysOfItself: &tailcfg.Hostinfo{}, authKey: tt.authKey,
			registers: tt.then[:1],
		}
		fd.srv.onRegister(tc, tt.then[0])
		tc.registers = tt.then

		made := fd.asksMade.after(0)
		if assert.Len(t, made, 1, name) {
			assert.Equal(t, tt.left, made[0].left(), name)
		}
	}
}

// after returns the requests after the first n.
func (a *fdAsks) after(n int) []fdAsk {
	a.mu.Lock()
	defer a.mu.Unlock()

	return slices.Clone(a.all[n:])
}

// fdGotKeys are the node keys that expiry off gave nodes in a race with a login, as it gave
// them: a login that comes next can take the node, and the key is gone.
type fdGotKeys struct {
	// watched: some operation of the case turns an expiry off, which is worth a look at
	// the stack of each unlock.
	watched atomic.Bool
	// doubts: a fault came in some race, so the server can learn later what is stored.
	doubts atomic.Bool

	mu   sync.Mutex
	keys map[types.NodeID][]key.NodePublic

	// turn counts the requests and answers of the race, and looked is how many there were
	// as expiry off first looked whether the node is still as it left it; 0 if it did not.
	turn   atomic.Pointer[atomic.Int64]
	looked atomic.Int64
}

// notesKey notes the node keys as expiry off has given one, whose node is locked still, and
// as the server learns that a write without an answer did.
func (fd *frontDoor) notesKey(point string) {
	got := fd.gotKeys
	if got == nil || !got.watched.Load() {
		return
	}

	switch {
	case point == "state: snapshot read" && got.looked.Load() == 0 &&
		inCall("(*State).finishWaitingLogin.") && inCall("(*State).GetNodeByID("):
		if turn := got.turn.Load(); turn != nil {
			got.looked.Store(turn.Load())
		}

		return
	case point == "unlock" && inCall("(*State).finishWaitingLogin("):
	case point == "state: snapshot read" && got.doubts.Load() &&
		inCall("(*State).settleDevice(") && !inCall("(*fdGotKeys).notes("):
	default:
		return
	}

	got.notes(fd.srv.State())
}

// notes notes the node keys that s has.
func (g *fdGotKeys) notes(s *state.State) {
	nodes := s.ListNodes()

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.keys == nil {
		g.keys = map[types.NodeID][]key.NodePublic{}
	}

	for _, nv := range nodes.All() {
		if had := g.keys[nv.ID()]; !slices.Contains(had, nv.NodeKey()) {
			g.keys[nv.ID()] = append(had, nv.NodeKey())
		}
	}
}

// forget forgets what was noted, before the next race.
func (g *fdGotKeys) forget() {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.keys = nil
	g.looked.Store(0)
}

// all returns the node keys that were noted, and those that s has.
func (g *fdGotKeys) all(s *state.State) []key.NodePublic {
	nodes := s.ListNodes()
	out := make([]key.NodePublic, 0, nodes.Len())

	for _, nv := range nodes.All() {
		out = append(out, nv.NodeKey())
	}

	if g == nil {
		return out
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	for _, id := range slices.Sorted(maps.Keys(g.keys)) {
		out = append(out, g.keys[id]...)
	}

	return out
}

// tagsNamed are the tags of those names.
func tagsNamed(names []string) []int {
	out := make([]int, 0, len(names))

	for _, name := range names {
		out = append(out, slices.Index(policymodel.Tags, name))
	}

	return out
}

// leftLink is the newest request on machine for a node key that is to replace k, after the
// first n of all, whose client waits for no answer to it, which no person answered and of
// which is holds; nil for none.
func (fd *frontDoor) leftLink(
	machine types.NodeID,
	k key.NodePublic,
	n int,
	is func(a fdAsk) bool,
) *fdAsk {
	if k.IsZero() {
		return nil
	}

	// What one asks that logs in in the same race is its login's, and a link that it left
	// before is not.
	inRace := fd.asksBefore - n
	logsIn := func(c *TestClient) bool {
		return slices.ContainsFunc(fd.beside, func(p *op) bool {
			return p.by == nil && p.login != nil && p.login.wait == nil && p.client == c
		})
	}
	// Of a link that is known [frontDoor.linkFor] tells, also as a person answers it.
	waits := func(c *TestClient) bool {
		return slices.ContainsFunc(
			fd.waits, func(w *fdWait) bool { return w.login != nil && w.client == c },
		) || slices.ContainsFunc(fd.beside, func(p *op) bool {
			return p.login != nil && p.login.wait != nil && p.login.client == c
		})
	}
	letIn := func(a fdAsk) bool {
		return a.client.told != nil &&
			a.client.told.PrivateNodeKey.Public().ShortString() == a.key
	}
	own := func(c *TestClient) bool {
		return slices.ContainsFunc(fd.w.Topology.Nodes, func(n policymodel.Node) bool {
			return n.Machine() == machine &&
				fd.nodes[n.ID].tc.MachineKey() == c.MachineKey()
		})
	}

	for i, a := range slices.Backward(fd.asksMade.after(n)) {
		if i >= inRace && logsIn(a.client) || waits(a.client) || letIn(a) ||
			a.old != k.ShortString() || a.key == k.ShortString() ||
			!a.left() || fd.asksMade.over(a) || !own(a.client) || !is(a) {
			continue
		}

		return &a
	}

	return nil
}

// finishesKey reports whether an expiry that goes off in the race can finish a login that
// asked for node key k before it, of another client than c.
func (fd *frontDoor) finishesKey(c *TestClient, k key.NodePublic) bool {
	return slices.ContainsFunc(
		fd.beside,
		func(p *op) bool { return p.name == fdLetsIn },
	) && slices.ContainsFunc(
		fd.asksMade.after(0),
		func(a fdAsk) bool {
			return a.client != c && a.key == k.ShortString() && a.left()
		},
	)
}

// comesIn is what the client of the login is told that was finished as f says, whatever
// the person says to it.
func (l *loginOp) comesIn(m *frontDoor, f fdLetIn) func(*frontDoor) string {
	l.op.node = f.node
	m.notes(l.op, fmt.Sprintf("finished already, as n%d", f.node))

	if l.answered {
		return func(*frontDoor) string {
			return l.op.name + " is answered by a person, and was finished before"
		}
	}

	n, there := m.w.Topology.Node(f.node)
	if !there || m.nodes[f.node].tc != l.client || l.told == nil && l.op.lost {
		return func(*frontDoor) string { return "" }
	}

	return l.wakes(m, n)
}

// closesLinks has a person say no to the logins of ops that may be open still and name
// the node key that they are to replace: nobody waits on them, and the server would take
// them for the device's.
func (fd *frontDoor) closesLinks(at string, ops []*op) {
	for _, o := range ops {
		l := o.login
		if l == nil || l.names.IsZero() || l.told != nil {
			continue
		}

		if _, finished := fd.letIn(l); finished {
			continue
		}

		if l.authID != "" {
			fd.rejects(at, l.authID)
		}
	}
}

// rejects has a person say no to the login authID, which may be over.
func (fd *frontDoor) rejects(at, authID string) {
	err := fd.send(
		http.MethodPost,
		"/api/v1/auth/reject",
		map[string]any{"authId": authID},
		nil,
	)
	if err != nil && !refused(err) {
		fd.t.Fatalf("%s: a person says no to a login: %v", at, err)
	}

	fd.asksMade.answers(authID, nil)
}

// letsIn has the clients whose logins were finished without a person ask for their
// answer, and returns those that are let in.
func (fd *frontDoor) letsIn(at string) []*TestClient {
	var in []*TestClient

	fd.hearNo(at)

	var over, open []*fdWait

	for _, w := range fd.waits {
		if w.login != nil && fd.isOver(w.login) {
			over = append(over, w)
		} else {
			open = append(open, w)
		}
	}

	defer fd.stopsWaiting(at, over, open)

	// A link that was finished is over, also if its client never hears of it.
	for _, id := range fd.usedUp {
		fd.asksMade.answers(id, nil)
	}

	finished := fd.finished
	fd.finished, fd.over, fd.usedUp = nil, nil, nil

	fd.waits = slices.DeleteFunc(fd.waits, func(w *fdWait) bool {
		return slices.ContainsFunc(
			finished,
			func(f fdLetIn) bool { return f.login == w.login },
		)
	})

	for _, f := range finished {
		l, id := f.login, f.node

		n, there := fd.w.Topology.Node(id)
		if !there || l.told != nil || l.wait == nil || fd.nodes[id].tc != l.client ||
			!fd.holds(id, l.wait.sharedKey()) {
			continue
		}

		// Something ended its key since: the client starts over.
		if fd.expired(n) {
			fd.nodes[id].loggedOut = true

			continue
		}

		could := []loginAnswer{answerOf(n)}

		attempts := len(l.client.RegisterAttempts())
		if h := l.wait.hears; h != nil {
			attempts = h.attempts

			could = append(could, *f.was...)
		} else if uniform(fd.t, 3, "its client is gone") == 0 {
			fd.lockedOut(at, n, l)

			continue
		}

		ctx, cancel := context.WithTimeout(context.Background(), fdHang)
		defer cancel()

		l.err = fd.hearsEnd(ctx, l)
		if l.err != nil {
			fd.t.Fatalf(
				"%s: the login that n%d waited on was finished, and it is not let in: %v",
				at,
				id,
				l.err,
			)
		}

		l.told, l.said = l.client.told, answeredSince(l.client, attempts)

		d := l.saidOne(could)
		if d != "" {
			fd.t.Fatalf("%s: a login that was finished: %s", at, d)
		}

		l.op.node = id
		l.reportsAgain(at)

		in = append(in, l.client)
	}

	return in
}

// lockedOut has the device of node n start again under the node key that the login l
// replaced, as its client was gone when the login was finished: it is not let in, and a
// person has to open a new link.
func (fd *frontDoor) lockedOut(at string, n policymodel.Node, l *loginOp) {
	// Another login of the device has the old node key by now: its client is let in as that
	// node.
	if _, taken := fd.holder(l.wait.had.Public()); taken {
		fd.nodes[n.ID].loggedOut = true
		fd.counts("a client was gone, and another node has its old key")

		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	c := fd.sibling(l.client, persist.Persist{PrivateNodeKey: l.wait.had})

	url, err := c.openLogin(ctx, fd.loginHostinfo(n, nil))
	if err != nil || url == "" || url == l.url {
		fd.t.Fatalf(
			"%s: the client of n%d, whose login was finished while it was gone: %q, %v",
			at,
			n.ID,
			url,
			err,
		)
	}

	fd.rejects(at, path.Base(url))
	fd.nodes[n.ID].loggedOut = true
	fd.counts(fdClientGone)
}

// comesInAlone has the client go on that a write which ran alone let in.
func (fd *frontDoor) comesInAlone(at string) {
	if len(fd.usedUp)+len(fd.toldNo) > 0 {
		fd.afterRace(at, nil, nil)
	}
}

// fdFinishes is a login left open that the switch of key expiry finishes, or leaves.
const fdFinishes = "expiry off meets a login left open"

// losesExpiry picks the device whose key expiry goes off, some of which have a user who may
// take an older node of the machine.
func (fd *frontDoor) losesExpiry(at string) (policymodel.Node, bool) {
	whoever := uniform(fd.t, 6, "of any device") == 0

	may := func(n policymodel.Node, nd *fdNode) bool {
		return !nd.loggedOut && !fd.keys[n.ID].node.IsZero() && (whoever || !n.Tagged())
	}
	// The login of its user takes an older node of the device.
	elsewhere := func(n policymodel.Node, nd *fdNode) bool {
		u, ok := fd.w.Topology.User(n.User)

		return ok && !n.Tagged() && may(n, nd) &&
			fd.loginOutcome(n.Machine(), u, nil, nil).id != n.ID
	}

	var (
		n  policymodel.Node
		ok bool
	)

	if uniform(fd.t, 3, "of a user who may take an older node") == 0 {
		n, ok = fd.pick("whose user may", elsewhere)
		if !ok {
			fd.contest(at)

			n, ok = fd.pick("whose user may now", elsewhere)
		}
	}

	if !ok {
		n, ok = fd.pick("its login waits", may)
	}

	return n, ok
}

// leavesLinks has clients of node id's device ask for one login or two, and reports whether
// the node is there still. With refused, the last asks for a tag that its user may not give.
func (fd *frontDoor) leavesLinks(at string, id types.NodeID, refused bool) bool {
	links := 1 + uniform(fd.t, 2, "links")
	for i := range links {
		// It takes time, and the collector the node.
		n, ok := fd.w.Topology.Node(id)
		if !ok {
			return false
		}

		fd.closesOldest(at)

		p, kind := fd.drawLink(fd.nodes[id], false)
		has := fd.nodes[id].tc.Persist().PrivateNodeKey

		// The last is mostly the one that expiry off finishes.
		if i == links-1 && !has.IsZero() &&
			(refused || uniform(fd.t, 4, "of any kind") > 0) {
			p = persist.Persist{PrivateNodeKey: key.NewNode(), OldPrivateNodeKey: has}
			kind = fdLinks[2]

			// The server must not take one of another machine, also if it is the newest.
			if !refused && uniform(fd.t, 4, "the last is of another machine") == 0 {
				kind = fdLinks[3]
			}
		}

		fd.linkRefused = refused && i == links-1
		fd.waits = append(fd.waits, fd.opensLink(at, n, p, kind))
		fd.linkRefused = false
	}

	return true
}

// expiryOffMeets leaves logins open beside a device, most often an expired one of a user,
// and has its key expiry turned off, most often as something else happens.
func (fd *frontDoor) expiryOffMeets(
	at string,
	_ policymodel.Node,
) ([]*op, policymodel.Node) {
	if !slices.ContainsFunc(fd.w.Topology.Users, fd.loginUser) {
		return nil, policymodel.Node{}
	}

	n, ok := fd.losesExpiry(at)
	if !ok {
		return nil, n
	}

	id := n.ID

	if !fd.expired(n) && len(n.Announced) == 0 && !n.Offline &&
		rapid.Bool().Draw(fd.t, "it serves a route") {
		fd.edit(
			at,
			policymodel.Announce{ID: id, Routes: []int{
				uniform(fd.t, len(policymodel.Prefixes), "the route it serves"),
			}},
			nil,
		)
	}

	if !fd.expired(n) && uniform(fd.t, 4, "its key is live") > 0 {
		fd.edit(at, policymodel.SetExpired{ID: id, Expired: true}, nil)
		fd.quiet(at)
		fd.elect()
	}

	// The policy of the moment that expiry goes off counts, not that of the link.
	early := rapid.Bool().Draw(fd.t, "its approvers move before the links")
	if early {
		fd.approversMove(at, id)
	}

	// Its client waits, and is to hear that at once.
	refused := uniform(fd.t, 5, "its user may not give the tags") == 0

	if !fd.leavesLinks(at, id, refused) {
		return nil, n
	}

	asked := !refused && uniform(fd.t, 8, "the last asks for an expiry") == 0 &&
		fd.leavesAsked(at, id)

	if !early {
		fd.approversMove(at, id)
	}

	fd.rests(at)
	fd.model()

	n, ok = fd.w.Topology.Node(id)
	if !ok {
		return nil, n
	}

	var o []*op

	beside := "a client that waits for a refusal"

	expires := !refused && !asked && !fd.expired(n) &&
		uniform(fd.t, 4, "it expires just before") > 0

	switch {
	case refused:
		fd.waitsNow(fd.waits[len(fd.waits)-1])
	case expires:
		o, beside = []*op{fd.deadlineIn(id, -time.Minute)}, "its expiry"
		o[0].machine, o[0].node = n.Machine(), id
	default:
		o, beside = fd.besideExpiryOff(at, n, asked)
	}

	off := fd.turnsOff(id, len(o) > 0)
	off.machine, off.node = n.Machine(), id
	ops := append([]*op{off}, o...)

	if expires {
		fd.comeAt(&fdOffLooked, off, o)
	} else if len(o) > 0 && uniform(fd.t, 4, "between the two writes") > 0 {
		// Most others wait for the locks that a login holds.
		m := &fdSwitchedOff
		if (beside == fdExpiryOn || beside == fdItsDeletion) &&
			rapid.Bool().Draw(fd.t, "as the login is being finished") {
			m = &fdFinishBegins
		}

		fd.comeAt(m, off, o)

		beside += ", between the two writes"
	}

	if fd.forgetful && uniform(fd.t, 3, "its COMMIT is lost") == 0 {
		fd.faults = &fdFaults{loses: true, in: "(*State).finishWaitingLogin("}
		fd.faults.answers.Store(1)
	}

	fd.run.tally.step(fdFinishes + ": beside " + beside)

	return ops, n
}

// leavesAsked has a client of node id, which is expired, ask for an expiry: it gets a link
// and does not wait. It reports whether it did.
func (fd *frontDoor) leavesAsked(at string, id types.NodeID) bool {
	n, ok := fd.w.Topology.Node(id)
	if !ok || !fd.expired(n) {
		return false
	}

	tc := fd.nodes[id].tc
	o := fd.soonerOp(id, fd.sibling(tc, tc.Persist()), fd.keys[id].node)
	o.machine, o.node = n.Machine(), id
	ops := []*op{o}

	fd.orders(at, ops, nil, id)
	fd.afterRace(at, ops, nil)

	return true
}

// closesOldest makes room for one more login that is left open.
func (fd *frontDoor) closesOldest(at string) {
	if len(fd.waits) >= fdWaits {
		fd.closesLinks(at, []*op{fd.waits[0].op})
		fd.waits = fd.waits[1:]
	}
}

// fdNewerAnswered is the switch of key expiry between the moment that the node of a login
// is there and the answer to its client: another user answers the newer of two links of an
// expired device, which leaves the older one to the switch.
const fdNewerAnswered = "expiry off meets the answer of the newer of two links"

// newerAnswered draws such a race.
func (fd *frontDoor) newerAnswered(
	at string,
	_ policymodel.Node,
) ([]*op, policymodel.Node) {
	other := func(n policymodel.Node) bool {
		return slices.ContainsFunc(fd.w.Topology.Users, func(u policymodel.User) bool {
			return u.ID != n.User && fd.loginUser(u)
		})
	}

	n, ok := fd.pick("two logins wait", func(n policymodel.Node, nd *fdNode) bool {
		return !nd.loggedOut && !n.Tagged() && !fd.keys[n.ID].node.IsZero() && other(n)
	})
	if !ok {
		return nil, n
	}

	id := n.ID

	if !fd.expired(n) {
		fd.edit(at, policymodel.SetExpired{ID: id, Expired: true}, nil)
		fd.quiet(at)
		fd.elect()
	}

	for range 2 {
		// It takes time, and the collector the node.
		n, ok = fd.w.Topology.Node(id)
		if !ok {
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
	}

	fd.model()

	n, ok = fd.w.Topology.Node(id)
	if !ok || !other(n) {
		return nil, n
	}

	w := fd.waits[len(fd.waits)-1]
	fd.waits = fd.waits[:len(fd.waits)-1]
	w.notBy = n.User

	answers, off := fd.answersWait(w, n), fd.turnsOff(id, true)
	off.machine, off.node = n.Machine(), id
	fd.comesAt(&fdLoginServed, answers, off, off.isOver)
	fd.run.tally.step(fdNewerAnswered)

	return []*op{answers, off}, n
}

// What [frontDoor.changesBetween] calls two of its changes.
const (
	// fdOthersLink is nothing beside it, as the newest login is of another machine.
	fdOthersLink  = "nothing, a link of another machine"
	fdExpiryOn    = "expiry on"
	fdItsDeletion = "its deletion"
)

// changesBetween draws what may keep the login from being finished once the key expiry of n
// is off, or change what it does: any write of the node, or of what the login asks for.
func (fd *frontDoor) changesBetween(at string, n policymodel.Node) ([]*op, string) {
	owner, owned := fd.w.Topology.User(n.User)
	owned = owned && !n.Tagged()

	w := fd.waits[len(fd.waits)-1]
	if !owned || !fd.expired(n) || w.old != fd.keys[n.ID].node {
		return []*op{fd.opDraw(at, n)}, "another write" // It finishes no login.
	}

	switch uniform(fd.t, 9, "what changes it between") {
	case 0, 7:
		return []*op{fd.expiryOnOp(n.ID)}, fdExpiryOn
	case 1, 2:
		var tags []int

		for t := range policymodel.Tags {
			if fd.w.Policy.DefinesTag(t) {
				tags = append(tags, t)
			}
		}

		if len(tags) == 0 {
			break
		}

		// Its user can still take the node with a tag of their own.
		v := policymodel.NewView(fd.w)
		theirs := slices.DeleteFunc(
			slices.Clone(tags),
			func(t int) bool { return !v.UserOwnsTag(n.User, t) },
		)

		if len(theirs) > 0 && uniform(fd.t, 3, "any tag") > 0 {
			tags = theirs
		}

		t := tags[uniform(fd.t, len(tags), "the tag it gets")]
		gives := fd.tagsOp(n.ID, []int{t})

		others := slices.DeleteFunc(
			slices.Clone(fd.w.Topology.Users),
			func(u policymodel.User) bool {
				return u.ID == n.User || !fd.loginUser(u) || !v.UserOwnsTag(u.ID, t)
			},
		)

		if len(others) == 0 || rapid.Bool().Draw(fd.t, "tags alone") {
			if v.UserOwnsTag(n.User, t) {
				return []*op{gives}, "tags of its user"
			}

			return []*op{gives}, "tags"
		}

		u := others[uniform(fd.t, len(others), "who takes it")]

		return []*op{gives, fd.sureLogin(at, n, u).op}, "tags, and another user"
	case 3, 4:
		if fd.loginUser(owner) &&
			(fd.loginOutcome(n.Machine(), owner, nil, nil).id == n.ID ||
				uniform(fd.t, 3, "of whichever node") == 0) {
			return []*op{fd.sureLogin(at, n, owner).op}, "a login of its user"
		}
	case 5:
		return []*op{fd.userEndOp(owner, true)}, "the end of its user"
	case 6:
		return []*op{fd.deletionOp(n.ID)}, fdItsDeletion
	}

	return []*op{fd.opDraw(at, n)}, "another write"
}

// besideExpiryOff draws what comes beside the write that turns the key expiry of n off, nil
// for nothing, and its name.
func (fd *frontDoor) besideExpiryOff(
	at string,
	n policymodel.Node,
	asked bool,
) ([]*op, string) {
	if asked {
		return nil, "a client that asked for an expiry"
	}

	last := fd.waits[len(fd.waits)-1].login
	if last != nil &&
		last.client.MachineKey() != fd.nodes[n.ID].tc.MachineKey() &&
		uniform(fd.t, 3, "alone, as the last is of another machine") > 0 {
		return nil, fdOthersLink
	}

	switch uniform(fd.t, 24, "what comes beside it") {
	case 0:
	case 9, 10, 11, 12:
		fd.waitsNow(fd.waits[len(fd.waits)-1])

		return nil, "a client that waits"
	case 7, 8:
		// The server still knows the link, and gives the node its key, which no client has.
		fd.waits = fd.waits[:len(fd.waits)-1]

		return nil, "a client that asked and is gone"
	case 5, 6:
		// Whose routes the write judges goes by the policy that it finds.
		if o := fd.approversMoveOp(n); o != nil {
			return []*op{o}, "a policy that approves otherwise"
		}
	case 1, 2:
		w := fd.waits[len(fd.waits)-1]
		fd.waits = fd.waits[:len(fd.waits)-1]

		return []*op{fd.answersWait(w, n)}, "a person"
	case 3, 13, 14:
		// Another client under the node key that the link is to give.
		if w := fd.waits[len(fd.waits)-1]; !w.shared.IsZero() {
			o := fd.sharing(
				at,
				n,
				nil,
				persist.Persist{PrivateNodeKey: w.shared},
				false,
			)
			if rapid.Bool().Draw(fd.t, "that one comes with it") {
				return []*op{o}, "another client under its node key"
			}

			ops := []*op{o}
			fd.orders(at, ops, nil, n.ID)
			fd.afterRace(at, ops, nil)

			return nil, "a node that has its key"
		}
	default:
		wait := fd.waits[len(fd.waits)-1]
		ops, name := fd.changesBetween(at, n)

		if ops[0].login == nil && rapid.Bool().Draw(fd.t, "its client waits too") {
			fd.waitsNow(wait)
		}

		for _, o := range ops {
			if o.node == 0 && o.machine == 0 && o.user == 0 && o.key == "" {
				o.machine, o.node = n.Machine(), n.ID
			}
		}

		return ops, name
	}

	return nil, "nothing"
}

// approversMove changes who approves a route of node id: the policy stops or begins to
// let it serve that route, or an administrator approves it, which the policy does not undo.
func (fd *frontDoor) approversMove(at string, id types.NodeID) {
	n, ok := fd.w.Topology.Node(id)
	if !ok || n.Tagged() || len(policymodel.NewView(fd.w).AmbiguousRefs()) > 0 {
		return
	}

	if len(n.AutoApproved) > 0 {
		fd.approversLeave(at, n)

		return
	}

	waits := policymodel.Without(n.Announced, n.Approved)
	if len(waits) == 0 {
		return
	}

	r := waits[uniform(fd.t, len(waits), "the route that waits")]

	if uniform(fd.t, 3, "who approves it") == 0 {
		fd.edit(at, policymodel.Approve{ID: id, Routes: []int{r}}, nil)
	} else {
		fd.approves(at, n, r)
	}
}

// approversMoveOp is a write of the policy that stops or begins to approve a route of n,
// nil if none does.
func (fd *frontDoor) approversMoveOp(n policymodel.Node) *op {
	if n.Tagged() || len(policymodel.NewView(fd.w).AmbiguousRefs()) > 0 {
		return nil
	}

	var edits []policymodel.Edit

	for _, r := range n.AutoApproved {
		e := policymodel.SetAutoApprovers{
			AutoApprovers: policymodel.NotApproving(fd.w.Policy.AutoApprovers, r),
		}
		if fd.writable(e) {
			edits = append(edits, e)
		}
	}

	for _, r := range policymodel.Without(n.Announced, n.Approved) {
		edits = append(edits, fd.approvers(n, r)...)
	}

	if len(edits) == 0 {
		return nil
	}

	e := edits[uniform(fd.t, len(edits), "whom the policy approves")]

	return fd.policyWrite(fd.w.Apply(e).Policy)
}

// turnsOff has any who can write the device turn its key expiry off: the login is
// finished the same way, and the device keeps its owner. One who can only read is refused,
// and is not drawn if it is sure to be off.
func (fd *frontDoor) turnsOff(id types.NodeID, sure bool) *op {
	byToken := func(tok *fdToken, scope string, tags []string) func() error {
		bearer := fd.bearer(tok, []string{scope}, tags)

		return func() error {
			return fd.apiBearer(
				bearer,
				"key renewed",
				http.MethodPost,
				fmt.Sprintf("/api/v2/device/%d/key", id),
				map[string]any{"keyExpiryDisabled": true},
				"",
				false,
				nil,
			)
		}
	}

	switch uniform(fd.t, 6, "who turns expiry off") {
	case 0, 1:
		return fd.patchOf(id, fdPatchNever)
	case 2:
		return fd.offBy(id, byToken(&fd.writer, "devices:core", []string{"tag:a"}))
	case 3:
		if sure {
			break
		}

		return fd.admin(
			"no expiry by one who only reads",
			byToken(&fd.reader, "devices:core:read", nil),
			func(*frontDoor) bool { return false },
			nil,
			refusal{func(*frontDoor) bool { return true }, http.StatusForbidden},
		)
	}

	return fd.noExpiryOp(id)
}

// answersWait has a person answer w, which is of n's device or of a machine of its own.
func (fd *frontDoor) answersWait(w *fdWait, n policymodel.Node) *op {
	w.op.machine, w.op.node = n.Machine(), n.ID
	if w.login != nil && w.login.near.Machine() == 0 {
		w.op.machine, w.op.node = 0, 0
	}

	if w.draws != nil {
		w.draws()
	}

	return w.op
}
