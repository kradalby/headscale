package servertest

import (
	"context"
	"fmt"
	"net/http"
	"path"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/stretchr/testify/assert"
	"pgregory.net/rapid"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
)

// An administrator who turns key expiry off for an expired device of a user finishes the
// login in a browser that is to replace the node key it has: its client is let in, and
// nobody opens the link. A login that names no such key may be another person's, and one
// of another machine is not the device's: both wait on.

// fdLinkFor is how long the server keeps a login that waits for a person.
const fdLinkFor = 15 * time.Minute

// fdLetIn is a login that key expiry which was turned off finished, and the node that it
// is of; op is the write, nil for one that ran alone.
type fdLetIn struct {
	login *loginOp
	node  types.NodeID
	op    *op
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
		sees(o.login)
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
				"the login left open on n%d's device is over %t, the model %t",
				l.near.ID,
				is,
				!is,
			)
		}
	}

	return ""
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

// neverExpires has o, nil for a write that runs alone, turn the key expiry of node id
// off, and finish the login that its client waits on.
func (fd *frontDoor) neverExpires(o *op, id types.NodeID) {
	n, _ := fd.w.Topology.Node(id)
	nd := fd.nodes[id]
	has := fd.keys[id].node
	ended := fd.expired(n) && !n.Tagged()

	fd.editModel(policymodel.SetExpired{ID: id, Expired: false})
	nd.life.NeverExpires()

	if !ended {
		if fd.linkFor(has, n.Machine()) != nil {
			fd.counts(fmt.Sprintf(
				"expiry off leaves a login: tagged %t, expired %t",
				n.Tagged(),
				fd.expired(n),
			))
		}

		return
	}

	l, how := fd.linkFor(has, n.Machine()), "of a link"

	made := 0
	if l != nil {
		made = l.wait.turn
	}

	// Of those that a person answers in the same race only the client knows which came
	// too late for them.
	i := slices.IndexFunc(fd.beside, func(p *op) bool {
		return p.login != nil && p.login.wait == nil && p.login.tooLate() &&
			p.login.names == has && !fd.isOver(p.login)
	})
	if i >= 0 {
		l, how = fd.beside[i].login, "that a person answers"
	} else if k, left := fd.leftLink(id, has, made); left {
		fd.counts(fdLinkOfNobody)

		nd.life.Expiry, nd.loggedOut = statemodel.Expiry{}, true
		fd.keys[id] = fdKeys{node: k, disco: fd.keys[id].disco}
		fd.judgesRoutes(id, true)
		fd.speaks(id)
		nd.contact = fd.now()

		return
	}

	if l == nil {
		fd.judgesRoutes(id, false)

		return
	}

	// No older one is taken instead.
	if _, taken := fd.holder(l.newKey()); taken {
		fd.counts("expiry off leaves a login: a node has its key")

		return
	}

	fd.counts(fmt.Sprintf(
		"expiry off finishes a login %s, at once %t",
		how,
		slices.ContainsFunc(fd.beside, func(p *op) bool { return p.login == l }),
	))

	if slices.ContainsFunc(fd.beside, func(p *op) bool {
		return p.login != nil && p.login.wait != nil && p.login.wait.old == has &&
			p.login.wait.turn > made && slices.Contains(fd.over, p.login)
	}) {
		fd.counts(fdOlderLink)
	}

	fd.finishes(l, o, id)
}

// judgesRoutes has the policy of now judge the announced routes of node id, whose login was
// finished, as any login with a new node key does; without one it only counts what stays.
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

	if finished {
		fd.w = judged
	}
}

// finishes gives node id to the client of the login l, which o finished: under its new
// node key and without an end, and all else as it was.
func (fd *frontDoor) finishes(l *loginOp, o *op, id types.NodeID) {
	fd.finished = append(
		slices.Clone(fd.finished),
		fdLetIn{login: l, node: id, op: o},
	)
	fd.nodes[id].life.Expiry = statemodel.Expiry{}

	tags := fd.nodes[id].asked

	c := *l
	c.op = &op{then: &op{}, client: l.client, node: id}

	if c.told == nil {
		c.told = &persist.Persist{PrivateNodeKey: l.wait.shared}
	}

	was := fd.keys[id].node
	if !fd.order {
		fd.streamed = nil
	}

	c.holds(fd, id)
	fd.nodes[id].asked = tags

	if !fd.holds(id, was) {
		fd.judgesRoutes(id, true)
	}

	fd.speaks(id)
	fd.nodes[id].contact = fd.now()
}

// newKey is the node key that the login's client asks for, zero if only its requests
// say it. A start that forgot the login since does not change it: linkFor knows the time.
func (l *loginOp) newKey() key.NodePublic {
	switch {
	case l.told != nil:
		return l.told.PrivateNodeKey.Public()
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

	// Another login may have the node by now.
	if slices.ContainsFunc(l.fd.gotKeys.of(l.replaces), l.askedFor) {
		return true
	}

	nv, ok := s.GetNodeByID(l.replaces)

	return ok && !nv.IsExpired() && l.askedFor(nv.NodeKey())
}

// askedFor reports whether the login's client asked for node key k.
func (l *loginOp) askedFor(k key.NodePublic) bool {
	return slices.ContainsFunc(
		l.client.RegisterAttempts(),
		func(r testcapture.RegisterAttempt) bool { return r.NodeKey == k.ShortString() },
	)
}

// fdAsk is a request for a new node key that is to replace another: its client, and the
// two as it logs them. The server makes a link of one that brings no key.
type fdAsk struct {
	client *TestClient
	old    string
	key    string
}

// fdAsks are the requests of a case, in turn.
type fdAsks struct {
	mu  sync.Mutex
	all []fdAsk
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
			fdAsk{client: tc, old: r.OldNodeKey, key: r.NodeKey},
		)
	}
}

// after returns the requests after the first n.
func (a *fdAsks) after(n int) []fdAsk {
	a.mu.Lock()
	defer a.mu.Unlock()

	return slices.Clone(a.all[n:])
}

// fdGotKeys are the node keys that expiry off gave nodes with a login, as it gave them: a
// login that comes next can take the node, and the key is gone.
type fdGotKeys struct {
	// watched: some operation of the case turns an expiry off, which is worth a look at
	// the stack of each unlock.
	watched atomic.Bool

	mu   sync.Mutex
	keys map[types.NodeID][]key.NodePublic
}

// notesKey notes the node keys as expiry off has given one, whose node is locked still, and
// as the server learns that a write without an answer did.
func (fd *frontDoor) notesKey(point string) {
	got := fd.gotKeys
	if got == nil || !got.watched.Load() {
		return
	}

	switch {
	case point == "unlock" && inCall("(*State).finishWaitingLogin("):
	case point == "state: snapshot read" && fd.faults != nil &&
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

// of returns the node keys that were noted of node id.
func (g *fdGotKeys) of(id types.NodeID) []key.NodePublic {
	if g == nil {
		return nil
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	return slices.Clone(g.keys[id])
}

// leftLink is the node key that the server gave node id, which had node key k, if that is
// what a client asked for that waits for no answer to it, after the first n that did.
// Nobody has it then.
func (fd *frontDoor) leftLink(
	id types.NodeID,
	k key.NodePublic,
	n int,
) (key.NodePublic, bool) {
	if k.IsZero() {
		return key.NodePublic{}, false
	}

	got := fd.gotKeys.of(id)
	if nv, ok := fd.srv.State().GetNodeByID(id); ok {
		got = append(got, nv.NodeKey())
	}

	// What one asks that logs in in the same race is its login's, and a link that it left
	// before is not.
	inRace := fd.asksBefore - n
	logsIn := func(c *TestClient) bool {
		return slices.ContainsFunc(fd.beside, func(p *op) bool {
			return p.login != nil && p.login.wait == nil && p.client == c
		})
	}

	machine := fd.nodes[id].tc.MachineKey()

	for i, a := range slices.Backward(fd.asksMade.after(n)) {
		if i >= inRace && logsIn(a.client) || a.old != k.ShortString() ||
			a.client.MachineKey() != machine {
			continue
		}

		i := slices.IndexFunc(got, func(g key.NodePublic) bool {
			return g != k && g.ShortString() == a.key
		})
		if i >= 0 {
			return got[i], true
		}
	}

	return key.NodePublic{}, false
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
}

// letsIn has the clients whose logins were finished without a person ask for their
// answer, and returns those that are let in.
func (fd *frontDoor) letsIn(at string) []*TestClient {
	var in []*TestClient

	finished := fd.finished
	fd.finished, fd.over = nil, nil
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

		if uniform(fd.t, 3, "its client is gone") == 0 {
			fd.lockedOut(at, n, l)

			continue
		}

		ctx, cancel := context.WithTimeout(context.Background(), fdHang)
		defer cancel()

		attempts := len(l.client.RegisterAttempts())
		l.client.silent = true
		l.err = l.client.resumeLogin(ctx, l.url, func(string) error { return nil })
		l.client.silent = false

		if l.err != nil {
			fd.t.Fatalf(
				"%s: the login that n%d waited on was finished, and it is not let in: %v",
				at,
				id,
				l.err,
			)
		}

		l.told, l.said = l.client.told, answeredSince(l.client, attempts)

		d := l.saidOne([]loginAnswer{answerOf(n)})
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
	if len(fd.finished) > 0 {
		fd.afterRace(at, nil, nil)
	}
}

// fdFinishes is a login left open that the switch of key expiry finishes, or leaves.
const fdFinishes = "expiry off meets a login left open"

// expiryOffMeets leaves logins open beside a device, most often an expired one of a user,
// and has its key expiry turned off, most often as something else happens.
func (fd *frontDoor) expiryOffMeets(at string) ([]*op, policymodel.Node) {
	if !fd.comes(3, fdFinishes) ||
		!slices.ContainsFunc(fd.w.Topology.Users, fd.loginUser) {
		return nil, policymodel.Node{}
	}

	whoever := uniform(fd.t, 6, "of any device") == 0

	n, ok := fd.pick("its login waits", func(n policymodel.Node, nd *fdNode) bool {
		return !nd.loggedOut && !fd.keys[n.ID].node.IsZero() && (whoever || !n.Tagged())
	})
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

	if !fd.expired(n) && uniform(fd.t, 6, "its key is live") > 0 {
		fd.edit(at, policymodel.SetExpired{ID: id, Expired: true}, nil)
		fd.quiet(at)
		fd.elect()
	}

	// The policy of the moment that expiry goes off counts, not that of the link.
	early := rapid.Bool().Draw(fd.t, "its approvers move before the links")
	if early {
		fd.approversMove(at, id)
	}

	for range 1 + uniform(fd.t, 2, "links") {
		// It takes time, and the collector the node.
		n, ok = fd.w.Topology.Node(id)
		if !ok {
			return nil, n
		}

		fd.closesOldest(at)
		fd.waits = append(fd.waits, fd.loginWait(at, n, false))
	}

	if !early {
		fd.approversMove(at, id)
	}

	fd.model()

	n, ok = fd.w.Topology.Node(id)
	if !ok {
		return nil, n
	}

	off := fd.turnsOff(id)
	off.machine, off.node = n.Machine(), id
	ops := []*op{off}

	o, beside := fd.besideExpiryOff(at, n)
	if o != nil {
		ops = append(ops, o)
	}

	if fd.forgetful && uniform(fd.t, 3, "its COMMIT is lost") == 0 {
		fd.faults = &fdFaults{loses: true, in: "(*State).finishWaitingLogin("}
		fd.faults.answers.Store(1)
	}

	fd.run.tally.step(fdFinishes + ": beside " + beside)

	return ops, n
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
func (fd *frontDoor) newerAnswered(at string) ([]*op, policymodel.Node) {
	other := func(n policymodel.Node) bool {
		return slices.ContainsFunc(fd.w.Topology.Users, func(u policymodel.User) bool {
			return u.ID != n.User && fd.loginUser(u)
		})
	}

	if !fd.comes(12, fdNewerAnswered) {
		return nil, policymodel.Node{}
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

	answers, off := fd.answersWait(w, n), fd.turnsOff(id)
	off.machine, off.node = n.Machine(), id
	fd.comesAt(&fdLoginServed, answers, off, off.isOver)
	fd.run.tally.step(fdNewerAnswered)

	return []*op{answers, off}, n
}

// besideExpiryOff draws what comes beside the write that turns the key expiry of n off, nil
// for nothing, and its name.
func (fd *frontDoor) besideExpiryOff(at string, n policymodel.Node) (*op, string) {
	switch uniform(fd.t, 9, "what comes beside it") {
	case 0:
	case 7, 8:
		// The server still knows the link, and gives the node its key, which no client has.
		fd.waits = fd.waits[:len(fd.waits)-1]

		return nil, "a client that asked and is gone"
	case 5, 6:
		// Whose routes the write judges goes by the policy that it finds.
		if o := fd.approversMoveOp(n); o != nil {
			return o, "a policy that approves otherwise"
		}
	case 1, 2:
		w := fd.waits[len(fd.waits)-1]
		fd.waits = fd.waits[:len(fd.waits)-1]

		return fd.answersWait(w, n), "a person"
	case 3:
		// Another client under the node key that the link is to give.
		if w := fd.waits[len(fd.waits)-1]; !w.shared.IsZero() {
			return fd.sharing(
				at,
				n,
				nil,
				persist.Persist{PrivateNodeKey: w.shared},
				false,
			), "another client under its node key"
		}
	default:
		o := fd.opDraw(at, n)
		if o.node == 0 && o.machine == 0 && o.user == 0 && o.key == "" {
			o.machine, o.node = n.Machine(), n.ID
		}

		return o, "another write"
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
// finished the same way, and the device keeps its owner. One who can only read is refused.
func (fd *frontDoor) turnsOff(id types.NodeID) *op {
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
