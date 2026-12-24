package servertest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"pgregory.net/rapid"
	"tailscale.com/control/controlclient"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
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

	// machine is the device it is on; node the node it writes, 0 for none, as
	// the last model it was applied to has it.
	machine, node types.NodeID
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

	// read is what a GET showed; an op that reads writes nothing.
	read *fdRead

	// canRun, if set, says whether it can still be drawn.
	canRun func() bool

	// streams: its client opens a stream.
	streams bool

	// failed is the error it ended with, nil for one that asks by no
	// connection. lost says that the connection broke before its answer came: it
	// was done or it was not.
	failed func() error
	lost   bool
	// happened tells which of the two, where the nodes, the users and the policy
	// do not show it. undone is what it leaves of its client when it was not.
	happened func() bool
	undone   func(m *frontDoor)
	// skipped is that it was not done, in the order that won; again is what its
	// client does then once the race is over.
	skipped bool
	again   func(at string)

	// then is what its client does next of its own accord, nil for nothing.
	then *op
	// turn counts the race's requests and answers.
	turn *atomic.Int64
}

func (o *op) starts() { o.at.From, o.sent = time.Now(), o.turn.Add(1) }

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

	// The server may go on with it for as long as it likes.
	if o.failed != nil && lostAnswer(o.failed()) {
		o.lost, o.answered = true, math.MaxInt64
	}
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

// raceKinds are the operations a race draws, by [op.kind].
var raceKinds = []string{
	"a login with a key", "a login with a tagged key", "a login in a browser",
	"a login asking for tags", "a rejected login", "a logout", "a stale logout",
	"a reconnect", "a report", "tags", "routes", "a rename", "an expiry",
	"no expiry", "a deadline", "a deletion", "a decision on the device",
	"a key's end", "a user's end", "a user's rename", "a policy",
	"the expiry sweep", "the collector", "an approved ssh check",
	"the connections break", "a login left open",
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

	var turn atomic.Int64

	fns := make([]func(), 0, len(ops)+1)

	for _, o := range ops {
		fns = append(fns, func() {
			o.turn = &turn
			o.starts()
			o.run()

			if o.then != nil {
				o = o.then
			}

			o.ends()
		})
	}

	var asked []*op

	if len(reads) > 0 {
		fns = append(fns, func() {
			for _, r := range reads {
				o := &op{name: fdReads[r].name, turn: &turn}
				o.starts()

				got, err := fd.read(fdReads[r], focus)
				o.read, o.failed = &got, func() error { return err }

				o.ends()

				// What it would have shown nobody knows.
				if o.lost && fd.breaks {
					continue
				}

				if err != nil {
					fd.t.Fatalf("%s: %s: %v", at, o.name, err)
				}

				asked = append(asked, o)
			}
		})
	}

	was := map[types.NodeID]bool{}
	for _, n := range fd.w.Topology.Nodes {
		was[n.ID] = true
	}

	// The quiet after them runs the sweep and the collector on the model.
	before := fd.fork()

	fd.racing = true
	fd.concurrently(at+": "+shape, nil, fns...)
	fd.quiet(at)

	fd.racing = false

	// The nodes the operations made, by the IDs the server gave them.
	for _, nv := range fd.srv.State().Snapshot().ListNodes().All() {
		if !was[nv.ID()] {
			before.new = append(before.new, nv.ID())
		}
	}

	slices.Sort(before.new)

	for _, o := range ops {
		if o.lost && !fd.breaks {
			fd.t.Fatalf("%s: %s: %s loses its answer: %v", at, shape, o.name, o.failed())
		}
	}

	all := slices.Concat(ops, asked)

	for _, o := range ops {
		if o.then != nil {
			all = append(all, o.then)
		}
	}

	collected := map[types.NodeID]bool{}

	for id := range before.nodes {
		if _, held := fd.nodes[id]; !held {
			collected[id] = true
		}
	}

	won, order, diffs := before.explain(all, collected, func(
		m *frontDoor, judges []func(*frontDoor) string,
	) string {
		m.collected(before, fd)
		m.settleClock()
		m.sessions()

		return m.fits(judges)
	})
	if won == nil {
		fd.t.Fatalf(
			"%s: %s at once: what the server holds and answered is no order of them: %s",
			at,
			shape,
			strings.Join(diffs, "; "),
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

	// A write that lands before another elects its node for a moment; it then
	// holds routes the history never saw it take.
	fd.strand()
}

// explained bounds the differences of orders a failure lists.
const explained = 40

// explain looks for an order of ops that real time allows and that does to a
// fork of this model what was seen: each read shows it as it is at the read's
// place, and end finds nothing to say of it after the last. It returns that
// fork and the order, or how the orders differ.
func (fd *frontDoor) explain(
	ops []*op,
	collected map[types.NodeID]bool,
	end func(m *frontDoor, judges []func(*frontDoor) string) string,
) (*frontDoor, []*op, []string) {
	var diffs []string

	// not are the operations of the order under way whose answer was lost and
	// that were never done.
	not := map[*op]bool{}

	// play does order to a fork, up to a read that shows something else.
	play := func(order []*op) (*frontDoor, []func(*frontDoor) string, string) {
		m := fd.fork()

		var judges []func(*frontDoor) string

		for _, o := range order {
			if not[o] {
				if o.undone != nil {
					o.undone(m)
				}

				continue
			}

			if o.read != nil {
				if d := m.readDiffers(o.read, collected); d != "" {
					return m, nil, d
				}

				continue
			}

			judge := o.apply(m)
			if !o.lost {
				judges = append(judges, judge)
			}

			for _, see := range m.watch {
				see()
			}
		}

		return m, judges, ""
	}

	differs := func(order []*op, d string) {
		diffs = append(diffs, orderName(order)+": "+d[:min(len(d), 200)])
	}

	var walk func(order, rest []*op) (*frontDoor, []*op)

	walk = func(order, rest []*op) (*frontDoor, []*op) {
		// No order that starts like this one explains what a read here showed.
		if n := len(order); n > 0 && order[n-1].read != nil && len(rest) > 0 {
			if _, _, d := play(order); d != "" {
				differs(order, d)

				return nil, nil
			}
		}

		if len(rest) == 0 {
			m, judges, d := play(order)
			if d == "" {
				d = end(m, judges)
			}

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
			if slices.ContainsFunc(rest, func(p *op) bool { return p.before(o) }) {
				continue
			}

			did := []bool{true}

			switch {
			case o.lost && o.happened != nil:
				did = []bool{o.happened()}
			case o.lost:
				did = []bool{true, false}
			}

			for _, done := range did {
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

	// What came furthest says most.
	slices.SortStableFunc(diffs, func(a, b string) int {
		return strings.Count(b, ", then ") - strings.Count(a, ", then ")
	})

	diffs = diffs[:min(len(diffs), explained)]

	return won, order, diffs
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
		w:            fd.w,
		at:           fd.at,
		settled:      fd.settled,
		restarted:    fd.restarted,
		policyDoc:    fd.policyDoc,
		elections:    fd.elections,
		nodes:        map[types.NodeID]*fdNode{},
		authKeys:     map[string]*fdKey{},
		keys:         maps.Clone(fd.keys),
		approvals:    maps.Clone(fd.approvals),
		idle:         maps.Clone(fd.idle),
		gone:         maps.Clone(fd.gone),
		armed:        maps.Clone(fd.armed),
		ended:        maps.Clone(fd.ended),
		live:         maps.Clone(fd.live),
		held:         maps.Clone(fd.held),
		spoke:        map[types.NodeID]bool{},
		new:          slices.Clone(fd.new),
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
		fd.policyDoc, fd.derp = m.policyDoc, false
	}

	fd.setWorld(m.w)
}

// collected takes from this model the nodes the collector took from was, which
// is now after.
func (fd *frontDoor) collected(was, after *frontDoor) {
	for id := range was.nodes {
		if _, held := after.nodes[id]; !held && fd.nodes[id] != nil {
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
		return fmt.Sprintf("the server made %v besides", fd.new)
	}

	held, err := fd.srv.State().GetPolicy()
	if err != nil {
		return fmt.Sprintf("the policy cannot be read: %v", err)
	}

	if held.Data != fd.policyDoc {
		return fmt.Sprintf("the policy in force is %s, not %s", held.Data, fd.policyDoc)
	}

	// Of a request whose answer was lost only the record tells whether it used
	// a key, or ended one.
	for _, id := range slices.Sorted(maps.Keys(fd.authKeys)) {
		k := fd.authKeys[id]

		held, err := fd.srv.State().GetPreAuthKeyByID(keyID(id))
		if there := err == nil; there == (k.gone && k.revoked.From.IsZero()) {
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
		name:   name,
		run:    func() { err = send() },
		failed: func() error { return err },
	}
	o.apply = func(m *frontDoor) func(*frontDoor) string {
		// What it answers: 404 for an object that is gone, unless the operation
		// says which other reason comes first.
		want := http.StatusOK

		other := o.otherWhen != nil && o.otherWhen(m)

		if present(m) {
			apply(m, o.at)
		} else {
			want = http.StatusNotFound

			for _, r := range refusals {
				if r.when(m) {
					want = r.status

					break
				}
			}
		}

		return func(*frontDoor) string {
			got := http.StatusOK
			if r, ok := errors.AsType[*fdRefusalError](err); ok {
				got = r.status
			} else if err != nil {
				return fmt.Sprintf("%s fails: %v", name, err)
			}

			if got != want && (!other || err == nil || !o.other(got, err.Error())) {
				return fmt.Sprintf("%s answers %d, not %d: %v", name, got, want, err)
			}

			return ""
		}
	}

	return o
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
			})
		},
		func() *op {
			return fd.admin(
				"a deletion",
				fd.through(http.MethodDelete, path, nil),
				present,
				func(m *frontDoor, _ statemodel.Window) { m.forget(id) },
			)
		},
		func() *op {
			pending := !n.Pending

			return fd.admin("a decision on the device", func() error {
				return fd.writePending(id, pending)
			}, present, func(m *frontDoor, _ statemodel.Window) {
				m.editModel(policymodel.SetPending{ID: id, Pending: pending})
			})
		},
	}

	out = append(out,
		func() *op { return fd.routesOp(n, path, present) },
		func() *op {
			name := fdNames[uniform(fd.t, len(fdNames), "raced node name")]

			return fd.admin(
				"a rename",
				fd.through(http.MethodPost, path+"/rename/"+name, nil),
				func(m *frontDoor) bool {
					holder := m.nameHolder(name)

					return present(m) && (holder == 0 || holder == id)
				},
				func(m *frontDoor, _ statemodel.Window) { m.nodes[id].name = name },
				refusal{present, http.StatusBadRequest},
			)
		},
		func() *op {
			return fd.admin("no expiry", fd.through(
				http.MethodPost,
				path+"/expire",
				map[string]any{"disableExpiry": true},
			), present, func(m *frontDoor, _ statemodel.Window) {
				m.editModel(policymodel.SetExpired{ID: id, Expired: false})
				m.nodes[id].life.NeverExpires()
			})
		},
		func() *op {
			at := time.Now().Add(rapid.SampledFrom([]time.Duration{
				time.Hour, -time.Minute,
			}).Draw(fd.t, "raced deadline"))

			return fd.admin("a deadline", func() error {
				return fd.send(
					http.MethodPost,
					path+"/expire",
					map[string]any{"expiry": at},
					nil,
				)
			}, present, func(m *frontDoor, _ statemodel.Window) {
				m.editModel(policymodel.SetDeadline{ID: id, At: at})
				m.nodes[id].life.Expired(statemodel.Window{From: at, To: at})

				if !at.After(time.Now()) {
					m.sshDoubt(id)
				}
			})
		},
	)

	if t, ok := fd.definedTag(); ok {
		out = append(out, func() *op {
			return fd.admin("tags", func() error {
				return fd.send(
					http.MethodPost,
					path+"/tags",
					map[string]any{"tags": tagNames([]int{t})},
					nil,
				)
			}, func(m *frontDoor) bool {
				return present(m) && m.w.Policy.DefinesTag(t)
			}, func(m *frontDoor, _ statemodel.Window) {
				m.editModel(policymodel.Retag{ID: id, Tags: []int{t}})
			}, refusal{present, http.StatusBadRequest}).
				// As main's v1 does, and so v1's contract: it answers 400 for
				// any error of the write, also of a node deleted under it.
				orAnswers(func(status int, msg string) bool {
					return status == http.StatusBadRequest &&
						(strings.Contains(msg, "node not found") ||
							strings.Contains(msg, "node no longer exists"))
				}, func(m *frontDoor) bool { return !present(m) })
		})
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
		func() *op { return fd.logoutOp("a logout", id, nd.tc, held) },
	)

	// A logout an earlier request of the machine still carries.
	out = append(out, func() *op {
		return fd.logoutOp("a stale logout", id, fd.sibling(nd.tc, nd.tc.Persist()), held)
	})

	return out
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

// reconnectOp ends tc's stream and opens another under node key k. Its request
// goes on after the op, so what became of it is asked once all is quiet: the
// client has a stream while the node is its own, and its key lives. One whose
// node another login took may keep it, as [loginOp.apply] says.
func (fd *frontDoor) reconnectOp(id types.NodeID, tc *TestClient, k key.NodePublic) *op {
	var err error

	o := &op{name: "a reconnect", client: tc, streams: true, run: func() {
		ctx, cancel := context.WithTimeout(context.Background(), fdHang)
		defer cancel()

		err = tc.RestartPoll(ctx)
	}}
	o.apply = func(m *frontDoor) func(*frontDoor) string {
		if m.holds(id, k) {
			m.heardOf(id)
		}

		return func(m *frontDoor) string {
			n, _ := m.w.Topology.Node(id)

			switch {
			case err != nil:
				return fmt.Sprintf("a reconnect fails: %v", err)
			case !fd.breaks && m.holds(id, k) && !m.expired(n) &&
				!m.nodes[id].loggedOut && !tc.Polling():
				return fmt.Sprintf("n%d's client has no stream: %v", id, tc.PollErr())
			}

			return ""
		}
	}

	return o
}

// collectorOp is the collector's deletion of n, whose timer fired: only while n
// is ephemeral, and has no session. ends says whether another operation may end
// the session n had before the race.
func (fd *frontDoor) collectorOp(n policymodel.Node, ends *bool) *op {
	live := fd.nodes[n.ID].tc.Polling()

	var (
		deleted bool
		err     error
	)

	o := &op{name: "the collector", node: n.ID, machine: n.Machine(), run: func() {
		deleted, err = fd.srv.App.CollectEphemeralForTest(n.ID)
	}}
	o.apply = func(m *frontDoor) func(*frontDoor) string {
		nd := m.nodes[n.ID]
		may := nd != nil && nd.Ephemeral

		if may && deleted {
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
		name: "the connections break", all: true, run: fd.srv.BreakConnections,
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
		_, swept = fd.srv.State().ExpireExpiredNodes(last)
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
	})
}

// reportOp is a client's report of its endpoints under node key k.
func (fd *frontDoor) reportOp(id types.NodeID, tc *TestClient, k key.NodePublic) *op {
	eps := fdEndpoints[rapid.IntRange(0, len(fdEndpoints)-1).Draw(fd.t, "raced endpoints")]

	var err error

	o := &op{name: "a report", client: tc, run: func() {
		ctx, cancel := context.WithTimeout(context.Background(), fdHang)
		defer cancel()

		tc.Direct().SetEndpoints(eps)
		err = tc.Direct().SendUpdate(ctx)
	}, failed: func() error { return err }}

	// The client has them still, and its next update says so.
	o.again = func(at string) {
		if !fd.holds(id, k) || fd.nodes[id].tc != tc || fd.nodes[id].loggedOut {
			return
		}

		o.run()

		if err != nil {
			fd.t.Fatalf("%s: n%d reports again: %v", at, id, err)
		}

		fd.nodes[id].life.Endpoints = addrPorts(eps)
		fd.heardOf(id)
	}

	o.apply = func(m *frontDoor) func(*frontDoor) string {
		there := m.holds(id, k)
		if there {
			nd := m.nodes[id]
			nd.life.Endpoints = addrPorts(eps)

			m.heardOf(id)
		}

		return func(*frontDoor) string {
			// The client reads a refusal's status from its text alone.
			if (err == nil) != there ||
				err != nil && !strings.Contains(err.Error(), "404") {
				return fmt.Sprintf("a report answers %v, its node there %t", err, there)
			}

			return ""
		}
	}

	return o
}

// logoutOp is a logout under node key k: it expires the node, an ephemeral one
// is deleted, expired or not (DECISIONS.md); one of a node gone or no longer
// under that key changes nothing, and is told that its key expired.
func (fd *frontDoor) logoutOp(
	name string,
	id types.NodeID,
	tc *TestClient,
	k key.NodePublic,
) *op {
	own := fd.nodes[id].tc == tc

	var (
		err  error
		said registerAnswer
	)

	o := &op{name: name, client: tc, run: func() {
		ctx, cancel := context.WithTimeout(context.Background(), fdHang)
		defer cancel()

		before := len(tc.RegisterAttempts())
		err = tc.LogoutAndDisconnect(ctx)
		said = answeredSince(tc, before)
	}, failed: func() error { return err }}

	// The client forgets its login whatever it is told.
	o.undone = func(m *frontDoor) {
		if nd := m.nodes[id]; own && nd != nil && nd.tc == tc {
			nd.loggedOut = true
		}
	}
	o.apply = func(m *frontDoor) func(*frontDoor) string {
		// Of a key nobody holds it says that it expired (DECISIONS.md, "A stale
		// logout answers its key expired"), and nothing of the machine.
		want := registerAnswer{expired: true}
		atOnce := false

		if n, there := m.w.Topology.Node(id); there && m.holds(id, k) {
			want.authorized = !n.Pending
			// The key expires as it is asked, and works at that instant.
			atOnce = !m.nodes[id].Ephemeral
		}

		if m.holds(id, k) {
			nd := m.nodes[id]
			n, _ := m.w.Topology.Node(id)

			switch {
			case nd.Ephemeral:
				m.forget(id)
			case !n.Expired:
				m.editModel(policymodel.SetExpired{ID: id, Expired: true})
				nd.life.Expired(o.at)
				m.sshDoubt(id)
			}
		}

		o.undone(m)

		return func(*frontDoor) string {
			if err != nil {
				return name + " fails: " + err.Error()
			}

			if said != want && (!atOnce || said.authorized != want.authorized) {
				return fmt.Sprintf("%s answers %v, not %v", name, said, want)
			}

			return ""
		}
	}

	return o
}

// registerAnswer is what a registration was answered of the node key and the
// device; none that no answer came.
type registerAnswer struct{ expired, authorized, none bool }

// answeredSince is the last answer tc's registrations had after the first n.
func answeredSince(tc *TestClient, n int) registerAnswer {
	for _, r := range slices.Backward(tc.RegisterAttempts()[n:]) {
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

	user policymodel.User
	// tags are those a browser's login asks for; key what a key's presents.
	tags []int
	key  *fdNode
	// as is who it logs in as, in the model it is applied to: user, or nobody
	// once they are deleted, whose tagged keys still work.
	as uint
	// url is of a login that waits for a person already, wait what it is then.
	url  string
	wait *fdWait
	// rejects: the person asked says no.
	rejects bool

	told *persist.Persist
	said registerAnswer
	err  error
}

// loginDraw draws a login on n's device, with key k unless it is nil.
func (fd *frontDoor) loginDraw(at string, n policymodel.Node, k *fdNode) *op {
	us := fd.w.Topology.Users
	if len(us) == 0 {
		return nil
	}

	nd := fd.nodes[n.ID]
	l := &loginOp{
		fd:   fd,
		near: n,
		host: nd.host,
		user: us[uniform(fd.t, len(us), "login as")],
	}

	// Most people log in again as who they are.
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
			l.user = own[uniform(fd.t, len(own), "login as own")]
		}
	}

	if rapid.Bool().Draw(fd.t, "login of another profile") {
		l.client, l.fresh = fd.sibling(nd.tc, persist.Persist{}), true
	} else {
		l.client = nd.tc
	}

	name := "a login in a browser"
	t, defined := fd.definedTag()

	switch how := rapid.IntRange(0, 2).Draw(fd.t, "login how"); {
	case k != nil:
		l.key = k
		l.user, _ = fd.w.Topology.User(k.KeyUser)

		name = "a login with a key"
		if k.Tagged {
			name = "a login with a tagged key"
		}
	case how == 0 && fd.loginUser(l.user):
		if v := policymodel.NewView(fd.w); defined && v.UserOwnsTag(l.user.ID, t) &&
			rapid.Bool().Draw(fd.t, "login asks for tags") {
			l.tags = []int{t}
			name = "a login asking for tags"
		}
	case how == 2 && defined && uniform(fd.t, 4, "a key of an OAuth client") == 0:
		l.user, l.key = policymodel.User{}, fd.mintWithToken(at, t)
		name = "a login with an OAuth client's key"
	case how == 2 && defined:
		l.key = fd.mint(at, l.user, []int{t})
		name = "a login with a tagged key"
	default:
		l.key = fd.mint(at, l.user, nil)
		name = "a login with a key"
	}

	if l.key == nil && uniform(fd.t, 5, "a person rejects") == 0 {
		l.rejects, name = true, "a rejected login"
	}

	if l.fresh {
		name += " of a new profile"
	}

	l.op = &op{name: name, client: l.client, run: l.run, apply: l.apply}
	l.op.failed = l.unanswered
	l.op.user = l.user.ID

	if l.user.ID != 0 {
		fd.raceUsers = append(fd.raceUsers, l.user)
	}

	if l.key != nil {
		l.op.key = l.key.keyID
	}

	return l.op
}

// mint makes an auth key of u, tagged or not, and what it makes of a node.
func (fd *frontDoor) mint(at string, u policymodel.User, tags []int) *fdNode {
	k := &fdNode{
		reusable:     rapid.Bool().Draw(fd.t, "reusable"),
		keyEphemeral: rapid.IntRange(0, 3).Draw(fd.t, "ephemeral key") == 3,
		keyTags:      tags,
	}
	k.Method, k.KeyUser, k.Tagged = util.RegisterMethodAuthKey, u.ID, len(tags) > 0

	body := map[string]any{
		"reusable": k.reusable, "ephemeral": k.keyEphemeral,
		"user": strconv.FormatUint(uint64(u.ID), 10),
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
	expires := uniform(fd.t, 8, "an expired key") == 0
	if expires {
		fd.keyExpiry = time.Now().Add(500 * time.Microsecond)
		body["expiration"] = fd.keyExpiry
	}

	// Only v0 makes a pre-approved key, and of no maker when it is tagged.
	preapproved := !expires && !k.Tagged &&
		rapid.IntRange(0, 3).Draw(fd.t, "preapproved key") == 3
	if preapproved {
		fd.keyExpiry = time.Now().Add(24 * time.Hour)
		fd.mustAPI(
			at,
			http.MethodPost,
			"/api/headscale/v0/auth-keys",
			map[string]any{
				"userId":      body["user"],
				"reusable":    k.reusable,
				"ephemeral":   k.keyEphemeral,
				"preapproved": true,
				"expiry":      fd.keyExpiry,
			},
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

// mintWithToken is a key tagged t of an OAuth client: nobody's.
func (fd *frontDoor) mintWithToken(at string, t int) *fdNode {
	id := fd.tokenKey(at, t)
	k := &fdNode{
		reusable:  fd.authKeys[id].reusable,
		keyTags:   []int{t},
		keyID:     id,
		keyMinted: time.Now(),
	}
	k.Method, k.Key, k.Tagged = util.RegisterMethodAuthKey, fd.authKeys[id].secret, true
	fd.raceKeys = append(fd.raceKeys, k)

	return k
}

// thenReports ends the login, and starts its client's report.
func (l *loginOp) thenReports() {
	l.op.ends()
	l.op.then = &op{
		name: "its report", client: l.client, apply: l.reports, turn: l.op.turn,
		failed: func() error { return l.err },
		again:  l.reportsAgain,
		undone: l.called,
	}
	l.op.then.starts()
}

func (l *loginOp) run() {
	fd := l.fd

	hi := fd.hostinfo(l.near, true)
	hi.RequestTags = tagNames(l.tags)

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	var (
		approve func(string) error
		secret  string
	)

	if l.key != nil {
		secret = l.key.Key
	} else {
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

	attempts := len(l.client.RegisterAttempts())

	if l.key == nil {
		l.client.onTold = l.thenReports
		defer func() { l.client.onTold = nil }()
	}

	if l.url != "" {
		l.err = l.client.resumeLogin(ctx, l.url, approve)
	} else {
		l.err = l.client.login(
			ctx,
			l.client.Persist(),
			secret,
			controlclient.LoginInteractive,
			hi,
			approve,
			false,
		)
	}

	l.told = l.client.told
	l.said = answeredSince(l.client, attempts)

	// The report after a login with a key says what the login did, and counts
	// apart only once its answer is lost.
	if l.key != nil && l.told != nil && lostAnswer(l.err) {
		l.thenReports()
	}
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
	near := l.near
	machine := near.Machine()

	var k *fdKey
	if l.key != nil {
		k = m.authKeys[l.key.keyID]
	}

	// Who the login is of may be gone by now, or have another name.
	u, there := m.w.Topology.User(l.user.ID)
	l.as = u.ID
	gone := l.key == nil && (!there || !u.OIDC() && u.Name != l.user.Name)

	// The administrator who approves names a user, whom the server looks up
	// first: a rename that was not over by then leaves them who they are.
	if o := m.renamed[l.user.ID]; gone && there && o != nil && !o.before(l.op) &&
		l.told != nil {
		gone = false
	}

	out := loginOutcome{refused: true}

	forgotten := l.wait != nil && l.wait.lost
	if !gone && !l.rejects && !forgotten {
		out = m.loginOutcome(machine, l.user, k, l.tags)
	}

	if out.refused {
		return func(*frontDoor) string { return l.judgeRefused() }
	}

	id := out.id
	if id == 0 {
		if len(m.new) == 0 {
			return func(*frontDoor) string {
				return l.op.name + " adds a node, and the server made none"
			}
		}

		id = l.join(m, near, out)
	} else {
		l.renew(m, out)
	}

	l.holds(m, id)

	// It is answered at some moment after it took the node, all at once, with
	// what the node is by then, while it is its own.
	var was []loginAnswer

	m.watch = append(m.watch, func() {
		n, ok := m.w.Topology.Node(id)
		if !ok || l.told == nil || !m.holds(id, l.told.PrivateNodeKey.Public()) {
			return
		}

		a := loginAnswer{
			user:       n.User,
			authorized: !n.Pending,
		}

		if n.Tagged() {
			a.user = types.TaggedDevices.ID
		}

		// A key works at the instant it expires, where the clock may stand.
		e := m.nodes[id].life.Expiry
		if !m.expired(n) || e.Set && !e.At.To.Before(l.op.at.From) {
			was = append(was, a)
		}

		if m.expired(n) {
			a.expired = true
			was = append(was, a)
		}
	})

	l.op.node = id

	return func(m *frontDoor) string { return l.judge(m, id, was) }
}

// holds has the login's client hold node id, and whoever held it before, or
// that client's node before, no more.
func (l *loginOp) holds(m *frontDoor, id types.NodeID) {
	m.nodes[id].unknownKey = l.told == nil

	// Its answer lost, the node has the key the client made for it, which no
	// client knows: the server alone can say it.
	if l.op.lost {
		if nv, ok := l.fd.srv.State().GetNodeByID(id); ok {
			// Its disco key comes with its client's reports.
			m.keys[id] = fdKeys{node: nv.NodeKey(), disco: m.keys[id].disco}
		}
	}

	if l.told != nil {
		// Whoever held the node before holds nothing now.
		was := m.keys[id].disco
		m.keys[id] = fdKeys{
			node:  l.told.PrivateNodeKey.Public(),
			disco: l.client.discoKey,
		}

		// The report brings it, if that counts apart.
		if l.op.then != nil {
			m.keys[id] = fdKeys{node: m.keys[id].node, disco: was}
		}
	}

	nd := m.nodes[id]
	nd.loggedOut = l.op.lost

	if l.op.then == nil && !l.op.lost {
		m.heardOf(id)
	}

	// Its own stream ended with the login, and the node it was before is
	// nobody's client now.
	for other, o := range m.nodes {
		o.extras = slices.DeleteFunc(
			slices.Clone(o.extras), func(tc *TestClient) bool { return tc == l.client },
		)

		if other != id && o.tc == l.client {
			o.tc, o.loggedOut = l.fd.sibling(o.tc, persist.Persist{}), true
		}
	}

	// The stream of the client it took the node from goes on, under a key
	// nobody holds.
	if nd.tc != l.client {
		nd.extras = append(nd.extras, nd.tc)
	}

	nd.tc = l.client
}

// sibling is another client of tc's device, which holds the login p.
func (fd *frontDoor) sibling(tc *TestClient, p persist.Persist) *TestClient {
	c, err := idleClient(fd.tb, fd.srv, tc.Name+"-again", tc, p, &tailcfg.Hostinfo{
		BackendLogID: "frontdoor-sibling",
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

	return !l.user.OIDC()
}

// login is the login as the life of a node takes it: from n, tagged before or
// not.
func (l *loginOp) login(wasTagged, tagged bool) statemodel.Login {
	in := statemodel.Login{User: l.as, WasTagged: wasTagged, Tagged: tagged}
	if l.key != nil {
		in.Key = keyID(l.key.keyID)
	}

	return l.fd.defaultExpiry(in, l.op.at)
}

// join adds to m the node the login makes on near's device.
func (l *loginOp) join(
	m *frontDoor,
	near policymodel.Node,
	out loginOutcome,
) types.NodeID {
	// The server numbers two new nodes in one order and may show them in the
	// other, so which is this client's its node key says.
	i := 0

	if l.told != nil {
		nv, ok := l.fd.srv.State().
			GetNodeByNodeKey(l.told.PrivateNodeKey.Public())
		if ok {
			i = max(0, slices.Index(m.new, nv.ID()))
		}
	}

	id := m.new[i]
	m.new = slices.Delete(slices.Clone(m.new), i, i+1)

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
		nd.bare = &tailcfg.Hostinfo{Hostname: hi.Hostname, OS: hi.OS}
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

	if nv, ok := l.fd.srv.State().GetNodeByID(id); ok {
		n.V4, n.V6 = nv.IPv4().Get(), nv.IPv6().Get()
	}

	m.nodes[id] = nd
	m.editModel(policymodel.Join{Node: n})
	nd.name = m.uniqueName(id, nd.host)
	nd.contact = time.Now()
	nd.life = statemodel.Life{Created: l.op.at}
	nd.life.LoggedIn(l.login(false, n.Tagged()))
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

	nd.life.LoggedIn(l.login(wasTagged, len(out.tags) > 0))
	nd.Method, nd.Ephemeral = out.method, out.ephemeral

	switch {
	case len(out.tags) > 0 && !slices.Equal(n.Tags, out.tags):
		m.editModel(policymodel.Retag{ID: id, Tags: out.tags})
	case len(out.tags) == 0 && (wasTagged || n.User != l.user.ID):
		m.editModel(policymodel.Retag{ID: id, User: l.user.ID})
	}

	m.editModel(policymodel.SetExpired{ID: id, Expired: false})

	switch {
	case l.key != nil:
		nd.Key, nd.KeyUser, nd.Tagged = l.key.Key, l.user.ID, l.key.Tagged
		nd.keyID, nd.reusable, nd.keyTags = l.key.keyID, l.key.reusable, l.key.keyTags
		nd.keyMinted, nd.keyEphemeral = l.key.keyMinted, l.key.keyEphemeral
	case wasTagged:
		nd.Key, nd.KeyUser, nd.Tagged = "", 0, false
		nd.keyID, nd.reusable, nd.keyTags = "", false, nil
	}

	l.used(m)

	// The client says of itself what near's does: its name, which a derived
	// one follows, its kind and its routes.
	if host := l.host; host != nd.host {
		derived := nd.name == nd.host || strings.HasPrefix(nd.name, nd.host+"-")
		nd.host = host

		if derived {
			nd.name = m.uniqueName(id, host)
		}
	}

	if l.key != nil {
		nd.bare = nil

		l.describes(m, id)
	}

	if l.byHand() {
		m.editModel(policymodel.SetPending{ID: id, Pending: false})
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
	id := l.op.node

	held := m.holds(id, l.told.PrivateNodeKey.Public())
	if held {
		l.describes(m, id)
		m.heardOf(id)
		m.keys[id] = fdKeys{node: m.keys[id].node, disco: l.client.discoKey}
	}

	return func(*frontDoor) string {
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

// called has a report that broke off leave the address it came from, if the
// server got that far: it notes that first, in a write of its own.
func (l *loginOp) called(m *frontDoor) {
	nv, ok := l.fd.srv.State().GetNodeByID(l.op.node)
	if nd := m.nodes[l.op.node]; ok && nd != nil && nv.LastControlAddress().Valid() {
		nd.called = true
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

	err := l.client.report(ctx)
	if err != nil {
		fd.t.Fatalf("%s: n%d reports again: %v", at, id, err)
	}

	l.describes(fd, id)
	fd.heardOf(id)
	fd.keys[id] = fdKeys{node: fd.keys[id].node, disco: l.client.discoKey}
}

// heardOf notes a map request of node id's client.
func (fd *frontDoor) heardOf(id types.NodeID) {
	nd := fd.nodes[id]
	nd.mapped, nd.life.CapVer = true, tailcfg.CurrentCapabilityVersion
	fd.spoke[id] = true
}

func (l *loginOp) judgeRefused() string {
	// Of a login the server forgot the client starts over.
	forgotten := l.wait != nil && l.wait.lost
	if l.told != nil || l.err == nil ||
		errors.Is(l.err, errLoginStartedOver) && !forgotten {
		return fmt.Sprintf("%s is let in, not refused: %v", l.op.name, l.err)
	}

	return ""
}

// judge holds what the client was told to the login it made, which took or
// made node id: whom it is logged in as, or, once another operation took the
// node or its key, that it must start over. was is what it could be told, by the
// moments at which the node was this client's.
func (l *loginOp) judge(m *frontDoor, id types.NodeID, was []loginAnswer) string {
	overtaken := l.told == nil || !m.holds(id, l.told.PrivateNodeKey.Public())
	name := fmt.Sprintf("%s as u%d", l.op.name, l.user.ID)

	switch {
	case l.told == nil && errors.Is(l.err, errLoginStartedOver):
		if _, there := m.nodes[id]; there && m.nodes[id].tc == l.client {
			return name + " is told to start over, and nothing overtook it"
		}

		return ""
	case l.told == nil:
		return fmt.Sprintf("%s fails: %v", name, l.err)
	case l.err != nil && !overtaken && l.op.then == nil:
		return fmt.Sprintf("%s is let in and then turned away: %v", name, l.err)
	}

	//nolint:gosec // small
	got := loginAnswer{registerAnswer: l.said, user: uint(l.told.UserProfile.ID)}
	if !slices.Contains(was, got) {
		return fmt.Sprintf("%s is told %+v, and its node was %+v", name, got, was)
	}

	return ""
}

// loginAnswer is what a login is told: of the node, and as which user it is
// logged in.
type loginAnswer struct {
	registerAnswer

	user uint
}

// stands reports whether an approval of pair lets a check of src pass without
// asking, all through at, and whether it may, for some of it or in doubt.
func (fd *frontDoor) stands(
	pair fdSSHPair,
	g policymodel.SSHGrant,
	src policymodel.Node,
	at statemodel.Window,
) (bool, bool) {
	a, ok := fd.approvals[pair]
	if !ok || g.Period <= 0 || a.owner != sshOwner(src) || fd.expired(src) {
		return false, false
	}

	return !a.unknown && at.To.Sub(a.from) < g.Period, at.From.Sub(a.to) <= g.Period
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
	// lost: the server restarted since, and forgot it.
	lost bool
	// draws, if set, draws what the answer needs, when it comes.
	draws func()
}

// loginWait has a new client of n's device ask for a login in a browser, and
// leaves it open. Who the person logs in as is drawn once they answer.
func (fd *frontDoor) loginWait(at string, n policymodel.Node) *fdWait {
	nd := fd.nodes[n.ID]
	l := &loginOp{
		fd: fd, near: n, host: nd.host, client: fd.sibling(nd.tc, persist.Persist{}),
		fresh: true,
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	url, err := l.client.openLogin(ctx, fd.hostinfo(n, true))
	if err != nil || url == "" {
		fd.t.Fatalf("%s: a login on n%d's device: %q, %v", at, n.ID, url, err)
	}

	l.url = url
	l.op = &op{
		name: "a login left open", client: l.client, run: l.run, apply: l.apply,
		failed: l.unanswered,
	}
	l.wait = &fdWait{
		op: l.op, opened: time.Now(), nodes: []types.NodeID{n.ID}, client: l.client,
	}
	l.op.canRun = func() bool {
		return slices.ContainsFunc(fd.w.Topology.Users, fd.loginUser)
	}
	l.wait.draws = func() {
		us := slices.DeleteFunc(
			slices.Clone(fd.w.Topology.Users),
			func(u policymodel.User) bool { return !fd.loginUser(u) },
		)
		l.user = us[uniform(fd.t, len(us), "the open login as")]
		l.op.user = l.user.ID
		fd.raceUsers = append(fd.raceUsers, l.user)
	}

	return l.wait
}

// unanswered is what a login failed with before its client was told who it is:
// once told, a client is logged in, and what then fails is its report.
func (l *loginOp) unanswered() error {
	if l.told != nil {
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
		return time.Since(w.opened) > fdWaitAge ||
			slices.ContainsFunc(
				w.nodes,
				func(id types.NodeID) bool { return fd.nodes[id] == nil },
			)
	})

	for i, w := range fd.waits {
		if w.op.canRun == nil || w.op.canRun() {
			fd.waits = slices.Delete(slices.Clone(fd.waits), i, i+1)

			return w
		}
	}

	return nil
}

// checkOp opens an SSH check, which a person then approves and its destination
// asks after, in a race. It returns its source too, nil for no pair.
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
		dstKey       = fd.keys[dst.ID].node
		late         = fd.expired(p.src)
		action       *tailcfg.SSHAction
		answer, wait error
	)

	w := &fdWait{opened: time.Now(), nodes: []types.NodeID{p.src.ID, dst.ID}, client: tc}

	o := &op{name: "an approved ssh check", client: tc, run: func() {
		ctx, cancel := context.WithTimeout(context.Background(), fdHang)
		defer cancel()

		answer = fd.send(
			http.MethodPost,
			"/api/v1/auth/approve",
			map[string]any{"authId": auth.Raw()},
			nil,
		)
		action, wait = tc.SSHAction(ctx, p.src.ID, dst.ID, p.login, auth.Raw())
	}}

	o.canRun = func() bool { return fd.nodes[dst.ID].tc == tc && tc.Polling() }
	w.draws = func() { dstKey = fd.keys[dst.ID].node }
	// Whether the server noted the approval no read tells: it stays in doubt.
	o.failed = func() error { return errors.Join(answer, wait) }
	o.happened = func() bool { return true }

	o.apply = func(m *frontDoor) func(*frontDoor) string {
		o.node, o.machine = p.src.ID, p.src.Machine()

		// The owner and the login it was asked for, and no key that lapsed
		// since, let it in; else a person is asked again.
		src, there := m.w.Topology.Node(p.src.ID)
		g, _ := policymodel.RefOf(m.w).SSH(p.src.ID, dst.ID, p.login)
		stands, doubt := m.stands(pair, g, src, o.at)

		// A server that restarted knows of no check, and asks anew.
		itsOwn := !w.lost && there && m.holds(p.src.ID, srcKey) && sshOwner(src) == owner

		want := "hold"

		switch {
		case !there || !g.Check:
			want = "refuse"
		case stands, itsOwn && (late || !m.expired(src)):
			want = "accept"
		}

		// A key works at the instant it expires, at which a bubble's clock may
		// stand: then either answer is right, and what stands is in doubt.
		atOnce := false

		if there && m.expired(src) {
			e := m.nodes[p.src.ID].life.Expiry
			atOnce = e.Set && !e.At.To.Before(o.at.From)
		}

		if want == "accept" && !m.expired(src) || itsOwn && atOnce {
			if m.approvals == nil {
				m.approvals = map[fdSSHPair]fdApproval{}
			}

			m.approvals[pair] = fdApproval{
				from: o.at.From, to: o.at.To, owner: owner, login: p.login,
				unknown: atOnce || o.lost,
			}
		}

		// A destination that is another client's now, or nobody's, asks in vain.
		asks := m.holds(dst.ID, dstKey)

		return func(*frontDoor) string {
			switch {
			case !w.takes(answer):
				return fmt.Sprintf("%s: the approval answers %v", o.name, answer)
			case !asks:
				return ""
			case wait != nil:
				return fmt.Sprintf("%s fails: %v", o.name, wait)
			}

			got := checkAnswer(action)
			if !checkRight(got, want, itsOwn, atOnce) &&
				(!doubt || want != "hold" || got != "accept") {
				return fmt.Sprintf("%s: %s, not %s", o.name, got, want)
			}

			return ""
		}
	}

	w.op = o

	return w, p.src
}

// userOp renames or deletes u: "delete" refuses a user who has nodes.
func (fd *frontDoor) userOp(u policymodel.User) *op {
	path := fmt.Sprintf("/api/v1/user/%d", u.ID)

	exists := func(m *frontDoor) bool {
		_, there := m.w.Topology.User(u.ID)

		return there
	}

	var o *op

	if !u.OIDC() && rapid.Bool().Draw(fd.t, "renamed") {
		name := fmt.Sprintf("raced%d", rapid.IntRange(0, 2).Draw(fd.t, "raced name"))

		o = fd.admin("a user's rename", func() error {
			return fd.send(http.MethodPost, path+"/rename/"+name, nil, nil)
		}, func(m *frontDoor) bool {
			_, there := m.w.Topology.User(u.ID)

			return there && !slices.ContainsFunc(
				m.w.Topology.Users,
				func(o policymodel.User) bool {
					return !o.OIDC() && o.ID != u.ID && o.Name == name
				},
			)
		}, func(m *frontDoor, _ statemodel.Window) {
			m.editModel(policymodel.RenameUser{ID: u.ID, Name: name})

			if m.renamed == nil {
				m.renamed = map[uint]*op{}
			}

			m.renamed[u.ID] = o
		}, refusal{exists, http.StatusConflict})
	} else {
		o = fd.admin("a user's end", func() error {
			return fd.send(http.MethodDelete, path, nil, nil)
		}, func(m *frontDoor) bool {
			_, there := m.w.Topology.User(u.ID)

			return there && !slices.ContainsFunc(
				m.w.Topology.Nodes,
				func(n policymodel.Node) bool { return !n.Tagged() && n.User == u.ID },
			)
		}, func(m *frontDoor, _ statemodel.Window) {
			m.editModel(policymodel.DeleteUser{ID: u.ID})
			m.userRemoved(u.ID)

			// Its own keys went with it.
			for _, nd := range m.nodes {
				if nd.KeyUser == u.ID && !nd.Tagged {
					nd.Key = ""
				}
			}
		}, refusal{exists, http.StatusBadRequest})
	}

	o.user = u.ID

	return o
}

// policyOp writes the whole policy, with one edit against the one in force
// before the race.
func (fd *frontDoor) policyOp() *op {
	next := fd.w.Apply(policymodel.DrawPolicyEdit(
		fd.t,
		fd.w,
		rapid.Bool().Draw(fd.t, "raced policy: access"),
	)).Policy
	doc := string(next.HuJSON())

	o := fd.admin("a policy", fd.through(
		http.MethodPut,
		"/api/v1/policy",
		map[string]any{"policy": doc},
	), func(*frontDoor) bool { return true }, func(m *frontDoor, _ statemodel.Window) {
		m.w.Policy = next
		m.policyWritten(doc)
	})
	o.all = true

	return o
}

// keyOp ends auth key id.
func (fd *frontDoor) keyOp(id string) *op {
	o := fd.admin("a key's end", func() error {
		return fd.send(http.MethodDelete, "/api/headscale/v0/auth-keys/"+id, nil, nil)
	}, func(m *frontDoor) bool {
		return !m.authKeys[id].gone || !m.authKeys[id].revoked.From.IsZero()
	}, func(m *frontDoor, during statemodel.Window) {
		if k := m.authKeys[id]; k.revoked.From.IsZero() {
			k.gone, k.revoked = true, during
		}

		m.keyEnded(id)
	})
	o.key = id

	return o
}

// race runs two to four operations at once, mostly on one device.
func (fd *frontDoor) race(at string) {
	ops, focus := fd.raceOps(at)
	if len(ops) == 0 {
		return
	}

	reads := make([]int, rapid.IntRange(0, 3).Draw(fd.t, "reads"))
	for i := range reads {
		// A client that polls asks the same again.
		if i > 0 && rapid.Bool().Draw(fd.t, "the same read") {
			reads[i] = reads[i-1]
		} else {
			reads[i] = rapid.IntRange(0, len(fdReads)-1).Draw(fd.t, "read")
		}

		if fdReads[reads[i]].v2 {
			fd.v2Token()
		}
	}

	// Which one leads is a draw of its own, so each order is as likely.
	if i := uniform(fd.t, len(ops), "leads"); i > 0 {
		ops[0], ops[i] = ops[i], ops[0]
	}

	held := map[types.NodeID]*TestClient{}

	for id, nd := range fd.nodes {
		if fd.breaks && nd.tc.Polling() {
			held[id] = nd.tc
		}
	}

	fd.orders(at, ops, reads, focus.ID)

	fd.afterRace(at, ops, held)

	// What broke the connections was the server's end, half the time.
	if fd.breaks && rapid.Bool().Draw(fd.t, "it was a restart") {
		fd.settle(at)
		fd.restart(at, false)
	}

	fd.breaks = false
}

// raceOps draws the operations of a race, and the node most of them are on.
func (fd *frontDoor) raceOps(at string) ([]*op, policymodel.Node) {
	fd.run.tally.steps[stepNames[stepRace]]++
	fd.model()

	focus, ok := fd.pick("racer", func(policymodel.Node, *fdNode) bool { return true })
	if !ok {
		fd.run.tally.steps[stepNames[stepRace]+" (no node)"]++

		return nil, focus
	}

	fd.raceKeys, fd.raceUsers = nil, nil

	var ops []*op

	// A session that ends for good is offline only once the reconnect grace is
	// over, which a patient case waits for.
	fd.breaks = fd.patient && uniform(fd.t, 6, "the connections break") == 0
	if fd.breaks {
		ops = append(ops, fd.breakOp())
	}

	// The collector's timer fires for a node whose client went away, and may
	// come back just then, or be back already: a session that ends can arm the
	// timer after the next one cancelled it.
	collected := false

	if n, ok := fd.pick("collected", func(_ policymodel.Node, nd *fdNode) bool {
		return nd.Ephemeral
	}); ok && uniform(fd.t, 4, "the collector comes") == 0 {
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
	}

	waits, focus := fd.raceWaits(at, focus)
	ops = append(ops, waits...)

	for range rapid.IntRange(max(1, 2-len(ops)), orderLimit-len(ops)).Draw(fd.t, "ops at once") {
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

		var o *op

		// One key for several devices, as `reusable` is for; a single-use
		// one lets in one of them.
		if len(fd.raceKeys) > 0 && uniform(fd.t, 3, "a key again") == 0 {
			if rapid.Bool().Draw(fd.t, "on any device") {
				n, _ = fd.pick(
					"key on", func(policymodel.Node, *fdNode) bool { return true },
				)
			}

			o = fd.loginDraw(
				at,
				n,
				fd.raceKeys[uniform(fd.t, len(fd.raceKeys), "raced key")],
			)
		} else {
			o = fd.opDraw(at, n)
		}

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

	// A client's own request may end the session of its node, or a deletion, or
	// its connection breaks.
	collected = fd.breaks || slices.ContainsFunc(ops, func(o *op) bool {
		return o.machine == focus.Machine() && (o.client != nil || o.name == "a deletion")
	})

	return ops, focus
}

// raceWaits answers a check or login that waits, and opens others. It returns
// the operations a race gets of it, and the node the race is then on.
func (fd *frontDoor) raceWaits(
	at string,
	focus policymodel.Node,
) ([]*op, policymodel.Node) {
	var ops []*op

	if w := fd.answerable(); w != nil && rapid.Bool().Draw(fd.t, "a wait ends") {
		n, _ := fd.w.Topology.Node(w.nodes[0])
		w.op.machine, w.op.node = n.Machine(), n.ID

		if w.draws != nil {
			w.draws()
		}

		ops, focus = append(ops, w.op), n

		fd.run.tally.step(
			fmt.Sprintf("a wait ends: %s, forgotten %t", w.op.kind(), w.lost),
		)
	} else if w != nil {
		fd.waits = append(fd.waits, w)
	}

	if len(fd.waits) < fdWaits && uniform(fd.t, 6, "a login waits") == 0 {
		fd.waits = append(fd.waits, fd.loginWait(at, focus))
	}

	if uniform(fd.t, 6, "an ssh check waits") == 0 {
		w, src := fd.checkOp(at)

		switch {
		case w == nil:
		case len(fd.waits) < fdWaits && rapid.Bool().Draw(fd.t, "it stays open"):
			fd.waits = append(fd.waits, w)
		default:
			ops, focus = append(ops, w.op), src
		}
	}

	return ops, focus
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
	if fd.breaks {
		for id := range fd.nodes {
			fd.speaks(id)
		}
	}

	for _, o := range ops {
		if o.skipped && o.again != nil {
			o.again(at)
		}
	}

	// A stream may have opened and ended inside the race: the ledger asks.
	for _, o := range ops {
		if o.streams && fd.nodes[o.node] != nil {
			fd.live[o.node] = true
		}
	}

	for id, nd := range fd.nodes {
		for _, tc := range nd.extras {
			tc.cleanupOnce()
			fd.speaks(id)
		}

		nd.extras = nil
	}

	fd.quiet(at)
	fd.sessions()

	for _, n := range fd.w.Topology.Nodes {
		nd := fd.nodes[n.ID]
		if n.Offline && !n.Expired && !nd.loggedOut && !nd.tc.Polling() &&
			(held[n.ID] == nd.tc || slices.ContainsFunc(
				ops, func(o *op) bool { return o.client == nd.tc },
			)) {
			if nd.keyID != "" && !fd.authKeys[nd.keyID].gone {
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

	if len(fd.raceKeys) > 0 && uniform(fd.t, 6, "a raced key") == 0 {
		return fd.keyOp(fd.raceKeys[uniform(fd.t, len(fd.raceKeys), "raced key")].keyID)
	}

	if uniform(fd.t, 6, "the policy") == 0 {
		return fd.policyOp()
	}

	if uniform(fd.t, 12, "the sweep") == 0 {
		return fd.sweepOp()
	}

	if us := fd.w.Topology.Users; len(us) > 0 && uniform(fd.t, 6, "a user") == 0 {
		if len(fd.raceUsers) > 0 &&
			rapid.IntRange(0, 3).Draw(fd.t, "a user who logs in") > 0 {
			us = fd.raceUsers
		}

		return fd.userOp(us[uniform(fd.t, len(us), "user")])
	}

	ops := fd.nodeOps(n)

	return ops[uniform(fd.t, len(ops), "op")]()
}

// TestOrdersExplainReads: one order must explain every write and read. A GET
// that no longer finds a node and a later one that shows it again have none; the
// reverse has.
func TestOrdersExplainReads(t *testing.T) {
	const id types.NodeID = 7

	w := policymodel.World{}
	w.Topology.Users = []policymodel.User{{ID: 1, Name: "alice"}}
	w.Topology.Nodes = []policymodel.Node{{ID: id, User: 1}}

	fd := &frontDoor{w: w, nodes: map[types.NodeID]*fdNode{id: {name: "web"}}}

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

	for _, tt := range []struct {
		name string
		ops  []*op
		want bool
	}{
		{"gone, then there", []*op{deletion(1, 9), read(2, 3, gone), read(4, 5, there("web"))}, false},
		{"there, then gone", []*op{deletion(1, 9), read(2, 3, there("web")), read(4, 5, gone)}, true},
		{"gone before it was asked to go", []*op{read(1, 2, gone), deletion(3, 4)}, false},
		{"there after it went", []*op{deletion(1, 2), read(3, 4, there("web"))}, false},
		{"a new name, then the old", []*op{rename(1, 9), read(2, 3, there("db")), read(4, 5, there("web"))}, false},
		{"the old name, then the new", []*op{rename(1, 9), read(2, 3, there("web")), read(4, 5, there("db"))}, true},
		{"a name nobody gave", []*op{rename(1, 9), read(2, 3, there("n7"))}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, order, diffs := fd.explain(
				tt.ops,
				nil,
				func(*frontDoor, []func(*frontDoor) string) string { return "" },
			)
			assert.Equal(t, tt.want, order != nil, "%v", diffs)
		})
	}
}
