package servertest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"pgregory.net/rapid"
	"tailscale.com/control/controlclient"
)

// racer is one front-door write a race runs at once with another on one
// node, and what it does run alone.
type racer struct {
	name string
	// client is the client the racer speaks through, nil for an admin:
	// one client makes one request at a time.
	client *TestClient
	// keyed: the racer moves the node to a new node key; deletes: it may
	// delete the node; stale: it speaks under the node key held when the
	// race began.
	keyed, deletes, stale bool
	// reports: the racer is a client's report, which leaves its session be.
	reports bool
	run     func() error
	// serial is what running alone on w may leave, each with whether it
	// is refused; ran are the racers that ran before it.
	serial func(w policymodel.World, ran []*racer) []served
	// life is what running on w after ran makes of the node's life; nil
	// leaves it.
	life func(w policymodel.World, ran []*racer, l *statemodel.Life, during statemodel.Window)
	// done records the client's side once the race ended with err.
	done func(err error)
}

// served is a world a serial order leaves and whether the racer was
// refused in it.
type served struct {
	w       policymodel.World
	refused bool
}

// racers are the writes that can race on n: its admin's expiry and
// deletion, its client's logout and login with its key, and a logout an
// earlier request of its machine still carries (a delayed or replayed
// one, under the node key the client held when the race began).
func (fd *frontDoor) racers(at string, n policymodel.Node) []*racer {
	nd := fd.nodes[n.ID]
	id := n.ID
	path := fmt.Sprintf("/api/v1/node/%d", id)

	present := func(w policymodel.World) (policymodel.Node, bool) { return w.Topology.Node(id) }

	// A logout expires the node, an ephemeral one is deleted, expired or
	// not (DECISIONS.md); one of a node gone or no longer under the key it
	// names changes nothing and succeeds (the key is reported expired).
	logout := func(stale bool) func(policymodel.World, []*racer) []served {
		return func(w policymodel.World, ran []*racer) []served {
			m, ok := present(w)
			if !ok ||
				stale &&
					slices.ContainsFunc(ran, func(r *racer) bool { return r.keyed }) {
				return []served{{w: w}}
			}

			gone := served{w: w.Apply(policymodel.Leave{ID: id})}

			switch {
			case nd.Ephemeral:
				return []served{gone}
			case m.Expired:
				return []served{{w: w}}
			}

			return []served{{w: w.Apply(policymodel.SetExpired{ID: id, Expired: true})}}
		}
	}

	out := []*racer{
		{
			name: "an admin's expiry",
			life: expiring,
			run:  func() error { return fd.api(http.MethodPost, path+"/expire", map[string]any{}, nil) },
			serial: func(w policymodel.World, _ []*racer) []served {
				if _, ok := present(w); !ok {
					return []served{{w: w, refused: true}}
				}

				return []served{
					{w: w.Apply(policymodel.SetExpired{ID: id, Expired: true})},
				}
			},
		},
		{
			name:    "an admin's deletion",
			deletes: true,
			run:     func() error { return fd.api(http.MethodDelete, path, nil, nil) },
			serial: func(w policymodel.World, _ []*racer) []served {
				if _, ok := present(w); !ok {
					return []served{{w: w, refused: true}}
				}

				return []served{{w: w.Apply(policymodel.Leave{ID: id})}}
			},
		},
	}

	pending := !n.Pending

	out = append(out, &racer{
		name: "an admin's decision on its device",
		run:  func() error { return fd.writePending(id, pending) },
		serial: func(w policymodel.World, _ []*racer) []served {
			if _, ok := present(w); !ok {
				return []served{{w: w, refused: true}}
			}

			return []served{
				{w: w.Apply(policymodel.SetPending{ID: id, Pending: pending})},
			}
		},
	})

	if n.Expired || nd.loggedOut {
		return out
	}

	ctx := context.Background()

	eps := fdEndpoints[rapid.IntRange(0, len(fdEndpoints)-1).Draw(fd.t, "raced endpoints")]

	out = append(out, &racer{
		name:    "the client's report of its endpoints",
		client:  nd.tc,
		reports: true,
		run: func() error {
			ctx, cancel := context.WithTimeout(ctx, fdHang)
			defer cancel()

			nd.tc.Direct().SetEndpoints(eps)

			// The client reads the refusal's status from its text alone.
			err := nd.tc.Direct().SendUpdate(ctx)
			if err != nil && strings.Contains(err.Error(), "404") {
				return &fdRefusalError{
					method: "map",
					path:   "endpoints",
					status: http.StatusNotFound,
					msg:    []byte(err.Error()),
				}
			}

			return err
		},
		serial: func(w policymodel.World, _ []*racer) []served {
			_, ok := present(w)

			return []served{{w: w, refused: !ok}}
		},
		life: func(_ policymodel.World, _ []*racer, l *statemodel.Life, _ statemodel.Window) {
			l.Endpoints = addrPorts(eps)
		},
		done: func(err error) {
			if err == nil {
				fd.heard(id)
			}
		},
	})

	out = append(out, &racer{
		name:    "the client's logout",
		client:  nd.tc,
		deletes: nd.Ephemeral,
		run: func() error {
			ctx, cancel := context.WithTimeout(ctx, fdHang)
			defer cancel()

			return nd.tc.LogoutAndDisconnect(ctx)
		},
		serial: logout(false),
		life:   loggingOut(id, false),
		done: func(err error) {
			if err == nil {
				nd.loggedOut = true
			}
		},
	})

	held, hi := nd.tc.Persist(), fd.hostinfo(n, true)

	out = append(out, &racer{
		name:    "a stale logout",
		deletes: nd.Ephemeral,
		stale:   true,
		run: func() error {
			stale, err := nd.tc.newDirect(held, "", hi)
			if err != nil {
				return err
			}
			defer stale.Close()

			ctx, cancel := context.WithTimeout(ctx, fdHang)
			defer cancel()

			return stale.TryLogout(ctx)
		},
		serial: logout(true),
		life:   loggingOut(id, true),
	})

	if nd.Key != "" && nd.reusable && fd.keySpeaksFor(n) {
		edits := fd.keyLoginEdits(n)
		tagGone := fd.keyTagGone(nd)
		login := fd.keyLoginOf(
			n,
			slices.ContainsFunc(
				edits,
				func(e policymodel.Edit) bool { _, ok := e.(policymodel.Retag); return ok },
			),
		)

		out = append(out, &racer{
			name:   "a login with its key",
			client: nd.tc,
			keyed:  true,
			life: func(w policymodel.World, _ []*racer, l *statemodel.Life, _ statemodel.Window) {
				if m, ok := w.Topology.Node(id); ok {
					in := login
					in.WasExpired = m.Expired
					was := l.Expiry
					l.LoggedIn(in)

					if m.Expired && in.WasTagged && in.Tagged {
						l.Expiry = was
						l.Expiry.OrNone = true
					}
				}
			},
			run: func() error {
				ctx, cancel := context.WithTimeout(ctx, fdHang)
				defer cancel()

				err := nd.tc.Login(
					ctx,
					nd.tc.Persist(),
					nd.Key,
					controlclient.LoginInteractive,
					fd.hostinfo(n, true),
					nil,
				)

				// The register answers the refusal in its body, not its
				// status: held to the one a key whose tag the policy
				// dropped gets, it is a 4xx.
				if tagGone && err != nil &&
					strings.Contains(err.Error(), "non-existent tag") {
					return &fdRefusalError{
						method: "login",
						path:   "key",
						status: http.StatusBadRequest,
						msg:    []byte(err.Error()),
					}
				}

				return err
			},
			serial: func(w policymodel.World, _ []*racer) []served {
				if tagGone {
					return []served{{w: w, refused: true}}
				}

				return []served{{w: w.Apply(edits...)}}
			},
			done: func(err error) {
				switch {
				case tagGone && err != nil:
					fd.made("Login with a key whose tag is gone", "refused")

					// The refused login dropped its stream, as in relogin.
					if !n.Offline {
						fd.connect(at, n.ID)
					}
				case err == nil:
					fd.keyLoggedIn(at, n)
				}
			},
		})
	}

	return out
}

// modelled reports whether the model carries every order of a and b: a
// login with the node's key once the node is gone registers a new
// node, under an ID the model cannot name.
func modelled(a, b *racer) bool {
	return (!a.keyed || !b.deletes) && (!b.keyed || !a.deletes)
}

// race runs two writes to one node at once, under the case's schedule,
// with reads of the node lists beside them. The server must end in a
// world some serial order of the two leaves, each refusal one that order
// gives, a 4xx. Every read must show a world some prefix of such an
// order leaves.
//
//nolint:gocyclo // one branch per pair of writes the model orders
func (fd *frontDoor) race(at string) {
	fd.run.tally.steps[stepNames[stepRace]]++

	n, ok := fd.pick("racer", func(policymodel.Node, *fdNode) bool { return true })
	if !ok {
		fd.run.tally.steps[stepNames[stepRace]+" (no node)"]++

		return
	}

	all := fd.racers(at, n)
	a := all[uniform(fd.t, len(all), "racer a")]
	b := all[uniform(fd.t, len(all), "racer b")]

	// A login that re-keys the node beside a request its old key still
	// carries is the one pairing in which a racer's key goes stale; drawn
	// evenly it is two pairs of the most racers, so it is drawn on its own.
	keyed := slices.IndexFunc(all, func(r *racer) bool { return r.keyed })
	stale := slices.IndexFunc(all, func(r *racer) bool { return r.stale })

	if keyed >= 0 && stale >= 0 && rapid.Bool().Draw(fd.t, "stale beside a re-key") {
		a, b = all[keyed], all[stale]
		if rapid.Bool().Draw(fd.t, "stale drawn first") {
			a, b = b, a
		}
	}

	shape := stepNames[stepRace] + ": " + a.name + " × " + b.name

	switch {
	case a.client != nil && a.client == b.client:
		fd.run.tally.steps[shape+" (one client)"]++

		return
	case !modelled(a, b):
		fd.run.tally.steps[shape+" (left out: a new node)"]++

		return
	}

	base := fd.w

	var orders []fdOrder

	rs := [2]*racer{a, b}

	for _, o := range [][2]int{{0, 1}, {1, 0}} {
		for _, first := range rs[o[0]].serial(base, nil) {
			for _, second := range rs[o[1]].serial(first.w, []*racer{rs[o[0]]}) {
				var refused [2]bool

				refused[o[0]], refused[o[1]] = first.refused, second.refused

				orders = append(orders, fdOrder{
					name:    fmt.Sprintf("%s (%c) first", rs[o[0]].name, 'a'+o[0]),
					w:       second.w,
					mid:     first.w,
					refused: refused,
					id:      n.ID,
					ran:     []*racer{rs[o[0]], rs[o[1]]},
					worlds:  []policymodel.World{base, first.w},
					skipped: []bool{first.refused, second.refused},
				})
			}
		}
	}

	reads := rapid.IntRange(0, 3).Draw(fd.t, "reads")
	plan := make([]int, reads)

	for i := range plan {
		plan[i] = rapid.IntRange(0, len(fdReads)-1).Draw(fd.t, "read")

		if fdReads[plan[i]].v2 {
			fd.v2Token()
		}
	}

	var (
		errs [2]error
		got  []fdRead
	)

	ops := []func(){
		func() { errs[0] = a.run() },
		func() { errs[1] = b.run() },
	}

	// The schedule starts ops in order and shrinks toward the first
	// finishing first; which write leads is a draw of its own, so each
	// order of a pair is as likely.
	if rapid.Bool().Draw(fd.t, "b leads") {
		ops[0], ops[1] = ops[1], ops[0]
	}

	if reads > 0 {
		ops = append(ops, func() {
			for _, r := range plan {
				got = append(got, fd.read(fdReads[r], n.ID))
			}
		})
	}

	before := fd.nodes[n.ID].life
	during := statemodel.Window{From: time.Now()}
	fd.racing = true
	fd.concurrently(at+": "+shape, nil, ops...)

	during.To = time.Now()

	fd.quiet(at)

	for i, r := range rs {
		if errs[i] != nil && !refused(errs[i]) {
			fd.t.Fatalf("%s: n%d: %s, racing, failed: %v", at, n.ID, r.name, errs[i])
		}
	}

	// The client's side first: a key login that takes a tagged node back
	// makes it permanent, which the order's comparison reads.
	_, held := fd.srv.State().Snapshot().GetNode(n.ID)

	for i, r := range rs {
		if r.done != nil && held {
			r.done(errs[i])
		}
	}

	// A refused login's client came back once the server was quiet: its
	// session is open when its poll is at rest.
	fd.quiet(at)

	// A client's logout ends its session, its login with a key starts
	// one; a refused login's client came back (done).
	online := !n.Offline

	for i, r := range rs {
		if r.client != nil && !r.reports && errs[i] == nil {
			online = r.keyed
		}
	}

	fd.racing = false

	if held {
		for i := range orders {
			orders[i].life = fd.raced(before, orders[i], during)
		}
	}

	won := fd.order(at, n.ID, orders, [2]bool{errs[0] != nil, errs[1] != nil}, online)

	var seen []policymodel.World

	seen = append(seen, base)
	for _, o := range orders {
		seen = append(seen, o.mid, o.w)
	}

	// A read during the race may come before or after the collector takes
	// a bystander.
	for _, w := range slices.Clone(seen) {
		seen = append(seen, fd.keepCollected(w, n.ID))
	}

	for _, r := range got {
		fd.judgeRead(at, r, seen)
	}

	fd.run.tally.steps[shape+", "+won]++

	// A login that lands before the expiry, or an expiry of an expired
	// router still polling (unexpired at the write's instant), elects its
	// node for a moment; it then holds routes the history never saw it take.
	fd.strand()
}

// keepCollected takes from w, an order drawn from the world before the
// race, the nodes but id the collector took from the model meanwhile: the
// quiet after a race moves the clock.
func (fd *frontDoor) keepCollected(
	w policymodel.World,
	id types.NodeID,
) policymodel.World {
	for _, n := range w.Topology.Nodes {
		if _, held := fd.w.Topology.Node(
			n.ID,
		); !held && n.ID != id &&
			fd.nodes[n.ID] == nil {
			w = w.Apply(policymodel.Leave{ID: n.ID})
		}
	}

	return w
}

// fdOrder is a serial order of a race: the world it leaves, the one
// between its writes, and which of the two writes it refuses.
type fdOrder struct {
	name    string
	w, mid  policymodel.World
	refused [2]bool
	// id is the node raced on; ran the racers in order, each with the
	// world it ran in and whether it was refused; life what that leaves.
	id      types.NodeID
	ran     []*racer
	worlds  []policymodel.World
	skipped []bool
	life    statemodel.Life
}

// order takes as the model the order whose answers the writes got and
// whose node id the server holds, with the node online as its client's
// side left it, and fails when none is.
func (fd *frontDoor) order(
	at string,
	id types.NodeID,
	orders []fdOrder,
	refused [2]bool,
	online bool,
) string {
	nv, held := fd.srv.State().Snapshot().GetNode(id)

	// Whether an order expired the node on the way, revoking its SSH
	// approvals, its end state does not tell.
	fd.sshDoubt(id)

	var diffs []string

	for _, o := range orders {
		// The quiet after the race ran the sweep on the model before it;
		// the order, drawn from that world, runs it too.
		if fd.sched != nil {
			o.w.Now = fd.w.Now
			o.w = o.w.Apply(policymodel.Sweep{})
		}

		o.w = fd.keepCollected(o.w, id)

		// Each answer must be the one the order gives: a write whose
		// effect the other made first is refused, as it is alone.
		if refused != o.refused {
			diffs = append(
				diffs,
				fmt.Sprintf("%s: refuses %v, not %v", o.name, o.refused, refused),
			)

			continue
		}

		_, ok := o.w.Topology.Node(id)

		switch {
		case ok != held:
			diffs = append(diffs, fmt.Sprintf("%s: the node held %t", o.name, held))

			continue
		case !ok:
			fd.setWorld(o.w)
			fd.drop(id)

			return o.name
		}

		w := o.w.Apply(policymodel.SetOnline{ID: id, Online: online})
		n, _ := w.Topology.Node(id)

		if d := statemodel.NodeDiff(
			nv.AsStruct(),
			w,
			n,
			fd.nodes[id].Joined,
			fd.lifeOf(n, o.life),
		); d != "" {
			diffs = append(diffs, o.name+": "+d)

			continue
		}

		fd.setWorld(w)
		fd.nodes[id].life = o.life

		return o.name
	}

	fd.t.Fatalf(
		"%s: n%d after the race matches no order of it: %s",
		at,
		id,
		strings.Join(diffs, "; "),
	)

	return ""
}

// fdReadKind is a GET of nodes on one API version: a list, or one node.
type fdReadKind struct {
	name, path string
	// one reads the node alone; list is the JSON key of the list.
	one  bool
	list string
	// expiry is the JSON key of a node's expiry; off, of the switch that
	// turns it off where the expiry shows beside it.
	expiry, off string
	v2          bool
}

var fdReads = []fdReadKind{
	{
		name:   "v0 list",
		path:   "/api/headscale/v0/nodes?pageSize=1000",
		list:   "nodes",
		expiry: "expiry",
	},
	{
		name:   "v0 node",
		path:   "/api/headscale/v0/nodes/%d",
		one:    true,
		expiry: "expiry",
	},
	{
		name:   "v1 list",
		path:   "/api/v1/node",
		list:   "nodes",
		expiry: "expiry",
	},
	{
		name:   "v1 node",
		path:   "/api/v1/node/%d",
		one:    true,
		list:   "node",
		expiry: "expiry",
	},
	{
		name:   "v2 list",
		path:   "/api/v2/tailnet/-/devices",
		list:   "devices",
		expiry: "expires",
		off:    "keyExpiryDisabled",
		v2:     true,
	},
	{
		name:   "v2 device",
		path:   "/api/v2/device/%d",
		one:    true,
		expiry: "expires",
		off:    "keyExpiryDisabled",
		v2:     true,
	},
}

// fdRead is what one read showed: each node listed and whether it was
// expired when read; for a read of one node, that node or none.
type fdRead struct {
	kind  fdReadKind
	id    types.NodeID
	nodes map[types.NodeID]bool
}

// read GETs kind; a read of one node reads id.
func (fd *frontDoor) read(kind fdReadKind, id types.NodeID) fdRead {
	path := kind.path
	if kind.one {
		path = fmt.Sprintf(path, id)
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fd.srv.URL+path, nil)
	if err != nil {
		fd.t.Fatalf("%s: %v", kind.name, err)
	}

	bearer := fd.apiKey
	if kind.v2 {
		bearer = fd.v2token
	}

	req.Header.Set("Authorization", "Bearer "+bearer)

	resp, err := fd.http.Do(req)
	if err != nil {
		fd.t.Fatalf("%s: %v", kind.name, err)
	}
	defer resp.Body.Close()

	msg, err := io.ReadAll(resp.Body)
	if err != nil {
		fd.t.Fatalf("%s: %v", kind.name, err)
	}

	now := time.Now()
	out := fdRead{kind: kind, id: id, nodes: map[types.NodeID]bool{}}

	err = fd.answer(http.MethodGet, path, resp.StatusCode, msg)

	switch {
	case kind.one && refused(err) && resp.StatusCode == http.StatusNotFound:
		return out
	case err != nil:
		fd.t.Fatalf("%s: a read is refused: %v", kind.name, err)
	}

	var rows []map[string]any

	switch {
	case kind.one && kind.list != "":
		var body map[string]map[string]any

		err = json.Unmarshal(msg, &body)
		rows = []map[string]any{body[kind.list]}
	case kind.one:
		var body map[string]any

		err = json.Unmarshal(msg, &body)
		rows = []map[string]any{body}
	default:
		var body map[string][]map[string]any

		err = json.Unmarshal(msg, &body)
		rows = body[kind.list]
	}

	if err != nil {
		fd.t.Fatalf("%s: %v: %s", kind.name, err, msg)
	}

	for _, row := range rows {
		s, _ := row["id"].(string)

		nid, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			fd.t.Fatalf("%s: a node's id %q: %v", kind.name, s, err)
		}

		if _, dup := out.nodes[types.NodeID(nid)]; dup {
			fd.t.Fatalf("%s lists n%d twice: %s", kind.name, nid, msg)
		}

		expired := false

		if e, ok := row[kind.expiry].(string); ok && row[kind.off] != true {
			t, err := time.Parse(time.RFC3339Nano, e)
			if err != nil {
				fd.t.Fatalf("%s: n%d's expiry %q: %v", kind.name, nid, e, err)
			}

			expired = !t.After(now)
		}

		out.nodes[types.NodeID(nid)] = expired
	}

	return out
}

// judgeRead holds a read to the worlds the race passed through: it shows
// one of them.
func (fd *frontDoor) judgeRead(at string, r fdRead, seen []policymodel.World) {
	shown := func(w policymodel.World) map[types.NodeID]bool {
		m := map[types.NodeID]bool{}

		for _, n := range w.Topology.Nodes {
			if !r.kind.one || n.ID == r.id {
				m[n.ID] = n.Expired
			}
		}

		return m
	}

	for _, w := range seen {
		if maps.Equal(shown(w), r.nodes) {
			fd.run.tally.steps["race read: "+r.kind.name]++

			return
		}
	}

	var want []string
	for _, w := range seen {
		want = append(want, fmt.Sprint(shown(w)))
	}

	fd.t.Fatalf(
		"%s: %s showed %v, which no order of the race passed through: %s",
		at,
		r.kind.name,
		r.nodes,
		strings.Join(slices.Compact(want), " "),
	)
}

// A race left 10.0.0.0/24's routers expired or waiting for approval: the
// admin's expiry of an expired router with a live session made it, at the
// write's instant, the oldest available one, and its deletion then handed
// the route to the lowest healthy router. The history saw neither commit,
// so the route is the history's to say; a waiting device serves none.
func TestStrandWaitingDeviceServesNoRoute(t *testing.T) {
	r := slices.Index(policymodel.Prefixes, netip.MustParsePrefix("10.0.0.0/24"))
	router := func(id types.NodeID) policymodel.Node {
		return policymodel.Node{ID: id, Announced: []int{r}, Approved: []int{r}}
	}

	expired, waiting := router(2), router(4)
	expired.Expired, expired.Offline = true, true
	waiting.Pending = true

	fd := &frontDoor{unheld: map[netip.Prefix]bool{}}
	fd.w.Topology.Nodes = []policymodel.Node{expired, waiting}

	fd.strand()

	if !fd.unheld[policymodel.Prefixes[r]] {
		t.Fatalf("10.0.0.0/24 judged with no router able to take it: %v", fd.unheld)
	}
}
