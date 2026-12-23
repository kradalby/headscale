package servertest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"pgregory.net/rapid"
	"tailscale.com/control/controlclient"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
)

// loginsAnswerTheirOwn is whether the server answers each of two operations
// at once on a machine as one order of them does. Today a login another one
// overtook is told the other's user, and one whose node is deleted under it
// ends in an error. The fixes change the login code on main first; they turn
// this with them. Until then a case that meets either is counted, not failed.
const loginsAnswerTheirOwn = false

// How a login of [frontDoor.raceLogins] identifies itself.
const (
	devBrowser = iota
	devKey
	devTaggedKey
)

var devHow = []string{"browser", "key", "tagged key"}

// devOp is an operation on a device several clients share: a login of one of
// them, or an administrator's deletion of the node victim.
type devOp struct {
	victim types.NodeID

	client int
	u      policymodel.User
	how    int
	// tags are the key's, or those a browser login asks for.
	tags []int
	key  string
	// keyID is key's ID.
	keyID string

	err  error
	told *persist.Persist
	// at is when it ran.
	at statemodel.Window
}

func (o *devOp) String() string {
	if o.victim != 0 {
		return "delete"
	}

	s := devHow[o.how]
	if o.how == devBrowser && len(o.tags) > 0 {
		s += " asking tags"
	}

	return s
}

// device is what a serial order of operations makes of the device: its nodes,
// numbered in the order they were made, and the node whose key each client
// holds.
type device struct {
	w     policymodel.World
	nodes map[types.NodeID]*fdNode
	from  map[int]types.NodeID
	made  types.NodeID
	// expires is node.expiry, zero for none.
	expires time.Duration
}

// deleted is how a login fails on a node deleted under it.
var deleted = regexp.MustCompile("node (not found|no longer exists)")

// devMachine is the device in the model.
const devMachine types.NodeID = 1

func (d *device) clone() device {
	c := *d
	c.w.Topology.Nodes = slices.Clone(d.w.Topology.Nodes)
	c.from = maps.Clone(d.from)
	c.nodes = map[types.NodeID]*fdNode{}

	for id, nd := range d.nodes {
		c.nodes[id] = &fdNode{
			Method:  nd.Method,
			KeyUser: nd.KeyUser,
			life:    nd.life,
		}
	}

	return c
}

// takes is the node a login takes over, 0 for a new one; false when it is
// refused.
func (d *device) takes(o *devOp) (types.NodeID, bool) {
	from := d.from[o.client]
	if o.how != devTaggedKey {
		fd := &frontDoor{w: d.w, nodes: d.nodes}

		return fd.takes(devMachine, o.u.ID, from, o.how == devKey), true
	}

	// A tagged key renews the tagged node its client is, or the only one, else
	// tags the machine's only node; of several it cannot say which.
	var tagged, owned []types.NodeID

	for _, n := range d.w.Topology.Nodes {
		if n.Tagged() {
			tagged = append(tagged, n.ID)
		} else {
			owned = append(owned, n.ID)
		}
	}

	switch {
	case slices.Contains(tagged, from):
		return from, true
	case len(tagged) == 1:
		return tagged[0], true
	case len(owned) > 1:
		return 0, false
	case len(owned) == 1:
		return owned[0], true
	}

	return 0, true
}

// run does o; it reports whether o is refused.
func (d *device) run(o *devOp) bool {
	if o.victim != 0 {
		had := len(d.w.Topology.Nodes)
		d.w.Topology.Nodes = slices.DeleteFunc(
			d.w.Topology.Nodes,
			func(n policymodel.Node) bool { return n.ID == o.victim },
		)
		d.release(o.victim)

		return len(d.w.Topology.Nodes) == had
	}

	id, ok := d.takes(o)
	if !ok {
		return true
	}

	if id == 0 {
		d.made++
		id = d.made
		d.nodes[id] = &fdNode{}
		d.w.Topology.Nodes = append(
			d.w.Topology.Nodes,
			policymodel.Node{ID: id, Device: devMachine},
		)
	}

	i := slices.IndexFunc(
		d.w.Topology.Nodes,
		func(n policymodel.Node) bool { return n.ID == id },
	)
	n, nd := &d.w.Topology.Nodes[i], d.nodes[id]

	switch {
	case o.how != devBrowser:
		nd.Method, nd.KeyUser = util.RegisterMethodAuthKey, o.u.ID
	case nd.Method == "" || n.Tagged():
		nd.Method, nd.KeyUser = util.RegisterMethodCLI, 0
		if o.u.OIDC() {
			nd.Method = util.RegisterMethodOIDC
		}
	}

	in := statemodel.Login{
		User: o.u.ID, KeyTagged: o.how == devTaggedKey,
		WasTagged: n.Tagged(), Tagged: len(o.tags) > 0,
	}
	if o.how != devBrowser {
		in.Key = keyID(o.keyID)
	}

	if d.expires > 0 {
		in.Expiry = statemodel.Expiry{Set: true, At: statemodel.Window{
			From: o.at.From.Add(d.expires), To: o.at.To.Add(d.expires),
		}}
	}

	nd.life.LoggedIn(in)

	// node.expiry is for "a node that registers without one", a tagged node
	// that keeps its lack of one too; a key that keeps it registers nothing.
	if o.how == devBrowser && !nd.life.Expiry.Set {
		nd.life.Expiry = in.Expiry
	}

	n.User, n.Tags = o.u.ID, o.tags

	d.release(id)
	d.from[o.client] = id

	return false
}

// release takes node id's key from the client that holds it.
func (d *device) release(id types.NodeID) {
	maps.DeleteFunc(d.from, func(_ int, n types.NodeID) bool { return n == id })
}

// devRun is the device of one [frontDoor.raceLogins].
type devRun struct {
	fd      *frontDoor
	at      string
	anchor  *TestClient
	clients []*TestClient
	model   device
	// ids are the server's IDs of the model's nodes; keys the auth keys made.
	ids  map[types.NodeID]types.NodeID
	keys []string
}

// TestRapidLoginsAtOnce holds two operations at once on one machine to the
// orders of them: what is stored, and what each client was told.
func TestRapidLoginsAtOnce(t *testing.T) {
	line, err := pollLoopLine()
	if err != nil {
		t.Fatal(err)
	}

	run := &fdRun{
		tally:    newFDTally(),
		loopLine: line,
		cells:    newFDCells(),
		seen:     map[string]bool{},
	}

	rapid.Check(t, func(rt *rapid.T) {
		policymodel.ClockCase(t, func() {
			tb := &caseTB{T: t, rt: rt}
			defer tb.end()

			ctx, cancel := context.WithCancel(context.Background())
			tb.ctx = ctx
			tb.Cleanup(cancel)

			opts := policymodel.DrawOptions(rt)
			fd := newFrontDoor(rt, tb, run, opts, false)
			fd.v2 = false // its writes are judged by the case's own nodes
			start := policymodel.Worlds().Draw(rt, "start")
			start.Topology.Nodes = nil

			// A login overtakes another where both can take one node, which a
			// tag its user may ask for makes: few policies drawn give one.
			if rapid.IntRange(0, 3).Draw(rt, "members own a tag") > 0 {
				start = start.Apply(policymodel.SetTagOwners{
					Tag:     0,
					Defined: true,
					Owners:  []policymodel.Sel{{Kind: policymodel.SelMember}},
				})
			}

			expires := rapid.SampledFrom([]time.Duration{0, 180 * 24 * time.Hour}).
				Draw(rt, "node.expiry")
			fd.boot(opts, false, WithNodeExpiry(expires))
			fd.begin(start)

			for i := range rapid.IntRange(1, 12).Draw(rt, "devices") {
				fd.raceLogins(fmt.Sprintf("device %d", i+1), expires)
			}

			fd.settle("the end")
		})
	})

	t.Log(run.tally)
}

// raceLogins has a device of its own, which clients logged in on before in
// any way, take two operations at once: logins of two of its clients, or a
// login and the deletion of a node. What the server holds after, and what it
// told each client, must be what one order of the two gives. The device goes
// with the step: what an order leaves needs no place in the case's model.
func (fd *frontDoor) raceLogins(at string, expires time.Duration) {
	if len(fd.w.Topology.Users) == 0 {
		return
	}

	r := &devRun{
		fd: fd, at: at, anchor: &TestClient{machineKey: key.NewMachine()},
		model: device{
			w:     fd.w,
			nodes: map[types.NodeID]*fdNode{},
			from:  map[int]types.NodeID{},

			expires: expires,
		},
		ids: map[types.NodeID]types.NodeID{},
	}
	r.model.w.Topology.Nodes = nil

	for range rapid.IntRange(0, 4).Draw(fd.t, "device history") {
		r.before()
	}

	a := r.login("a", -1)
	b := &devOp{}

	if held := r.model.w.Topology.Nodes; len(held) > 0 &&
		rapid.IntRange(0, 2).Draw(fd.t, "delete beside a login") == 2 {
		b.victim = held[uniform(fd.t, len(held), "victim")].ID
	} else {
		b = r.login("b", a.client)
	}

	// Both may be new clients, which take the next two places.
	r.clients = append(r.clients, make([]*TestClient, 2)...)

	ops := []func(){func() { r.do(a) }, func() { r.do(b) }}
	if rapid.Bool().Draw(fd.t, "b leads") {
		slices.Reverse(ops)
	}

	shape := fmt.Sprintf("logins at once: %s × %s", a, b)

	fd.racing = true
	fd.concurrently(at+": "+shape, nil, ops...)
	fd.racing = false

	r.judge(shape, a, b)
	r.end()
}

// before is one thing that happened on the device earlier: a login, or an
// administrator tagging one of its nodes.
func (r *devRun) before() {
	fd := r.fd

	if held := r.model.w.Topology.Nodes; len(held) > 0 &&
		rapid.IntRange(0, 3).Draw(fd.t, "tagged by an admin") == 3 {
		if t, ok := fd.definedTag(); ok {
			i := uniform(fd.t, len(held), "tag on")

			fd.mustAPI(
				r.at,
				http.MethodPost,
				fmt.Sprintf("/api/v1/node/%d/tags", r.ids[held[i].ID]),
				map[string]any{"tags": tagNames([]int{t})},
				nil,
			)

			held[i].Tags = []int{t}

			return
		}
	}

	o := r.login("earlier", -1)
	r.clients = append(r.clients, nil)
	r.do(o)
	r.judge("a login before", o)

	r.clients = slices.DeleteFunc(
		r.clients,
		func(tc *TestClient) bool { return tc == nil },
	)
}

// login draws a login of a client other than not, a new one's index being the
// first or second free place.
func (r *devRun) login(label string, not int) *devOp {
	fd := r.fd

	o := &devOp{client: rapid.IntRange(0, len(r.clients)).Draw(fd.t, label+": client")}
	if o.client == not {
		o.client = len(r.clients)
		if not == o.client {
			o.client++
		}
	}

	us := fd.w.Topology.Users
	o.u = us[uniform(fd.t, len(us), label+": user")]
	o.how = rapid.IntRange(devBrowser, devTaggedKey).Draw(fd.t, label+": how")

	t, defined := fd.definedTag()

	switch {
	case o.how == devTaggedKey && defined:
		o.tags = []int{t}
	case o.how == devTaggedKey, o.how == devBrowser && !fd.loginUser(o.u):
		o.how = devKey
	case o.how == devBrowser && rapid.Bool().Draw(fd.t, label+": asks tags"):
		v := policymodel.NewView(fd.w)

		var owned []int

		for t := range policymodel.Tags {
			if fd.w.Policy.DefinesTag(t) && v.UserOwnsTag(o.u.ID, t) {
				owned = append(owned, t)
			}
		}

		if len(owned) > 0 {
			o.tags = []int{owned[uniform(fd.t, len(owned), label+": asked tag")]}
		}
	}

	if o.how == devBrowser {
		return o
	}

	body := map[string]any{
		"reusable": true, "user": strconv.FormatUint(uint64(o.u.ID), 10),
	}
	if o.how == devTaggedKey {
		body["aclTags"] = tagNames(o.tags)
	}

	var out struct {
		PreAuthKey struct {
			ID  string `json:"id"`
			Key string `json:"key"`
		} `json:"preAuthKey"`
	}

	fd.mustAPI(r.at, http.MethodPost, "/api/v1/preauthkey", body, &out)
	r.keys = append(r.keys, out.PreAuthKey.ID)
	o.key, o.keyID = out.PreAuthKey.Key, out.PreAuthKey.ID

	return o
}

// do runs o at the server. It draws nothing and is safe beside another.
func (r *devRun) do(o *devOp) {
	fd := r.fd
	o.at.From = time.Now()

	defer func() { o.at.To = time.Now() }()

	if o.victim != 0 {
		o.err = fd.api(
			http.MethodDelete,
			fmt.Sprintf("/api/v1/node/%d", r.ids[o.victim]),
			nil,
			nil,
		)

		return
	}

	hi := &tailcfg.Hostinfo{
		BackendLogID: "frontdoor-device",
		Hostname:     "device",
		RequestTags:  tagNames(o.tags),
	}

	var approve func(string) error

	if o.how == devBrowser {
		approve = func(authID string) error { return r.approve(o.u, authID) }
	} else {
		hi.RequestTags = nil
	}

	if tc := r.clients[o.client]; tc != nil {
		ctx, cancel := context.WithTimeout(context.Background(), fdHang)
		defer cancel()

		o.err = tc.login(
			ctx,
			tc.Persist(),
			o.key,
			controlclient.LoginInteractive,
			hi,
			approve,
			false,
		)
		o.told = tc.told

		return
	}

	opts := []ClientOption{
		WithMachineOf(r.anchor),
		WithHostinfo(hi),
		WithUnknownClient(),
		WithUser(
			&types.User{},
		),
		WithoutNetmapHistory(),
		WithoutPoll(),
		WithAuthKey(o.key),
	}
	if approve != nil {
		opts = append(opts, WithInteractiveLogin(approve))
	}

	tc, err := TryNewClient(fd.tb, fd.srv, fmt.Sprintf("device-%d", o.client), opts...)
	r.clients[o.client], o.err, o.told = tc, err, tc.told
}

// approve completes the login authID as u, as [frontDoor.approveNow] does
// without its notes, which two at once would write.
func (r *devRun) approve(u policymodel.User, authID string) error {
	if !u.OIDC() {
		return r.fd.api(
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

	_, err = r.fd.srv.State().
		HandleNodeFromAuthPath(id, types.UserID(u.ID), nil, util.RegisterMethodOIDC)

	return err
}

// judge takes as the model the order of ops that gives what the server holds
// and answered.
func (r *devRun) judge(shape string, ops ...*devOp) {
	fd := r.fd

	orders := [][]*devOp{ops}
	if len(ops) == 2 {
		orders = append(orders, []*devOp{ops[1], ops[0]})
	}

	var (
		diffs []string
		known string
		left  device
	)

	for i, order := range orders {
		d := r.model.clone()
		refused := map[*devOp]bool{}

		for _, o := range order {
			refused[o] = d.run(o)
		}

		diff := r.stored(d)

		var fault string

		for _, o := range order {
			var ad string

			ad, fault = r.answer(d, o, refused[o], fault, len(ops) > 1)
			diff = append(diff, ad)
		}

		diff = slices.DeleteFunc(diff, func(s string) bool { return s == "" })

		switch {
		case len(diff) > 0:
			diffs = append(
				diffs,
				fmt.Sprintf("%s first: %s", order[0], strings.Join(diff, ", ")),
			)
		case fault == "":
			fd.run.tally.steps[fmt.Sprintf("%s, (%c) first", shape, 'a'+i)]++

			r.take(d)

			return
		case known == "":
			known, left = fault, d
			diffs = append(diffs, fmt.Sprintf("%s first: %s", order[0], fault))
		}
	}

	if known != "" && !loginsAnswerTheirOwn {
		fd.run.tally.steps["logins at once: open fault: "+strings.SplitN(known, ":", 2)[0]]++

		r.take(left)

		return
	}

	fd.t.Fatalf(
		"%s: %s: the device's nodes and the answers match no order: %s",
		r.at,
		shape,
		strings.Join(diffs, "; "),
	)
}

// answer is how the answer to o differs from the one of an order that left d.
// The differences [loginsAnswerTheirOwn] names come back in fault, which is
// kept from an earlier operation.
func (r *devRun) answer(
	d device,
	o *devOp,
	refuses bool,
	fault string,
	raced bool,
) (string, string) {
	if o.victim != 0 {
		if o.err != nil != refuses || refuses && !refused(o.err) {
			return fmt.Sprintf(
				"the deletion answers %v, refused %t",
				o.err,
				refuses,
			), fault
		}

		return "", fault
	}

	// overtaken: the other operation came after and took or deleted its node.
	overtaken := d.from[o.client] == 0
	name := fmt.Sprintf("the %s login of client %d as u%d", o, o.client, o.u.ID)

	switch {
	case refuses && o.told == nil && !errors.Is(o.err, errLoginStartedOver):
		return "", fault
	case refuses:
		return name + " is let in, not refused", fault
	case o.told == nil && raced && errors.Is(o.err, errLoginStartedOver) && overtaken:
		return "", fault
	case o.told == nil && raced && deleted.MatchString(o.err.Error()):
		return "", fmt.Sprintf("a login fails on a deleted node: %s: %v", name, o.err)
	case o.told == nil:
		return fmt.Sprintf("%s fails: %v", name, o.err), fault
	case o.err != nil && !overtaken:
		return fmt.Sprintf("%s is let in and then turned away: %v", name, o.err), fault
	}

	want := o.u.ID
	if len(o.tags) > 0 {
		want = types.TaggedDevices.ID
	}

	//nolint:gosec // small
	if got := uint(o.told.UserProfile.ID); got != want {
		said := fmt.Sprintf("%s is told it is user %d, not %d", name, got, want)
		if raced && overtaken && o.how == devBrowser {
			return "", "a login is told another's user: " + said
		}

		return said, fault
	}

	return "", fault
}

// stored is how the device's nodes at the server differ from d's.
func (r *devRun) stored(d device) []string {
	got := r.held()

	if len(got) != len(d.w.Topology.Nodes) {
		return []string{
			fmt.Sprintf("%d nodes, not %d", len(got), len(d.w.Topology.Nodes)),
		}
	}

	var out []string

	for i, n := range d.w.Topology.Nodes {
		nv := got[i]

		if id, ok := r.ids[n.ID]; ok && id != nv.ID() {
			out = append(out, fmt.Sprintf("n%d where n%d belongs", nv.ID(), id))
		}

		if tags := nv.Tags().AsSlice(); !slices.Equal(tags, tagNames(n.Tags)) {
			out = append(
				out,
				fmt.Sprintf("n%d has tags %v, not %v", nv.ID(), tags, tagNames(n.Tags)),
			)
		} else if !n.Tagged() && nv.UserID().Get() != n.User {
			out = append(
				out,
				fmt.Sprintf(
					"n%d is u%d's, not u%d's",
					nv.ID(),
					nv.UserID().Get(),
					n.User,
				),
			)
		}

		if nd := d.nodes[n.ID]; nv.RegisterMethod() != nd.Method ||
			nv.CreatedByUserID().Get() != nd.life.Login {
			out = append(out, fmt.Sprintf(
				"n%d registered by %s of u%d, not %s of u%d",
				nv.ID(),
				nv.RegisterMethod(),
				nv.CreatedByUserID().Get(),
				nd.Method,
				nd.life.Login,
			))
		}

		nd, row := d.nodes[n.ID], nv.AsStruct()

		if e := nd.life.Expiry.Diff(row.Expiry); e != "" {
			out = append(out, fmt.Sprintf("n%d expires %s", nv.ID(), e))
		}

		if ref := deref(row.AuthKeyID); ref != nd.life.AuthKey ||
			row.KeyExpiryDisabled != nd.life.NoExpiry {
			out = append(out, fmt.Sprintf(
				"n%d refers to key %d, key expiry off %t, not %d, %t",
				nv.ID(),
				ref,
				row.KeyExpiryDisabled,
				nd.life.AuthKey,
				nd.life.NoExpiry,
			))
		}

		for c, tc := range r.clients {
			if tc == nil || tc.told == nil {
				continue
			}

			holds := tc.told.PrivateNodeKey.Public() == nv.NodeKey()
			if holds != (d.from[c] == n.ID) {
				out = append(
					out,
					fmt.Sprintf("client %d holds n%d's key: %t", c, nv.ID(), holds),
				)
			}
		}
	}

	return out
}

// deref is what p points at, or the zero value.
func deref[T any](p *T) T {
	if p == nil {
		return *new(T)
	}

	return *p
}

// held is the device's nodes at the server, by ID.
func (r *devRun) held() []types.NodeView {
	var out []types.NodeView

	for _, nv := range r.fd.srv.State().Snapshot().ListNodes().All() {
		if nv.MachineKey() == r.anchor.MachineKey() {
			out = append(out, nv)
		}
	}

	slices.SortFunc(
		out,
		func(a, b types.NodeView) int { return int(a.ID()) - int(b.ID()) }, //nolint:gosec // small
	)

	return out
}

// take makes d the model, its nodes the server's in the order they were made.
func (r *devRun) take(d device) {
	r.model = d

	for i, nv := range r.held() {
		r.ids[d.w.Topology.Nodes[i].ID] = nv.ID()
	}
}

// end deletes the device, and the keys made for it.
func (r *devRun) end() {
	for _, nv := range r.held() {
		r.fd.mustAPI(
			r.at,
			http.MethodDelete,
			fmt.Sprintf("/api/v1/node/%d", nv.ID()),
			nil,
			nil,
		)
	}

	for _, id := range r.keys {
		r.fd.mustAPI(r.at, http.MethodDelete, "/api/v1/preauthkey?id="+id, nil, nil)
	}

	for _, tc := range r.clients {
		if tc != nil {
			tc.cleanupOnce()
		}
	}
}
