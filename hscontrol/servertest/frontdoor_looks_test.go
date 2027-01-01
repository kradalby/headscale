package servertest

import (
	"fmt"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// The report of a client writes all that the client is, so what a login left wrong of that
// is gone once the client has reported again, which it does at once. So its client waits
// until all else that runs has ended, and then somebody looks at the node.

// fdLooks is that somebody did.
const fdLooks = "a look at a node before its client reports"

// looksBeforeReports draws that one of the logins among ops is looked at so.
func (fd *frontDoor) looksBeforeReports(ops []*op) {
	// A client that had a node before may have named its own since.
	for _, nd := range fd.nodes {
		nd.life.Home = 0
	}

	if len(ops) < 2 { //nolint:mnd // something beside it
		return
	}

	news := fd.aims && fd.aim == fdNewsBeside

	for _, o := range ops {
		l := o.login
		if l == nil || l.pauses != nil || o.after != nil ||
			!news && uniform(fd.t, 2, "its client reports late") == 0 {
			continue
		}

		var beside []*op

		for _, p := range ops {
			if p == o {
				continue
			}

			// One that waits for the login is not over before it.
			if p.after == o {
				beside = nil

				break
			}

			if p.over == nil {
				p.over = make(chan struct{})
			}

			beside = append(beside, p)
		}

		if len(beside) == 0 {
			continue
		}

		l.parts = true
		l.pauses = func() {
			over := func() bool {
				return !slices.ContainsFunc(
					beside,
					func(p *op) bool { return !p.isOver() },
				)
			}
			fd.letGo("a client reports late", over)

			if over() {
				fd.looksAt(l, beside)
			}
		}

		return
	}
}

// looksAt notes what the server holds of the node that l was let in on, once those beside
// it are over.
func (fd *frontDoor) looksAt(l *loginOp, beside []*op) {
	look := &op{
		name: fdLooks, turn: l.op.turn, unsure: l.op.unsure, machine: l.op.machine,
		newDevice: l.op.machine == 0,
	}
	look.starts()

	k := l.client.told.PrivateNodeKey.Public()
	nv, there := fd.srv.State().GetNodeByNodeKey(k)

	row := ""
	if there && fd.faults == nil {
		row = statemodel.RowDiff(fd.srv.State(), nv)
	}

	look.apply = func(m *frontDoor) func(*frontDoor) string {
		m.counts(fdLooks)

		n, held := m.holder(k)
		d := ""

		switch {
		case held != there:
			d = fmt.Sprintf("the node is there %t, not %t", there, held)
		case held && nv.ID() != n.ID:
			d = fmt.Sprintf("the key is of n%d, not n%d", nv.ID(), n.ID)
		case held:
			d = statemodel.Reported(nv.AsStruct(), m.w, n, m.Life(n.ID))
		}

		if d == "" && row != "" {
			d = "its row differs from memory: " + row
		}

		return func(*frontDoor) string {
			if d == "" {
				return ""
			}

			return fmt.Sprintf(
				"before the client under %s reports: %s",
				k.ShortString(),
				d,
			)
		}
	}
	look.ends()

	// The server may still be at a write whose client is gone: its row is there before
	// memory has it, and it is the same once that is done.
	if row != "" && slices.ContainsFunc(beside, func(p *op) bool { return p.lost }) {
		fd.letGo("a write goes on without its client", func() bool {
			row = ""
			if nv, there := fd.srv.State().GetNodeByID(nv.ID()); there {
				row = statemodel.RowDiff(fd.srv.State(), nv)
			}

			return row == ""
		})
	}

	// The report after it is sent at a turn of its own, as after a login that nobody
	// looks at ([loginOp.toldAt]).
	l.op.turn.Add(1)

	if r := l.op.then; r != nil {
		r.starts()
	}

	l.looks = look
}

// TestALookWaitsForAWriteWithoutItsClient: a row that differs from memory is that write's
// only if the two are the same in the end.
func TestALookWaitsForAWriteWithoutItsClient(t *testing.T) {
	srv := NewServer(t)
	says := (&frontDoor{}).hostinfo(policymodel.Node{}, true)
	tc := NewClient(t, srv, "n", WithHostinfo(says), WithoutPoll())
	k := tc.Persist().PrivateNodeKey.Public()

	nv, ok := srv.State().GetNodeByNodeKey(k)
	require.True(t, ok)

	id := nv.ID()
	stores := func(name string) {
		assert.NoError(t, srv.State().DB().DB.Exec(
			"UPDATE nodes SET given_name = ? WHERE id = ?",
			name,
			id.Uint64(),
		).Error)
	}

	for _, tt := range []struct {
		name            string
		lost, ends, red bool
	}{
		{"it ends", true, true, false},
		{"it never ends", true, false, true},
		{"every client has its answer", false, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fd := &frontDoor{srv: srv, sched: policymodel.NewSchedule(nil)}
			l := &loginOp{client: tc, op: &op{turn: &atomic.Int64{}}}

			stores("another")

			var ended atomic.Bool

			defer util.SetYield(func(string) {
				if tt.ends && inCall("(*frontDoor).letGo(") && !ended.Swap(true) {
					stores(nv.GivenName())
				}
			})()

			fd.looksAt(l, []*op{{}, {lost: tt.lost}})

			nd := &fdNode{tc: tc}
			nd.life.Unsaid = map[string]string{"Host": "", "Endpoints": "", "CapVer": ""}
			m := &frontDoor{
				order: true,
				keys:  map[types.NodeID]fdKeys{id: {node: k, disco: nv.DiscoKey()}},
				nodes: map[types.NodeID]*fdNode{id: nd},
			}
			m.w.Topology.Nodes = []policymodel.Node{{ID: id}}

			d := l.looks.apply(m)(m)
			if tt.red {
				assert.Contains(t, d, "its row differs from memory: ")
			} else {
				assert.Empty(t, d)
			}
		})
	}
}

// fdStoresLogin is a login that the node of a client that runs is renewed by, and is being
// stored: what its client reports now is in memory already, and the login did not see it.
var fdStoresLogin = fdMoment{
	name: "the login of a node that runs is being stored", point: "db: commit",
	calls: []string{"(*State).writeLogin("},
}

// fdNewsBeside is a report that says what a login does not, beside one of the same node. It
// stays, whichever of the two came first, until the client reports again.
const fdNewsBeside = "a report of news beside a login of its node"

// newsBeside draws such a race.
func (fd *frontDoor) newsBeside(at string) ([]*op, policymodel.Node) {
	if !fd.comes(12, fdNewsBeside) {
		return nil, policymodel.Node{}
	}

	n, ok := fd.pick("has news", func(n policymodel.Node, _ *fdNode) bool {
		u, owned := fd.w.Topology.User(n.User)

		return owned && !n.Tagged() && fd.keeps(n) && fd.loginUser(u)
	})
	if !ok {
		return nil, n
	}

	u, _ := fd.w.Topology.User(n.User)

	var l *loginOp

	// A login with a key says more of the client than one in a browser.
	if rapid.Bool().Draw(fd.t, "with a key") {
		l = fd.sureLogin(at, n, u)
	} else {
		fd.inBrowser = &u
		l = fd.loginOf(at, n, nil, true)
		fd.inBrowser = nil
	}

	// It may take time, and the collector the node.
	if fd.collectible(n.ID) {
		return nil, n
	}

	heard := key.NewDisco().Public()
	news := fd.newsOp(n, heard, l.key == nil)

	for _, o := range []*op{l.op, news} {
		o.machine, o.node = n.Machine(), n.ID
	}

	if uniform(fd.t, 4, "at whichever moment") > 0 {
		fd.comesAt(&fdStoresLogin, l.op, news, func() bool {
			// Its row waits for the login.
			nv, there := fd.srv.State().GetNodeByID(n.ID)

			return news.isOver() || there && nv.DiscoKey() == heard
		})
	}

	fd.run.tally.step(fmt.Sprintf("%s: in a browser %t", fdNewsBeside, l.key == nil))

	return []*op{l.op, news}, n
}

// newsOp is a report of n's client of new endpoints, disco key and home region, and of other routes
// if routes says so.
func (fd *frontDoor) newsOp(
	n policymodel.Node,
	disco key.DiscoPublic,
	routes bool,
) *op {
	id, tc := n.ID, fd.nodes[n.ID].tc

	eps := fdEndpoints[uniform(fd.t, len(fdEndpoints), "new endpoints")]
	home := tailcfg.DERPRegionID(1 + uniform(fd.t, 3, "a new home"))
	said := n

	if routes {
		r := uniform(fd.t, len(policymodel.Prefixes), "a new route")
		said.Announced = policymodel.Without(n.Announced, []int{r})

		if len(said.Announced) == len(n.Announced) {
			said.Announced = append(slices.Clone(n.Announced), r)
			slices.Sort(said.Announced)
		}
	}

	hi := fd.loginHostinfo(said, fd.nodes[id].asked)

	return fd.saysOp(
		"a report", id, tc, fd.keys[id].node,
		func() {
			tc.says(hi)
			tc.Direct().SetEndpoints(eps)
			tc.Direct().SetNetInfo(&tailcfg.NetInfo{PreferredDERP: home})
			tc.discoKey = disco
			tc.Direct().SetDiscoPublicKey(disco)
		},
		func(m *frontDoor, id types.NodeID, _ statemodel.Window) {
			m.nodes[id].life.Endpoints, m.nodes[id].life.Home = addrPorts(eps), home

			is, _ := m.w.Topology.Node(id)
			if !slices.Equal(is.Announced, said.Announced) {
				m.editModel(policymodel.Announce{
					ID: id, Routes: said.Announced,
					Withdrawn: policymodel.Without(is.Announced, said.Announced),
				})
			}
		},
	)
}
