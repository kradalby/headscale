package servertest

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"pgregory.net/rapid"
)

// A user's device whose client asks for tags its user may not give is nobody's to the
// policy, though it lists what its user's devices list (node-filter-ask and
// node-peers-ask captures). It stays so until the ask changes, a login or an
// administrator's tags. What it is then the judges of the served world say; the pieces
// here take it there and back, and count both.

const (
	fdRefused = "a refused ask: "

	refusedBegins  = "begins"
	refusedAgain   = "another refused one"
	refusedDropped = "ends, dropped"
	refusedAllowed = "ends, allowed"
	refusedLogin   = "ends, a login"
	refusedTagged  = "ends, an administrator's tags"

	refusedServes = "serves a route that its user may"
)

// fdRefusals are what becomes of a refused ask, each alone and in a race.
var fdRefusals = []string{
	refusedBegins,
	refusedAgain,
	refusedDropped,
	refusedAllowed,
	refusedLogin,
	refusedTagged,
}

// fdRefusedMeets are what a policy that names its user no longer says of a device
// whose key works.
var fdRefusedMeets = []string{"filters", "SSH", "node attributes", "peers of others"}

// counts notes step, of an order once it is the one that happened.
func (fd *frontDoor) counts(step string) {
	if fd.order {
		fd.steps = append(fd.steps, step)
	} else {
		fd.run.tally.step(step)
	}
}

// refusal has the policy take node id for nobody's, or for its user's again, and
// counts how that came.
func (fd *frontDoor) refusal(id types.NodeID, refused bool, how string) {
	n, ok := fd.w.Topology.Node(id)
	if !ok || !refused && !n.Refused {
		return
	}

	fd.editModel(policymodel.SetRefused{ID: id, Refused: refused})

	place := "alone: "
	if fd.crowded {
		place = "in a race: "
	}

	fd.counts(fdRefused + place + how)
}

// leavesRefusal prepares n, a refused device, for another ask: often its key works, as
// only then the policy tells it from its user's, and the policy names its user. What
// everybody is served then is judged at once: the ask that follows ends it.
func (fd *frontDoor) leavesRefusal(at string, n policymodel.Node) {
	tc := fd.nodes[n.ID].tc

	if fd.expired(n) && uniform(fd.t, 4, "expiry off for a refused device") > 0 {
		o := fd.noExpiryOp(n.ID)
		o.machine, o.node = n.Machine(), n.ID
		ops := []*op{o}
		fd.faults = nil

		fd.orders(at, ops, nil, n.ID)
		// Its stream may have ended with its key.
		fd.afterRace(at, ops, map[types.NodeID]*TestClient{n.ID: tc})
	}

	if uniform(fd.t, 3, "a policy that names its user") > 0 {
		fd.edit(at, fd.namesMembers(), nil)
		fd.quiet(at)
		fd.elect()
	}

	fd.servesRoute(at, n.ID)
	fd.meetsRefusal(at, n.ID)
}

// writable reports whether the server takes the policy that e makes: it refuses one with
// a token that names several users.
func (fd *frontDoor) writable(e policymodel.Edit) bool {
	return len(policymodel.NewView(fd.w.Apply(e)).AmbiguousRefs()) == 0
}

// servesRoute has the client of node id, a refused device whose key works, announce a
// route that the auto-approvers let its user serve: they alone still take the device for
// its user's.
func (fd *frontDoor) servesRoute(at string, id types.NodeID) {
	n, ok := fd.w.Topology.Node(id)
	if !ok || !n.Refused || fd.expired(n) || fd.nodes[id].loggedOut ||
		len(policymodel.NewView(fd.w).AmbiguousRefs()) > 0 ||
		uniform(fd.t, 3, "it serves a route") == 0 {
		return
	}

	var routes []int

	for r := range policymodel.Prefixes {
		if !slices.Contains(n.Announced, r) {
			routes = append(routes, r)
		}
	}

	if len(routes) == 0 {
		return
	}

	r := routes[uniform(fd.t, len(routes), "the route it serves")]

	if !fd.approves(at, n, r) {
		return
	}

	fd.edit(at, policymodel.Announce{ID: id, Routes: []int{r}}, nil)
	fd.counts(fdRefused + refusedServes)
}

// approves has the auto-approvers let the user of n serve route r, unless no name of the
// user is one that they can have.
func (fd *frontDoor) approves(at string, n policymodel.Node, r int) bool {
	by := fd.approvers(n, r)
	if len(by) == 0 {
		return false
	}

	fd.edit(at, by[uniform(fd.t, len(by), "the name of its user")], nil)

	return true
}

// approvers are the edits of the policy that let n serve route r, by a name of its user.
func (fd *frontDoor) approvers(n policymodel.Node, r int) []policymodel.Edit {
	var by []policymodel.Edit

	for i := range policymodel.UserRefs {
		e := policymodel.SetAutoApprovers{AutoApprovers: policymodel.Approving(
			fd.w.Policy.AutoApprovers,
			r,
			policymodel.Sel{Kind: policymodel.SelUser, I: i},
		)}
		if policymodel.NewView(fd.w.Apply(e)).Approvable(n, r) &&
			fd.writable(e) {
			by = append(by, e)
		}
	}

	return by
}

// namesMembers draws a rule on every member's devices, added to the policy.
func (fd *frontDoor) namesMembers() policymodel.Edit {
	members := []policymodel.Sel{{Kind: policymodel.SelMember}}
	p := fd.w.Policy

	switch uniform(fd.t, 3, "a rule on members") {
	case 0:
		return policymodel.AddRule{
			Ref: policymodel.RuleRef{I: len(p.ACLs)},
			Rule: policymodel.Rule{
				Src: members,
				Dst: []policymodel.Dest{{Sel: members[0]}},
			},
		}
	case 1:
		return policymodel.SetSSH{Rules: append(slices.Clone(p.SSH), policymodel.SSHRule{
			Check: rapid.Bool().Draw(fd.t, "it checks"),
			Src:   members,
			Dst:   []policymodel.Sel{{Kind: policymodel.SelSelf}},
			Users: []int{0},
		})}
	default:
		return policymodel.SetNodeAttrs{
			Attrs: append(slices.Clone(p.NodeAttrs), policymodel.NodeAttr{
				Targets: members,
				Attrs: []int{
					uniform(fd.t, len(policymodel.Attrs), "an attribute of members"),
				},
			}),
		}
	}
}

// meetsRefusal has what is served judged while node id, whose key works, is refused, and
// counts what the policy says otherwise of it than if its client had asked for nothing:
// where nothing differs, no judge can see it.
func (fd *frontDoor) meetsRefusal(at string, id types.NodeID) {
	n, ok := fd.w.Topology.Node(id)
	if !ok || !n.Refused || fd.expired(n) {
		return
	}

	fd.settle(at)

	for _, what := range refusalMeets(fd.w, id) {
		fd.counts(fdRefused + "seen in " + what)
	}
}

// refusalMeets are those of [fdRefusedMeets] in which w differs from the world in which
// the client of node id asked for nothing.
func refusalMeets(w policymodel.World, id types.NodeID) []string {
	owned := w.Apply(policymodel.SetRefused{ID: id})
	is, was := policymodel.RefOf(w), policymodel.RefOf(owned)
	differs := map[string]bool{}

	for _, m := range w.Topology.Nodes {
		if fmt.Sprintf("%+v", is.Rules(m.ID)) != fmt.Sprintf("%+v", was.Rules(m.ID)) {
			differs["filters"] = true
		}

		if m.ID != id && !slices.Equal(is.Peers(m.ID), was.Peers(m.ID)) {
			differs["peers of others"] = true
		}

		for _, login := range fdSSHLogins {
			for _, pair := range [][2]types.NodeID{{id, m.ID}, {m.ID, id}} {
				_, now := is.SSH(pair[0], pair[1], login)
				_, then := was.SSH(pair[0], pair[1], login)
				differs["SSH"] = differs["SSH"] || now != then
			}
		}
	}

	for _, a := range w.Policy.NodeAttrs {
		has := func(w policymodel.World) bool {
			return slices.ContainsFunc(
				policymodel.NewView(w).MembersOf(a.Targets...),
				func(n policymodel.Node) bool { return n.ID == id },
			)
		}

		differs["node attributes"] = differs["node attributes"] || has(w) != has(owned)
	}

	return slices.DeleteFunc(
		slices.Clone(fdRefusedMeets), func(what string) bool { return !differs[what] },
	)
}

// TestRefusalMeets: each part of the policy that names members no longer has a device
// that is refused, and a policy that names nobody tells nothing.
func TestRefusalMeets(t *testing.T) {
	members := []policymodel.Sel{{Kind: policymodel.SelMember}}
	node := func(id types.NodeID, user uint) policymodel.Node {
		return policymodel.Node{
			ID: id, User: user, Refused: id == 1,
			//nolint:gosec // G115: a few nodes
			V4: netip.AddrFrom4([4]byte{100, 64, 0, byte(id)}),
		}
	}

	for _, tt := range []struct {
		name string
		p    policymodel.Policy
		want []string
	}{
		{
			"nobody",
			policymodel.Policy{AllowAll: true},
			[]string{},
		},
		{
			"a rule",
			policymodel.Policy{ACLs: []policymodel.Rule{{
				Src: members,
				Dst: []policymodel.Dest{{Sel: members[0]}},
			}}},
			[]string{"filters", "peers of others"},
		},
		{
			"SSH",
			policymodel.Policy{SSH: []policymodel.SSHRule{{
				Src:   members,
				Dst:   []policymodel.Sel{{Kind: policymodel.SelSelf}},
				Users: []int{0},
			}}},
			[]string{"SSH"},
		},
		{
			"attributes",
			policymodel.Policy{NodeAttrs: []policymodel.NodeAttr{{
				Targets: members,
				Attrs:   []int{0},
			}}},
			[]string{"node attributes"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := policymodel.World{Policy: tt.p, Topology: policymodel.Topology{
				Users: []policymodel.User{{ID: 1, Name: "alice"}, {ID: 2, Name: "bob"}},
				Nodes: []policymodel.Node{node(1, 1), node(2, 1), node(3, 2)},
			}}

			assert.Equal(t, tt.want, refusalMeets(w, 1))
		})
	}
}

// TestAPolicyThatNamesTwoUsersIsRefused: a policy with a token of two users is none that
// the server takes.
func TestAPolicyThatNamesTwoUsersIsRefused(t *testing.T) {
	ref := slices.Index(policymodel.UserRefs, "alice@")
	assert.GreaterOrEqual(t, ref, 0)

	e := policymodel.SetAutoApprovers{AutoApprovers: policymodel.Approving(
		policymodel.AutoApprovers{},
		0,
		policymodel.Sel{Kind: policymodel.SelUser, I: ref},
	)}

	fd := &frontDoor{}
	fd.w.Topology.Users = []policymodel.User{{ID: 1, Name: "alice"}}
	assert.True(t, fd.writable(e))

	fd.w.Topology.Users = append(fd.w.Topology.Users, policymodel.User{
		ID: 3, Name: "alice", Provider: "https://idp.example.com/3",
	})
	assert.False(t, fd.writable(e))
}
