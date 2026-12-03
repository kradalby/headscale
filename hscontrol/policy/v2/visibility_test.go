package v2

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

// sideModel is the role-based visibility of one compile, built from
// scratch: sides, classes keyed by side set, and the via plan.
type sideModel struct {
	nodes *NodeMap

	t     *Templates
	roles Roles
	posts Postings
	appr  SubnetApprovals
	sides Sides
	peers *PeerClasses
	via   ViaPlans
}

func newSideModel(
	t *testing.T,
	pm *PolicyManager,
	users types.Users,
	nodes types.Nodes,
) *sideModel {
	t.Helper()

	requireSortedByID(t, nodes)

	m := &sideModel{nodes: nodeMapOf(nodes)}

	sel := selectorsOf(nil, pm.pol)
	us := NewUserSets(nil, sel, users)
	m.roles = Roles{}.Update(us, m.nodes, nil)
	m.posts = Postings{}.Update(m.roles)
	m.appr = SubnetApprovals{}.Update(m.nodes)
	m.t = BuildTemplates(nil, sel)
	m.sides = UpdateSides(Sides{}, m.t, m.roles, m.posts, m.appr, m.nodes)
	m.peers = RolePeers(nil, m.sides)
	m.via = UpdateViaPlans(ViaPlans{}, m.sides)

	return m
}

// sideNode is a node for side tests: an address per family as given, "" for
// none, routes approved and announced, only approved, or only announced.
func sideNode(
	id types.NodeID,
	user *types.User,
	v4, v6 string,
	tags []string,
	routes ...string,
) *types.Node {
	n := &types.Node{
		ID:        id,
		Hostname:  fmt.Sprintf("n%d", id),
		GivenName: fmt.Sprintf("n%d", id),
		Tags:      tags,
		Hostinfo:  &tailcfg.Hostinfo{},
	}
	if user != nil {
		n.User, n.UserID = user, &user.ID
	}

	if v4 != "" {
		n.IPv4 = new(netip.MustParseAddr(v4))
	}

	if v6 != "" {
		n.IPv6 = new(netip.MustParseAddr(v6))
	}

	for _, r := range routes {
		switch r[0] {
		case '+': // approved only
			n.ApprovedRoutes = append(n.ApprovedRoutes, netip.MustParsePrefix(r[1:]))
		case '~': // announced only
			n.Hostinfo.RoutableIPs = append(
				n.Hostinfo.RoutableIPs,
				netip.MustParsePrefix(r[1:]),
			)
		default:
			p := netip.MustParsePrefix(r)
			n.Hostinfo.RoutableIPs = append(n.Hostinfo.RoutableIPs, p)
			n.ApprovedRoutes = append(n.ApprovedRoutes, p)
		}
	}

	return n
}

var sideUsers = types.Users{
	{ID: 1, Name: "alice"},
	{ID: 2, Name: "bob"},
	{ID: 3, Name: "carol", Email: "carol@example.com"},
}

// sideStep is one incremental update of a model: nodes replaced by next.
func (m *sideModel) step(t *testing.T, us *UserSets, next types.Nodes) {
	t.Helper()

	e := m.nodes.Edit()
	seen := map[types.NodeID]bool{}

	for _, n := range next {
		seen[n.ID] = true
		if old, ok := m.nodes.Get(n.ID); !ok || old != n {
			e.Set(n.ID, n)
		}
	}

	for id := range m.nodes.All() {
		if !seen[id] {
			e.Delete(id)
		}
	}

	m.nodes = e.Done()
	m.roles = m.roles.Update(us, m.nodes, nil)
	m.posts = m.posts.Update(m.roles)
	m.appr = m.appr.Update(m.nodes)
	m.sides = UpdateSides(m.sides, m.t, m.roles, m.posts, m.appr, m.nodes)
	m.peers = RolePeers(m.peers, m.sides)
	m.via = UpdateViaPlans(m.via, m.sides)
}

// TestKeyedClassesChanged holds Changed and Same of classes keyed by side
// set against a node-by-node comparison.
func TestKeyedClassesChanged(t *testing.T) {
	alice, bob := &sideUsers[0], &sideUsers[1]

	nodes := types.Nodes{
		sideNode(1, alice, "100.64.0.1", "fd7a:115c:a1e0::1", nil),
		sideNode(2, alice, "100.64.0.2", "", nil),
		sideNode(3, bob, "100.64.0.3", "", nil),
		sideNode(4, nil, "100.64.0.4", "", []string{"tag:a"}),
	}

	pol := []byte(
		`{"tagOwners": {"tag:a": []}, "acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:a:*"]}]}`,
	)

	pm, err := NewPolicyManager(pol, sideUsers, nodes.ViewSlice())
	require.NoError(t, err)

	m := newSideModel(t, pm, sideUsers, nodes)
	old := m.peers

	require.True(t, old.Same(old))
	require.ElementsMatch(t, []types.NodeID{1, 2, 3, 4}, old.Changed(nil))

	// bob's node joins alice's user: it sees tag:a and alice's nodes, and
	// they see it.
	moved := sideNode(3, alice, "100.64.0.3", "", nil)
	m.step(
		t,
		NewUserSets(nil, m.t.sel, sideUsers),
		types.Nodes{nodes[0], nodes[1], moved, nodes[3]},
	)

	require.False(t, m.peers.Same(old))
	require.ElementsMatch(t, []types.NodeID{1, 2, 3, 4}, m.peers.Changed(old))

	// A fifth, unrelated node: only it changes.
	extra := sideNode(5, nil, "100.64.0.5", "", []string{"tag:b"})
	prev := m.peers
	m.step(
		t,
		NewUserSets(nil, m.t.sel, sideUsers),
		types.Nodes{nodes[0], nodes[1], moved, nodes[3], extra},
	)
	require.Equal(t, []types.NodeID{5}, m.peers.Changed(prev))
}

// TestElectViaIncremental holds the incremental election over via plans
// against one from scratch, across plan changes and touched routes.
func TestElectViaIncremental(t *testing.T) {
	route := netip.MustParsePrefix("10.0.0.0/24")
	other := netip.MustParsePrefix("10.0.1.0/24")

	router := func(id types.NodeID, routes ...string) *types.Node {
		return sideNode(
			id,
			nil,
			fmt.Sprintf("100.64.0.%d", id),
			"",
			[]string{"tag:r"},
			routes...)
	}

	pol := []byte(
		`{"tagOwners": {"tag:r": []}, "grants": [{"src": ["alice@"], "dst": ["10.0.0.0/16"], "ip": ["*"], "via": ["tag:r"]}]}`,
	)
	alice := &sideUsers[0]

	steps := []types.Nodes{
		{
			sideNode(1, alice, "100.64.0.1", "", nil),
			router(5, route.String()),
			router(6, route.String()),
		},
		{
			sideNode(1, alice, "100.64.0.1", "", nil),
			router(5, route.String()),
			router(6, route.String(), other.String()),
		},
		{
			sideNode(1, alice, "100.64.0.1", "", nil),
			router(6, route.String(), other.String()),
		},
		{
			sideNode(1, alice, "100.64.0.1", "", nil),
			router(4, other.String()),
			router(6, route.String()),
		},
	}

	elect := func(candidates views.Slice[types.NodeID], _ types.NodeID) (types.NodeID, bool) {
		if candidates.Len() == 0 {
			return 0, false
		}

		return candidates.At(0), true
	}

	pm, err := NewPolicyManager(pol, sideUsers, steps[0].ViewSlice())
	require.NoError(t, err)

	m := newSideModel(t, pm, sideUsers, steps[0])
	us := NewUserSets(nil, m.t.sel, sideUsers)
	inc := ElectVia(nil, m.via.Plan, nil, elect)

	for i, next := range steps[1:] {
		prevPlan := m.via.Plan
		m.step(t, us, next)

		// Touch nothing: a moved plan must be enough to elect anew.
		inc = ElectVia(inc, m.via.Plan, nil, elect)
		full := ElectVia(nil, m.via.Plan, nil, elect)

		require.True(
			t,
			sameViaWinners(inc.winners, full.winners),
			"step %d: incremental election",
			i,
		)
		require.NotSame(
			t,
			prevPlan,
			m.via.Plan,
			"step %d: the candidates moved, so the plan did",
			i,
		)
	}

	// The same plan with a touched route elects that route again.
	inc = ElectVia(
		inc,
		m.via.Plan,
		map[netip.Prefix]struct{}{route: {}},
		func(c views.Slice[types.NodeID], _ types.NodeID) (types.NodeID, bool) {
			return c.At(c.Len() - 1), true
		},
	)
	require.Equal(t, inc.Primary(viaTags([]Tag{"tag:r"}), route), types.NodeID(6))
}
