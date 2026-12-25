package v2

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

// sideModel is the role-based visibility of one compile, built from
// scratch: sides, classes keyed by side set, and the via plan.
type sideModel struct {
	pm    *PolicyManager
	users types.Users
	nodes *NodeMap
	list  types.Nodes

	t     *Templates
	roles Roles
	posts Postings
	appr  SubnetApprovals
	sides Sides
	peers *PeerClasses
	via   ViaPlans
}

func newSideModel(
	tb testing.TB,
	pm *PolicyManager,
	users types.Users,
	nodes types.Nodes,
) *sideModel {
	tb.Helper()

	requireSortedByID(tb, nodes)

	m := &sideModel{pm: pm, users: users, nodes: nodeMapOf(nodes), list: nodes}

	sel := SelectorsFor(nil, pm)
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

func (m *sideModel) audit() (SidesReport, error) {
	return AuditSides(SidesAudit{
		Templates: m.t,
		Roles:     m.roles,
		Postings:  m.posts,
		Approvals: m.appr,
		Nodes:     m.nodes,
		Sides:     m.sides,
		Peers:     m.peers,
		Via:       m.via.Plan,
		List:      m.list.ViewSlice(),
		Users:     m.users,
		Policy:    m.pm,
		Current:   true,
	})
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

func TestSidesSmoke(t *testing.T) {
	alice, bob, carol := &sideUsers[0], &sideUsers[1], &sideUsers[2]

	nodes := types.Nodes{
		sideNode(
			1,
			alice,
			"100.64.0.1",
			"fd7a:115c:a1e0::1",
			nil,
		),
		sideNode(
			2,
			alice,
			"100.64.0.2",
			"",
			nil,
		),
		sideNode(
			3,
			bob,
			"100.64.0.3",
			"fd7a:115c:a1e0::3",
			nil,
		),
		sideNode(
			4,
			nil,
			"100.64.0.4",
			"fd7a:115c:a1e0::4",
			[]string{"tag:a"},
		),
		sideNode(
			5,
			nil,
			"100.64.0.5",
			"fd7a:115c:a1e0::5",
			[]string{"tag:b"},
			"10.0.0.0/24",
			"100.64.0.0/30",
		),
		sideNode(
			6,
			nil,
			"100.64.0.6",
			"fd7a:115c:a1e0::6",
			[]string{"tag:b"},
			"0.0.0.0/0",
			"::/0",
		),
		sideNode(
			7,
			carol,
			"100.64.0.7",
			"fd7a:115c:a1e0::7",
			nil,
			"+10.1.0.0/24",
		),
		sideNode(
			8,
			carol,
			"100.64.0.8",
			"",
			nil,
			"10.0.0.0/24",
		),
		sideNode(
			9,
			bob,
			"100.64.0.9",
			"",
			nil,
		),
	}

	for i, pol := range sidePolicies {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			pm, err := NewPolicyManager([]byte(pol), sideUsers, nodes.ViewSlice())
			require.NoError(t, err)

			m := newSideModel(t, pm, sideUsers, nodes)
			rep, err := m.audit()
			require.NoError(t, err)
			t.Logf("%+v", rep)
		})
	}
}

var sidePolicies = []string{
	``,
	`{"acls": []}`,
	`{"tagOwners": {"tag:a": [], "tag:b": []},
	  "acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:member:*"]}]}`,
	`{"groups": {"group:a": ["alice@", "carol@example.com"]},
	  "tagOwners": {"tag:a": [], "tag:b": []},
	  "acls": [
		{"action": "accept", "src": ["group:a"], "dst": ["tag:a:22"]},
		{"action": "accept", "src": ["tag:b"], "dst": ["autogroup:member:80"]},
		{"action": "accept", "src": ["*"], "dst": ["10.0.0.0/8:*", "autogroup:internet:*"]}]}`,
	`{"tagOwners": {"tag:a": [], "tag:b": []},
	  "acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]},
	           {"action": "accept", "src": ["alice@"], "dst": ["tag:a:*"]}]}`,
	`{"tagOwners": {"tag:a": [], "tag:b": []},
	  "grants": [
		{"src": ["alice@", "tag:a"], "dst": ["10.0.0.0/24"], "ip": ["*"], "via": ["tag:b"]},
		{"src": ["alice@", "tag:a"], "dst": ["10.0.0.0/24", "autogroup:internet"], "ip": ["tcp:22"], "via": ["tag:b"]},
		{"src": ["alice@"], "dst": ["10.0.0.0/24"], "ip": ["*"]},
		{"src": ["autogroup:member"], "dst": ["10.0.0.0/24"], "ip": ["*"], "via": ["tag:b"], "app": {"example.com/cap/x": [{}]}}]}`,
	`{"groups": {"group:a": ["alice@", "carol@example.com"]},
	  "tagOwners": {"tag:a": [], "tag:b": []},
	  "grants": [
		{"src": ["group:a"], "dst": ["tag:a", "tag:b"], "app": {"tailscale.com/cap/drive": [{"shares": ["*"], "access": "rw"}]}},
		{"src": ["*"], "dst": ["*"], "app": {"tailscale.com/cap/relay": [{}]}},
		{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["tcp:22"], "app": {"tailscale.com/cap/drive": [{"shares": ["*"]}]}}]}`,
	`{"tagOwners": {"tag:a": [], "tag:b": []},
	  "acls": [
		{"action": "accept", "src": ["autogroup:danger-all"], "dst": ["tag:a:*"]},
		{"action": "accept", "src": ["tag:a", "10.0.0.0/8"], "dst": ["*:22"]}]}`,
}

// routeCase is one route access a quirk case pins: what viewer may use of
// routes through peer.
type routeCase struct {
	viewer, peer types.NodeID
	routes, want []string
}

// viaCase is one via steering a quirk case pins.
type viaCase struct {
	viewer, peer           types.NodeID
	include, exclude, prim []string
}

// TestSidesQuirks pins, case by case, what today's visibility, route access
// and via steering do in the shapes that are not pure identity, with the
// answers written out by hand; every case also passes the audit against the
// compile.
func TestSidesQuirks(t *testing.T) {
	alice, bob, carol := &sideUsers[0], &sideUsers[1], &sideUsers[2]

	unloaded := func(n *types.Node, uid uint) *types.Node {
		n.User, n.UserID = nil, &uid

		return n
	}
	noUserID := func(n *types.Node) *types.Node {
		n.UserID = nil

		return n
	}
	keepsUser := func(n *types.Node, u *types.User) *types.Node {
		n.User, n.UserID = u, &u.ID

		return n
	}

	exit := []string{"0.0.0.0/0", "::/0"}

	tests := []struct {
		name   string
		policy string
		nodes  types.Nodes
		peers  map[types.NodeID][]types.NodeID
		routes []routeCase
		via    []viaCase
	}{
		{
			// The clique is by UserID: a node whose user is not loaded is in
			// it, one without a UserID is not, nor is a tagged node keeping
			// its creator.
			name:   "clique-by-user-id",
			policy: `{"acls": []}`,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "", nil),
				unloaded(sideNode(2, nil, "100.64.0.2", "", nil), 1),
				noUserID(sideNode(3, alice, "100.64.0.3", "", nil)),
				keepsUser(sideNode(4, nil, "100.64.0.4", "", []string{"tag:x"}), alice),
			},
			peers: map[types.NodeID][]types.NodeID{1: {2}, 2: {1}, 3: nil, 4: nil},
		},
		{
			// Routing over a member's address puts a router on the member's
			// side; the reverse route test then gives the destination the
			// route.
			name:   "router-covers-member",
			policy: `{"acls": [{"action": "accept", "src": ["alice@"], "dst": ["bob@:*"]}]}`,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "", nil),
				sideNode(3, bob, "100.64.0.3", "", nil),
				sideNode(5, nil, "100.64.0.5", "", []string{"tag:r"}, "100.64.0.0/31"),
			},
			peers: map[types.NodeID][]types.NodeID{1: {3}, 3: {1, 5}, 5: {3}},
			routes: []routeCase{
				{
					viewer: 3,
					peer:   5,
					routes: []string{"100.64.0.0/31"},
					want:   []string{"100.64.0.0/31"},
				},
				{
					viewer: 1,
					peer:   5,
					routes: []string{"100.64.0.0/31"},
				},
			},
		},
		{
			// * as a destination is every address: any node, any router, and
			// so the exit nodes.
			name:   "wildcard-destination-is-everything",
			policy: `{"acls": [{"action": "accept", "src": ["alice@"], "dst": ["*:*"]}]}`,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "", nil),
				sideNode(6, carol, "100.64.0.6", "", nil),
				sideNode(8, nil, "100.64.0.8", "", []string{"tag:x"}, "10.0.0.0/24"),
				sideNode(9, nil, "100.64.0.9", "", []string{"tag:e"}, exit...),
			},
			peers: map[types.NodeID][]types.NodeID{1: {6, 8, 9}, 6: {1}, 8: {1}, 9: {1}},
		},
		{
			// A destination reaching the internet makes exit nodes its
			// destinations, and their exit routes the viewer's.
			name:   "internet-destination-reaches-exits",
			policy: `{"acls": [{"action": "accept", "src": ["alice@"], "dst": ["8.8.8.0/24:443"]}]}`,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "", nil),
				sideNode(9, nil, "100.64.0.9", "", []string{"tag:e"}, exit...),
				sideNode(10, nil, "100.64.0.10", "", []string{"tag:x"}),
			},
			peers: map[types.NodeID][]types.NodeID{1: {9}, 9: {1}, 10: nil},
			routes: []routeCase{
				{viewer: 1, peer: 9, routes: exit, want: exit},
				{viewer: 10, peer: 9, routes: exit},
			},
		},
		{
			// An exit node lists the sources of a capability to the internet;
			// they do not list it.
			name:   "exit-lists-capability-sources",
			policy: `{"grants": [{"src": ["alice@"], "dst": ["8.8.8.0/24"], "app": {"example.com/cap/x": [{}]}}]}`,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "", nil),
				sideNode(9, nil, "100.64.0.9", "", []string{"tag:e"}, exit...),
			},
			peers: map[types.NodeID][]types.NodeID{1: nil, 9: {1}},
		},
		{
			// A via router of the grant and its sources see each other; a
			// router of another tag or route does not. Steering includes the route on the elected router,
			// the lowest ID, and excludes it on the others.
			name:   "via-router",
			policy: `{"tagOwners": {"tag:r": [], "tag:s": []}, "grants": [{"src": ["alice@"], "dst": ["10.0.0.0/24"], "ip": ["*"], "via": ["tag:r"]}]}`,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "", nil),
				sideNode(3, bob, "100.64.0.3", "", nil),
				sideNode(5, nil, "100.64.0.5", "", []string{"tag:r"}, "10.0.0.0/24"),
				sideNode(6, nil, "100.64.0.6", "", []string{"tag:r"}, "10.1.0.0/24"),
				sideNode(8, nil, "100.64.0.8", "", []string{"tag:s"}, "10.0.0.0/24"),
			},
			peers: map[types.NodeID][]types.NodeID{
				1: {5},
				5: {1},
				3: nil,
				6: nil,
				8: nil,
			},
			via: []viaCase{
				{viewer: 1, peer: 5, include: []string{"10.0.0.0/24"}},
				{viewer: 1, peer: 8, exclude: []string{"10.0.0.0/24"}},
				{viewer: 3, peer: 5},
			},
		},
		{
			// A node approved for one exit route alone is listed, one way,
			// by the via routers of a grant whose sources the route covers
			// (grant-via-internet-one-family-exit, -bare, -untagged), a
			// lone exit node without the via tag (n4) too.
			name: "lone-exit-via",
			policy: `{"tagOwners": {"tag:e": [], "tag:o": [], "tag:s": []}, "grants": [
				{"src": ["alice@"], "dst": ["autogroup:internet"], "ip": ["*"], "via": ["tag:e"]}]}`,
			nodes: types.Nodes{
				sideNode(
					1,
					alice,
					"100.64.0.1",
					"fd7a:115c:a1e0::1",
					nil,
				),
				sideNode(
					2,
					nil,
					"100.64.0.2",
					"fd7a:115c:a1e0::2",
					[]string{"tag:e"},
					exit...),
				sideNode(
					3,
					nil,
					"100.64.0.3",
					"fd7a:115c:a1e0::3",
					[]string{"tag:e"},
					"0.0.0.0/0",
				),
				sideNode(
					4,
					nil,
					"100.64.0.4",
					"fd7a:115c:a1e0::4",
					[]string{"tag:o"},
					"0.0.0.0/0",
				),
				sideNode(
					5,
					nil,
					"100.64.0.5",
					"fd7a:115c:a1e0::5",
					[]string{"tag:s"},
				),
			},
			peers: map[types.NodeID][]types.NodeID{
				1: {2, 3},
				2: {1, 3, 4},
				3: {1, 4},
				4: nil,
				5: nil,
			},
		},
		{
			// A via grant to a public prefix is served through an exit route
			// of the prefix's family: an exit node of the other family with
			// the via tag (n4) gets no rule and is linked with nobody; the
			// routers serving the grant list it, one way, as a lone exit
			// route over a source.
			name: "via-public-other-family",
			policy: `{"tagOwners": {"tag:e": []}, "grants": [
				{"src": ["alice@"], "dst": ["8.8.8.0/24"], "ip": ["*"], "via": ["tag:e"]}]}`,
			nodes: types.Nodes{
				sideNode(
					1,
					alice,
					"100.64.0.1",
					"fd7a:115c:a1e0::1",
					nil,
				),
				sideNode(
					2,
					nil,
					"100.64.0.2",
					"fd7a:115c:a1e0::2",
					[]string{"tag:e"},
					exit...),
				sideNode(
					3,
					nil,
					"100.64.0.3",
					"fd7a:115c:a1e0::3",
					[]string{"tag:e"},
					"0.0.0.0/0",
				),
				sideNode(
					4,
					nil,
					"100.64.0.4",
					"fd7a:115c:a1e0::4",
					[]string{"tag:e"},
					"::/0",
				),
			},
			peers: map[types.NodeID][]types.NodeID{
				1: {2, 3},
				2: {1, 3, 4},
				3: {1, 4},
				4: nil,
			},
		},
		{
			name: "via-public-other-family-v6",
			policy: `{"tagOwners": {"tag:e": []}, "grants": [
				{"src": ["alice@"], "dst": ["2001:4860::/32"], "ip": ["*"], "via": ["tag:e"]}]}`,
			nodes: types.Nodes{
				sideNode(
					1,
					alice,
					"100.64.0.1",
					"fd7a:115c:a1e0::1",
					nil,
				),
				sideNode(
					2,
					nil,
					"100.64.0.2",
					"fd7a:115c:a1e0::2",
					[]string{"tag:e"},
					exit...),
				sideNode(
					3,
					nil,
					"100.64.0.3",
					"fd7a:115c:a1e0::3",
					[]string{"tag:e"},
					"0.0.0.0/0",
				),
				sideNode(
					4,
					nil,
					"100.64.0.4",
					"fd7a:115c:a1e0::4",
					[]string{"tag:e"},
					"::/0",
				),
			},
			peers: map[types.NodeID][]types.NodeID{
				1: {2, 4},
				2: {1, 3, 4},
				3: nil,
				4: {1, 3},
			},
		},
		{
			// A rule without via lists no lone exit node: not the ACL's
			// destination, not autogroup:self's devices, not an app
			// grant's destinations or its companion's.
			name: "lone-exit-acl",
			policy: `{"tagOwners": {"tag:e": [], "tag:s": []}, "acls": [
				{"action": "accept", "src": ["alice@"], "dst": ["tag:s:22"]}]}`,
			nodes: types.Nodes{
				sideNode(
					1,
					alice,
					"100.64.0.1",
					"fd7a:115c:a1e0::1",
					nil,
				),
				sideNode(
					2,
					nil,
					"100.64.0.2",
					"fd7a:115c:a1e0::2",
					[]string{"tag:s"},
				),
				sideNode(
					3,
					nil,
					"100.64.0.3",
					"fd7a:115c:a1e0::3",
					[]string{"tag:e"},
					"0.0.0.0/0",
				),
				sideNode(
					4,
					nil,
					"100.64.0.4",
					"fd7a:115c:a1e0::4",
					[]string{"tag:e"},
					"::/0",
				),
				sideNode(
					5,
					bob,
					"100.64.0.5",
					"fd7a:115c:a1e0::5",
					nil,
				),
			},
			peers: map[types.NodeID][]types.NodeID{
				1: {2},
				2: {1},
				3: nil,
				4: nil,
				5: nil,
			},
		},
		{
			name: "lone-exit-self",
			policy: `{"tagOwners": {"tag:e": [], "tag:s": []}, "acls": [
				{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]},
				{"action": "accept", "src": ["bob@"], "dst": ["tag:s:22"]}]}`,
			nodes: types.Nodes{
				sideNode(
					1,
					alice,
					"100.64.0.1",
					"fd7a:115c:a1e0::1",
					nil,
				),
				sideNode(
					2,
					alice,
					"100.64.0.2",
					"fd7a:115c:a1e0::2",
					nil,
				),
				sideNode(
					3,
					bob,
					"100.64.0.3",
					"fd7a:115c:a1e0::3",
					nil,
				),
				sideNode(
					4,
					nil,
					"100.64.0.4",
					"fd7a:115c:a1e0::4",
					[]string{"tag:e"},
					"0.0.0.0/0",
				),
				sideNode(
					5,
					alice,
					"100.64.0.5",
					"fd7a:115c:a1e0::5",
					nil,
					"0.0.0.0/0",
				),
				sideNode(
					6,
					nil,
					"100.64.0.6",
					"fd7a:115c:a1e0::6",
					[]string{"tag:s"},
				),
			},
			peers: map[types.NodeID][]types.NodeID{
				1: {2, 5},
				2: {1, 5},
				3: {6},
				4: nil,
				5: {1, 2},
				6: {3},
			},
		},
		{
			name: "lone-exit-app",
			policy: `{"tagOwners": {"tag:e": [], "tag:s": []}, "grants": [
				{"src": ["alice@"], "dst": ["tag:s"], "app": {"example.com/cap/x": [{}]}},
				{"src": ["bob@"], "dst": ["tag:s"], "app": {"tailscale.com/cap/drive": [{"shares": ["*"], "access": "rw"}]}}]}`,
			nodes: types.Nodes{
				sideNode(
					1,
					alice,
					"100.64.0.1",
					"fd7a:115c:a1e0::1",
					nil,
				),
				sideNode(
					2,
					nil,
					"100.64.0.2",
					"fd7a:115c:a1e0::2",
					[]string{"tag:s"},
				),
				sideNode(
					3,
					bob,
					"100.64.0.3",
					"fd7a:115c:a1e0::3",
					nil,
				),
				sideNode(
					4,
					nil,
					"100.64.0.4",
					"fd7a:115c:a1e0::4",
					[]string{"tag:e"},
					"0.0.0.0/0",
				),
			},
			peers: map[types.NodeID][]types.NodeID{1: {2}, 2: {1, 3}, 3: {2}, 4: nil},
		},
		{
			// Under autogroup:self, a router over another user's device
			// (n1) gets that user's rule and is its peer; the other devices
			// of the router's user list the covered device, one way
			// (acl-self-routed-by-other-user), and no device of that user
			// the route does not cover (n2).
			name:   "self-sibling-covered",
			policy: `{"acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}]}`,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "fd7a:115c:a1e0::1", nil),
				sideNode(2, alice, "100.64.0.2", "fd7a:115c:a1e0::2", nil),
				sideNode(3, bob, "100.64.0.3", "fd7a:115c:a1e0::3", nil, "100.64.0.1/32"),
				sideNode(4, bob, "100.64.0.4", "fd7a:115c:a1e0::4", nil),
				sideNode(5, carol, "100.64.0.5", "fd7a:115c:a1e0::5", nil),
			},
			peers: map[types.NodeID][]types.NodeID{
				1: {2, 3},
				2: {1, 3},
				3: {1, 2, 4},
				4: {1, 3},
				5: nil,
			},
		},
		{
			// A route over devices of two users (acl-self-routed-wide-route):
			// the router's other device lists the covered ones, not n5.
			name:   "self-sibling-wide-route",
			policy: `{"acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}]}`,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "fd7a:115c:a1e0::1", nil),
				sideNode(2, alice, "100.64.0.2", "fd7a:115c:a1e0::2", nil),
				sideNode(3, carol, "100.64.0.3", "fd7a:115c:a1e0::3", nil),
				sideNode(4, bob, "100.64.0.4", "fd7a:115c:a1e0::4", nil, "100.64.0.0/30"),
				sideNode(5, alice, "100.64.0.5", "fd7a:115c:a1e0::5", nil),
				sideNode(6, bob, "100.64.0.6", "fd7a:115c:a1e0::6", nil),
			},
			peers: map[types.NodeID][]types.NodeID{
				1: {2, 4, 5},
				2: {1, 4, 5},
				3: {4},
				4: {1, 2, 3, 5, 6},
				5: {1, 2, 4},
				6: {1, 2, 3, 4},
			},
		},
		{
			// SSH rules make nobody a peer.
			name:   "ssh-makes-no-peers",
			policy: `{"tagOwners": {"tag:s": []}, "acls": [], "ssh": [{"action": "accept", "src": ["alice@"], "dst": ["tag:s"], "users": ["root"]}]}`,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "", nil),
				sideNode(3, nil, "100.64.0.3", "", []string{"tag:s"}),
			},
			peers: map[types.NodeID][]types.NodeID{1: nil, 3: nil},
		},
		{
			// A subnet route on the reverse test: the viewer is a
			// destination and the route overlaps the sources. An exit route
			// needs a rule from the viewer to the internet.
			name: "route-access",
			policy: `{"tagOwners": {"tag:r": [], "tag:e": []}, "acls": [
				{"action": "accept", "src": ["10.0.0.0/24"], "dst": ["alice@:*"]},
				{"action": "accept", "src": ["bob@"], "dst": ["autogroup:internet:*"]}]}`,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "", nil),
				sideNode(3, bob, "100.64.0.3", "", nil),
				sideNode(5, nil, "100.64.0.5", "", []string{"tag:r"}, "10.0.0.0/24"),
				sideNode(9, nil, "100.64.0.9", "", []string{"tag:e"}, exit...),
			},
			peers: map[types.NodeID][]types.NodeID{1: {5}, 5: {1}, 3: {9}, 9: {3}},
			routes: []routeCase{
				{
					viewer: 1,
					peer:   5,
					routes: []string{"10.0.0.0/24"},
					want:   []string{"10.0.0.0/24"},
				},
				{
					viewer: 3,
					peer:   9,
					routes: exit,
					want:   exit,
				},
				{
					viewer: 1,
					peer:   9,
					routes: exit,
				},
				{
					viewer: 3,
					peer:   5,
					routes: []string{"10.0.0.0/24"},
				},
			},
		},
	}

	prefixes := func(ss []string) []netip.Prefix {
		if len(ss) == 0 {
			return nil
		}

		out := make([]netip.Prefix, 0, len(ss))
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}

		return out
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pm, err := NewPolicyManager(
				[]byte(tt.policy),
				sideUsers,
				tt.nodes.ViewSlice(),
			)
			require.NoError(t, err)

			m := newSideModel(t, pm, sideUsers, tt.nodes)

			for id, want := range tt.peers {
				got := m.peers.Peers(id)
				if len(want) > 0 || len(got) > 0 {
					require.Equal(t, want, got, "peers of %d", id)
				}
			}

			for _, rc := range tt.routes {
				got := m.sides.RouteAccess(rc.viewer, prefixes(rc.routes))
				require.Equal(
					t,
					prefixes(rc.want),
					got,
					"routes %d may use through %d",
					rc.viewer,
					rc.peer,
				)
			}

			for _, vc := range tt.via {
				viewer, _ := m.nodes.Get(vc.viewer)
				peer, _ := m.nodes.Get(vc.peer)
				got := m.via.Plan.Steer(
					m.sides,
					viewer.View(),
					peer.View(),
					m.via.Plan.StaticPrimary,
				)
				require.Equal(
					t,
					prefixes(vc.include),
					got.Include,
					"via include %d from %d",
					vc.viewer,
					vc.peer,
				)
				require.Equal(
					t,
					prefixes(vc.exclude),
					got.Exclude,
					"via exclude %d from %d",
					vc.viewer,
					vc.peer,
				)
				require.Equal(
					t,
					prefixes(vc.prim),
					got.UsePrimary,
					"via primary %d from %d",
					vc.viewer,
					vc.peer,
				)
			}

			_, err = m.audit()
			require.NoError(t, err)
		})
	}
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

	m.nodes, m.list = e.Done(), next
	m.roles = m.roles.Update(us, m.nodes, nil)
	m.posts = m.posts.Update(m.roles)
	m.appr = m.appr.Update(m.nodes)
	m.sides = UpdateSides(m.sides, m.t, m.roles, m.posts, m.appr, m.nodes)
	m.peers = RolePeers(m.peers, m.sides)
	m.via = UpdateViaPlans(m.via, m.sides)

	var err error

	m.pm, err = NewPolicyManagerFrom(m.pm, m.pm.src, m.users, next.ViewSlice())
	require.NoError(t, err)
}

// TestRolePeersJoinCostFollowsChange pins that a join computes the
// joiner's side set and only the views of the classes its atoms are
// adjacent to, at any tailnet size: under pairs of literals a join touches
// one pair; under a mesh every class reads the one atom that moved, and
// shares its holders' slice instead of copying it.
func TestRolePeersJoinCostFollowsChange(t *testing.T) {
	for _, shape := range []string{"pairs", "tag-pairs", "self"} {
		for _, n := range []int{100, 400} {
			t.Run(fmt.Sprintf("%s/nodes=%d", shape, n), func(t *testing.T) {
				nodes, users, pol := diversePeerPolicy(n, shape)
				joiner := nodes[n-1]
				nodes = nodes[:n-1]

				pm, err := NewPolicyManager(pol, users, nodes.ViewSlice())
				require.NoError(t, err)

				m := newSideModel(t, pm, users, nodes)
				before := m.peers
				views, _ := before.ViewsComputed()

				m.step(
					t,
					NewUserSets(nil, m.t.sel, users),
					append(slices.Clone(nodes), joiner),
				)

				_, total := m.sides.Computed()
				computed := m.sides.computed
				after, _ := m.peers.ViewsComputed()

				assert.Equal(t, 1, computed, "side sets computed by the join")
				assert.LessOrEqual(t, after-views, 2, "class views computed by the join")
				assert.Positive(t, total)

				kept := 0

				for _, node := range nodes {
					if sameSlice(before.View(node.ID), m.peers.View(node.ID)) {
						kept++
					}
				}

				assert.GreaterOrEqual(t, kept, len(nodes)-2, "views kept by identity")

				_, err = m.audit()
				require.NoError(t, err)
			})
		}
	}

	t.Run("mesh", func(t *testing.T) {
		users := types.Users{
			{ID: 1, Name: "u1"},
			{ID: 2, Name: "u2"},
			{ID: 3, Name: "u3"},
		}

		nodes := make(types.Nodes, 0, 300)
		for i := range 300 {
			//nolint:gosec // bounded
			nodes = append(
				nodes,
				sideNode(
					types.NodeID(i+1),
					&users[i%3],
					netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}).String(),
					"",
					nil,
				),
			)
		}

		pol := []byte(
			`{"acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:member:*"]}]}`,
		)

		pm, err := NewPolicyManager(pol, users, nodes[:299].ViewSlice())
		require.NoError(t, err)

		m := newSideModel(t, pm, users, nodes[:299])
		views, _ := m.peers.ViewsComputed()

		m.step(t, NewUserSets(nil, m.t.sel, users), nodes)

		after, _ := m.peers.ViewsComputed()
		assert.Equal(
			t,
			1,
			m.sides.computed,
			"side sets computed by the join",
		)
		assert.Equal(
			t,
			3,
			after-views,
			"the three users' classes read the members, which moved",
		)

		// Every class shares the members' list itself.
		first := m.peers.View(1)
		for _, node := range nodes {
			assert.True(
				t,
				sameSlice(first, m.peers.View(node.ID)),
				"node %d shares the view",
				node.ID,
			)
		}

		_, err = m.audit()
		require.NoError(t, err)
	})
}

// TestRolePeersJoinCostFollowsNodes pins that a join under a policy where
// everyone reaches everyone looks up each node a few times at most, however
// many users the nodes belong to: every user is a class, and all of them
// union the same long lists.
func TestRolePeersJoinCostFollowsNodes(t *testing.T) {
	pol := []byte(`{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`)

	for _, n := range []int{400, 1600} {
		for _, owners := range []int{4, 200} {
			t.Run(fmt.Sprintf("nodes=%d/users=%d", n, owners), func(t *testing.T) {
				users := make(types.Users, owners)
				for i := range users {
					//nolint:gosec // bounded
					users[i] = types.User{ID: uint(i + 1), Name: fmt.Sprintf("u%d", i)}
				}

				nodes := make(types.Nodes, n)
				for i := range nodes {
					//nolint:gosec // bounded
					addr := netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)})
					//nolint:gosec // bounded
					nodes[i] = sideNode(
						types.NodeID(i+1),
						&users[i%owners],
						addr.String(),
						"",
						nil,
					)
				}

				pm, err := NewPolicyManager(pol, users, nodes[:n-1].ViewSlice())
				require.NoError(t, err)

				m := newSideModel(t, pm, users, nodes[:n-1])
				assert.Positive(t, m.peers.keyed.looked)
				assert.LessOrEqual(t, m.peers.keyed.looked, 4*n, "looked up by the build")

				us := NewUserSets(nil, m.t.sel, users)

				m.step(t, us, nodes)
				assert.Positive(t, m.peers.keyed.looked)
				assert.LessOrEqual(t, m.peers.keyed.looked, 4*n, "looked up by the join")

				m.step(t, us, nodes[:n-1])
				assert.Positive(t, m.peers.keyed.looked)
				assert.LessOrEqual(t, m.peers.keyed.looked, 4*n, "looked up by the leave")
			})
		}
	}
}

// TestRapidUnionPassMatchesSets holds every union of one pass to a set of the
// same IDs. The lists are cut from a few shared arrays, so they start at one
// address with different lengths, contain each other and come again, which is
// what the pass remembers its answers by.
func TestRapidUnionPassMatchesSets(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		// Few IDs, so one list is often inside another, or many, so a look
		// up has far to go.
		most := rapid.SampledFrom([]int{8, 300}).Draw(t, "most")
		ids := rapid.SliceOfNDistinct(
			//nolint:gosec // bounded
			rapid.Uint64Range(1, uint64(most)), 1, most/2, rapid.ID[uint64],
		)

		var lists [][]types.NodeID

		for range rapid.IntRange(1, 4).Draw(t, "arrays") {
			drawn := ids.Draw(t, "ids")

			array := make([]types.NodeID, len(drawn))
			for i, id := range drawn {
				array[i] = types.NodeID(id)
			}

			slices.Sort(array)

			lists = append(lists, array)

			for range rapid.IntRange(0, 3).Draw(t, "cuts") {
				from := rapid.SampledFrom([]int{0, len(array) / 2}).Draw(t, "from")
				to := rapid.IntRange(from, len(array)).Draw(t, "to")
				lists = append(lists, array[from:to])
			}

			// The same IDs at another address.
			if rapid.Bool().Draw(t, "again") {
				lists = append(lists, slices.Clone(array))
			}
		}

		pass := newUnionPass()

		for range rapid.IntRange(1, 12).Draw(t, "unions") {
			of := rapid.SliceOfN(rapid.SampledFrom(lists), 0, 4).Draw(t, "of")
			got := pass.union(of)

			want := map[types.NodeID]struct{}{}
			for _, id := range slices.Concat(of...) {
				want[id] = struct{}{}
			}

			if !slices.Equal(got, slices.Sorted(maps.Keys(want))) {
				t.Fatalf("union of %v is %v", of, got)
			}
		}
	})
}

// TestKeyedClassesChanged holds Changed and Same of classes keyed by side
// set against a node-by-node comparison.
func TestKeyedClassesChanged(t *testing.T) {
	alice, bob := &sideUsers[0], &sideUsers[1]

	nodes := types.Nodes{
		sideNode(1, alice, "100.64.0.1", "", nil),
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

// readersAndViewers returns the nodes that [PeerClasses.Readers] names for id, and
// those of nodes whose view holds it, both sorted.
func readersAndViewers(
	peers *PeerClasses,
	nodes types.Nodes,
	id types.NodeID,
) ([]types.NodeID, []types.NodeID) {
	readers := slices.Concat(peers.Readers(id)...)
	slices.Sort(readers)

	var viewers []types.NodeID

	for _, n := range nodes {
		if slices.Contains(peers.View(n.ID), id) {
			viewers = append(viewers, n.ID)
		}
	}

	slices.Sort(viewers)

	return slices.Compact(readers), viewers
}

// TestRefusedAskSeesAsItsUser: a node whose client asks for refused tags sees what it
// would without the ask, also where that hangs on what another node holds of it, and
// the others find it as nobody's. Each world is reached step by step and from scratch.
func TestRefusedAskSeesAsItsUser(t *testing.T) {
	alice, bob := &sideUsers[0], &sideUsers[1]

	refused := func(n *types.Node) *types.Node {
		n = n.Clone()
		n.AskRefused = true

		return n
	}

	self := `{"tagOwners": {"tag:r": []},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["autogroup:self:*"]}]}`

	for _, tt := range []struct {
		name   string
		policy string
		// nodes[0] is the one whose client asks.
		nodes types.Nodes
		sees  []types.NodeID
		// seenBy still list it.
		seenBy []types.NodeID
	}{
		{
			name:   "router over it",
			policy: self,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "", nil),
				sideNode(2, nil, "100.64.0.2", "", []string{"tag:r"}, "100.64.0.0/30"),
			},
			sees: []types.NodeID{2},
		},
		{
			name:   "router over it and another of its user",
			policy: self,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "", nil),
				sideNode(2, nil, "100.64.0.2", "", []string{"tag:r"}, "100.64.0.0/30"),
				sideNode(3, alice, "100.64.0.9", "", nil),
			},
			sees:   []types.NodeID{2, 3},
			seenBy: []types.NodeID{3},
		},
		{
			name:   "it routes over another user's",
			policy: self,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "", nil, "100.64.0.8/30"),
				sideNode(2, bob, "100.64.0.9", "", nil),
			},
			sees: []types.NodeID{2},
			// By the address, which its route holds for whoever owns it.
			seenBy: []types.NodeID{2},
		},
		{
			name: "rule for its user",
			policy: `{"tagOwners": {"tag:r": []},
				"acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:r:*"]}]}`,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "", nil),
				sideNode(2, nil, "100.64.0.2", "", []string{"tag:r"}),
			},
			sees: []types.NodeID{2},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pol := []byte(tt.policy)
			pm, err := NewPolicyManager(pol, sideUsers, tt.nodes.ViewSlice())
			require.NoError(t, err)

			m := newSideModel(t, pm, sideUsers, tt.nodes)
			asked := append(types.Nodes{refused(tt.nodes[0])}, tt.nodes[1:]...)

			check := func(m *sideModel, sees, seenBy []types.NodeID) {
				t.Helper()

				assert.ElementsMatch(t, sees, m.peers.Peers(1))

				var by []types.NodeID

				for _, n := range tt.nodes[1:] {
					if slices.Contains(m.peers.Peers(n.ID), 1) {
						by = append(by, n.ID)
					}
				}

				assert.ElementsMatch(t, seenBy, by)

				for _, n := range m.list {
					readers, viewers := readersAndViewers(m.peers, m.list, n.ID)
					assert.Equal(t, viewers, readers, "readers of n%d", n.ID)
				}

				_, err := m.audit()
				require.NoError(t, err)
			}

			us := func() *UserSets { return NewUserSets(nil, m.t.sel, sideUsers) }
			without := m.peers

			m.step(t, us(), asked)
			check(m, tt.sees, tt.seenBy)
			assert.NotContains(t, m.peers.Changed(without), types.NodeID(1))

			// Alone, it sees nobody; the others come back as they were.
			m.step(t, us(), asked[:1])
			check(m, nil, nil)
			assert.Contains(t, m.peers.Changed(without), types.NodeID(1))

			before := m.peers

			m.step(t, us(), asked)
			check(m, tt.sees, tt.seenBy)
			assert.Contains(t, m.peers.Changed(before), types.NodeID(1))

			m.step(t, us(), tt.nodes)
			assert.Equal(t, without.Peers(1), m.peers.Peers(1))

			pm, err = NewPolicyManager(pol, sideUsers, asked.ViewSlice())
			require.NoError(t, err)
			check(newSideModel(t, pm, sideUsers, asked), tt.sees, tt.seenBy)
		})
	}
}

// TestRefusedAskSeesLaterRoute: a router that comes to route over a refused node is
// listed by it at once, though no side set moves.
func TestRefusedAskSeesLaterRoute(t *testing.T) {
	router := func(routes ...string) *types.Node {
		return sideNode(2, nil, "100.64.0.9", "", []string{"tag:r"}, routes...)
	}

	asker := sideNode(1, &sideUsers[0], "100.64.0.1", "", nil)
	asker.AskRefused = true

	// Approved and not announced: the asker is a side of "*" by it all along.
	other := sideNode(3, nil, "100.64.0.10", "", []string{"tag:r"}, "+100.64.0.0/30")

	nodes := types.Nodes{asker, router("100.64.0.16/30"), other}
	pol := []byte(`{"tagOwners": {"tag:r": []},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["autogroup:self:*"]}]}`)

	pm, err := NewPolicyManager(pol, sideUsers, nodes.ViewSlice())
	require.NoError(t, err)

	m := newSideModel(t, pm, sideUsers, nodes)
	require.Empty(t, m.peers.Peers(1))

	before := m.sides
	us := NewUserSets(nil, m.t.sel, sideUsers)

	m.step(t, us, types.Nodes{
		asker, router("100.64.0.16/30", "100.64.0.0/30"), other,
	})
	require.Same(t, before.sets, m.sides.sets, "setup: a side set moved")
	require.Equal(t, []types.NodeID{2}, m.peers.Peers(1))

	readers, viewers := readersAndViewers(m.peers, m.list, 2)
	require.Equal(t, viewers, readers)

	_, err = m.audit()
	require.NoError(t, err)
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
	require.Equal(t, types.NodeID(6), inc.Order(route)[0])
}

// BenchmarkRolePeersBuild builds every side set and every class keyed by
// side set from scratch.
func BenchmarkRolePeersBuild(b *testing.B) {
	for _, shape := range []string{"mesh", "pairs", "tag-pairs", "dense", "self"} {
		for _, n := range []int{1000, 2000} {
			b.Run(fmt.Sprintf("%s/nodes=%d", shape, n), func(b *testing.B) {
				var (
					nodes types.Nodes
					users types.Users
					pol   []byte
				)

				if shape == "mesh" {
					users = make(types.Users, n/10)
					for i := range users {
						//nolint:gosec // bounded
						users[i] = types.User{
							ID:   uint(i + 1),
							Name: fmt.Sprintf("u%d", i),
						}
					}

					for i := range n {
						//nolint:gosec // bounded
						nodes = append(
							nodes,
							sideNode(
								types.NodeID(i+1),
								&users[i%len(users)],
								//nolint:gosec // bounded
								netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}).
									String(),
								"",
								nil,
							),
						)
					}

					pol = []byte(
						`{"acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:member:*"]}]}`,
					)
				} else {
					nodes, users, pol = diversePeerPolicy(n, shape)
				}

				pm, err := NewPolicyManager(pol, users, nodes.ViewSlice())
				require.NoError(b, err)

				all := nodeMapOf(nodes)
				sel := SelectorsFor(nil, pm)
				roles := Roles{}.Update(NewUserSets(nil, sel, users), all, nil)
				posts := Postings{}.Update(roles)
				appr := SubnetApprovals{}.Update(all)
				tmpl := BuildTemplates(nil, sel)

				for _, phase := range []string{"sides", "classes"} {
					b.Run(phase, func(b *testing.B) {
						b.ReportAllocs()

						s := UpdateSides(Sides{}, tmpl, roles, posts, appr, all)

						var built *PeerClasses

						for b.Loop() {
							switch phase {
							case "sides":
								s = buildSides(tmpl.sidePlan(), roles, posts, appr, all)
							case "classes":
								built = &PeerClasses{keyed: buildKeyed(s, nil)}
							}
						}

						if built != nil {
							b.ReportMetric(float64(len(built.Views())), "views/op")
						}
					})
				}
			})
		}
	}
}

// TestSidesFollowDocumentEdits pins that an edit moving no side keeps the
// sides, computing none, and that one moving who is on a side does not. The
// kept or new sides equal those built from scratch either way.
func TestSidesFollowDocumentEdits(t *testing.T) {
	user := &types.User{ID: 1, Name: "u1"}
	users := types.Users{*user}
	nodes := types.Nodes{
		sideNode(1, user, "100.64.0.1", "", nil),
		sideNode(2, nil, "100.64.0.2", "", []string{"tag:a"}),
		sideNode(3, nil, "100.64.0.3", "", []string{"tag:b"}, "10.0.0.0/24"),
	}

	doc := func(grants string) []byte {
		return []byte(
			`{"tagOwners": {"tag:a": [], "tag:b": []}, "grants": [` + grants + `]}`,
		)
	}

	const (
		ssh  = `{"src": ["u1@"], "dst": ["tag:a"], "ip": ["22"]}`
		back = `{"src": ["tag:b"], "dst": ["tag:a"], "ip": ["22"]}`
		via  = `{"src": ["u1@"], "dst": ["10.0.0.0/24"], "ip": ["22"], "via": ["tag:b"]}`
	)

	for _, tt := range []struct {
		name, was, now string
		kept           bool
		renames        bool // the edit names other selectors
	}{
		{
			name: "self grant gains an app",
			was:  `{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["22"]}`,
			now:  `{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["22"], "app": {"example.com/c": []}}`,
		},
		{
			name:    "another tag in its place",
			was:     ssh,
			now:     strings.Replace(ssh, "tag:a", "tag:b", 1),
			renames: true,
		},
		{
			name: "port",
			was:  ssh + "," + back,
			now:  strings.Replace(ssh, "22", "443", 1) + "," + back,
			kept: true,
		},
		{
			name: "port of a via grant",
			was:  ssh + "," + via,
			now:  ssh + "," + strings.Replace(via, "22", "443", 1),
			kept: true,
		},
		{
			name: "ports become an app",
			was:  ssh + "," + back,
			now:  strings.Replace(ssh, `"ip": ["22"]`, `"app": {"example.com/c": []}`, 1) + "," + back,
		},
		{
			name: "source and destination swap",
			was:  ssh + "," + back,
			now:  `{"src": ["tag:a"], "dst": ["u1@"], "ip": ["22"]},` + back,
		},
		{
			name: "source moves between grants",
			was:  ssh + "," + back,
			now:  `{"src": ["u1@", "tag:b"], "dst": ["tag:a"], "ip": ["22"]}`,
		},
		{
			name: "order",
			was:  ssh + "," + back,
			now:  back + "," + ssh,
		},
		{
			name: "via is dropped",
			was:  ssh + "," + via + "," + back,
			now:  ssh + "," + strings.Replace(via, `, "via": ["tag:b"]`, "", 1) + "," + back,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pm, err := NewPolicyManager(doc(tt.was), users, nodes.ViewSlice())
			require.NoError(t, err)

			m := newSideModel(t, pm, users, nodes)
			was := m.sides

			m.pm, err = NewPolicyManager(doc(tt.now), users, nodes.ViewSlice())
			require.NoError(t, err)

			sel := SelectorsFor(m.t.sel, m.pm)
			require.Equal(t, tt.renames, m.t.sel.table != sel.table, "other selectors")

			m.t = BuildTemplates(m.t, sel)
			m.step(t, NewUserSets(nil, sel, users), nodes)

			assert.Equal(t, tt.kept, m.sides.Same(was), "sides kept")
			assert.Same(t, sel.table, m.sides.plan.table, "whose IDs the sides use")

			if tt.kept {
				_, before := was.Computed()
				_, after := m.sides.Computed()
				assert.Equal(t, before, after, "side sets computed")
			}

			_, err = m.audit()
			require.NoError(t, err)
		})
	}
}

// TestSidesIncremental moves, one write at a time, the shapes whose side
// sets an update reaches only through another node: an approval that puts
// an address inside "*"; a UserID that leaves the clique; a route that
// comes to cover a member; a via router and a node routing over its
// address, never linked. Peers before and after are written out by hand;
// every step is also audited, incremental against a build from scratch.
func TestSidesIncremental(t *testing.T) {
	alice, bob := &sideUsers[0], &sideUsers[1]

	tests := []struct {
		name          string
		policy        string
		nodes         types.Nodes
		write         func(types.Nodes) types.Nodes
		before, after map[types.NodeID][]types.NodeID
	}{
		{
			// The clique follows the UserID, which a write can move alone.
			name:   "user-id-leaves-the-clique",
			policy: `{"acls": []}`,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "", nil),
				sideNode(2, alice, "100.64.0.2", "", nil),
			},
			write: func(n types.Nodes) types.Nodes {
				moved := sideNode(2, alice, "100.64.0.2", "", nil)
				moved.UserID = &bob.ID

				return types.Nodes{n[0], moved}
			},
			before: map[types.NodeID][]types.NodeID{1: {2}, 2: {1}},
			after:  map[types.NodeID][]types.NodeID{1: nil, 2: nil},
		},
		{
			// A route coming to cover a source member puts the router on
			// its side.
			name:   "route-comes-to-cover-a-member",
			policy: `{"acls": [{"action": "accept", "src": ["alice@"], "dst": ["bob@:*"]}]}`,
			nodes: types.Nodes{
				sideNode(1, alice, "100.64.0.1", "", nil),
				sideNode(3, bob, "100.64.0.3", "", nil),
				sideNode(5, nil, "100.64.0.5", "", []string{"tag:r"}),
			},
			write: func(n types.Nodes) types.Nodes {
				return types.Nodes{
					n[0],
					n[1],
					sideNode(
						5,
						nil,
						"100.64.0.5",
						"",
						[]string{"tag:r"},
						"100.64.0.0/31",
					),
				}
			},
			before: map[types.NodeID][]types.NodeID{1: {3}, 3: {1}, 5: nil},
			after:  map[types.NodeID][]types.NodeID{1: {3}, 3: {1, 5}, 5: {3}},
		},
		{
			// A route into the grant's destinations makes the node a via
			// router, on its own sources by that route: the node routing
			// over its address is still not shown it.
			name: "covered-node-becomes-a-via-router",
			policy: `{"tagOwners": {"tag:r": [], "tag:y": []}, "grants": [
				{"src": ["10.0.0.0/24"], "dst": ["10.0.0.0/24"], "ip": ["*"], "via": ["tag:r"]}]}`,
			nodes: types.Nodes{
				sideNode(5, nil, "100.64.0.5", "", []string{"tag:r"}, "10.1.0.0/24"),
				sideNode(7, nil, "100.64.0.7", "", []string{"tag:y"}, "100.64.0.5/32"),
			},
			write: func(n types.Nodes) types.Nodes {
				return types.Nodes{
					sideNode(5, nil, "100.64.0.5", "", []string{"tag:r"}, "10.0.0.0/24"),
					n[1],
				}
			},
			before: map[types.NodeID][]types.NodeID{5: nil, 7: nil},
			after:  map[types.NodeID][]types.NodeID{5: nil, 7: nil},
		},
		{
			// The via router leaves the route over its address for one a
			// node like it keeps: nobody is shown anybody, before or after.
			name: "via-router-leaves-a-route",
			policy: `{"tagOwners": {"tag:r": [], "tag:y": []}, "grants": [
				{"src": ["10.0.0.0/24"], "dst": ["10.0.0.0/24"], "ip": ["*"], "via": ["tag:r"]}]}`,
			nodes: types.Nodes{
				sideNode(4, nil, "100.64.0.4", "", []string{"tag:r"}),
				sideNode(5, nil, "100.64.0.5", "", []string{"tag:r"}, "10.0.0.0/24"),
				sideNode(7, nil, "100.64.0.7", "", []string{"tag:y"}, "100.64.0.4/31"),
			},
			write: func(n types.Nodes) types.Nodes {
				return types.Nodes{
					n[0],
					sideNode(5, nil, "100.64.0.9", "", []string{"tag:r"}, "10.0.0.0/24"),
					n[2],
				}
			},
			before: map[types.NodeID][]types.NodeID{4: nil, 5: nil, 7: nil},
			after:  map[types.NodeID][]types.NodeID{4: nil, 5: nil, 7: nil},
		},
	}

	requirePeers := func(t *testing.T, m *sideModel, want map[types.NodeID][]types.NodeID, what string) {
		t.Helper()

		for id, peers := range want {
			if got := m.peers.Peers(id); len(peers) > 0 || len(got) > 0 {
				require.Equal(t, peers, got, "%s: peers of %d", what, id)
			}
		}

		_, err := m.audit()
		require.NoError(t, err, what)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pm, err := NewPolicyManager(
				[]byte(tt.policy),
				sideUsers,
				tt.nodes.ViewSlice(),
			)
			require.NoError(t, err)

			m := newSideModel(t, pm, sideUsers, tt.nodes)
			requirePeers(t, m, tt.before, "before")

			m.step(t, NewUserSets(nil, m.t.sel, sideUsers), tt.write(tt.nodes))
			requirePeers(t, m, tt.after, "after")
		})
	}
}

// joinBench is n members of ten users on 100.64.0.0/16 under a rule from
// every member to every member and a via grant to a subnet; with wide set,
// a tagged router also approves 100.64.0.0/16, so every join lands inside
// its route. One member joins and leaves in turn.
type joinBench struct {
	us     *UserSets
	t      *Templates
	nodes  *NodeMap
	roles  Roles
	posts  Postings
	appr   SubnetApprovals
	sides  Sides
	via    ViaPlans
	joiner *types.Node
	router types.NodeID
	in     bool
}

func newJoinBench(tb testing.TB, n int, wide bool) *joinBench {
	tb.Helper()

	users := make(types.Users, 10)
	for i := range users {
		//nolint:gosec // bounded
		users[i] = types.User{ID: uint(i + 1), Name: fmt.Sprintf("u%d", i)}
	}

	member := func(i int) *types.Node {
		return sideNode(
			//nolint:gosec // bounded
			types.NodeID(i+1),
			&users[i%10],
			//nolint:gosec // bounded
			netip.AddrFrom4([4]byte{100, 64, byte((i + 2) >> 8), byte(i + 2)}).
				String(),
			"",
			nil,
		)
	}

	nodes := make(types.Nodes, 0, n+1)
	for i := range n {
		nodes = append(nodes, member(i))
	}

	routes := []string{"10.0.0.0/24"}
	if wide {
		routes = append(routes, "100.64.0.0/16")
	}

	//nolint:gosec // bounded
	router := sideNode(
		types.NodeID(n+1),
		nil,
		"100.64.255.254",
		"",
		[]string{"tag:r"},
		routes...)
	nodes = append(nodes, router)

	pol := []byte(`{"tagOwners": {"tag:r": []},
		"acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:member:*"]}],
		"grants": [{"src": ["autogroup:member"], "dst": ["10.0.0.0/24"], "ip": ["*"], "via": ["tag:r"]}]}`)

	// The selectors come from the document alone.
	pm, err := NewPolicyManager(pol, users, views.Slice[types.NodeView]{})
	require.NoError(tb, err)

	sel := SelectorsFor(nil, pm)
	w := &joinBench{
		us:     NewUserSets(nil, sel, users),
		t:      BuildTemplates(nil, sel),
		nodes:  nodeMapOf(nodes),
		router: router.ID,
	}
	w.roles = Roles{}.Update(w.us, w.nodes, nil)
	w.posts = Postings{}.Update(w.roles)
	w.appr = SubnetApprovals{}.Update(w.nodes)
	w.sides = UpdateSides(Sides{}, w.t, w.roles, w.posts, w.appr, w.nodes)
	w.via = UpdateViaPlans(ViaPlans{}, w.sides)
	//nolint:gosec // bounded
	w.joiner = sideNode(types.NodeID(n+2), &users[0], "100.64.0.1", "", nil)

	return w
}

// move joins the joiner, or takes it out again, up to the sides' inputs.
func (w *joinBench) move() {
	e := w.nodes.Edit()
	if w.in {
		e.Delete(w.joiner.ID)
	} else {
		e.Set(w.joiner.ID, w.joiner)
	}

	w.in = !w.in
	w.nodes = e.Done()
	w.roles = w.roles.Update(w.us, w.nodes, nil)
	w.posts = w.posts.Update(w.roles)
	w.appr = w.appr.Update(w.nodes)
}

// TestSidesJoinCost pins what a join costs where every member is inside
// one router's route, at any tailnet size: the joiner's side set and no
// other, no index entry visited, the via plan kept though a regular rule
// names every member; and that route access builds a side set's shared
// rules once, whoever asks.
func TestSidesJoinCost(t *testing.T) {
	for _, n := range []int{400, 1600} {
		t.Run(fmt.Sprintf("nodes=%d", n), func(t *testing.T) {
			w := newJoinBench(t, n, true)

			for range 4 {
				_, before := w.sides.Computed()
				builds := w.via.Builds

				w.move()
				w.sides = UpdateSides(w.sides, w.t, w.roles, w.posts, w.appr, w.nodes)
				w.via = UpdateViaPlans(w.via, w.sides)

				_, after := w.sides.Computed()

				want := 0
				if w.in {
					want = 1
				}

				assert.Equal(t, want, after-before, "side sets computed, joined=%t", w.in)
				assert.Zero(t, w.sides.scanned, "index entries visited")
				assert.Equal(t, builds, w.via.Builds, "via plans built")
			}

			require.NoError(
				t,
				sameSides(
					w.sides,
					buildSides(w.t.sidePlan(), w.roles, w.posts, w.appr, w.nodes),
				),
			)

			r, _ := w.nodes.Get(w.router)
			routes := r.SubnetRoutes()
			builds := w.sides.rules.builds
			classes := map[RoleSet]struct{}{}

			for id := range n {
				w.sides.RouteAccess(types.NodeID(id+1), routes) //nolint:gosec // bounded
				w.sides.RouteAccess(types.NodeID(id+1), routes) //nolint:gosec // bounded

				rs, _ := w.sides.Of(types.NodeID(id + 1)) //nolint:gosec // bounded
				classes[rs] = struct{}{}
			}

			assert.Equal(
				t,
				len(classes),
				w.sides.rules.builds-builds,
				"shared rules built",
			)
		})
	}
}

// BenchmarkSidesJoin times what one join costs the sides and the via plan,
// with and without a router whose route holds every member.
func BenchmarkSidesJoin(b *testing.B) {
	for _, wide := range []bool{false, true} {
		for _, n := range []int{4000, 16000} {
			b.Run(fmt.Sprintf("wide=%t/nodes=%d", wide, n), func(b *testing.B) {
				for _, phase := range []string{"sides", "via"} {
					b.Run(phase, func(b *testing.B) {
						w := newJoinBench(b, n, wide)
						_, sets := w.sides.Computed()
						builds := w.via.Builds

						b.ReportAllocs()

						for b.Loop() {
							b.StopTimer()
							w.move()

							if phase == "sides" {
								b.StartTimer()
							}

							w.sides = UpdateSides(
								w.sides,
								w.t,
								w.roles,
								w.posts,
								w.appr,
								w.nodes,
							)

							if phase == "sides" {
								b.StopTimer()
							} else {
								b.StartTimer()
							}

							w.via = UpdateViaPlans(w.via, w.sides)

							if phase == "sides" {
								b.StartTimer()
							}
						}

						_, after := w.sides.Computed()
						b.ReportMetric(
							float64(after-sets)/float64(b.N),
							"sets/op",
						)
						b.ReportMetric(
							float64(w.via.Builds-builds)/float64(b.N),
							"plans/op",
						)
					})
				}
			})
		}
	}
}

// TestGrantSet holds the bitset across its inline words and the spill.
func TestGrantSet(t *testing.T) {
	want := []int{0, 63, 64, 127, 128, 300}

	var s grantSet
	for _, i := range slices.Backward(want) {
		s.add(i)
		s.add(i)
	}

	var got []int

	assert.False(t, s.any(func(i int) bool { got = append(got, i); return false }))
	assert.Equal(t, want, got)
	assert.True(t, s.any(func(i int) bool { return i == 128 }))
	assert.False(t, s.any(func(i int) bool { return i == 129 }))
}

// BenchmarkViaSteer renders served via steering, viewer after router, of a
// route one via grant steers and of one two grants of different tags steer
// and elect over together: the per-peer cost of every via render.
func BenchmarkViaSteer(b *testing.B) {
	for _, tt := range []struct{ name, grants string }{
		{
			name:   "one-grant",
			grants: `{"src":["autogroup:member"],"dst":["10.1.0.0/24"],"ip":["*"],"via":["tag:a"]}`,
		},
		{
			name: "union",
			grants: `{"src":["autogroup:member"],"dst":["10.1.0.0/24"],"ip":["*"],"via":["tag:a"]},
			{"src":["autogroup:member"],"dst":["10.1.0.0/24"],"ip":["*"],"via":["tag:b"]}`,
		},
	} {
		b.Run(tt.name, func(b *testing.B) {
			const viewers, routers = 64, 8

			var nodes types.Nodes

			for i := range viewers + routers {
				id := types.NodeID(i + 1) //nolint:gosec // bounded
				addr := fmt.Sprintf("100.64.%d.%d", id/256, id%256)

				if i < viewers {
					nodes = append(
						nodes,
						sideNode(id, &sideUsers[i%len(sideUsers)], addr, "", nil),
					)
				} else {
					nodes = append(
						nodes,
						sideNode(
							id,
							nil,
							addr,
							"",
							[]string{[]string{"tag:a", "tag:b"}[i%2]},
							"10.1.0.0/24",
						),
					)
				}
			}

			pol := []byte(
				`{"tagOwners":{"tag:a":[],"tag:b":[]},"grants":[` + tt.grants + `]}`,
			)
			pm, err := NewPolicyManager(pol, sideUsers, nodes.ViewSlice())
			require.NoError(b, err)

			m := newSideModel(b, pm, sideUsers, nodes)
			via, _ := ElectViaPlan(
				nil,
				m.via.Plan,
				m.sides,
				nil,
				func(c views.Slice[types.NodeID], _ types.NodeID) (types.NodeID, bool) {
					return c.At(0), c.Len() > 0
				},
			)

			require.Contains(
				b,
				via.ForPeer(nodes[0].View(), nodes[viewers].View()).Include,
				netip.MustParsePrefix("10.1.0.0/24"),
			)

			b.ReportAllocs()

			i := 0
			for b.Loop() {
				via.ForPeer(nodes[i%viewers].View(), nodes[viewers+i%routers].View())
				i++
			}
		})
	}
}

// BenchmarkRouteAccess asks, member after member, which of the wide
// router's routes each may use through it.
func BenchmarkRouteAccess(b *testing.B) {
	w := newJoinBench(b, 4000, true)
	r, _ := w.nodes.Get(w.router)
	routes := r.SubnetRoutes()

	b.ReportAllocs()

	i := 0
	for b.Loop() {
		w.sides.RouteAccess(types.NodeID(i%4000+1), routes) //nolint:gosec // bounded
		i++
	}
}

// sideGen draws policies and topologies for the random differential: few
// addresses, each held by one node; routes over other nodes' addresses, host
// routes, unannounced approvals and exits; every kind of selector, port and
// capability rules with and without companions, self and via.
type sideGen struct {
	r *rand.Rand

	// facts, when set, draws what each node's client reports beyond the
	// policy: its client, app connector and announced routes; sparse
	// draws from more addresses and gives fewer nodes routes, so most
	// nodes are sent capabilities.
	facts  *rand.Rand
	sparse bool
}

func (g sideGen) pick(from ...string) string { return from[g.r.IntN(len(from))] }

func (g sideGen) some(n int, from ...string) []string {
	out := make([]string, 0, n)
	for range 1 + g.r.IntN(n) {
		out = append(out, g.pick(from...))
	}

	return out
}

func (g sideGen) srcs() []string {
	return g.some(
		3,
		"*",
		"alice@",
		"bob@",
		"carol@example.com",
		"group:g",
		"tag:a",
		"tag:r",
		"tag:e",
		"autogroup:member",
		"autogroup:tagged",
		"autogroup:danger-all",
		"hnet",
		"100.64.0.0/30",
		"100.64.0.4",
		"10.0.0.0/24",
		"8.8.8.0/29",
		"fd7a:115c:a1e0::/120",
	)
}

func (g sideGen) dsts() []string {
	return g.some(
		3,
		"*",
		"alice@",
		"bob@",
		"group:g",
		"tag:a",
		"tag:r",
		"tag:e",
		"autogroup:member",
		"autogroup:tagged",
		"autogroup:internet",
		"hnet",
		"hpub",
		"100.64.0.0/30",
		"100.64.0.2",
		"10.0.0.0/16",
		"10.0.0.0/24",
		"8.8.8.0/24",
		"fd7a:115c:a1e0::/120",
	)
}

// selfSrcs are sources a self destination takes.
func (g sideGen) selfSrcs() []string {
	return g.some(
		2,
		"*",
		"alice@",
		"bob@",
		"carol@example.com",
		"group:g",
		"autogroup:member",
	)
}

func quoted(ss []string) string {
	b, err := json.Marshal(ss)
	if err != nil {
		panic(err)
	}

	return string(b)
}

func (g sideGen) policy() []byte {
	rules := make([]string, 0, 2)
	grants := make([]string, 0, 3)

	for range g.r.IntN(3) {
		src, dsts := g.srcs(), g.dsts()
		if g.r.IntN(4) == 0 {
			src, dsts = g.selfSrcs(), []string{"autogroup:self"}
		}

		ports := g.pick("*", "22")

		for i := range dsts {
			dsts[i] += ":" + ports
		}

		rules = append(
			rules,
			fmt.Sprintf(
				`{"action": "accept", "src": %s, "dst": %s}`,
				quoted(src),
				quoted(dsts),
			),
		)
	}

	for range 1 + g.r.IntN(3) {
		src, dst := g.srcs(), g.dsts()

		var parts []string

		switch g.r.IntN(4) {
		case 0:
			src, dst = g.selfSrcs(), []string{"autogroup:self"}
		case 1:
			dst = g.some(
				2,
				"10.0.0.0/24",
				"10.0.0.0/16",
				"8.8.8.0/24",
				"hnet",
				"hpub",
				"autogroup:internet",
			)

			parts = append(parts, `"via": ["tag:r"]`)
		}

		app := g.r.IntN(4)
		if slices.Contains(dst, "autogroup:internet") {
			app = 3
		}

		switch app {
		case 0:
			parts = append(parts, `"app": {"tailscale.com/cap/relay": [{}]}`)
		case 1:
			parts = append(parts, `"app": {"example.com/cap/x": [{}]}`)
		case 2:
			parts = append(
				parts,
				`"ip": ["*"]`,
				`"app": {"tailscale.com/cap/relay": [{}]}`,
			)
		default:
			ip := g.pick("*", "tcp:22")
			if g.facts != nil && g.facts.IntN(5) == 0 {
				// A protocol without ports, which the client matches by
				// address only.
				ip = "gre:*"
			}

			parts = append(parts, fmt.Sprintf(`"ip": [%q]`, ip))
		}

		grants = append(
			grants,
			fmt.Sprintf(
				`{"src": %s, "dst": %s, %s}`,
				quoted(src),
				quoted(dst),
				strings.Join(parts, ", "),
			),
		)
	}

	if g.r.IntN(4) == 0 {
		// A rule whose sources can be one owner's nodes, before self rules
		// over two protocols: that owner's self rule over its protocol
		// merges at its key, which comes and goes with tag:e's nodes and
		// moves with the source's members.
		grants = append(
			[]string{
				fmt.Sprintf(
					`{"src": [%q], "dst": ["tag:e"], "ip": ["tcp:22"]}`,
					g.pick("alice@", "bob@", "group:g"),
				),
				`{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["udp:80"]}`,
				`{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["tcp:443"]}`,
			},
			grants...,
		)
	}

	// Service hosts add their service IPs to their local nets, so they are
	// sent addresses in capability mode.
	attrs := ""
	if g.r.IntN(4) == 0 {
		attrs = fmt.Sprintf(
			`, "nodeAttrs": [{"target": %s, "attr": ["service-host"]}]`,
			quoted(g.some(2, "tag:a", "tag:e", "alice@", "bob@", "autogroup:member")),
		)
	}

	return fmt.Appendf(
		nil,
		`{"groups": {"group:g": ["alice@", "carol@example.com"]},
	"tagOwners": {"tag:a": [], "tag:r": ["alice@"], "tag:e": []},
	"hosts": {"hnet": "10.0.0.0/24", "hpub": "8.8.8.0/24"},
	"acls": [%s], "grants": [%s]%s}`,
		strings.Join(rules, ",\n\t\t"),
		strings.Join(grants, ",\n\t\t"),
		attrs,
	)
}

// addrs are the addresses nodes draw from: few, so routes cover them.
func (g sideGen) addrs() ([]string, []string) {
	v4 := []string{"100.64.0.1", "100.64.0.2", "100.64.0.3", "100.64.0.4", "100.64.0.5"}
	v6 := []string{"fd7a:115c:a1e0::1", "fd7a:115c:a1e0::2", "fd7a:115c:a1e0::3"}

	if g.sparse {
		for i := 6; i < 40; i++ {
			v4 = append(v4, fmt.Sprintf("100.64.0.%d", i))
			v6 = append(v6, fmt.Sprintf("fd7a:115c:a1e0::%x", i))
		}
	}

	return v4, v6
}

// node draws node id joining others, from the addresses none of them
// holds: a started server holds no address twice.
func (g sideGen) node(id types.NodeID, others types.Nodes) *types.Node {
	held := map[string]bool{}

	for _, o := range others {
		if o.ID != id {
			for _, a := range o.IPs() {
				held[a.String()] = true
			}
		}
	}

	v4, v6 := g.addrs()
	v4 = slices.DeleteFunc(v4, func(a string) bool { return held[a] })
	v6 = slices.DeleteFunc(v6, func(a string) bool { return held[a] })

	var user *types.User

	var tags []string

	switch g.r.IntN(5) {
	case 0:
		tags = g.some(2, "tag:a", "tag:r", "tag:e")
		if g.r.IntN(3) == 0 {
			user = &sideUsers[g.r.IntN(len(sideUsers))]
		}
	default:
		user = &sideUsers[g.r.IntN(len(sideUsers))]
	}

	var a4, a6 string

	if g.r.IntN(6) > 0 && len(v4) > 0 {
		a4 = g.pick(v4...)
	}

	if g.r.IntN(2) == 0 && len(v6) > 0 {
		a6 = g.pick(v6...)
	}

	// Nor a node without one.
	if a4 == "" && a6 == "" {
		a4 = fmt.Sprintf("100.64.1.%d", id)
	}

	var routes []string

	n := g.r.IntN(3)
	if g.sparse && g.r.IntN(4) > 0 {
		n = 0
	}

	if slices.Contains(tags, "tag:r") {
		n++
	}

	for range n {
		r := g.pick(
			"10.0.0.0/24",
			"10.0.0.0/16",
			"100.64.0.0/30",
			"100.64.0.4/32",
			"100.64.0.1/32",
			"0.0.0.0/0",
			"::/0",
			"exit",
			"8.8.8.0/24",
			"fd7a:115c:a1e0::/120",
			"192.168.0.0/24",
		)

		mode := g.pick("", "", "+", "~")
		if r == "exit" {
			routes = append(routes, mode+"0.0.0.0/0", mode+"::/0")

			continue
		}

		routes = append(routes, mode+r)
	}

	node := sideNode(id, user, a4, a6, tags, routes...)
	if user != nil && len(tags) > 0 {
		node.Tags = tags
	}

	g.clientFacts(node)

	return node
}

// clientFacts draws, when g draws facts, what n's client reports of
// itself: mostly the official client; else tailscale-rs, a client that
// says nothing, or an app connector.
// requireStartable fails when nodes hold what NewState refuses: a node
// without an address, two nodes holding one, or one outside the tailnet.
func requireStartable(t *testing.T, nodes types.Nodes) {
	t.Helper()

	holder := map[netip.Addr]types.NodeID{}

	for _, n := range nodes {
		require.NotEmpty(t, n.IPs(), "node %d holds no address", n.ID)

		for _, a := range n.IPs() {
			if !asterixResolved().Contains(a) {
				t.Fatalf("node %d holds %s, outside the tailnet", n.ID, a)
			}

			if o, ok := holder[a]; ok {
				t.Fatalf("nodes %d and %d both hold %s", o, n.ID, a)
			}

			holder[a] = n.ID
		}
	}
}

// TestSideGenDrawsWhatNewStateAccepts holds the side generators' edits to
// what a started server can hold, over a pool most of whose addresses are
// taken.
func TestSideGenDrawsWhatNewStateAccepts(t *testing.T) {
	//nolint:gosec // reproducible
	g := sideGen{r: rand.New(rand.NewPCG(1, 2)), facts: rand.New(rand.NewPCG(3, 4))}
	nodes := types.Nodes{
		sideNode(1, &sideUsers[0], "100.64.0.1", "", nil),
		sideNode(2, &sideUsers[1], "100.64.0.2", "", nil),
		sideNode(3, nil, "100.64.0.3", "", []string{"tag:a"}),
	}

	for range 500 {
		nodes = g.tweak(nodes)
		requireStartable(t, nodes)
	}
}

func (g sideGen) clientFacts(n *types.Node) {
	if g.facts == nil {
		return
	}

	switch g.facts.IntN(10) {
	case 0:
		n.Hostinfo.App = "tailscale-rs"
	case 1:
	case 2:
		officialHostinfo(n.Hostinfo).AppConnector.Set(true)
	default:
		officialHostinfo(n.Hostinfo)
	}
}

// step is one to three joins, leaves and replacements, coalesced.
func (g sideGen) step(nodes types.Nodes) types.Nodes {
	next := slices.Clone(nodes)

	for range 1 + g.r.IntN(3) {
		switch op := g.r.IntN(3); {
		case op == 0 || len(next) < 2:
			next = append(next, g.node(next[len(next)-1].ID+1, next))
		case op == 1:
			i := g.r.IntN(len(next))
			next = slices.Delete(next, i, i+1)
		default:
			i := g.r.IntN(len(next))
			next[i] = g.node(next[i].ID, next)
		}
	}

	return next
}

func describeNodes(nodes types.Nodes) string {
	var b strings.Builder

	for _, n := range nodes {
		owner := "-"
		if n.UserID != nil {
			owner = strconv.FormatUint(uint64(*n.UserID), 10)
		}

		fmt.Fprintf(
			&b,
			"  %d user=%s tags=%v ips=%v approved=%v announced=%v\n",
			n.ID,
			owner,
			n.Tags,
			n.IPs(),
			n.ApprovedRoutes,
			n.AnnouncedRoutes(),
		)
	}

	return b.String()
}

// requireRouteRulesSame holds [RouteRules.Same] to what it stands for:
// across a step that keeps the route rules, every viewer whose node, side
// set and facts are the same is given the same routes by every router whose
// node and routes' cover are the same, as routing assumes in waking none of
// them. Each state's rules carry its own via plan, as the route-rules cell
// builds them: the plan is what follows a via grant's destinations. It
// returns how many pairs it held.
func requireRouteRulesSame(
	t *testing.T,
	was, is Sides,
	wasList, isList types.Nodes,
	wasVia, isVia *ViaPlan,
	where ...any,
) int {
	t.Helper()

	if !is.RouteRules(isVia).Same(was.RouteRules(wasVia)) {
		return 0
	}

	unchanged := func(moved []types.NodeID) map[types.NodeID]*types.Node {
		out := map[types.NodeID]*types.Node{}

		for _, a := range wasList {
			for _, b := range isList {
				if a == b && !slices.Contains(moved, a.ID) {
					out[a.ID] = a
				}
			}
		}

		return out
	}

	viewers, routers := unchanged(
		is.ViewersMovedSince(was),
	), unchanged(
		is.RoutersMovedSince(was.RouteCover()),
	)

	held := 0

	for vid := range viewers {
		for _, r := range routers {
			routes := slices.Concat(r.SubnetRoutes(), r.ExitRoutes())
			if r.ID == vid || len(routes) == 0 {
				continue
			}

			before, after := was.RouteAccess(vid, routes), is.RouteAccess(vid, routes)
			if !slices.Equal(before, after) {
				t.Fatalf(
					"%v: the route rules are the same, but viewer %d is given %v of router %d's routes, was %v",
					where,
					vid,
					after,
					r.ID,
					before,
				)
			}

			held++
		}
	}

	return held
}

// TestSidesRandomDifferential draws compilable policies and topologies at
// random and holds the role-based visibility, route access and steering,
// built from scratch and then moved by coalesced joins, leaves and
// replacements, against the compile's pair scan and classes, its matchers
// and its via inspection, at every pair. HEADSCALE_SIDES_SEED replays a run; a
// failure names the seed, the policy and the nodes.
func TestSidesRandomDifferential(t *testing.T) {
	seed := uint64(time.Now().UnixNano()) //nolint:gosec // any seed

	if v := os.Getenv("HEADSCALE_SIDES_SEED"); v != "" {
		var err error

		seed, err = strconv.ParseUint(v, 10, 64)
		require.NoError(t, err)
	}

	t.Logf("HEADSCALE_SIDES_SEED=%d", seed)

	rounds := 300
	if testing.Short() {
		rounds = 40
	}

	// The capability variants also hold every node's capability form to
	// its address form through the client (check D); sparse ones give
	// fewer nodes routes, so most are sent capabilities.
	variants := []struct {
		caps, sparse bool
		stream       uint64
	}{
		{stream: 0},
		{caps: true, stream: 10},
		{caps: true, sparse: true, stream: 11},
	}

	for _, v := range variants {
		t.Run(fmt.Sprintf("caps=%t/sparse=%t", v.caps, v.sparse), func(t *testing.T) {
			//nolint:gosec // reproducible
			g := sideGen{r: rand.New(rand.NewPCG(seed, v.stream)), sparse: v.sparse}
			if v.caps {
				//nolint:gosec // reproducible
				g.facts = rand.New(rand.NewPCG(seed, v.stream+100))
			}

			var (
				rep      SidesReport
				compiled int
				// keptPairs counts the pairs held to their routes across a
				// step that kept the route rules.
				keptPairs int
				reach     = capReach{}
			)

			for round := range rounds {
				pol := g.policy()

				nodes := make(types.Nodes, 0, 10)
				for i := range 3 + g.r.IntN(6) {
					//nolint:gosec // bounded
					nodes = append(nodes, g.node(types.NodeID(i+1), nodes))
				}

				pm, err := NewPolicyManager(pol, sideUsers, nodes.ViewSlice())
				if err != nil {
					continue
				}

				compiled++

				m := newSideModel(t, pm, sideUsers, nodes)
				us := NewUserSets(nil, m.t.sel, sideUsers)

				for step := range 4 {
					if step > 0 {
						was, wasList, wasVia := m.sides, m.list, m.via.Plan
						m.step(t, us, g.step(m.list))
						requireStartable(t, m.list)

						keptPairs += requireRouteRulesSame(
							t,
							was,
							m.sides,
							wasList,
							m.list,
							wasVia,
							m.via.Plan,
							"seed",
							seed,
							"round",
							round,
							"step",
							step,
						)
					}

					got, err := m.audit()
					if err != nil {
						t.Fatalf(
							"HEADSCALE_SIDES_SEED=%d round %d step %d: %v\npolicy:\n%s\nnodes:\n%s",
							seed,
							round,
							step,
							err,
							pol,
							describeNodes(m.list),
						)
					}

					rep.Add(got)

					// The same states serve filters: each node's against the
					// compile, and against the global filter reduced to it.
					filters := NewFilters(m.t, m.posts, m.appr, m.list.ViewSlice())
					for _, n := range m.list {
						want, err := m.pm.FilterForNode(n.View())
						require.NoError(t, err)

						served, err := filters.ForNode(n.ID, ReceiverFacts{})
						require.NoError(t, err)

						if !reflect.DeepEqual(want, served) {
							t.Fatalf(
								"HEADSCALE_SIDES_SEED=%d round %d step %d: node %d served %v, the compile %v\npolicy:\n%s\nnodes:\n%s",
								seed,
								round,
								step,
								n.ID,
								served,
								want,
								pol,
								describeNodes(m.list),
							)
						}
					}

					requireServedAgreesWithGlobal(
						t,
						filters,
						m.list.ViewSlice(),
						"seed",
						seed,
						"round",
						round,
						"step",
						step,
					)

					if v.caps {
						cm := newCapModel(t, m)
						for _, n := range m.list {
							p := cm.requireCapEquivalent(
								t,
								n.ID,
								"HEADSCALE_SIDES_SEED",
								seed,
								"round",
								round,
								"step",
								step,
								"policy",
								string(pol),
								"nodes",
								describeNodes(m.list),
							)
							cm.reach(t, n.ID, p, reach)
						}
					}
				}
			}

			if v.caps {
				t.Logf("capability form held to address form: %v", reach)

				if !testing.Short() {
					reach.require(t)
				}

				return
			}

			checked, own := agreementOf(t)
			t.Logf(
				"compiled %d of %d: %+v; served ≡ global filter reduced on %d node filters (%d with own rules skipped)",
				compiled,
				rounds,
				rep,
				checked,
				own,
			)
			require.Positive(t, checked, "node filters held to the global filter")
			require.Positive(t, own, "nodes with own rules met")
			require.Greater(t, compiled, rounds/2, "policies compiled")

			// A short run is too few rounds to reach the rarest shapes.
			if testing.Short() {
				return
			}

			// The claim covers these: each was reached.
			shapes := map[string]int{
				"covering": rep.Covering, "single family": rep.SingleFamily,
				"exit": rep.Exit, "one-family exit": rep.ExitOneFamily,
				"via targets": rep.ViaTargets, "steered": rep.Steered,
				"tagged with user": rep.TaggedWithUser,
				"routes kept":      rep.RoutesKept,
			}
			shapes["pairs kept with the route rules"] = keptPairs

			shapes["public route"] = rep.PublicRoute

			for name, n := range shapes {
				assert.Positive(t, n, "shape %q reached", name)
			}
		})
	}
}

// TestPeersDistinguishCapabilityFromIP: an app-only grant to an internet
// range lists the client on the exit node but not the exit node on the
// client, while the same grant with ip links both; the classes must follow
// document edits between the two.
func TestPeersDistinguishCapabilityFromIP(t *testing.T) {
	users := types.Users{{ID: 1, Name: "alice"}}
	client := sideNode(1, &users[0], "100.64.0.1", "fd7a:115c:a1e0::1", nil)
	exit := sideNode(2, nil, "100.64.0.2", "fd7a:115c:a1e0::2", []string{"tag:exit"})
	exit.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{tsaddr.AllIPv4()}}
	exit.ApprovedRoutes = []netip.Prefix{tsaddr.AllIPv4()}
	nodes := types.Nodes{client, exit}

	ip := []byte(
		`{"tagOwners":{"tag:exit":[]},"grants":[{"src":["alice@"],"dst":["8.8.8.0/24"],"ip":["*"]}]}`,
	)
	app := []byte(
		`{"tagOwners":{"tag:exit":[]},"grants":[{"src":["alice@"],"dst":["8.8.8.0/24"],"app":{"example.com/cap/test":[{}]}}]}`,
	)

	pm, err := NewPolicyManager(ip, users, nodes.ViewSlice())
	require.NoError(t, err)

	m := newSideModel(t, pm, users, nodes)
	us := NewUserSets(nil, m.t.sel, users)

	for i, src := range [][]byte{app, ip, app} {
		var ok bool

		us, ok = m.edit(t, us, src)
		require.True(t, ok, "edit %d accepted", i)

		_, err := m.audit()
		require.NoError(t, err, "edit %d", i)

		if bytes.Equal(src, app) {
			require.Empty(
				t,
				m.peers.Peers(client.ID),
				"edit %d: the client does not see the exit node",
				i,
			)
		} else {
			require.Equal(
				t,
				[]types.NodeID{exit.ID},
				m.peers.Peers(client.ID),
				"edit %d",
				i,
			)
		}

		require.Equal(
			t,
			[]types.NodeID{client.ID},
			m.peers.Peers(exit.ID),
			"edit %d: the exit node lists the client",
			i,
		)
	}
}
