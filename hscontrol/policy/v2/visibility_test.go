package v2

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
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
	t *testing.T,
	pm *PolicyManager,
	users types.Users,
	nodes types.Nodes,
) *sideModel {
	t.Helper()

	requireSortedByID(t, nodes)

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
