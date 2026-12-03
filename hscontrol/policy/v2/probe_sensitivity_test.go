// Sensitivity of the probe harness: each mistake a cap rewrite could make
// is seeded into a hand-built filter and must show as a divergence from the
// IP-form reference, while a correct rewrite must not. The fixtures follow
// the worked examples of the cap-source design.

package v2

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
)

// Illustrative cap names; the namespace is not settled.
const (
	capGroupEng = "https://headscale.net/cap/src/group:eng"
	capTagWeb   = "https://headscale.net/cap/src/tag:web"
	capOwner1   = "https://headscale.net/cap/src/owner:1"
	capMember   = "https://headscale.net/cap/src/autogroup:member"
	capAlice    = "https://headscale.net/cap/src/user:alice@"
	capEmpty    = "https://headscale.net/cap/src/group:empty"
	capAppAdmin = "example.com/cap/admin"
)

// exampleNodes is the worked-example tailnet: alice and bob are in
// group:eng, web1 and db1 are tagged servers, r1 announces 10.0.0.0/24.
func exampleNodes() []*tailcfg.Node {
	node := func(id tailcfg.NodeID, name, v4, v6 string, caps ...string) *tailcfg.Node {
		n := &tailcfg.Node{
			ID:   id,
			Name: name,
			Addresses: []netip.Prefix{
				netip.MustParsePrefix(v4 + "/32"),
				netip.MustParsePrefix(v6 + "/128"),
			},
			Hostinfo: (&tailcfg.Hostinfo{}).View(),
		}

		for _, c := range caps {
			if n.CapMap == nil {
				n.CapMap = tailcfg.NodeCapMap{}
			}

			n.CapMap[nodecap.Cap(c)] = nil
		}

		return n
	}

	r1 := node(5, "r1", "100.64.0.30", "fd7a:115c:a1e0::1e")
	r1.Hostinfo = (&tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}).View()
	r1.AllowedIPs = append(
		slices.Clone(r1.Addresses),
		netip.MustParsePrefix("10.0.0.0/24"),
	)
	r1.PrimaryRoutes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}

	return []*tailcfg.Node{
		node(
			1,
			"alice-laptop",
			"100.64.0.1",
			"fd7a:115c:a1e0::1",
			capGroupEng,
			capOwner1,
			capMember,
			capAlice,
		),
		node(2, "bob-laptop", "100.64.0.2", "fd7a:115c:a1e0::2", capGroupEng, capMember),
		node(3, "web1", "100.64.0.10", "fd7a:115c:a1e0::a", capTagWeb),
		node(4, "db1", "100.64.0.20", "fd7a:115c:a1e0::14"),
		r1,
	}
}

// exampleView is what receiver sees of nodes: local nets from its own
// node, caps from every node.
func exampleView(
	t *testing.T,
	nodes []*tailcfg.Node,
	receiver string,
) (policymodel.ClientView, policymodel.NetmapCaps) {
	t.Helper()

	var (
		self  tailcfg.NodeView
		peers []tailcfg.NodeView
	)

	for _, n := range nodes {
		if n.Name == receiver {
			self = n.View()

			continue
		}

		peers = append(peers, n.View())
	}

	if !self.Valid() {
		t.Fatalf("no node %q", receiver)
	}

	nc := policymodel.NewNetmapCaps(self, peers)

	var selfAddrs []netip.Addr
	for _, p := range self.Addresses().All() {
		selfAddrs = append(selfAddrs, p.Addr())
	}

	return policymodel.ClientView{
		Self: selfAddrs,
		LocalNets: policymodel.LocalNets(
			self.Addresses().AsSlice(),
			self.Hostinfo().RoutableIPs().AsSlice(),
			false,
			nil,
		),
		Known:  nc.Addrs(),
		HasCap: nc.HasCap,
	}, nc
}

var (
	engSrcIPs = []string{
		"100.64.0.1",
		"100.64.0.2",
		"fd7a:115c:a1e0::1",
		"fd7a:115c:a1e0::2",
	}
	web1Dsts = func(first, last uint16) []tailcfg.NetPortRange {
		return []tailcfg.NetPortRange{
			{IP: "100.64.0.10", Ports: tailcfg.PortRange{First: first, Last: last}},
			{IP: "fd7a:115c:a1e0::a", Ports: tailcfg.PortRange{First: first, Last: last}},
		}
	}
)
