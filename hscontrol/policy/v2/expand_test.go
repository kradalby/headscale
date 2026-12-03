package v2

import (
	"net/netip"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

// exampleTailnet is the worked-example tailnet as headscale stores it.
func exampleTailnet() (types.Users, types.Nodes) {
	users := types.Users{
		{ID: 1, Name: "alice", Email: "alice@example.com"},
		{ID: 2, Name: "bob", Email: "bob@example.com"},
	}

	node := func(id types.NodeID, name, v4, v6 string) *types.Node {
		return &types.Node{
			ID:             id,
			Hostname:       name,
			GivenName:      name,
			IPv4:           ptrAddr(v4),
			IPv6:           ptrAddr(v6),
			Hostinfo:       &tailcfg.Hostinfo{},
			ApprovedRoutes: []netip.Prefix{},
		}
	}

	alice := node(1, "alice-laptop", "100.64.0.1", "fd7a:115c:a1e0::1")
	alice.User, alice.UserID = &users[0], &users[0].ID

	bob := node(2, "bob-laptop", "100.64.0.2", "fd7a:115c:a1e0::2")
	bob.User, bob.UserID = &users[1], &users[1].ID

	web1 := node(3, "web1", "100.64.0.10", "fd7a:115c:a1e0::a")
	web1.Tags = []string{"tag:web"}

	db1 := node(4, "db1", "100.64.0.20", "fd7a:115c:a1e0::14")
	db1.Tags = []string{"tag:db"}

	r1 := node(5, "r1", "100.64.0.30", "fd7a:115c:a1e0::1e")
	r1.Tags = []string{"tag:router"}
	r1.Hostinfo.RoutableIPs = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	r1.ApprovedRoutes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}

	return users, types.Nodes{alice, bob, web1, db1, r1}
}

func capRule(
	dsts []tailcfg.NetPortRange,
	proto []int,
	srcs ...string,
) tailcfg.FilterRule {
	return tailcfg.FilterRule{SrcIPs: srcs, DstPorts: dsts, IPProto: proto}
}

func TestExpandCapSources(t *testing.T) {
	t.Parallel()

	_, nc := exampleView(t, exampleNodes(), "web1")
	dsts := web1Dsts(443, 443)
	alice := []string{"100.64.0.1", "fd7a:115c:a1e0::1"}

	grant := []tailcfg.CapGrant{{
		Dsts:   []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")},
		CapMap: tailcfg.PeerCapMap{capAppAdmin: nil},
	}}

	tests := []struct {
		name    string
		rules   []tailcfg.FilterRule
		classes []string
		want    []tailcfg.FilterRule
	}{
		{
			name: "empty-holders-drop-rule",
			rules: []tailcfg.FilterRule{
				capRule(dsts, []int{6}, capSourcePrefix+capEmpty),
			},
			want: []tailcfg.FilterRule{},
		},
		{
			name: "empty-holders-keep-literal",
			rules: []tailcfg.FilterRule{
				capRule(dsts, []int{6}, capSourcePrefix+capEmpty, "10.0.0.0/8"),
			},
			want: []tailcfg.FilterRule{capRule(dsts, []int{6}, "10.0.0.0/8")},
		},
		{
			name: "overlapping-selectors",
			rules: []tailcfg.FilterRule{
				capRule(
					dsts,
					[]int{6},
					capSourcePrefix+capAlice,
					capSourcePrefix+capGroupEng,
					capSourcePrefix+capAlice,
				),
			},
			want: []tailcfg.FilterRule{capRule(dsts, []int{6}, engSrcIPs...)},
		},
		{
			name: "selector-and-its-addresses",
			rules: []tailcfg.FilterRule{
				capRule(dsts, []int{6}, "100.64.0.1", capSourcePrefix+capAlice),
			},
			want: []tailcfg.FilterRule{capRule(dsts, []int{6}, alice...)},
		},
		{
			name: "danger-all",
			rules: []tailcfg.FilterRule{
				capRule(dsts, nil, "*", capSourcePrefix+capAlice),
			},
			want: []tailcfg.FilterRule{capRule(dsts, nil, "*")},
		},
		{
			// Two templates whose holders coincide are one rule in IP
			// form, at the first; a different protocol list keeps a rule
			// apart.
			name: "merge-at-first",
			rules: []tailcfg.FilterRule{
				capRule(web1Dsts(443, 443), []int{6}, capSourcePrefix+capGroupEng),
				capRule(web1Dsts(53, 53), []int{17}, capSourcePrefix+capMember),
				capRule(web1Dsts(80, 80), []int{6}, capSourcePrefix+capMember),
			},
			want: []tailcfg.FilterRule{
				capRule(
					append(web1Dsts(443, 443), web1Dsts(80, 80)...),
					[]int{6},
					engSrcIPs...),
				capRule(web1Dsts(53, 53), []int{17}, engSrcIPs...),
			},
		},
		{
			name: "classes-kept-apart",
			rules: []tailcfg.FilterRule{
				capRule(web1Dsts(443, 443), []int{6}, capSourcePrefix+capGroupEng),
				capRule(web1Dsts(80, 80), []int{6}, capSourcePrefix+capMember),
			},
			classes: []string{"", "via:[tag:router]"},
			want: []tailcfg.FilterRule{
				capRule(web1Dsts(443, 443), []int{6}, engSrcIPs...),
				capRule(web1Dsts(80, 80), []int{6}, engSrcIPs...),
			},
		},
		{
			name: "capgrant-not-merged",
			rules: []tailcfg.FilterRule{
				{SrcIPs: []string{capSourcePrefix + capAlice}, CapGrant: grant},
				{SrcIPs: []string{capSourcePrefix + capAlice}, CapGrant: grant},
			},
			want: []tailcfg.FilterRule{
				{SrcIPs: alice, CapGrant: grant},
				{SrcIPs: alice, CapGrant: grant},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := expandCapSources(tc.rules, tc.classes, nc.Holders)
			if diff := cmp.Diff(tc.want, got, inOrderOpts...); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

// TestRouterSelfRulesCostFollowsCover holds a router's autogroup:self cut
// to what its routes cover: with a route over no device, cutting its filter
// from filters following the commit's sides reads no node, in a tailnet of
// any size.
func TestRouterSelfRulesCostFollowsCover(t *testing.T) {
	const self = `{"tagOwners": {"tag:lan": []}, "acls": [
		{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]},
		{"action": "accept", "src": ["autogroup:member"], "dst": ["10.250.0.0/24:*"]}]}`

	lookups := map[int]int{}

	for _, n := range []int{100, 1000} {
		users, nodes := benchNodes(n)
		//nolint:gosec // small
		nodes = append(
			nodes,
			sideNode(
				types.NodeID(n+1),
				nil,
				"100.127.0.1",
				"",
				[]string{"tag:lan"},
				"10.250.0.0/24",
			),
		)

		pm, err := NewPolicyManager([]byte(self), users, nodes.ViewSlice())
		require.NoError(t, err)

		m := newSideModel(t, pm, users, nodes)
		x, err := FollowFilters(
			nil,
			m.t,
			m.posts,
			m.appr,
			nodes.ViewSlice(),
			m.sides,
		).expansion()
		require.NoError(t, err)

		router := nodes[len(nodes)-1].View()
		require.NotEmpty(t, x.FilterForNode(router))

		node := x.node
		x.node = func(id types.NodeID) (types.NodeView, bool) {
			lookups[n]++

			return node(id)
		}

		x.FilterForNode(router)
	}

	t.Logf("nodes read cutting a router's filter: %v", lookups)
	assert.LessOrEqual(
		t,
		lookups[1000],
		lookups[100],
		"a router's self rules read the whole tailnet",
	)
}
