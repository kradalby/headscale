package v2

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
)

// TestPolicyTestsSeePerNodeRules: a test is judged against what the packet
// filter of its destination holds, so it sees the autogroup:self rules of
// the destination's user and the rules of a via node, which no other node's
// filter has, for only the routes that node serves.
func TestPolicyTestsSeePerNodeRules(t *testing.T) {
	t.Parallel()

	users := types.Users{
		{ID: 1, Name: "alice", Email: "alice@example.com"},
		{ID: 2, Name: "bob", Email: "bob@example.com"},
	}
	route := netip.MustParsePrefix("10.0.0.0/24")
	node := func(id types.NodeID, user *types.User, tags ...string) *types.Node {
		n := &types.Node{
			ID:   id,
			IPv4: ap(fmt.Sprintf("100.64.0.%d", id)),
			Tags: tags,
		}
		if user != nil {
			n.User, n.UserID = user, &user.ID
		}

		return n
	}

	router := node(5, nil, "tag:router")
	router.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
	router.ApprovedRoutes = []netip.Prefix{route}

	// Node 4 is tagged by alice: no longer hers.
	nodes := types.Nodes{
		node(1, &users[0]),
		node(2, &users[0]),
		node(3, &users[1]),
		node(4, &users[0], "tag:server"),
		router,
	}

	const policy = `{
  "tagOwners": {
    "tag:server": ["alice@example.com"],
    "tag:router": ["alice@example.com"]
  },
  "grants": [
    {"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["22"]},
    {
      "src": ["bob@example.com"],
      "dst": ["10.0.0.0/8"],
      "ip": ["22"],
      "via": ["tag:router"]
    }
  ],
  "tests": [%s]
}`

	const (
		alice = "alice@example.com"
		bob   = "bob@example.com"
	)

	tests := []struct {
		name   string
		src    string
		assert string
		dst    string
		ok     bool
	}{
		{"own other device", alice, "accept", "100.64.0.1:22", true},
		{"own devices by user", alice, "accept", alice + ":22", true},
		{"own device from its address", "100.64.0.2", "accept", "100.64.0.1:22", true},
		{"own device, other port", alice, "accept", "100.64.0.1:80", false},
		{"another user's device", alice, "deny", "100.64.0.3:22", true},
		{"another user's device, accept", alice, "accept", "100.64.0.3:22", false},
		{"own tagged device", alice, "deny", "100.64.0.4:22", true},
		{"own tagged device, accept", alice, "accept", "tag:server:22", false},
		{"from own tagged device", "tag:server", "deny", "100.64.0.1:22", true},
		{"own device is not denied", alice, "deny", "100.64.0.2:22", false},
		{"through via", bob, "accept", "10.0.0.7:22", true},
		{"through via, other user", alice, "deny", "10.0.0.7:22", true},
		{"through via, other port", bob, "accept", "10.0.0.7:80", false},
		{"through via, off the router's route", bob, "accept", "10.2.0.1:22", false},
		{"through via, off the router's route, deny", bob, "deny", "10.2.0.1:22", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			test := fmt.Sprintf(`{"src": %q, %q: [%q]}`, tt.src, tt.assert, tt.dst)
			pol := fmt.Appendf(nil, policy, test)

			// The write boundary and the policy in force agree.
			err := ValidatePolicy(pol, users, nodes.ViewSlice())

			pm, pmErr := NewPolicyManager(pol, users, nodes.ViewSlice())
			require.NoError(t, pmErr)

			if tt.ok {
				require.NoError(t, err)
				require.NoError(t, pm.RunTests())

				return
			}

			require.ErrorIs(t, err, errPolicyTestsFailed)
			require.ErrorIs(t, pm.RunTests(), errPolicyTestsFailed)
		})
	}
}

// TestPolicyTestsViaExitRouter: an exit router carries a via destination's
// traffic only to the internet, so a test of a private destination through
// it fails, and one of a public destination holds. A router approved for one
// family is offered as an exit node to no one, so it carries none.
func TestPolicyTestsViaExitRouter(t *testing.T) {
	t.Parallel()

	users := types.Users{{ID: 1, Name: "bob", Email: "bob@example.com"}}
	nodes := func(exit ...netip.Prefix) types.Nodes {
		return types.Nodes{
			{
				ID:     1,
				IPv4:   ap("100.64.0.1"),
				User:   &users[0],
				UserID: &users[0].ID,
			},
			{
				ID:             2,
				IPv4:           ap("100.64.0.2"),
				Tags:           []string{"tag:exit"},
				Hostinfo:       &tailcfg.Hostinfo{RoutableIPs: exit},
				ApprovedRoutes: exit,
			},
		}
	}
	pair := nodes(tsaddr.AllIPv4(), tsaddr.AllIPv6())
	v4 := nodes(tsaddr.AllIPv4())

	const policy = `{
  "tagOwners": {"tag:exit": ["bob@example.com"]},
  "grants": [{
    "src": ["bob@example.com"],
    "dst": [%q],
    "ip": ["22"],
    "via": ["tag:exit"]
  }],
  "tests": [{"src": "bob@example.com", "accept": [%q]}]
}`

	tests := []struct {
		name     string
		nodes    types.Nodes
		dst, try string
		ok       bool
	}{
		{"public", pair, "8.8.8.0/24", "8.8.8.8:22", true},
		{"private", pair, "10.0.0.0/8", "10.0.0.1:22", false},
		{"internet", pair, "autogroup:internet", "8.8.8.8:22", true},
		{"one family, public", v4, "8.8.8.0/24", "8.8.8.8:22", false},
		{"one family, internet", v4, "autogroup:internet", "8.8.8.8:22", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			pol := fmt.Appendf(nil, policy, tt.dst, tt.try)

			pm, err := NewPolicyManager(pol, users, tt.nodes.ViewSlice())
			require.NoError(t, err)

			if tt.ok {
				require.NoError(t, pm.RunTests())
			} else {
				require.ErrorIs(t, pm.RunTests(), errPolicyTestsFailed)
			}
		})
	}
}

// TestPolicyTestsViaLimit: narrowing one destination to many routes of a
// router is held to the limit a policy write is, though the write counts
// that destination once, and shares it with the global rules.
func TestPolicyTestsViaLimit(t *testing.T) { //nolint:paralleltest // it lowers the limit
	users := types.Users{{ID: 1, Name: "bob", Email: "bob@example.com"}}

	// Apart, so that no two merge into one prefix.
	routes := make([]netip.Prefix, 4)
	for i := range routes {
		routes[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(2 * i), 0}), 24)
	}

	nodes := types.Nodes{
		{
			ID:     1,
			IPv4:   ap("100.64.0.1"),
			User:   &users[0],
			UserID: &users[0].ID,
		},
		{
			ID:             2,
			IPv4:           ap("100.64.0.2"),
			Tags:           []string{"tag:router"},
			Hostinfo:       &tailcfg.Hostinfo{RoutableIPs: routes},
			ApprovedRoutes: routes,
		},
	}

	pol := []byte(`{
  "tagOwners": {"tag:router": ["bob@example.com"]},
  "grants": [
    {"src": ["bob@example.com"], "dst": ["10.0.0.0/8"], "ip": ["22"], "via": ["tag:router"]},
    {"src": ["bob@example.com"], "dst": ["tag:router"], "ip": ["22", "80"]}
  ],
  "tests": [{"src": "bob@example.com", "accept": ["10.0.0.1:22"]}]
}`)

	pm, err := NewPolicyManager(pol, users, nodes.ViewSlice())
	require.NoError(t, err)
	require.NoError(t, pm.RunTests())

	limit := maxResolvedDstPorts
	// Four via entries and two global: each alone is under it.
	maxResolvedDstPorts = 5

	t.Cleanup(func() { maxResolvedDstPorts = limit })

	require.ErrorIs(t, pm.RunTests(), ErrTooManyResolvedDstPorts)
}
