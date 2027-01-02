package servertest_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/wgengine/filter"
)

// refusedAsk is a server where the only device of alice asked for a tag that she may
// not have, and an admin turned its key expiry off, so that it stays connected.
func refusedAsk(
	t *testing.T,
	policy string,
	opts ...servertest.ServerOption,
) (*servertest.TestServer, *servertest.TestClient, types.NodeID) {
	t.Helper()

	srv := servertest.NewServer(t, opts...)
	alice := srv.CreateUser(t, "alice")
	srv.CreateUser(t, "bob")

	_, err := srv.State().SetPolicy([]byte(policy))
	require.NoError(t, err)

	asker := servertest.NewClient(t, srv, "asker", servertest.WithUser(alice))
	id := findNodeID(t, srv, asker.Name)

	asker.Direct().SetHostinfo(&tailcfg.Hostinfo{
		Hostname: "asker", BackendLogID: "servertest-asker",
		RequestTags: []string{"tag:other"},
	})
	require.NoError(t, asker.Direct().SendUpdate(t.Context()))
	require.Eventually(
		t,
		func() bool { return srvNodeView(t, srv, id).AskRefused() },
		10*time.Second,
		50*time.Millisecond,
	)

	_, err = srv.State().SetNodeKeyExpiryDisabled(id, true)
	require.NoError(t, err)

	return srv, asker, id
}

// A device whose client asks for refused tags gets the routes it announces approved by
// each name of its user, as on Tailscale SaaS (node-policy-ask).
func TestRefusedAskAnnouncesRoutes(t *testing.T) {
	t.Parallel()

	srv, asker, id := refusedAsk(t, `{
		"groups": {"group:own": ["alice@"]},
		"tagOwners": {"tag:other": ["bob@"], "tag:own": ["alice@", "group:own"]},
		"autoApprovers": {
			"routes": {"10.31.0.0/16": ["alice@"], "10.32.0.0/16": ["group:own"]},
		},
		"grants": [{"src": ["alice@", "group:own"], "dst": ["*"], "ip": ["*"]}],
	}`)

	routes := []netip.Prefix{
		netip.MustParsePrefix("10.31.3.0/24"),
		netip.MustParsePrefix("10.32.3.0/24"),
	}

	asker.Direct().SetHostinfo(&tailcfg.Hostinfo{
		Hostname: "asker", BackendLogID: "servertest-asker",
		RequestTags: []string{"tag:other"}, RoutableIPs: routes,
	})
	require.NoError(t, asker.Direct().SendUpdate(t.Context()))
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		node := srvNodeView(t, srv, id)
		assert.ElementsMatch(c, routes, node.AnnouncedRoutes().AsSlice())
		assert.ElementsMatch(c, routes, node.AllApprovedRoutes())
	}, 10*time.Second, 50*time.Millisecond)
	require.True(t, srvNodeView(t, srv, id).AskRefused())
}

// A capability rule keeps its place when the ask of the last device in its sources is
// refused, as on Tailscale SaaS (node-policy-ask-login), and a rule of ports goes.
func TestRefusedAskLeavesCapabilityRules(t *testing.T) {
	t.Setenv("HEADSCALE_TEST_CAPABILITY_SOURCES", "false")

	srv, _, _ := refusedAsk(t, `{
		"tagOwners": {"tag:other": ["bob@"], "tag:server": []},
		"grants": [
			{"src": ["alice@"], "dst": ["tag:server"], "app": {"example.com/cap/alice": [{}]}},
			{"src": ["alice@"], "dst": ["tag:server"], "ip": ["22"]},
		],
	}`)

	server := servertest.NewClient(t, srv, "server", servertest.WithTags("tag:server"))

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		nm := server.Netmap()
		if !assert.NotNil(c, nm) || !assert.Len(c, nm.PacketFilter, 1) {
			return
		}

		rule := nm.PacketFilter[0]
		assert.Empty(c, rule.Srcs)
		assert.Empty(c, rule.SrcCaps)
		assert.Empty(c, rule.Dsts)
		assert.True(c, slices.ContainsFunc(
			rule.Caps,
			func(m filter.CapMatch) bool { return m.Cap == peercap.Cap("example.com/cap/alice") },
		))
	}, 10*time.Second, 50*time.Millisecond)
}
