package v2

import (
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

// TestTopLevelDisableIPv4: Tailscale's top-level disableIPv4 is the older
// form of the disable-ipv4 node attribute on every node, so both compile to
// the same node capabilities. While one node lacks IPv6, no node gets it: a
// holder reaches its peers over IPv6 only.
func TestTopLevelDisableIPv4(t *testing.T) {
	t.Parallel()

	users, nodes := benchNodes(2)
	nodes[0].IPv6 = new(netip.MustParseAddr("fd7a:115c:a1e0::1"))

	capMaps := func(pol string) map[types.NodeID]tailcfg.NodeCapMap {
		pm, err := NewPolicyManager([]byte(pol), users, nodes.ViewSlice())
		require.NoError(t, err)

		return pm.NodeCapMaps()
	}

	const attr = `{"nodeAttrs": [{"target": ["*"], "attr": ["disable-ipv4"]}]}`

	require.Empty(t, capMaps(`{"disableIPv4": true}`))
	require.Empty(t, capMaps(attr))

	nodes[1].IPv6 = new(netip.MustParseAddr("fd7a:115c:a1e0::2"))

	want := map[types.NodeID]tailcfg.NodeCapMap{
		nodes[0].ID: {types.NodeAttrDisableIPv4: nil},
		nodes[1].ID: {types.NodeAttrDisableIPv4: nil},
	}

	require.Equal(t, want, capMaps(`{"disableIPv4": true}`))
	require.Equal(t, want, capMaps(attr))
	require.Empty(t, capMaps(`{"disableIPv4": false}`))
}

// TestDisableIPv4HeldBackIsLogged: a policy that took, yet leaves IPv4 on,
// says why once, not on every compile, and again once it holds back anew.
//
//nolint:paralleltest // swaps the global logger
func TestDisableIPv4HeldBackIsLogged(t *testing.T) {
	previous, level := log.Logger, zerolog.GlobalLevel()
	defer func() {
		log.Logger = previous

		zerolog.SetGlobalLevel(level)
	}()

	zerolog.SetGlobalLevel(zerolog.WarnLevel)

	var buf bytes.Buffer

	log.Logger = zerolog.New(&buf).Level(zerolog.WarnLevel)

	const msg = "policy disableIPv4 not applied"

	users, nodes := benchNodes(2)
	nodes[0].IPv6 = new(netip.MustParseAddr("fd7a:115c:a1e0::1"))

	for _, pol := range []string{
		`{"disableIPv4": true}`,
		`{"nodeAttrs": [{"target": ["*"], "attr": ["disable-ipv4"]}]}`,
	} {
		buf.Reset()

		pm, err := NewPolicyManager([]byte(pol), users, nodes.ViewSlice())
		require.NoError(t, err)
		require.Equal(t, 1, strings.Count(buf.String(), msg), pol)

		_, err = pm.SetNodes(nodes.ViewSlice())
		require.NoError(t, err)
		require.Equal(t, 1, strings.Count(buf.String(), msg), "once per change")

		both := slices.Clone(nodes)
		both[1] = both[1].Clone()
		both[1].IPv6 = new(netip.MustParseAddr("fd7a:115c:a1e0::2"))

		for _, ns := range []types.Nodes{both, nodes} {
			_, err = pm.SetNodes(ns.ViewSlice())
			require.NoError(t, err)
		}

		require.Equal(t, 2, strings.Count(buf.String(), msg), "held back anew")
	}
}
