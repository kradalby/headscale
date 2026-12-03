// Capability-source encoding: the worked examples as headscale writes
// them, the fallback table's completeness, and the oracle every cap-form
// check goes through: a receiver's filter in capability form, enforced by
// the client against the netmap headscale renders for it, must answer
// every probe as its address-form filter does.

package v2

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
)

// officialHostinfo is what a current Tailscale client reports of itself,
// as far as [officialClient] reads.
func officialHostinfo(hi *tailcfg.Hostinfo) *tailcfg.Hostinfo {
	if hi == nil {
		hi = &tailcfg.Hostinfo{}
	}

	hi.GoVersion, hi.IPNVersion = "go1.27.3", "1.94.1-t0123456789ab-g0123456789ab"

	return hi
}

// TestOnlyFallbackDecidesForm fails when code outside fallback.go names a
// reason a source goes as addresses, or switches one off: only the
// decision functions there choose. Outside, a cut compares what they
// return with reasonNone, and the address-mode expander, which writes
// everything as addresses, names reasonAddressMode. Every cut in capability
// form is also checked for address sources no decision covers, over the
// goldens and the random topologies ([requireNoStrayAddresses]).
func TestOnlyFallbackDecidesForm(t *testing.T) {
	t.Parallel()

	reasons := map[string]bool{"fallbacksOff": true, "applies": true}
	for r := reasonNone + 1; r < numReasons; r++ {
		reasons[reasonConst(r)] = true
	}

	files, err := filepath.Glob("*.go")
	require.NoError(t, err)

	fset := token.NewFileSet()

	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "fallback.go" {
			continue
		}

		file, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		require.NoError(t, err)

		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}

			ast.Inspect(fn, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if !ok || !reasons[id.Name] {
					return true
				}

				if id.Name == "reasonAddressMode" &&
					slices.Contains(
						[]string{"expandCapSources", "FilterForNode", "AuditFilters"},
						fn.Name.Name,
					) {
					return true
				}

				t.Errorf(
					"%s: %s names %s; only fallback.go decides why a source goes as addresses",
					fset.Position(id.Pos()),
					fn.Name.Name,
					id.Name,
				)

				return true
			})
		}
	}
}

// reasonConst is the identifier of reason r, as fallback.go declares it.
func reasonConst(r ipReason) string {
	return map[ipReason]string{
		reasonAddressMode: "reasonAddressMode", reasonClient: "reasonClient", reasonLocalNets: "reasonLocalNets",
		reasonCapGrant: "reasonCapGrant", reasonPortless: "reasonPortless", reasonLiteral: "reasonLiteral",
	}[r]
}

// TestSourceCapNamespaceReserved pins that nothing a policy author writes
// lands in the namespace of source capabilities: nodeAttrs cannot grant
// one and app grants cannot name one, with or without the scheme; and
// that a capability in it reaching a CapMap otherwise is dropped there.
func TestSourceCapNamespaceReserved(t *testing.T) {
	t.Parallel()

	users, nodes := exampleTailnet()

	for _, tc := range []struct{ name, policy string }{
		{"nodeAttrs", `{"nodeAttrs": [{"target": ["*"], "attr": ["https://headscale.net/cap/src/group:eng"]}]}`},
		{"app", `{"grants": [{"src": ["*"], "dst": ["*"], "app": {"headscale.net/cap/src/group:eng": [{}]}}]}`},
		{"app with scheme", `{"grants": [{"src": ["*"], "dst": ["*"], "app": {"https://headscale.net/cap/src/owner:1": [{}]}}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := NewPolicyManager([]byte(tc.policy), users, nodes.ViewSlice())
			require.ErrorIs(t, err, ErrCapReserved)
		})
	}

	caps := tailcfg.NodeCapMap{
		"https://headscale.net/cap/src/group:eng": nil,
		nodecap.SSH: nil,
	}
	got := WithStamps(caps, Stamps{selectorCapPrefix + "tag:web"})
	require.Equal(
		t,
		tailcfg.NodeCapMap{nodecap.SSH: nil, selectorCapPrefix + "tag:web": nil},
		got,
	)

	plain := tailcfg.NodeCapMap{nodecap.SSH: nil}
	require.Equal(
		t,
		fmt.Sprintf("%p", plain),
		fmt.Sprintf("%p", WithStamps(plain, nil)),
		"nothing to add or drop keeps the map",
	)
}

// TestReceiverFormFollowsFacts pins each fact that sends a receiver's whole
// filter as addresses, from the node it is read off: every way a client is
// told apart from Tailscale's, and every way its local nets exceed its own
// addresses, an exit node's default routes among them.
func TestReceiverFormFollowsFacts(t *testing.T) {
	t.Parallel()

	official := func(tweak func(*tailcfg.Hostinfo)) *tailcfg.Hostinfo {
		hi := officialHostinfo(nil)
		if tweak != nil {
			tweak(hi)
		}

		return hi
	}

	for _, tt := range []struct {
		name string
		hi   *tailcfg.Hostinfo
		caps tailcfg.NodeCapMap
		want ipReason
	}{
		{"official client", official(nil), nil, reasonNone},
		{"no hostinfo", nil, nil, reasonClient},
		{"tailscale-rs by name", official(func(hi *tailcfg.Hostinfo) { hi.App = "tailscale-rs (tsrs-1)" }), nil, reasonClient},
		{"no Go version", official(func(hi *tailcfg.Hostinfo) { hi.GoVersion = "" }), nil, reasonClient},
		{"a crate's version", official(func(hi *tailcfg.Hostinfo) { hi.IPNVersion = "0.6.1" }), nil, reasonClient},
		{"a release headscale no longer serves", official(func(hi *tailcfg.Hostinfo) { hi.IPNVersion = "1.10.0" }), nil, reasonClient},
		{"announcing a subnet", official(func(hi *tailcfg.Hostinfo) { hi.RoutableIPs = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")} }), nil, reasonLocalNets},
		{"an exit node", official(func(hi *tailcfg.Hostinfo) { hi.RoutableIPs = tsaddr.ExitRoutes() }), nil, reasonLocalNets},
		{"an app connector", official(func(hi *tailcfg.Hostinfo) { hi.AppConnector.Set(true) }), nil, reasonLocalNets},
		{"a service host", official(nil), tailcfg.NodeCapMap{nodecap.ServiceHost: nil}, reasonLocalNets},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			n := &types.Node{ID: 1, Hostinfo: tt.hi}

			facts := ReceiverFactsOf(n.View(), tt.caps)
			require.Equal(
				t,
				tt.want,
				receiverForm(CapabilitySources, facts),
				"facts %+v",
				facts,
			)
			require.Equal(t, reasonAddressMode, receiverForm(AddressSources, facts))
		})
	}
}
