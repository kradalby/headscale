// Capability-source encoding: the worked examples as headscale writes
// them, the fallback table's completeness, and the oracle every cap-form
// check goes through: a receiver's filter in capability form, enforced by
// the client against the netmap headscale renders for it, must answer
// every probe as its address-form filter does.

package v2

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"testing"

	"github.com/juanfont/headscale/hscontrol/capver"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/envknob"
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

// TestAgreesWithAddressFormMergesBySourceSet pins what the audit's
// comparison asks: rules over one source set, merged in one form and kept
// apart in the other, agree, while a rule missing, or a destination
// widened, is still reported — the merge is not blind.
func TestAgreesWithAddressFormMergesBySourceSet(t *testing.T) {
	t.Parallel()

	pass := func(nodecap.Cap) []netip.Addr { return nil }

	d22 := tailcfg.NetPortRange{
		IP:    "100.64.0.3",
		Ports: tailcfg.PortRange{First: 22, Last: 22},
	}
	d80 := tailcfg.NetPortRange{
		IP:    "100.64.0.28",
		Ports: tailcfg.PortRange{First: 80, Last: 80},
	}

	// Two rules over one source set, the compile's own merge key: the
	// audit's expansion merges them, and address form, whose other rule's
	// sources read in another order, keeps them apart.
	apart := []tailcfg.FilterRule{
		{
			SrcIPs:   []string{"100.64.0.28", "100.64.0.3"},
			DstPorts: []tailcfg.NetPortRange{d22},
		},
		{
			SrcIPs:   []string{"100.64.0.28", "100.64.0.3"},
			DstPorts: []tailcfg.NetPortRange{d80},
		},
	}

	require.ErrorIs(
		t,
		AgreesWithAddressForm(apart, apart[1:], pass),
		errCapForm,
		"a rule missing",
	)

	d22Elsewhere := tailcfg.NetPortRange{
		IP:    "100.64.0.28",
		Ports: tailcfg.PortRange{First: 22, Last: 22},
	}
	widened := slices.Clone(apart)
	widened[0].DstPorts = []tailcfg.NetPortRange{d22, d22Elsewhere}
	require.ErrorIs(
		t,
		AgreesWithAddressForm(apart, widened, pass),
		errCapForm,
		"a destination widened",
	)

	// Rules over one source set merge however their order reads: the
	// single rule the compile would build agrees with the two kept apart.
	merged := []tailcfg.FilterRule{
		{
			SrcIPs:   []string{"100.64.0.28", "100.64.0.3"},
			DstPorts: []tailcfg.NetPortRange{d22, d80},
		},
	}
	require.NoError(
		t,
		AgreesWithAddressForm(apart, merged, pass),
		"one source set's rules merged and apart",
	)

	// The merge key is the source set with the protocol set: rules over
	// different source sets are two groups, never one, however their
	// protocols read. A key that merged by the protocol alone would union
	// the two groups' destinations, and a destination moved between the
	// source sets — a grant only one of the forms gives — would read as
	// agreeing.
	shareProto := []tailcfg.FilterRule{
		{SrcIPs: []string{"100.64.0.28"}, DstPorts: []tailcfg.NetPortRange{d22}},
		{SrcIPs: []string{"100.64.0.3"}, DstPorts: []tailcfg.NetPortRange{d80}},
	}

	moved := slices.Clone(shareProto)
	moved[0].DstPorts = []tailcfg.NetPortRange{d22, d80}
	require.ErrorIs(
		t,
		AgreesWithAddressForm(shareProto, moved, pass),
		errCapForm,
		"a destination moved between two source sets that share a protocol",
	)
}

// TestFilterDeliveryByClient holds the per-client decision: named chunks go
// only to Tailscale's own client at or past the oldest release headscale
// serves; a release before it, a Go client reporting no Tailscale release,
// a client not built with Go, tailscale-rs, and a node with no Hostinfo
// are sent the whole filter; with the option off, every session is.
func TestFilterDeliveryByClient(t *testing.T) {
	t.Parallel()

	major, minor, ok := releaseOf(
		capver.TailscaleVersion(capver.MinSupportedCapabilityVersion),
	)
	require.True(t, ok, "test sanity: the floor is a release")
	require.Positive(t, minor, "test sanity: a release before the floor shares its major")

	client := func(goVersion, ipnVersion, app string) *tailcfg.Hostinfo {
		return &tailcfg.Hostinfo{GoVersion: goVersion, IPNVersion: ipnVersion, App: app}
	}

	floor := fmt.Sprintf("%d.%d.0-t0123456789ab-g0123456789ab", major, minor)
	below := fmt.Sprintf("%d.%d.9-t0123456789ab-g0123456789ab", major, minor-1)
	next := fmt.Sprintf("%d.%d.0", major+1, 0)

	for _, tt := range []struct {
		name string
		hi   *tailcfg.Hostinfo
		want string
	}{
		{"a current release", officialHostinfo(nil), "chunks"},
		{"the oldest release served", client("go1.27.3", floor, ""), "chunks"},
		{"a later major", client("go1.27.3", next, ""), "chunks"},
		{"a release before the oldest served", client("go1.27.3", below, ""), "chunk-client"},
		{"a Go client reporting no release", client("go1.27.3", "", ""), "chunk-client"},
		{"a Go client reporting something else", client("go1.27.3", "devel", ""), "chunk-client"},
		{"not built with Go", client("", floor, ""), "chunk-client"},
		{"a Go version not starting with go", client("gccgo", floor, ""), "chunk-client"},
		{"tailscale-rs", client("go1.27.3", floor, "tailscale-rs (tsrs-1)"), "chunk-client"},
		{"no Hostinfo", nil, "chunk-client"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			hi := (&types.Node{Hostinfo: tt.hi}).View().Hostinfo()

			got := FilterDelivery(true, hi)
			require.Equal(t, tt.want, got.String())
			require.Equal(t, tt.want == "chunks", got.Chunked())

			off := FilterDelivery(false, hi)
			require.Equal(
				t,
				"chunks-off",
				off.String(),
				"with the option off every session is sent the whole filter",
			)
			require.False(t, off.Chunked())
		})
	}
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

// TestAssumedOfficialOnlyWithoutVersion holds the benchmark switch to
// clients that report no version: one that names itself is read by what it
// reports, switch or not.
func TestAssumedOfficialOnlyWithoutVersion(t *testing.T) {
	floor := capver.TailscaleVersion(capver.MinSupportedCapabilityVersion)

	clients := []struct {
		name    string
		hi      *tailcfg.Hostinfo
		off, on bool
	}{
		{"no report", nil, false, true},
		{"empty report", &tailcfg.Hostinfo{}, false, true},
		{
			"load generator",
			&tailcfg.Hostinfo{Hostname: "load-1", BackendLogID: "x", FrontendLogID: "x"},
			false,
			true,
		},
		{
			"tailscale",
			&tailcfg.Hostinfo{GoVersion: "go1.26", IPNVersion: floor},
			true,
			true,
		},
		{
			"tailscale below the floor",
			&tailcfg.Hostinfo{GoVersion: "go1.20", IPNVersion: "1.2.3"},
			false,
			false,
		},
		{"tailscale-rs", &tailcfg.Hostinfo{App: "tailscale-rs"}, false, false},
		{"not built with Go", &tailcfg.Hostinfo{IPNVersion: floor}, false, false},
	}

	for _, on := range []bool{false, true} {
		envknob.SetenvForTest(
			t,
			"HEADSCALE_DEBUG_BENCHMARK_ASSUME_OFFICIAL_CLIENT",
			strconv.FormatBool(on),
		)

		for _, c := range clients {
			want := c.off
			if on {
				want = c.on
			}

			if got := officialClient(c.hi.View()); got != want {
				t.Errorf("switch %v, %s: official %v, want %v", on, c.name, got, want)
			}
		}
	}
}
