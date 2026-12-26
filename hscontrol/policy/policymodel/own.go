package policymodel

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/netmap"
)

// own holds what a node's own entry says it routes and may do: the routes it
// announces that are approved, after its addresses, whoever is chosen to
// serve them; primary for none it does not route; and beside the baseline
// ([Held.baseline], statemodel's entry judge) and its stamps, the
// attributes the policy grants it and no others. The routes are as SaaS
// captures have them (servertest/testdata/steps, map-delivery and
// via-ha-failover).
func (h *Held) own(id types.NodeID, nm *netmap.NetworkMap, _ bool) string {
	self, ok := h.m.World.Topology.Node(id)
	if !ok || !nm.SelfNode.Valid() {
		return ""
	}

	var routes []netip.Prefix

	for _, r := range self.Announced {
		if slices.Contains(self.Approved, r) {
			routes = append(routes, Prefixes[r])
		}
	}

	slices.SortFunc(routes, netip.Prefix.Compare)

	have := nm.SelfNode.AllowedIPs().AsSlice()
	if want := slices.Concat(
		nm.SelfNode.Addresses().AsSlice(),
		routes,
	); !slices.Equal(
		have,
		want,
	) {
		return fmt.Sprintf("its client holds itself routing %v, the model %v", have, want)
	}

	for _, q := range nm.SelfNode.PrimaryRoutes().All() {
		if !slices.Contains(routes, q) || q.Bits() == 0 {
			return fmt.Sprintf(
				"its client is primary for %s, which it does not route: %v",
				q,
				routes,
			)
		}
	}

	// What policy attributes a waiting device has of its own is open
	// (TODO(kradalby): approval/pending-self-attrs).
	if self.Pending {
		return ""
	}

	granted := map[string]bool{}
	v := NewView(h.m.World)

	for _, a := range h.m.World.Policy.NodeAttrs {
		if v.holds(a.Targets, self) {
			for _, i := range a.Attrs {
				granted[Attrs[i]] = true
			}
		}
	}

	baseline := []nodecap.Cap{
		nodecap.SSH,
		nodecap.SSHEnvironmentVariables,
		nodecap.Admin,
		nodecap.FileSharing,
		nodecap.HTTPS,
		nodecap.DefaultAutoUpdate,
	}

	for c := range nm.SelfNode.CapMap().All() {
		switch {
		case slices.Contains(baseline, c),
			strings.Contains(string(c), strings.TrimPrefix(StampPrefix, "https://")):
		case granted[string(c)]:
			delete(granted, string(c))
		default:
			return fmt.Sprintf(
				"its client holds itself with capability %s, which nothing grants it",
				c,
			)
		}
	}

	for a := range granted {
		return fmt.Sprintf(
			"its client holds itself without the attribute %s the policy grants it",
			a,
		)
	}

	return ""
}
