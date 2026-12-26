// This file holds what Tailscale SaaS serves of a user's device while the
// tags its client asks for are refused, of a device whose tags, routes or
// name a login or a request for tags changes, and of two clients on copies
// of one state. The captures are replayed by [runReauthCompat] in
// reauth_compat_test.go; the checks here are added there.
//
// Test data source: testdata/steps/{node-filter-ask,node-policy-ask,
// node-policy-ask-login,node-policy-ask-same-key,node-peers-ask,node-tags-ask,
// node-tags-ask-back-member,node-tags-ask-changed,node-tags-ask-kept,
// node-tags-ask-tagged,node-routes-same-tags,node-name-held,node-name-login,
// node-name-owner,node-two-clients,node-two-clients-taken}.hujson
// Source format:    github.com/juanfont/headscale/hscontrol/types/testcapture

package servertest_test

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
)

// askCompatTests are the captures whose devices are held to [stepReplay.askChecks].
var askCompatTests = []string{
	"node-filter-ask",
	"node-policy-ask",
	"node-policy-ask-login",
	"node-peers-ask",
	"node-tags-ask-back-member",
	"node-policy-ask-same-key",
	"node-tags-ask",
	"node-tags-ask-changed",
	"node-tags-ask-kept",
	"node-tags-ask-tagged",
	"node-routes-same-tags",
	"node-name-held",
	"node-name-login",
	"node-name-owner",
	"node-two-clients",
	"node-two-clients-taken",
}

// headscale has no autogroup:member as an auto-approver, which one route of the
// captures' policies has. The group of the only member stands in for it, so that the
// routes approved are the same; what reads the role of a device there is not shown.
const (
	memberApprover = `"10.33.0.0/16": ["autogroup:member"]`
	ownApprover    = `"10.33.0.0/16": ["group:own"]`
)

// askedAttrPrefix names the node attributes the captures' policies give.
const askedAttrPrefix = "https://example.com/cap/"

// askChecks compares what every captured device is served: whom it lists, its
// filter with application capabilities, its SSH rules and its node attributes; and
// which of the routes it announces are approved.
func (r *stepReplay) askChecks(
	t *testing.T,
	step testcapture.Step,
	devices []saasDevice,
) []stepCheck {
	t.Helper()

	saas := saasDeviceAddrs(devices)

	var checks []stepCheck

	for _, d := range devices {
		if len(d.Advertised) == 0 {
			continue
		}

		alias := deviceLabelAlias(d.ID)
		checks = append(checks, stepCheck{
			alias + "/approved-routes",
			sortedStrings(d.Enabled),
			func() string {
				routes, _ := r.hsDeviceRoutes(t, alias)

				return sortedStrings(routes.Enabled)
			},
		})
	}

	for _, node := range slices.Sorted(maps.Keys(step.Captures)) {
		view := step.Captures[node]
		if view.Netmap == nil || r.clients[node] == nil {
			continue
		}

		check := func(name, want string, got func(*netmap.NetworkMap) string) {
			checks = append(checks, stepCheck{node + "/" + name, want, func() string {
				nm := r.clients[node].Netmap()
				if nm == nil {
					return "no netmap"
				}

				return got(nm)
			}})
		}

		check(
			"peers",
			peerAliases(view.Netmap, r.saasAlias),
			func(nm *netmap.NetworkMap) string { return peerAliases(nm, r.hsAlias) },
		)
		check(
			"served-filter",
			filterLines(ruleLines(t, view.PacketFilterRules, saas)),
			func(nm *netmap.NetworkMap) string {
				return filterLines(servedLines(nm, r.addrNames()))
			},
		)
		check("ssh", sshLines(view.Netmap, saas), func(nm *netmap.NetworkMap) string {
			return sshLines(nm, r.addrNames())
		})
		check("attrs", askedAttrs(view.Netmap), askedAttrs)
	}

	return checks
}

// ruleLines renders the rules SaaS sent, ports and application capabilities.
func ruleLines(
	t *testing.T,
	rules []tailcfg.FilterRule,
	names map[netip.Addr]string,
) []string {
	t.Helper()

	var out []string

	for _, rule := range rules {
		var srcs []netip.Prefix

		for _, s := range rule.SrcIPs {
			pfxs, err := parseDstPrefixes(s)
			require.NoError(t, err)

			srcs = append(srcs, pfxs...)
		}

		for _, dp := range rule.DstPorts {
			out = append(out, filterLine(srcs, names, dp.Ports.First, dp.Ports.Last))
		}

		for _, grant := range rule.CapGrant {
			for c := range grant.CapMap {
				out = append(out, sourceNames(srcs, names)+" => "+string(c))
			}
		}
	}

	return out
}

// servedLines renders the filter the client that holds nm runs.
func servedLines(nm *netmap.NetworkMap, names map[netip.Addr]string) []string {
	var out []string

	for _, m := range nm.PacketFilter {
		out = append(out, matchLines(nm, m, names)...)

		srcs := slices.Clone(m.Srcs)
		for _, c := range m.SrcCaps {
			srcs = append(srcs, servertest.CapHolders(nm, c)...)
		}

		// A capability rule stays when nobody is left in its sources.
		for _, c := range m.Caps {
			out = append(out, sourceNames(srcs, names)+" => "+string(c.Cap))
		}
	}

	return out
}

// sshLines renders nm's SSH rules, a line for each source and login. Rules may
// be cut differently, so what one client may do is what is compared.
func sshLines(nm *netmap.NetworkMap, names map[netip.Addr]string) string {
	if nm.SSHPolicy == nil {
		return ""
	}

	var out []string

	for _, rule := range nm.SSHPolicy.Rules {
		action := "accept"
		if rule.Action.HoldAndDelegate != "" {
			action = "check"
		}

		for _, p := range rule.Principals {
			src := p.NodeIP

			addr, err := netip.ParseAddr(p.NodeIP)
			if name, ok := names[addr]; err == nil && ok {
				src = name
			}

			for from, to := range rule.SSHUsers {
				out = append(out, fmt.Sprintf("%s %s as %s=%s", action, src, from, to))
			}
		}
	}

	return filterLines(out)
}

func askedAttrs(nm *netmap.NetworkMap) string {
	var out []string

	for c := range nm.SelfNode.CapMap().All() {
		if name, ok := strings.CutPrefix(string(c), askedAttrPrefix); ok {
			out = append(out, name)
		}
	}

	return sortedStrings(out)
}

// withReplayAddrs is policy, which names devices by the addresses SaaS gave
// them, with those headscale gave them instead.
func (r *stepReplay) withReplayAddrs(policy string) string {
	for alias, n := range r.c.Topology.Nodes {
		nodes := r.machineNodes(alias)
		if len(nodes) != 1 {
			continue
		}

		for _, addr := range nodes[0].IPs() {
			was := n.IPv4
			if addr.Is6() {
				was = n.IPv6
			}

			if was != "" {
				policy = strings.ReplaceAll(policy, was, addr.String())
			}
		}
	}

	return policy
}
