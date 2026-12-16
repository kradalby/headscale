package tscompat

import (
	"maps"
	"slices"
	"strings"
)

// dnsFeatures is the DNS of a tailnet. Headscale sets DNS in its
// configuration file, so nothing here is carried: the admin writes it.
var dnsFeatures = []Feature{
	{
		ID:        "dns.magicDNS",
		Name:      "MagicDNS",
		Tailscale: "dns preferences magicDNS",
		Headscale: "dns.magic_dns, dns.base_domain",
		Status:    Supported,
		Import:    ByHand,
		Uses:      dns("magicDNS", func(d DNS) bool { return d.MagicDNS }),
	},
	{
		ID:        "dns.ts-net",
		Name:      "Tailnet DNS name",
		Tailscale: "*.ts.net",
		Headscale: "dns.base_domain",
		Status:    Partial,
		Import:    Lost,
		Note: "Headscale cannot serve ts.net: every MagicDNS name changes " +
			"to the base domain, and HTTPS certificates are issued again.",
		Uses: device(func(d Device) bool { return strings.HasSuffix(d.Name, ".ts.net") }),
	},
	{
		ID:        "dns.nameservers",
		Name:      "Global nameservers",
		Tailscale: "dns nameservers",
		Headscale: "dns.nameservers.global",
		Status:    Supported,
		Import:    ByHand,
		Uses:      dns("nameservers", func(d DNS) bool { return len(d.Nameservers) > 0 }),
	},
	{
		ID:        "dns.nextdns",
		Name:      "NextDNS",
		Tailscale: "dns nameserver https://dns.nextdns.io/…",
		Headscale: "dns.nameservers.global",
		Status:    Supported,
		Import:    ByHand,
		Uses: dns("nameservers", func(d DNS) bool {
			return slices.ContainsFunc(d.Nameservers, func(n string) bool {
				return strings.Contains(n, "dns.nextdns.io")
			})
		}),
	},
	{
		ID:        "dns.overrideLocalDNS",
		Name:      "Override local DNS",
		Tailscale: "dns preferences overrideLocalDNS",
		Headscale: "dns.override_local_dns",
		Status:    Supported,
		Import:    ByHand,
		Uses: dns("configuration.preferences.overrideLocalDNS", func(d DNS) bool {
			p, _ := d.Configuration["preferences"].(map[string]any)

			return p["overrideLocalDNS"] == true
		}),
	},
	{
		ID:        "dns.useWithExitNode",
		Name:      "Nameservers used with an exit node",
		Tailscale: "dns nameservers[].useWithExitNode",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale has no such setting; a node using an exit node resolves through it.",
		Uses:      dns("configuration useWithExitNode", usesExitNodeDNS),
	},
	{
		ID:        "dns.splitDNS",
		Name:      "Split DNS",
		Tailscale: "dns splitDns",
		Headscale: "dns.nameservers.split",
		Status:    Supported,
		Import:    ByHand,
		Uses:      dns("splitDns", func(d DNS) bool { return len(d.SplitDNS) > 0 }),
	},
	{
		ID:        "dns.splitDNS-empty",
		Name:      "Split DNS domain without nameservers",
		Tailscale: "dns splitDns with an empty list",
		Headscale: "dns.nameservers.split",
		Status:    Partial,
		Import:    ByHand,
		Note:      "Unverified: Headscale was not checked to keep a domain with no nameservers.",
		Uses: dns("splitDns", func(d DNS) bool {
			return slices.ContainsFunc(slices.Collect(maps.Values(d.SplitDNS)), isEmpty)
		}),
	},
	{
		ID:        "dns.searchPaths",
		Name:      "Search domains",
		Tailscale: "dns searchPaths",
		Headscale: "dns.search_domains",
		Status:    Supported,
		Import:    ByHand,
		Uses:      dns("searchPaths", func(d DNS) bool { return len(d.SearchPaths) > 0 }),
	},
}

// usesExitNodeDNS reads dns/configuration, the one place Tailscale has the
// flag, in both its nameserver lists.
func usesExitNodeDNS(d DNS) bool {
	found := false

	walk(nil, d.Configuration, func(p []string, v any) {
		if strings.EqualFold(p[len(p)-1], "useWithExitNode") && v == true {
			found = true
		}
	})

	return found
}

func isEmpty(l []string) bool { return len(l) == 0 }
