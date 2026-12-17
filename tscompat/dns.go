package tscompat

import (
	"maps"
	"slices"
	"strings"
)

// dnsFeatures is the DNS of a tailnet. Headscale sets DNS in its
// configuration file, so nothing here is carried: the admin writes it, and
// a row with Set is reported when the server does not hold the value.
var dnsFeatures = []Feature{
	{
		ID:        "dns.magicDNS",
		Name:      "MagicDNS",
		Tailscale: "dns preferences magicDNS",
		Headscale: "dns.magic_dns",
		Status:    Supported,
		Import:    ByHand,
		Note:      "With MagicDNS on, choose a base domain too.",
		Set:       magicDNS,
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
		Set:       func(s *Snapshot) any { return list(s.DNS.Nameservers) },
	},
	{
		ID:        "dns.nextdns",
		Name:      "NextDNS",
		Tailscale: "dns nameserver https://dns.nextdns.io/…",
		Headscale: "dns.nameservers.global",
		Status:    Supported,
		Import:    ByHand,
		Note:      "A NextDNS address is one of the global nameservers.",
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
		Note:      "Off, the global nameservers are only a fallback.",
		Set:       preference("overrideLocalDNS"),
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
		Set:       splitDNS,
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
		Set:       func(s *Snapshot) any { return list(s.DNS.SearchPaths) },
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

// magicDNS is dns/preferences, which holds only it; else dns/configuration.
func magicDNS(s *Snapshot) any {
	if s.DNS.MagicDNS != nil {
		return *s.DNS.MagicDNS
	}

	return preference("magicDNS")(s)
}

func isEmpty(l []string) bool { return len(l) == 0 }

// splitDNS is the split DNS of the tailnet as dns.nameservers.split takes
// it: a domain without nameservers has an empty list.
func splitDNS(s *Snapshot) any {
	if s.DNS.SplitDNS == nil {
		return nil
	}

	split := make(map[string][]string, len(s.DNS.SplitDNS))
	for domain, servers := range s.DNS.SplitDNS {
		split[domain] = orEmpty(servers)
	}

	return split
}
