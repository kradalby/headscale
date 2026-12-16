package tscompat

// dnsTriggers is a tailnet for each DNS row that uses its feature.
var dnsTriggers = map[string]Snapshot{
	"dns.magicDNS": {
		DNS: DNS{MagicDNS: true},
	},
	"dns.ts-net": {
		Devices: []Device{{Name: "a.tail1234.ts.net"}},
	},
	"dns.nameservers": {
		DNS: DNS{Nameservers: []string{"9.9.9.9"}},
	},
	"dns.nextdns": {
		DNS: DNS{Nameservers: []string{"https://dns.nextdns.io/abc123"}},
	},
	"dns.overrideLocalDNS": {DNS: DNS{Configuration: map[string]any{
		"preferences": map[string]any{"overrideLocalDNS": true},
	}}},
	"dns.useWithExitNode": {DNS: DNS{Configuration: map[string]any{
		"splitDNS": map[string]any{"corp.example.com": []any{
			map[string]any{"address": "10.0.0.53", "useWithExitNode": true},
		}},
	}}},
	"dns.splitDNS": {
		DNS: DNS{SplitDNS: map[string][]string{"corp.example.com": {"10.0.0.53"}}},
	},
	"dns.splitDNS-empty": {
		DNS: DNS{SplitDNS: map[string][]string{"corp.example.com": {}}},
	},
	"dns.searchPaths": {
		DNS: DNS{SearchPaths: []string{"corp.example.com"}},
	},
}
