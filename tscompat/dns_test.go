package tscompat

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// dnsTriggers is a tailnet for each DNS row that uses its feature.
var dnsTriggers = map[string]Snapshot{
	// Headscale has both preferences on until they are turned off.
	"dns.magicDNS": {
		DNS: DNS{Configuration: map[string]any{"preferences": map[string]any{}}},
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
	"dns.overrideLocalDNS": {
		DNS: DNS{Configuration: map[string]any{"preferences": map[string]any{}}},
	},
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

// TestMagicDNS: dns/preferences says whether MagicDNS is on, also when
// dns/configuration was not read.
func TestMagicDNS(t *testing.T) {
	on, off := true, false

	require.Nil(t, magicDNS(&Snapshot{}))
	require.Equal(t, true, magicDNS(&Snapshot{DNS: DNS{MagicDNS: &on}}))
	require.Equal(t, false, magicDNS(&Snapshot{DNS: DNS{
		MagicDNS:      &off,
		Configuration: map[string]any{"preferences": map[string]any{"magicDNS": true}},
	}}))
	require.Equal(t, false, magicDNS(&Snapshot{DNS: DNS{
		Configuration: map[string]any{"preferences": map[string]any{}},
	}}))
}
