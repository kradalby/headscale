package tscompat

import (
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"
)

// defaults is the configuration of a Headscale that nobody configured, as
// the server prints its own.
func defaults(t *testing.T) map[string]any {
	t.Helper()

	d := config.Default()

	b, err := config.GenerateExample(&d, config.ExampleOptions{})
	require.NoError(t, err)

	var server map[string]any
	require.NoError(t, yaml.Unmarshal(b, &server))

	return server
}

// TestConfigAgainstServer: a setting is a finding only where the server
// holds another value than the tailnet.
func TestConfigAgainstServer(t *testing.T) {
	s := &Snapshot{
		Policy: "{}",
		DNS: DNS{
			Nameservers: []string{"192.0.2.53"},
			SearchPaths: []string{},
			SplitDNS:    map[string][]string{"corp.example.com": nil},
			// Tailscale leaves a preference that is off out.
			Configuration: map[string]any{"preferences": map[string]any{}},
		},
		Settings: map[string]any{
			"devicesApprovalOn":      true,
			"devicesAutoUpdatesOn":   nil,
			"devicesKeyDurationDays": 180.0,
		},
	}

	want := map[string]any{
		"dns": map[string]any{
			"magic_dns":          false,
			"override_local_dns": false,
			"nameservers": map[string]any{
				"global": []string{"192.0.2.53"},
				"split":  map[string][]string{"corp.example.com": {}},
			},
		},
		"node": map[string]any{
			"device_approval": true,
			"expiry":          "4320h",
		},
	}

	server := defaults(t)
	r := Verify(s, server)
	require.Equal(
		t,
		want,
		Config(s, server),
	)
	require.Equal(
		t,
		[]Use{{Where: "node.expiry", What: "4320h, the server has 0s"}},
		r.Findings[len(r.Findings)-1].Uses,
	)

	// The fragment is one Headscale loads: no key it does not know.
	b, err := yaml.Marshal(Config(s, server))
	require.NoError(t, err)

	_, err = config.LoadData("fragment", ".yaml", b, nil)
	require.NoError(t, err)

	// A server that holds what the tailnet has, however it writes it,
	// leaves nothing to set.
	for key, v := range map[string]any{
		"node.expiry":            "180d",
		"node.device_approval":   true,
		"dns.magic_dns":          false,
		"dns.override_local_dns": false,
		"dns.nameservers.global": []any{"192.0.2.53"},
		"dns.nameservers.split":  map[string]any{"corp.example.com": []any{}},
	} {
		server = setKey(server, strings.Split(key, "."), v)
	}

	// The domain without nameservers is a row of its own, not a setting.
	r = Verify(s, server)
	require.Equal(t, []string{"dns.splitDNS-empty"}, ids(r, 0))
	require.Nil(t, Config(s, server))

	// LoadData is strict, or the check above would hold nothing.
	_, err = config.LoadData("fragment", ".yaml", []byte("dns: {no_such_key: 1}"), nil)
	require.Error(t, err)
}
