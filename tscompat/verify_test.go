package tscompat

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"
)

func loadSnapshot(t *testing.T, name string) *Snapshot {
	t.Helper()

	b, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)

	var s Snapshot
	require.NoError(t, json.Unmarshal(b, &s))

	return &s
}

// ids are the IDs of the findings with import, or of all with 0.
func ids(r Report, imp Import) []string {
	var out []string

	for _, f := range r.Findings {
		if imp == 0 || f.Import == imp {
			out = append(out, f.ID)
		}
	}

	slices.Sort(out)

	return out
}

// TestVerifyLive: a tailnet shaped like the live test tailnet imports,
// and reports exactly what it uses.
func TestVerifyLive(t *testing.T) {
	r := Verify(loadSnapshot(t, "live.json"), defaults(t))

	require.False(t, r.Blocked(), "%+v", r.Findings)

	want := []string{
		"device.keyExpiryDisabled",
		"device.stable-id",
		"device.subnet-routes",
		"device.tagged-expiry",
		"device.tags",
		// Off in the tailnet, on in a Headscale until it is turned off.
		"dns.magicDNS",
		"dns.overrideLocalDNS",
		"dns.ts-net",
		"key.api",
		"policy.autoApprovers.routes",
		"policy.grants",
		"policy.groups",
		"policy.selector.provider-user",
		"policy.ssh",
		"policy.tagOwners",
		"settings.devicesKeyDurationDays",
		"settings.usersRoleAllowedToJoinExternalTailnets",
		"user.provider",
		"user.roles",
		"user.users",
	}
	if diff := cmp.Diff(want, ids(r, 0)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

// TestVerifyNasty: a tailnet that uses what Headscale lacks is blocked by
// exactly the rows that say so, the unknown key and the parser.
func TestVerifyNasty(t *testing.T) {
	r := Verify(loadSnapshot(t, "nasty.json"), defaults(t))

	require.True(t, r.Blocked())

	want := []string{
		"policy.autogroup.roles",
		"policy.check",
		"policy.ipsets",
		"policy.nodeAttrs.funnel",
		"policy.postures",
		"policy.selector.ipset",
		"policy.selector.svc",
		"policy.src-posture",
		"policy.ssh.recorder",
		"policy.unknown",
		"user.status",
	}
	if diff := cmp.Diff(want, ids(r, Blocks)); diff != "" {
		t.Errorf("blocking findings (-want +got):\n%s", diff)
	}

	lost := []string{
		"device.external",
		"device.posture-attributes",
		"dns.ts-net",
		"dns.useWithExitNode",
		"integration.posture",
		"integration.webhooks",
		"key.federated",
		"key.oauth-scopes",
		"policy.nodeAttrs.mullvad",
		"settings.networkFlowLoggingOn",
		"settings.unknown",
		"settings.usersApprovalOn",
		"user.roles",
		"user.shared",
	}
	if diff := cmp.Diff(lost, ids(r, Lost)); diff != "" {
		t.Errorf("lost findings (-want +got):\n%s", diff)
	}
}
