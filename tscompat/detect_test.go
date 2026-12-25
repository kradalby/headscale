package tscompat

import (
	"testing"

	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/stretchr/testify/require"
)

func TestPolicyDetectors(t *testing.T) {
	policy := `{
		// comments and trailing commas are HuJSON
		"#editor": {"svc:ignored": true},
		"ACLs": [{"action": "accept", "src": ["*"], "dst": ["autogroup:self:22"]}],
		"autoApprovers": {"routes": {"10.0.0.0/8": ["autogroup:member"]}},
		"ssh": [{"action": "accept", "recorder": ["tag:rec"]}],
		"grants": [{"src": ["*"], "dst": ["*"], "app": {"example.com/cap/x": [{"note": "host:db"}]}}],
	}`

	tests := []struct {
		name string
		d    Detector
		want []Use
	}{
		{
			name: "key, case ignored",
			d:    policyKey("acls"),
			want: []Use{{Where: "policy: ACLs"}},
		},
		{
			name: "key under any index",
			d:    policyKey("ssh", "*", "recorder"),
			want: []Use{{Where: "policy: ssh[0].recorder"}},
		},
		{
			name: "key is not a prefix",
			d:    policyKey("ssh", "*"),
			want: []Use{{Where: "policy: ssh[0]"}},
		},
		{
			name: "value is whole",
			d:    policyValue(equal("autogroup:self")),
		},
		{
			name: "value below a path, odd keys quoted",
			d:    policyValue(prefix("autogroup:"), "autoApprovers"),
			want: []Use{{
				Where: `policy: autoApprovers.routes["10.0.0.0/8"][0]`,
				What:  "autogroup:member",
			}},
		},
		{
			name: "value outside the path",
			d:    policyValue(prefix("autogroup:"), "ssh"),
		},
		{
			name: "metadata is skipped",
			d:    policyValue(prefix("svc:")),
		},
		{
			name: "selector in a field that takes one",
			d:    selector(equal("autogroup:self")),
			want: []Use{{Where: "policy: ACLs[0].dst[0]", What: "autogroup:self:22"}},
		},
		{
			name: "app capability is data, not a selector",
			d:    selector(prefix("host:")),
		},
		{
			name: "anyOf",
			d:    anyOf(policyKey("ssh"), policyKey("acls")),
			want: []Use{{Where: "policy: ssh"}, {Where: "policy: ACLs"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.d(&Snapshot{Policy: policy}))
		})
	}
}

func TestPolicyNotHuJSON(t *testing.T) {
	require.Empty(t, policyKey("acls")(&Snapshot{Policy: `{"acls": [`}))
}

func TestSettingDetectors(t *testing.T) {
	s := Snapshot{Settings: map[string]any{"days": 180.0, "on": true}}

	require.Equal(
		t,
		[]Use{{Where: "settings: days", What: "180"}},
		settingIsNot("days", 0)(&s),
	)
	require.Empty(t, settingIsNot("days", 180)(&s))
	require.Empty(t, settingIsNot("missing", 0)(&s))
	require.Equal(
		t,
		[]Use{{Where: "settings: on", What: "true"}},
		settingIs("on", true)(&s),
	)
	require.Empty(t, settingIs("on", false)(&s))
}

// usesOf is what Verify finds of the row id.
func usesOf(s *Snapshot, id string) []Use {
	for _, f := range Verify(s, nil).Findings {
		if f.ID == id {
			return f.Uses
		}
	}

	return nil
}

// TestAutoApproverAutogroups: a role autogroup, or one with a port, blocks as
// an auto approver, so the row of what is carried does not name it.
func TestAutoApproverAutogroups(t *testing.T) {
	s := &Snapshot{Policy: `{"autoApprovers": {"exitNode": ["autogroup:admin",
		"autogroup:tagged", "autogroup:member", "autogroup:member:22"]}}`}

	require.Equal(
		t,
		[]Use{
			{Where: "policy: autoApprovers.exitNode[1]", What: "autogroup:tagged"},
			{Where: "policy: autoApprovers.exitNode[2]", What: "autogroup:member"},
		},
		usesOf(s, "policy.autoApprovers.autogroup"),
	)
	require.Equal(
		t,
		[]Use{{Where: "policy: autoApprovers.exitNode[2]", What: "autogroup:member"}},
		usesOf(s, "policy.autogroup.member"),
	)
}

// TestSelectorSpaces: Headscale trims the selector of a rule and an SSH
// action, and nothing else.
func TestSelectorSpaces(t *testing.T) {
	s := &Snapshot{Policy: `{
		"grants": [{"src": [" autogroup:member "], "dst": ["*"], "ip": ["*"]}],
		"ssh": [{"action": " check ", "src": ["autogroup:member"],
			"dst": ["autogroup:self"], "users": ["root"]}],
		"nodeAttrs": [{"target": ["*"], "attr": [" funnel "]}],
		"tests": [{"src": " autogroup:member ", "accept": ["100.64.0.1:22"]}],
		"sshTests": [{"src": " autogroup:member ", "dst": ["tag:s"], "accept": ["root"]}],
		"autoApprovers": {"exitNode": [" autogroup:member "]}}`}

	require.Equal(
		t,
		[]Use{
			{Where: "policy: grants[0].src[0]", What: " autogroup:member "},
			{Where: "policy: ssh[0].src[0]", What: "autogroup:member"},
			{Where: "policy: sshTests[0].src", What: " autogroup:member "},
		},
		usesOf(s, "policy.autogroup.member"),
	)
	require.Empty(t, usesOf(s, "policy.autoApprovers.autogroup"))
	require.Len(t, usesOf(s, "policy.ssh.check"), 1)
	require.Empty(t, usesOf(s, "policy.nodeAttrs.funnel"), "an attr is taken as it is")

	s.Policy = `{"acls": [{"action": "accept", "users": [" autogroup:member "],
		"ports": ["*:*"]}]}`
	require.Len(t, usesOf(s, "policy.autogroup.member"), 1)
}

// TestHostWithPort: a host may have the name of a prefix; what follows it in
// an ACL dst is a port.
func TestHostWithPort(t *testing.T) {
	s := &Snapshot{Policy: `{"hosts": {"host": "10.0.0.5", "svc": "10.0.0.6"},
		"acls": [{"action": "accept", "src": ["*"],
			"dst": ["host:22", "svc:443", "host:db:22"]}]}`}

	require.Equal(
		t,
		[]Use{{Where: "policy: acls[0].dst[2]", What: "host:db:22"}},
		usesOf(s, "policy.selector.host-prefix"),
	)
	require.Empty(t, usesOf(s, "policy.selector.svc"))
}

// TestFieldSpellings: every spelling of a field Headscale's parser takes is
// known and found; the name of a capability has one.
func TestFieldSpellings(t *testing.T) {
	for _, field := range []string{"tagOwners", "TAGOWNERS", "tag_owners", "tag-owners"} {
		s := &Snapshot{Policy: `{"` + field + `": {"tag:s": ["alice@example.com"]}}`}

		_, err := policyv2.ParsePolicy([]byte(s.Policy))
		require.NoError(t, err)
		require.Empty(t, unknownKeys(s), field)
		require.Len(t, usesOf(s, "policy.tagOwners"), 1, field)
	}

	for capability, want := range map[string]int{
		"tailscale.com/cap/relay": 1,
		"TAILSCALE.COM/CAP/RELAY": 0,
	} {
		s := &Snapshot{Policy: `{"grants": [{"src": ["*"], "dst": ["*"],
			"app": {"` + capability + `": [{}]}}]}`}
		require.Len(t, usesOf(s, "policy.grants.relay"), want, capability)
	}

	require.Len(
		t,
		unknownKeys(&Snapshot{Settings: map[string]any{"HTTPSENABLED": true}}),
		1,
		"no row looks a setting up by this name",
	)
}

// TestLoginNames: what ssh users names is a login on the device, not a user or
// a service of the tailnet, whatever it looks like.
func TestLoginNames(t *testing.T) {
	s := &Snapshot{Policy: `{"ssh": [{"action": "accept",
		"src": ["autogroup:member"], "dst": ["autogroup:self"],
		"users": ["svc:deploy", "autogroup:admin", "git@github", " autogroup:nonroot "]}]}`}

	require.Empty(t, usesOf(s, "policy.selector.svc"))
	require.Empty(t, usesOf(s, "policy.autogroup.roles"))
	require.Empty(t, usesOf(s, "policy.selector.provider-user"))
	require.Len(t, usesOf(s, "policy.autogroup.nonroot"), 1)
}

// TestUnknownKeysByArea: a row of the policy does not make a setting known, nor
// the other way round.
func TestUnknownKeysByArea(t *testing.T) {
	fs := unknownKeys(&Snapshot{
		Policy:   `{"devicesApprovalOn": true}`,
		Settings: map[string]any{"ssh": true},
	})
	require.Len(t, fs, 2)
	require.Equal(t, "policy.unknown", fs[0].ID)
	require.Equal(t, "settings.unknown", fs[1].ID)
}

// TestFieldCompareAllocates: every row compares every field of a policy, so a
// name without separators must cost nothing.
func TestFieldCompareAllocates(t *testing.T) {
	require.Zero(
		t,
		testing.AllocsPerRun(100, func() { sameField("tagOwners", "tagowners") }),
	)
}

// TestEmptyIPPool: Headscale refuses a pool only when it names a prefix.
func TestEmptyIPPool(t *testing.T) {
	for pool, want := range map[string]int{
		`[]`: 0, `null`: 0, `["100.80.0.0/16"]`: 1,
	} {
		s := &Snapshot{Policy: `{"nodeAttrs": [{"target": ["*"],
			"attr": ["magicdns-aaaa"], "ipPool": ` + pool + `}]}`}
		require.Len(t, usesOf(s, "policy.nodeAttrs.ipPool"), want, pool)
	}
}

// TestProviderUserWithPort: an ACL dst adds a port to the user.
func TestProviderUserWithPort(t *testing.T) {
	s := &Snapshot{Policy: `{"acls": [{"action": "accept", "src": ["*"],
		"dst": ["alice@github:22", "bob@example.com:22"]}]}`}

	require.Equal(
		t,
		[]Use{{Where: "policy: acls[0].dst[0]", What: "alice@github:22"}},
		usesOf(s, "policy.selector.provider-user"),
	)
}

// TestUnknownUserWithoutUsers: a tailnet without users knows none the policy
// names.
func TestUnknownUserWithoutUsers(t *testing.T) {
	s := &Snapshot{Policy: `{"grants": [{"src": ["bob@example.com"],
		"dst": ["*"], "ip": ["*"]}]}`}

	require.Equal(
		t,
		[]Use{{Where: "policy", What: "bob@example.com"}},
		usesOf(s, "policy.user-unknown"),
	)
}

// TestPolicyChanged: a snapshot whose policy changed is judged by the new one.
func TestPolicyChanged(t *testing.T) {
	s := &Snapshot{Policy: `{"ipsets": {"ipset:a": ["10.0.0.0/8"]}}`}
	require.True(t, Verify(s, nil).Blocked())

	s.Policy = "{}"
	require.False(t, Verify(s, nil).Blocked())
}

// TestExternalPolicyLink: a server sends the field without a link too.
func TestExternalPolicyLink(t *testing.T) {
	for _, v := range []any{nil, ""} {
		s := &Snapshot{Settings: map[string]any{"aclsExternalLink": v}}
		require.Empty(t, usesOf(s, "settings.aclsExternalLink"), "%v", v)
	}
}
