package tscompat

import (
	"testing"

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
			name: "alias with port",
			d:    policyValue(alias("autogroup:self")),
			want: []Use{{Where: "policy: ACLs[0].dst[0]", What: "autogroup:self:22"}},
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
			d:    selector(alias("autogroup:self")),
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
