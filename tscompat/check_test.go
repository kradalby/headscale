package tscompat

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPolicyCheck(t *testing.T) {
	tests := []struct {
		name   string
		policy string
		want   []Use
	}{
		{
			name:   "no policy",
			policy: " \n",
			want:   []Use{{Where: inPolicy}},
		},
		{
			name:   "loads",
			policy: `{"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}]}`,
		},
		{
			name:   "refused, placed",
			policy: "{\n  \"grants\": [{\"src\": [\"tag:nope\"], \"dst\": [\"*\"], \"ip\": [\"*\"]}]\n}",
			want:   []Use{{Where: "policy line 2:23", What: `unknown tag "tag:nope"`}},
		},
		{
			name:   "not HuJSON",
			policy: `{"grants": [`,
			want: []Use{
				{Where: "policy line 1:13", What: "the text ends before the policy does"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := policyCheck(&Snapshot{Policy: tt.policy})
			if tt.want == nil {
				require.Empty(t, fs)

				return
			}

			require.Len(t, fs, 1)
			require.Equal(t, Blocks, fs[0].Import)
			require.Equal(t, tt.want, fs[0].Uses)
		})
	}
}

// TestPolicyCheckJudgesRoutesAnnounced: a router comes over with its routes
// approved and announces again what it announced, so a via test through it
// holds for those and fails for an approval it withdrew; an exit route
// approved or announced in one family serves neither.
func TestPolicyCheckJudgesRoutesAnnounced(t *testing.T) {
	tests := []struct {
		name       string
		approved   []string
		advertised []string
		dst        string
		ok         bool
	}{
		{
			"announced",
			[]string{"10.0.0.0/24"},
			[]string{"10.0.0.0/24"},
			"10.0.0.1:22",
			true,
		},
		{
			"withdrawn",
			[]string{"10.0.0.0/24"},
			[]string{},
			"10.0.0.1:22",
			false,
		},
		{
			"exit in both families",
			[]string{"0.0.0.0/0", "::/0"},
			[]string{"0.0.0.0/0", "::/0"},
			"[2606:4700::1]:22",
			true,
		},
		{
			"exit approved in one family",
			[]string{"0.0.0.0/0"},
			[]string{"0.0.0.0/0", "::/0"},
			"[2606:4700::1]:22",
			false,
		},
		{
			"exit announced in one family",
			[]string{"0.0.0.0/0", "::/0"},
			[]string{"0.0.0.0/0"},
			"[2606:4700::1]:22",
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			router := Device{
				ID:               "1",
				Name:             "r.tail.ts.net",
				Addresses:        []string{"100.64.0.1", "fd7a:115c:a1e0::1"},
				Tags:             []string{"tag:r"},
				EnabledRoutes:    tt.approved,
				AdvertisedRoutes: tt.advertised,
			}
			policy := `{"tagOwners": {"tag:r": []},
				"grants": [{"src": ["tag:r"], "dst": ["10.0.0.0/24", "2606:4700::/32"],
					"ip": ["22"], "via": ["tag:r"]}],
				"tests": [{"src": "tag:r", "accept": ["` + tt.dst + `"]}]}`

			fs := policyCheck(&Snapshot{Policy: policy, Devices: []Device{router}})
			require.Equal(t, tt.ok, len(fs) == 0, "%+v", fs)
		})
	}
}

// TestUnknownKeys: a key Headscale's parser reads or a row names is known,
// in the policy in any case; any other blocks in the policy and is only
// reported in the settings.
func TestUnknownKeys(t *testing.T) {
	s := Snapshot{
		Policy: `{"#meta": 1, "DerpMap": {}, "Postures": {}, "attrConfig": {}}`,
		Settings: map[string]any{
			"usersApprovalOn": false,
			"futureSetting":   true,
		},
	}

	fs := unknownKeys(&s)
	require.Len(t, fs, 2)

	require.Equal(t, "policy.unknown", fs[0].ID)
	require.Equal(t, Blocks, fs[0].Import)
	require.Equal(t, []Use{{Where: "policy: attrConfig"}}, fs[0].Uses)

	require.Equal(t, "settings.unknown", fs[1].ID)
	require.Equal(t, Lost, fs[1].Import)
	require.Equal(t, []Use{{Where: "settings: futureSetting", What: "true"}}, fs[1].Uses)
}

// A policy that names a user the tailnet does not have is taken, and
// reported: its rules match nobody through that name.
func TestPolicyCheckReportsUnknownUsers(t *testing.T) {
	s := &Snapshot{
		Users: []User{{LoginName: "alice@example.com"}},
		Policy: `{"grants":[{"src":["alice@example.com","bob@example.com"],` +
			`"dst":["*"],"ip":["*"]}]}`,
	}

	got := policyCheck(s)
	if len(got) != 1 || got[0].ID != "policy.user-unknown" || got[0].Import == Blocks {
		t.Fatalf("findings: %+v", got)
	}

	if len(got[0].Uses) != 1 || got[0].Uses[0].What != "bob@example.com" {
		t.Fatalf("uses: %+v", got[0].Uses)
	}
}

// A policy name the tailnet does not have, which the import gives a login
// that is no user name, blocks: on Tailscale the rule matched nobody, here
// it would match that user.
func TestPolicyCheckRenamedUser(t *testing.T) {
	s := &Snapshot{
		Users: []User{{LoginName: "alice+ops@example.com"}},
		Policy: `{"grants":[{"src":["alice_ops@example.com"],"dst":["*"],"ip":["*"]}],
			"groups":{"group:a":["alice+ops@example.com"]}}`,
	}

	got := policyCheck(s)
	require.Len(t, got, 1, "%+v", got)
	require.Equal(t, "policy.user-renamed", got[0].ID)
	require.Equal(t, Blocks, got[0].Import)
	require.Equal(t, []Use{{Where: inPolicy, What: "alice_ops@example.com"}}, got[0].Uses)
}
