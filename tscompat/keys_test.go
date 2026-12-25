package tscompat

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// keyTriggers is a tailnet for each key row that uses its feature.
var keyTriggers = map[string]Snapshot{
	"key.auth": {
		Keys: []Key{{ID: "k1", KeyType: "auth"}},
	},
	"key.api": {
		Keys: []Key{{ID: "k1", KeyType: "api"}},
	},
	"key.oauth": {
		Keys: []Key{{ID: "k1", KeyType: "client", Scopes: []string{"devices:core"}}},
	},
	"key.oauth-scopes": {Keys: []Key{{
		ID:      "k1",
		KeyType: "client",
		Scopes:  []string{"devices:core", "webhooks"},
	}}},
	"key.federated": {
		Keys: []Key{{ID: "k1", KeyType: "federated"}},
	},
}

// TestKeyCommands: each key that works is reported with the command that
// makes it again, or that none can; TestTailscaleKeyCommands of the CLI runs such commands.
func TestKeyCommands(t *testing.T) {
	create := func(c string) json.RawMessage {
		return json.RawMessage(`{"devices": {"create": ` + c + `}}`)
	}

	s := &Snapshot{
		Users: []User{{ID: "u1", LoginName: "alice@example.com"}},
		Keys: []Key{
			{
				ID:            "tagged",
				KeyType:       "auth",
				ExpirySeconds: 7776000,
				Description:   "it's for ci",
				UserID:        "u1",
				Capabilities: create(`{"reusable": true, "ephemeral": true,
					"preauthorized": true, "tags": ["tag:ci", "tag:prod"]}`),
			},
			{
				ID:            "plain",
				KeyType:       "auth",
				ExpirySeconds: 5400,
				UserID:        "u1",
			},
			{
				ID:      "orphan",
				KeyType: "auth",
				UserID:  "gone",
			},
			{
				// Tailscale checks tags; a snapshot of another server may not.
				ID:           "hostile",
				KeyType:      "auth",
				Capabilities: create(`{"tags": ["tag:a; rm -rf ~"]}`),
			},
			{
				ID:      "revoked",
				KeyType: "auth",
				UserID:  "u1",
				Invalid: true,
			},
			{
				ID:            "token",
				KeyType:       "api",
				ExpirySeconds: 3600,
				UserID:        "u1",
			},
			{
				ID:      "expired",
				KeyType: "api",
				UserID:  "u1",
				Invalid: true,
			},
			{
				ID:          "client",
				KeyType:     "client",
				Scopes:      []string{"devices:core", "webhooks", "auth_keys"},
				Tags:        []string{"tag:ci"},
				Description: "operator",
			},
			{
				ID:      "hooks",
				KeyType: "client",
				Scopes:  []string{"webhooks"},
			},
		},
	}

	want := map[string][]Use{
		"key.auth": {
			{
				Where: "key tagged",
				What: "headscale auth keys create tag:ci,tag:prod --reusable --ephemeral " +
					`--preapproved --expiry 90d --description 'it'"'"'s for ci'`,
			},
			{
				Where: "key plain",
				What:  "headscale auth keys create alice@example.com --expiry 90m",
			},
			{
				Where: "key orphan",
				What:  "headscale auth keys create '<owner>' --expiry '<duration>'",
			},
			{
				Where: "key hostile",
				What:  "headscale auth keys create 'tag:a; rm -rf ~' --expiry '<duration>'",
			},
		},
		"key.api": {{
			Where: "key token",
			What:  "headscale api keys create --user alice@example.com --expiry 1h",
		}},
		"key.oauth": {
			{
				Where: "key client",
				What: "headscale api oauth-clients create devices:core,auth_keys " +
					"--tags tag:ci --description operator",
			},
			{
				Where: "key hooks",
				What:  "no scope of it exists in Headscale",
			},
		},
		"key.oauth-scopes": {
			{Where: "key client", What: "webhooks"},
			{Where: "key hooks", What: "webhooks"},
		},
	}

	for _, f := range keys {
		require.Equal(t, want[f.ID], f.Uses(s), f.ID)
	}
}

// TestQuote: a value of the tailnet is one word of a command to copy, in sh
// and in fish, which reads a backslash in single quotes.
func TestQuote(t *testing.T) {
	for in, want := range map[string]string{
		"plain":       "plain",
		"two words":   `'two words'`,
		`it's`:        `'it'"'"'s'`,
		"%self":       "'%self'",
		"=ls":         "'=ls'",
		`\'"; reboot`: `''"\\"''"'"'"; reboot'`,
	} {
		require.Equal(t, want, quote(in))

		for _, shell := range []string{"sh", "fish"} {
			path, err := exec.LookPath(shell)
			if err != nil {
				continue
			}

			out, err := exec.CommandContext(
				t.Context(),
				path,
				"-c",
				"printf '<%s>' "+quote(in),
			).Output()
			require.NoError(t, err)
			require.Equal(t, "<"+in+">", string(out), shell)
		}
	}
}

// TestKeyOfDashedOwner: an owner that starts with a dash is no flag.
func TestKeyOfDashedOwner(t *testing.T) {
	s := &Snapshot{Users: []User{{ID: "u1", LoginName: "-ops@example.com"}}}

	require.Equal(
		t,
		"headscale auth keys create --expiry 1h --description=-x -- -ops@example.com",
		authKeyCommand(s, Key{UserID: "u1", ExpirySeconds: 3600, Description: "-x"}),
	)
	require.Equal(
		t,
		"headscale api keys create --user=-ops@example.com",
		apiKeyCommand(s, Key{UserID: "u1"}),
	)
}

// TestKeyOfNumericLogin: Headscale reads a number as the ID of a user, who
// can be another one.
func TestKeyOfNumericLogin(t *testing.T) {
	s := &Snapshot{Users: []User{{ID: "u1", LoginName: "12"}}}

	require.Equal(
		t,
		"headscale api keys create --user '<ID of 12>'",
		apiKeyCommand(s, Key{UserID: "u1"}),
	)
}

// TestKeyOfFarExpiry: a Headscale gives this lifetime for a date it cannot
// count to.
func TestKeyOfFarExpiry(t *testing.T) {
	require.Equal(
		t,
		"headscale auth keys create '<owner>' --expiry '<duration>'",
		authKeyCommand(&Snapshot{}, Key{ExpirySeconds: 9223372037}),
	)
}

// TestKeyDescription: a description is one Headscale takes.
func TestKeyDescription(t *testing.T) {
	require.Equal(
		t,
		"it's c:\\ci  ; x",
		description(Key{Description: "it's c:\\ci\t\u200e; x"}),
	)
	require.Equal(
		t,
		"CI \U0001f469\u200d\U0001f4bb",
		description(Key{Description: "CI \U0001f469\u200d\U0001f4bb"}),
	)
	require.Equal(
		t,
		strings.Repeat("é", 50),
		description(Key{Description: strings.Repeat("é", 51)}),
	)
}
