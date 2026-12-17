package v2

import (
	"encoding/json/v2"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLegacyFieldNames: Tailscale still takes `users` and `ports` in an ACL
// and `user` and `allow` in a test, as older names of src, dst, src and
// accept. They decode to the same policy as the current names.
func TestLegacyFieldNames(t *testing.T) {
	t.Parallel()

	users := sshTestUsers()
	nodes := sshTestNodes(users).ViewSlice()

	const current = `{
  "tagOwners": {"tag:server": ["alice@"]},
  "acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:server:22"]}],
  "tests": [{"src": "alice@", "accept": ["tag:server:22"], "deny": ["tag:server:80"]}],
  "ssh": [{"action": "accept", "src": ["alice@"], "dst": ["tag:server"], "users": ["root"]}]
}`

	want, err := unmarshalPolicy([]byte(current))
	require.NoError(t, err)

	wantJSON, err := json.Marshal(want)
	require.NoError(t, err)

	for name, legacy := range map[string]string{
		"lower": `{
  "tagOwners": {"tag:server": ["alice@"]},
  "acls": [{"action": "accept", "users": ["alice@"], "ports": ["tag:server:22"]}],
  "tests": [{"user": "alice@", "allow": ["tag:server:22"], "deny": ["tag:server:80"]}],
  "ssh": [{"action": "accept", "src": ["alice@"], "dst": ["tag:server"], "users": ["root"]}]
}`,
		"capitalised": `{
  "TagOwners": {"tag:server": ["alice@"]},
  "ACLs": [{"Action": "accept", "Users": ["alice@"], "Ports": ["tag:server:22"]}],
  "Tests": [{"User": "alice@", "Allow": ["tag:server:22"], "Deny": ["tag:server:80"]}],
  "ssh": [{"action": "accept", "src": ["alice@"], "dst": ["tag:server"], "users": ["root"]}]
}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := unmarshalPolicy([]byte(legacy))
			require.NoError(t, err)

			gotJSON, err := json.Marshal(got)
			require.NoError(t, err)
			assert.JSONEq(t, string(wantJSON), string(gotJSON))

			require.NoError(t, ValidatePolicy([]byte(legacy), users, nodes))
		})
	}

	// A legacy test still runs: alice does not reach port 80.
	const failing = `{
  "tagOwners": {"tag:server": ["alice@"]},
  "acls": [{"action": "accept", "users": ["alice@"], "ports": ["tag:server:22"]}],
  "tests": [{"user": "alice@", "allow": ["tag:server:80"]}]
}`

	err = ValidatePolicy([]byte(failing), users, nodes)
	require.ErrorIs(t, err, errPolicyTestsFailed)
}

// TestLegacyFieldNamesRefused: an entry with both spellings is refused, and
// the legacy names are known nowhere else.
func TestLegacyFieldNamesRefused(t *testing.T) {
	t.Parallel()

	for name, pol := range map[string]string{
		"users and src": `{"acls": [
  {"action": "accept", "users": ["*"], "src": ["*"], "dst": ["*:*"]}]}`,
		"ports and dst": `{"acls": [
  {"action": "accept", "src": ["*"], "ports": ["*:*"], "dst": ["*:*"]}]}`,
		"user and src":     `{"tests": [{"user": "a@", "src": "a@", "accept": ["b@:1"]}]}`,
		"allow and accept": `{"tests": [{"src": "a@", "allow": ["b@:1"], "accept": ["b@:1"]}]}`,
		"ports in a grant": `{"grants": [{"src": ["*"], "ports": ["*:*"]}]}`,
		"allow in sshTests": `{"sshTests": [
  {"src": "a@", "dst": ["tag:x"], "allow": ["root"]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := unmarshalPolicy([]byte(pol))
			require.ErrorIs(t, err, ErrUnknownField)
		})
	}
}

// TestLegacyFieldNamesPlaced: a problem in a legacy member is placed where
// the text has it.
func TestLegacyFieldNamesPlaced(t *testing.T) {
	t.Parallel()

	got, failed := explainPolicy(t, sshTestUsers(), `{
  "acls": [
    {"action": "accept", "users": ["group:nope"], "ports": ["*:*"]}
  ]
}`)
	require.Empty(t, failed)
	require.Len(t, got, 1)
	assert.Equal(t, 3, got[0].Line)
	assert.Equal(t, 36, got[0].Column)
}
