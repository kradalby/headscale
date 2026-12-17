package v2

import (
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
)

// TestUnknownUsers: a user token that matches no user is reported, and
// never refuses the policy (#2863).
func TestUnknownUsers(t *testing.T) {
	t.Parallel()

	users := types.Users{{ID: 1, Name: "alice", Email: "alice@example.com"}}
	nodes := types.Nodes{}.ViewSlice()

	// Every site that takes a user.
	const pol = `{
  "groups": {"group:g": ["ghost@", "alice@example.com"]},
  "tagOwners": {"tag:t": ["owner@example.com"]},
  "autoApprovers": {
    "routes": {"10.0.0.0/8": ["router@"]},
    "exitNode": ["exit@"]
  },
  "acls": [{
    "action": "accept",
    "src": ["ghost@", "alice@", "user:*@nowhere.example"],
    "dst": ["dst@:22"]
  }],
  "grants": [{"src": ["gsrc@"], "dst": ["gdst@"], "ip": ["*"]}],
  "nodeAttrs": [{"target": ["attr@"], "attr": ["randomize-client-port"]}],
  "ssh": [{"action": "accept", "src": ["ssh@"], "dst": ["ssh@"], "users": ["root"]}]
}`

	want := []string{
		"attr@",
		"dst@",
		"exit@",
		"gdst@",
		"ghost@",
		"gsrc@",
		"owner@example.com",
		"router@",
		"ssh@",
	}

	require.NoError(t, ValidatePolicy([]byte(pol), users, nodes))

	pm, err := NewPolicyManager([]byte(pol), users, nodes)
	require.NoError(t, err)
	require.Equal(t, want, unknownUsers(pm.pol, pm.users))

	// Once they exist, nothing is reported.
	known := make(types.Users, 0, len(users)+len(want))
	known = append(known, users...)

	for i, token := range want {
		u := types.User{ID: uint(10 + i), Email: token}
		if name, ok := strings.CutSuffix(token, "@"); ok {
			u = types.User{ID: u.ID, Name: name}
		}

		known = append(known, u)
	}

	_, _, err = pm.SetUsers(known)
	require.NoError(t, err)
	require.Empty(t, unknownUsers(pm.pol, pm.users))

	// Without users nothing is known, as in a syntax-only check.
	pm, err = NewPolicyManager([]byte(pol), nil, nodes)
	require.NoError(t, err)
	require.Empty(t, unknownUsers(pm.pol, pm.users))
}
