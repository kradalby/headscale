package tscompat

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// userTriggers is a tailnet for each user row that uses its feature.
var userTriggers = map[string]Snapshot{
	"user.users": {
		Users: []User{{LoginName: "a@example.com"}},
	},
	"user.provider": {
		Users: []User{{LoginName: "a@github"}},
	},
	"user.login-name": {
		Users: []User{{LoginName: "a+b@example.com"}},
	},
	"user.login-name-clash": {
		Users: []User{{LoginName: "a+b@example.com"}, {LoginName: "a_b@example.com"}},
	},
	"user.roles": {
		Users: []User{{LoginName: "a@example.com", Role: "it-admin"}},
	},
	"user.shared": {
		Users: []User{{LoginName: "a@example.com", Type: "shared"}},
	},
	"user.refused": {
		Users: []User{{LoginName: "a@example.com", DisplayName: "A\nB"}},
	},
	"user.status": {
		Users: []User{{LoginName: "a@example.com", Status: "suspended"}},
	},
	"user.invites": {
		UserInvites: one,
	},
}

// TestRenamed: an email login that is no Headscale name is carried under
// a name of its own; the import cannot name a login that is neither, nor
// two logins that would get one name.
func TestRenamed(t *testing.T) {
	s := &Snapshot{Users: []User{
		{LoginName: "alice@example.com"},
		{LoginName: "a+b@example.com"},
		{LoginName: "c+d@example.com"},
		{LoginName: "C_D@example.com"},
		{LoginName: "+e@example.com"},
		{LoginName: "no name"},
		{LoginName: "x+y@example.com", Type: "shared"},
	}}

	require.Equal(
		t,
		[]Use{
			{Where: "user a+b@example.com", What: "a_b@example.com"},
			// A name cannot start with '_'.
			{Where: "user +e@example.com", What: "e@example.com"},
		},
		renamed(false)(s),
	)
	require.Equal(
		t,
		[]Use{
			{Where: "user c+d@example.com", What: "c_d@example.com"},
			{Where: "user C_D@example.com", What: "C_D@example.com"},
			{Where: "user no name", What: "no name"},
		},
		renamed(true)(s),
	)
}
