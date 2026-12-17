package tscompat

// userTriggers is a tailnet for each user row that uses its feature.
var userTriggers = map[string]Snapshot{
	"user.users":      {Users: []User{{LoginName: "a@example.com"}}},
	"user.provider":   {Users: []User{{LoginName: "a@github"}}},
	"user.login-name": {Users: []User{{LoginName: "a+b@example.com"}}},
	"user.roles":      {Users: []User{{LoginName: "a@example.com", Role: "it-admin"}}},
	"user.shared":     {Users: []User{{LoginName: "a@example.com", Type: "shared"}}},
	"user.status":     {Users: []User{{LoginName: "a@example.com", Status: "suspended"}}},
	"user.invites":    {UserInvites: one},
}
