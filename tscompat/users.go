package tscompat

import (
	"slices"
	"strings"

	"github.com/juanfont/headscale/hscontrol/types"
)

// users is what the users of a tailnet carry.
var users = []Feature{
	{
		ID:        "user.users",
		Name:      "Users",
		Tailscale: "users",
		Headscale: "users",
		Status:    Partial,
		Import:    Carried,
		Note: "Users come over by name and email. An OIDC login finds its user by issuer " +
			"and subject, which Tailscale does not give: bind each user first " +
			"(`headscale users bind`, or the OIDC option that binds by email), or the login " +
			"makes a second user, and with two users of one email the policy matches neither.",
		Uses: listed("users", func(s *Snapshot) int { return len(importedUsers(s)) }),
	},
	{
		ID:        "user.provider",
		Name:      "GitHub and passkey logins",
		Tailscale: "user loginName user@github, user@passkey",
		Headscale: "OIDC or local users",
		Status:    Partial,
		Import:    ByHand,
		Note: "Headscale logs users in with OIDC or auth keys; " +
			"decide how each such user logs in after the move.",
		Uses: user(func(u User) bool { return providerLogin(u.LoginName) }),
	},
	{
		ID:        "user.login-name",
		Name:      "Email logins that are no Headscale user name",
		Tailscale: "user loginName",
		Headscale: "user name, user email",
		Status:    Partial,
		Import:    Carried,
		Note: "A Headscale user name is letters, digits, '-', '.', '_' and one '@'. " +
			"Such a user gets its login with '_' for every other character, less any " +
			"it cannot start with, as name, " +
			"and keeps the login as email: the policy and the CLI find it by email.",
		Uses: renamed(false),
	},
	{
		ID:        "user.login-name-clash",
		Name:      "Logins the import cannot name",
		Tailscale: "user loginName",
		Headscale: "user name",
		Status:    Unsupported,
		Import:    Blocks,
		Note: "The login is no Headscale user name and no email, or the name it would get " +
			"is that of another user. Rename or remove the user in the tailnet first.",
		Uses: renamed(true),
	},
	{
		ID:        "user.refused",
		Name:      "Users Headscale refuses",
		Tailscale: "user",
		Headscale: "user",
		Status:    Unsupported,
		Import:    Blocks,
		Note: "The API gives a field Headscale refuses for a user, such as a control " +
			"character or a picture URL that is not http or https; each place names it. " +
			"Correct the user in the tailnet.",
		Uses: refused(true),
	},
	{
		ID:        "user.roles",
		Name:      "User roles",
		Tailscale: "user role owner, admin, it-admin, network-admin, billing-admin, auditor",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale has no roles: every user is a member.",
		Uses:      user(func(u User) bool { return u.Role != "" && u.Role != "member" }),
	},
	{
		ID:        "user.shared",
		Name:      "Users shared in from other tailnets",
		Tailscale: "user type shared",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale has no sharing.",
		Uses:      anyUser(sharedUser),
	},
	{
		ID:        "user.status",
		Name:      "Suspended or unapproved users",
		Tailscale: "user status suspended, needs-approval, over-billing-limit",
		Status:    Unsupported,
		Import:    Blocks,
		Note: "Headscale has no user status: the user and its approved devices would come " +
			"over active. Reinstate or remove the user in the tailnet first.",
		Uses: user(func(u User) bool {
			return !slices.Contains([]string{"", "active", "idle"}, u.Status)
		}),
	},
	{
		ID:        "user.invites",
		Name:      "User invites",
		Tailscale: "/tailnet/-/user-invites",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale has no invites: open invites are not carried.",
		Uses: listed(
			"user invites",
			func(s *Snapshot) int { return len(s.UserInvites) },
		),
	},
	{
		ID:        "user.synced-groups",
		Name:      "Groups synced from the identity provider",
		Tailscale: "SCIM user and group provisioning",
		Status:    Unsupported,
		Import:    Lost,
		Note: "Headscale cannot use OIDC groups in the policy. " +
			"The snapshot does not show synced groups.",
	},
}

// renamed finds the users whose login is not their Headscale name: with
// clash those the import cannot name, without it those it names by
// [userName]. Shared users are not imported.
func renamed(clash bool) Detector {
	return func(s *Snapshot) []Use {
		named := make(map[string]int)

		for _, u := range s.Users {
			if !sharedUser(u) {
				named[strings.ToLower(userName(u.LoginName))]++
			}
		}

		var uses []Use

		for _, u := range s.Users {
			name := userName(u.LoginName)
			unnamed := types.ValidateUsername(name) != nil ||
				named[strings.ToLower(name)] > 1

			if sharedUser(u) || name == u.LoginName && !unnamed {
				continue
			}

			if unnamed == clash {
				uses = append(uses, Use{Where: "user " + u.LoginName, What: name})
			}
		}

		return uses
	}
}
