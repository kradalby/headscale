package tscompat

import (
	"slices"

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
		Note: "Users come over by name and email; an OIDC login finds its user by " +
			"issuer and subject, which Tailscale does not give, so it is not bound to them.",
		Uses: listed("users", func(s *Snapshot) int { return len(s.Users) }),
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
		Name:      "Logins that are no Headscale user name",
		Tailscale: "user loginName",
		Headscale: "user name",
		Status:    Unsupported,
		Import:    Blocks,
		Note: "The import names each user by login, so that the policy names them as before; " +
			"a Headscale user name is letters, digits, '-', '.', '_' and one '@', " +
			"starting with a letter or digit. Remove such users from the tailnet first.",
		Uses: user(func(u User) bool {
			return !sharedUser(u) && types.ValidateUsername(u.LoginName) != nil
		}),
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
		Uses:      user(sharedUser),
	},
	{
		ID:        "user.status",
		Name:      "Suspended or unapproved users",
		Tailscale: "user status suspended, needs-approval, over-billing-limit",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale has no user status: the user comes over active, or remove it first.",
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
