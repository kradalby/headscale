package tscompat

import (
	"slices"

	"github.com/juanfont/headscale/hscontrol/scope"
)

// keys are the credentials of a tailnet. Tailscale never gives out a
// secret, so a key is made again on Headscale and handed out again.
var keys = []Feature{
	{
		ID:        "key.auth",
		Name:      "Auth keys",
		Tailscale: `keys keyType "auth"`,
		Headscale: "pre-auth keys",
		Status:    Supported,
		Import:    ByHand,
		Note:      "Make new keys and give them to whatever enrols devices.",
		Uses:      key(func(k Key) bool { return k.KeyType == "auth" }),
	},
	{
		ID:        "key.api",
		Name:      "API access tokens",
		Tailscale: `keys keyType "api"`,
		Headscale: "API keys",
		Status:    Partial,
		Import:    ByHand,
		Note:      "Headscale API keys reach the whole API; they are not scoped to one user.",
		Uses:      key(func(k Key) bool { return k.KeyType == "api" }),
	},
	{
		ID:        "key.oauth",
		Name:      "OAuth clients",
		Tailscale: `keys keyType "client"`,
		Headscale: "OAuth clients",
		Status:    Supported,
		Import:    ByHand,
		Note:      "Make new clients and give their secrets to the tools that use them.",
		Uses:      key(func(k Key) bool { return k.KeyType == "client" }),
	},
	{
		ID:        "key.oauth-scopes",
		Name:      "OAuth scopes Headscale does not know",
		Tailscale: "keys scopes",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale has no API behind these scopes; a client made again goes without them.",
		Uses: key(func(k Key) bool {
			return k.KeyType == "client" &&
				slices.ContainsFunc(
					k.Scopes,
					func(s string) bool { return !scope.Scope(s).Valid() },
				)
		}),
	},
	{
		ID:        "key.federated",
		Name:      "Workload identity federation",
		Tailscale: `keys keyType "federated"`,
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale has no federated identities: use an OAuth client.",
		Uses:      key(func(k Key) bool { return k.KeyType == "federated" }),
	},
}
