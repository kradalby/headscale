package tscompat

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
