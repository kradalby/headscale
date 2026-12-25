package tscompat

import "encoding/json"

// Snapshot is everything the Tailscale API tells about one tailnet. Field
// names follow Tailscale's JSON, so a snapshot is also a readable test fixture.
type Snapshot struct {
	Devices  []Device          `json:"devices"`
	Users    []User            `json:"users"`
	Keys     []Key             `json:"keys"`
	Policy   string            `json:"policy"`
	DNS      DNS               `json:"dns"`
	Settings map[string]any    `json:"settings"`
	Contacts json.RawMessage   `json:"contacts,omitempty"`
	Webhooks []json.RawMessage `json:"webhooks,omitempty"`
	Services []json.RawMessage `json:"services,omitempty"`

	UserInvites         []json.RawMessage `json:"userInvites,omitempty"`
	PostureIntegrations []json.RawMessage `json:"postureIntegrations,omitempty"`
	// LogStreams holds the configured streams by log type.
	LogStreams map[string]json.RawMessage `json:"logStreams,omitempty"`

	// Gone names each device that was deleted while the crawl ran.
	Gone []string `json:"gone,omitempty"`

	// Unread lists what the crawl could not read, so that the report can
	// say which features it did not check.
	Unread []Unread `json:"unread,omitempty"`

	// tree is the policy text treeOf decoded, once for every detector; nil
	// when it does not decode.
	tree   any
	treeOf string
}

// Unread is one request of the crawl that gave no answer to use.
type Unread struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
}

// Device is a device as `GET /tailnet/-/devices?fields=all` gives it, with
// its posture attributes, which are a request of their own.
type Device struct {
	ID                        string   `json:"id"`
	NodeID                    string   `json:"nodeId"`
	Name                      string   `json:"name"`
	Hostname                  string   `json:"hostname"`
	Addresses                 []string `json:"addresses"`
	User                      string   `json:"user"`
	Tags                      []string `json:"tags"`
	MachineKey                string   `json:"machineKey"`
	NodeKey                   string   `json:"nodeKey"`
	Created                   string   `json:"created"`
	Expires                   string   `json:"expires"`
	KeyExpiryDisabled         bool     `json:"keyExpiryDisabled"`
	Authorized                bool     `json:"authorized"`
	IsExternal                bool     `json:"isExternal"`
	IsEphemeral               bool     `json:"isEphemeral"`
	BlocksIncomingConnections bool     `json:"blocksIncomingConnections"`
	AdvertisedRoutes          []string `json:"advertisedRoutes"`
	EnabledRoutes             []string `json:"enabledRoutes"`
	TailnetLockKey            string   `json:"tailnetLockKey"`
	TailnetLockError          string   `json:"tailnetLockError"`
	OS                        string   `json:"os"`
	ClientVersion             string   `json:"clientVersion"`
	SSHEnabled                bool     `json:"sshEnabled"`

	// PostureAttributes is `GET /device/{id}/attributes`.
	PostureAttributes map[string]any `json:"postureAttributes,omitempty"`
}

// User is a user as `GET /tailnet/-/users` gives it.
type User struct {
	ID            string `json:"id"`
	LoginName     string `json:"loginName"`
	DisplayName   string `json:"displayName"`
	ProfilePicURL string `json:"profilePicUrl"`
	Type          string `json:"type"`
	Role          string `json:"role"`
	Status        string `json:"status"`
}

// Key is an auth key, API key, OAuth client or federated identity as
// `GET /tailnet/-/keys?all=true` gives it. The secret is never part of it.
type Key struct {
	ID            string          `json:"id"`
	KeyType       string          `json:"keyType"`
	Description   string          `json:"description"`
	UserID        string          `json:"userId"`
	Scopes        []string        `json:"scopes"`
	Tags          []string        `json:"tags"`
	Invalid       bool            `json:"invalid"`
	ExpirySeconds int             `json:"expirySeconds,omitempty"`
	Capabilities  json.RawMessage `json:"capabilities,omitempty"`
}

// DNS is the tailnet's DNS configuration, `GET /tailnet/-/dns/*`.
type DNS struct {
	Nameservers []string            `json:"nameservers"`
	SearchPaths []string            `json:"searchPaths"`
	SplitDNS    map[string][]string `json:"splitDns"`
	// MagicDNS is `dns/preferences`; nil when it was not read.
	MagicDNS *bool `json:"magicDNS"`
	// Configuration is `dns/configuration`, the one place that holds
	// overrideLocalDNS and useWithExitNode.
	Configuration map[string]any `json:"configuration,omitempty"`
}
