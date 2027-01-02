package servertest

import (
	"cmp"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/juanfont/headscale/hscontrol/api/v1"
	apiv2 "github.com/juanfont/headscale/hscontrol/api/v2"
	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
)

// What /api/v1 and /api/v2 answer of a node, a user and a key, held to the
// same expectation as /api/headscale/v0 (frontdoor_api_test.go). v1 is what
// 0.29 documented; v2 answers as Tailscale does (hscontrol/api/v2/README.md).

// rule is a rule for the fields it names.
func rule[H, W any](diff func(H, W) string, fields ...string) statemodel.Rule[H, W] {
	return statemodel.Rule[H, W]{Fields: fields, Diff: diff}
}

// when is [within] of a time v1 or v2 writes, to the nanosecond.
func when(what string, have *time.Time, w statemodel.Window) string {
	if have != nil {
		have = new(fdMicro(*have))
	}

	return within(what, have, w)
}

// uid is a user's or a key's ID as every API writes it.
func uid(id uint) string { return strconv.FormatUint(uint64(id), 10) }

// lastSeen is when a node was last seen: the time of the request while it is
// connected if now, its last contact otherwise.
func (w apiNode) lastSeen(now bool) statemodel.Window {
	seen := w.life.Contact

	switch {
	case w.life.Sessions > 0 && now:
		return w.asked
	case w.life.Sessions > 0:
		seen.To = w.asked.To
	case w.ended != nil:
		if w.ended.From.After(seen.From) {
			seen.From = w.ended.From
		}

		if w.ended.To.After(seen.To) {
			seen.To = w.ended.To
		}
	}

	return seen
}

// expiry is how have differs from the expiry the node was given, or "".
func (w apiNode) expiry(have *time.Time, shown bool) string {
	if !shown || !w.life.Expiry.Set {
		return sameJSON("expiry", have, nil)
	}

	if have == nil && w.life.Expiry.OrNone {
		return ""
	}

	return when("expiry", have, w.life.Expiry.At)
}

func (w apiNode) addrs() []string {
	out := make([]string, 0, len(w.n.Addrs()))
	for _, ip := range w.n.Addrs() {
		out = append(out, ip.String())
	}

	return out
}

func (w apiNode) tags() []string {
	return append([]string{}, slices.Sorted(slices.Values(tagNames(w.n.Tags)))...)
}

// v1UserDiff is how a differs from u, created when v0 says.
func v1UserDiff(a *apiv1.User, u policymodel.User, created *time.Time) string {
	if u.ID == 0 {
		return sameJSON("user", a, nil)
	}

	if a == nil {
		return "user null, the model " + u.String()
	}

	provider := ""
	if u.OIDC() {
		provider = "oidc"
	}

	d := join(
		sameJSON("id", a.ID, uid(u.ID)),
		sameJSON("name", a.Name, cmp.Or(u.Name, loginName(u))),
		sameJSON("displayName", a.DisplayName, u.DisplayName),
		sameJSON("email", a.Email, u.Email),
		sameJSON("providerId", a.ProviderID, u.Provider),
		sameJSON("provider", a.Provider, provider),
		sameJSON("profilePicUrl", a.ProfilePicURL, u.Picture),
	)
	if created != nil {
		d = join(d, sameJSON("createdAt", fdMicro(a.CreatedAt), *created))
	}

	return d
}

var v1UserFields = statemodel.Fields[*apiv1.User, apiUser]{
	Rules: []statemodel.Rule[*apiv1.User, apiUser]{
		rule(
			func(a *apiv1.User, w apiUser) string { return v1UserDiff(a, w.u, w.created) },
			"ID",
			"Name",
			"DisplayName",
			"Email",
			"ProviderID",
			"Provider",
			"ProfilePicURL",
			"CreatedAt",
		),
	},
}

// v1KeyWant is what a v1 key is held to: k, with its user.
type v1KeyWant struct {
	apiKey

	user policymodel.User
}

func (w v1KeyWant) tags() []string {
	return append([]string{}, tagNames(w.k.tags)...)
}

// expiry is how have differs from when the key was made to end, or "".
func (w apiKey) expiry(have *time.Time) string {
	switch {
	case !w.k.over.From.IsZero():
		return when("expires", have, w.k.over)
	case w.k.anyExpiry:
		const days = 90 * 24 * time.Hour

		return when("expires", have, statemodel.Window{
			From: w.k.made.From.Add(days), To: w.k.made.To.Add(days),
		})
	case w.k.expiry.IsZero():
		return sameJSON("expires", have, nil)
	case have == nil:
		return "expires never"
	}

	return sameJSON("expires", fdMicro(*have), fdMicro(w.k.expiry))
}

// masked is how have differs from the key with its secret hidden, or "".
func (w apiKey) masked(have string) string {
	front, _, _ := strings.Cut(strings.TrimPrefix(w.k.secret, "hskey-auth-"), "-")

	return sameJSON("key", have, "hskey-auth-"+front+"-***")
}

var v1KeyFields = statemodel.Fields[*apiv1.PreAuthKey, v1KeyWant]{
	Rules: []statemodel.Rule[*apiv1.PreAuthKey, v1KeyWant]{
		rule(
			func(a *apiv1.PreAuthKey, w v1KeyWant) string { return v1UserDiff(a.User, w.user, nil) },
			"User",
		),
		rule(
			func(a *apiv1.PreAuthKey, w v1KeyWant) string { return sameJSON("id", a.ID, w.id) },
			"ID",
		),
		rule(
			func(a *apiv1.PreAuthKey, w v1KeyWant) string { return w.masked(a.Key) },
			"Key",
		),
		rule(func(a *apiv1.PreAuthKey, w v1KeyWant) string {
			return join(
				sameJSON("reusable", a.Reusable, w.k.reusable),
				sameJSON("ephemeral", a.Ephemeral, w.k.ephemeral),
				// A single-use key a node took; a reusable one is never used up.
				sameJSON("used", a.Used, w.k.used && !w.k.reusable),
			)
		}, "Reusable", "Ephemeral", "Used"),
		rule(
			func(a *apiv1.PreAuthKey, w v1KeyWant) string { return w.expiry(a.Expiration) },
			"Expiration",
		),
		rule(func(a *apiv1.PreAuthKey, w v1KeyWant) string {
			return when("createdAt", &a.CreatedAt, w.k.made)
		}, "CreatedAt"),
		rule(func(a *apiv1.PreAuthKey, w v1KeyWant) string {
			return sameJSON("aclTags", a.ACLTags, w.tags())
		}, "ACLTags"),
	},
}

// v1NodeWant is what a v1 node is held to: with the key it refers to, nil for
// none.
type v1NodeWant struct {
	apiNode

	key *v1KeyWant
}

var v1NodeKeyFields = statemodel.Fields[*apiv1.NodePreAuthKey, v1KeyWant]{
	Rules: []statemodel.Rule[*apiv1.NodePreAuthKey, v1KeyWant]{
		rule(func(a *apiv1.NodePreAuthKey, w v1KeyWant) string {
			created := time.Time{}
			if a.CreatedAt != nil {
				created = *a.CreatedAt
			}

			return v1KeyFields.Diff(
				&apiv1.PreAuthKey{
					User:       a.User,
					ID:         a.ID,
					Key:        a.Key,
					Reusable:   a.Reusable,
					Ephemeral:  a.Ephemeral,
					Used:       a.Used,
					Expiration: a.Expiration,
					CreatedAt:  created,
					ACLTags:    a.AclTags,
				},
				w,
			)
		}, "User", "ID", "Key", "Reusable", "Ephemeral", "Used", "Expiration", "CreatedAt", "AclTags"),
	},
}

type v1Rule = statemodel.Rule[*apiv1.Node, v1NodeWant]

var v1NodeFields = statemodel.Fields[*apiv1.Node, v1NodeWant]{
	Rules: []v1Rule{
		rule(func(a *apiv1.Node, w v1NodeWant) string {
			return join(
				sameJSON("id", a.ID, w.n.ID.String()),
				sameJSON("machineKey", a.MachineKey, w.life.Machine.String()),
				sameJSON("nodeKey", a.NodeKey, w.life.Node.String()),
				sameJSON("discoKey", a.DiscoKey, w.life.Disco.String()),
				sameJSON("ipAddresses", a.IPAddresses, w.addrs()),
				sameJSON("name", a.Name, w.life.Host.Hostname),
				sameJSON("givenName", a.GivenName, w.life.Name),
			)
		}, "ID", "MachineKey", "NodeKey", "DiscoKey", "IPAddresses", "Name", "GivenName"),
		rule(func(a *apiv1.Node, w v1NodeWant) string {
			if w.n.Tagged() {
				// The user v1 shows for a node its tags own.
				return sameJSON("user", a.User, apiv1.User{
					ID: uid(
						types.TaggedDevices.ID,
					),
					Name:        "tagged-devices",
					DisplayName: "Tagged Devices",
				})
			}

			return v1UserDiff(a.User, w.owner, nil)
		}, "User"),
		rule(func(a *apiv1.Node, w v1NodeWant) string {
			return when("lastSeen", a.LastSeen, w.lastSeen(false))
		}, "LastSeen"),
		rule(func(a *apiv1.Node, w v1NodeWant) string {
			return w.expiry(a.Expiry, !w.life.NoExpiry)
		}, "Expiry"),
		rule(func(a *apiv1.Node, w v1NodeWant) string {
			if w.key == nil {
				return sameJSON("preAuthKey", a.PreAuthKey, nil)
			}

			if a.PreAuthKey == nil {
				return "preAuthKey null, the model " + w.key.id
			}

			return v1NodeKeyFields.Diff(a.PreAuthKey, *w.key)
		}, "PreAuthKey"),
		rule(func(a *apiv1.Node, w v1NodeWant) string {
			return when("createdAt", &a.CreatedAt, w.life.Created)
		}, "CreatedAt"),
		rule(func(a *apiv1.Node, w v1NodeWant) string {
			want := map[string]string{
				util.RegisterMethodAuthKey: "REGISTER_METHOD_AUTH_KEY",
				util.RegisterMethodOIDC:    "REGISTER_METHOD_OIDC",
				util.RegisterMethodCLI:     "REGISTER_METHOD_CLI",
			}[w.j.Method]

			return sameJSON("registerMethod", a.RegisterMethod, want)
		}, "RegisterMethod"),
		rule(func(a *apiv1.Node, w v1NodeWant) string {
			return join(
				sameJSON("online", a.Online, !w.n.Offline && !w.n.Expired),
				sameJSON("ephemeral", a.Ephemeral, w.j.Ephemeral),
				sameJSON("tags", a.Tags, w.tags()),
			)
		}, "Online", "Ephemeral", "Tags"),
		rule(func(a *apiv1.Node, w v1NodeWant) string {
			return join(
				sameRoutes("approvedRoutes", a.ApprovedRoutes, w.built.ApprovedRoutes),
				sameRoutes(
					"availableRoutes",
					a.AvailableRoutes,
					w.built.Hostinfo.RoutableIPs,
				),
			)
		}, "ApprovedRoutes", "AvailableRoutes"),
		rule(func(a *apiv1.Node, w v1NodeWant) string {
			if a.SubnetRoutes == nil {
				return "subnetRoutes null"
			}

			// In no order.
			routes := slices.SortedFunc(
				slices.Values(a.SubnetRoutes),
				func(a, b string) int {
					p, _ := netip.ParsePrefix(a)
					q, _ := netip.ParsePrefix(b)

					return p.Compare(q)
				},
			)

			// v1 lists the exit routes of a device that waits for approval,
			// which serves none (v0 servingRoutes): open, PBT.md.
			if w.n.Pending {
				w.serving, w.n.Pending = nil, false
			}

			return w.servingDiff("subnetRoutes", append([]string{}, routes...))
		}, "SubnetRoutes"),
	},
}

// sameRoutes compares routes in any order.
func sameRoutes(what string, have []string, want []netip.Prefix) string {
	if have == nil {
		return what + " null"
	}

	return sameJSON(
		what,
		append([]string{}, slices.Sorted(slices.Values(have))...),
		append([]string{}, slices.Sorted(slices.Values(routeList(want)))...),
	)
}

// v2Rule is a rule of a v2 device.
type v2Rule = statemodel.Rule[*apiv2.Device, v1NodeWant]

var v2DeviceFields = statemodel.Fields[*apiv2.Device, v1NodeWant]{
	Rules: []v2Rule{
		rule(func(a *apiv2.Device, w v1NodeWant) string {
			name := w.life.Name
			if w.domain != "" {
				name += "." + w.domain
			}

			return join(
				sameJSON("addresses", a.Addresses, w.addrs()),
				sameJSON("name", a.Name, name),
				sameJSON("id", a.ID, w.n.ID.String()),
				sameJSON("nodeId", a.NodeID, w.n.ID.String()),
				sameJSON("hostname", a.Hostname, w.life.Host.Hostname),
				sameJSON("machineKey", a.MachineKey, w.life.Machine.String()),
				sameJSON("nodeKey", a.NodeKey, w.life.Node.String()),
				sameJSON("os", a.OS, w.life.Host.OS),
				sameJSON("clientVersion", a.ClientVersion, w.life.Host.IPNVersion),
			)
		}, "Addresses", "Name", "ID", "NodeID", "Hostname", "MachineKey", "NodeKey", "OS", "ClientVersion"),
		rule(func(a *apiv2.Device, w v1NodeWant) string {
			return join(
				sameJSON("authorized", a.Authorized, !w.n.Pending),
				sameJSON("tags", a.Tags, w.tags()),
				sameJSON("keyExpiryDisabled", a.KeyExpiryDisabled, w.life.NoExpiry),
				sameJSON("isEphemeral", a.IsEphemeral, w.j.Ephemeral),
				sameJSON("connectedToControl", a.ConnectedToControl, w.life.Sessions > 0),
				sameJSON(
					"blocksIncomingConnections",
					a.BlocksIncomingConnections,
					w.life.Host.ShieldsUp,
				),
			)
		}, "Authorized", "Tags", "KeyExpiryDisabled", "IsEphemeral", "ConnectedToControl",
			"BlocksIncomingConnections"),
		rule(func(a *apiv2.Device, w v1NodeWant) string {
			// "A tagged device, owned by its tags, shows the login that made the
			// key it joined with, as Tailscale does."
			want := ""

			switch {
			case !w.n.Tagged():
				want = loginName(w.owner)
			case w.key != nil && w.key.user.ID != 0:
				want = loginName(w.key.user)
			}

			return sameJSON("user", a.User, want)
		}, "User"),
		rule(func(a *apiv2.Device, w v1NodeWant) string {
			return when("created", &a.Created, w.life.Created)
		}, "Created"),
		// The time stays beside the switch that turns it off.
		rule(
			func(a *apiv2.Device, w v1NodeWant) string { return w.expiry(a.Expires, true) },
			"Expires",
		),
		rule(func(a *apiv2.Device, w v1NodeWant) string {
			return when("lastSeen", a.LastSeen, w.lastSeen(true))
		}, "LastSeen"),
		rule(func(a *apiv2.Device, w v1NodeWant) string {
			// "Names the auth key the device joined with", but one a token made.
			want := ""
			if w.key != nil && !w.key.k.token {
				want = w.key.id
			}

			return sameJSON("oauthClientId", a.OAuthClientID, want)
		}, "OAuthClientID"),
		rule(func(a *apiv2.Device, w v1NodeWant) string {
			return join(
				sameRoutes(
					"advertisedRoutes",
					a.AdvertisedRoutes,
					w.built.Hostinfo.RoutableIPs,
				),
				sameRoutes("enabledRoutes", a.EnabledRoutes, w.built.ApprovedRoutes),
			)
		}, "AdvertisedRoutes", "EnabledRoutes"),
		rule(func(a *apiv2.Device, w v1NodeWant) string {
			hi := w.life.Host

			return join(
				sameJSON("sshEnabled", a.SSHEnabled, len(hi.SSH_HostKeys) > 0),
				sameJSON("distro", a.Distro, apiv2.Distro{
					Name:     hi.Distro,
					Version:  hi.DistroVersion,
					CodeName: hi.DistroCodeName,
				}),
			)
		}, "SSHEnabled", "Distro"),
		rule(func(a *apiv2.Device, w v1NodeWant) string {
			// No client of a case reports what its network allows: reach.
			want := apiv2.ClientConnectivity{
				Endpoints: []string{},
				Latency:   map[string]any{},
			}
			for _, ep := range w.life.Endpoints {
				want.Endpoints = append(want.Endpoints, ep.String())
			}

			return sameJSON("clientConnectivity", a.ClientConnectivity, want)
		}, "ClientConnectivity"),
	},
	Open: map[string]string{
		"UpdateAvailable": "the server checks no client versions here (auto_update.check_client_versions): reach",
	},
}

// v2UserWant is what a v2 user is held to: with the nodes it owns.
type v2UserWant struct {
	apiUser

	owns []apiNode
}

var v2UserFields = statemodel.Fields[*apiv2.User, v2UserWant]{
	Rules: []statemodel.Rule[*apiv2.User, v2UserWant]{
		rule(func(a *apiv2.User, w v2UserWant) string {
			d := join(
				sameJSON("id", a.ID, uid(w.u.ID)),
				sameJSON(
					"displayName",
					a.DisplayName,
					cmp.Or(w.u.DisplayName, loginName(w.u)),
				),
				sameJSON("loginName", a.LoginName, loginName(w.u)),
				sameJSON("profilePicUrl", a.ProfilePicURL, w.u.Picture),
				// The one tailnet, whose users are all members in good standing.
				sameJSON("tailnetId", a.TailnetID, "1"),
				sameJSON("type", a.Type, "member"),
				sameJSON("role", a.Role, "member"),
				sameJSON("status", a.Status, "active"),
				sameJSON("deviceCount", a.DeviceCount, len(w.owns)),
			)
			if w.created != nil {
				d = join(d, sameJSON("created", fdMicro(a.Created), *w.created))
			}

			return d
		}, "ID", "DisplayName", "LoginName", "ProfilePicURL", "TailnetID", "Type", "Role", "Status",
			"DeviceCount", "Created"),
		rule(func(a *apiv2.User, w v2UserWant) string {
			var seen statemodel.Window

			connected := false

			for _, n := range w.owns {
				connected = connected || !n.n.Offline && !n.n.Expired

				s := n.lastSeen(false)
				if s.From.After(seen.From) {
					seen.From = s.From
				}

				if s.To.After(seen.To) {
					seen.To = s.To
				}
			}

			d := sameJSON("currentlyConnected", a.CurrentlyConnected, connected)
			if len(w.owns) == 0 {
				return join(d, sameJSON("lastSeen", a.LastSeen, time.Time{}))
			}

			return join(d, when("lastSeen", &a.LastSeen, seen))
		}, "CurrentlyConnected", "LastSeen"),
	},
}

var v2KeyFields = statemodel.Fields[*apiv2.Key, v1KeyWant]{
	Rules: []statemodel.Rule[*apiv2.Key, v1KeyWant]{
		rule(func(a *apiv2.Key, w v1KeyWant) string {
			var caps apiv2.KeyCapabilities

			caps.Devices.Create.Reusable = w.k.reusable
			caps.Devices.Create.Ephemeral = w.k.ephemeral
			caps.Devices.Create.Preauthorized = w.k.preapproved
			caps.Devices.Create.Tags = w.tags()

			var tags []string
			if len(w.k.tags) > 0 {
				tags = w.tags()
			}

			user := ""
			if w.user.ID != 0 {
				user = uid(w.user.ID)
			}

			return join(
				sameJSON("id", a.ID, w.id),
				sameJSON("keyType", a.KeyType, "auth"),
				sameJSON("description", a.Description, w.k.about),
				sameJSON("capabilities", a.Capabilities, caps),
				sameJSON("tags", a.Tags, tags),
				// "A user-owned key reports its owner, a tagged key its creator."
				sameJSON("userId", a.UserID, user),
				// "No listing holds a spent, expired or revoked key."
				sameJSON("invalid", a.Invalid, false),
				sameJSON("revoked", a.Revoked, nil),
			)
		}, "ID", "KeyType", "Description", "Capabilities", "Tags", "UserID", "Invalid", "Revoked"),
		rule(
			func(a *apiv2.Key, w v1KeyWant) string { return when("created", &a.Created, w.k.made) },
			"Created",
		),
		rule(
			func(a *apiv2.Key, w v1KeyWant) string { return w.expiry(a.Expires) },
			"Expires",
		),
		rule(func(a *apiv2.Key, _ v1KeyWant) string {
			want := int64(0)
			if a.Expires != nil {
				want = int64(a.Expires.Sub(a.Created).Round(time.Second) / time.Second)
			}

			return sameJSON("expirySeconds", a.ExpirySeconds, want)
		}, "ExpirySeconds"),
	},
	// The secret is in the answer of the create alone.
	Empty: []string{"Key", "Scopes"},
}

// v1Key is what the APIs must say of auth key id, nil for none.
func (fd *frontDoor) v1Key(id string) *v1KeyWant {
	k := fd.authKeys[id]
	if k == nil {
		return nil
	}

	w := &v1KeyWant{id: id, k: k}
	w.user, _ = fd.w.Topology.User(cmp.Or(k.user, k.maker))

	return w
}

// strict reads path into out, an unknown member an error.
func (fd *frontDoor) strict(at, path string, out any) {
	var raw json.RawMessage

	fd.mustAPI(at, http.MethodGet, path, nil, &raw)

	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()

	err := d.Decode(out)
	if err != nil {
		fd.t.Fatalf("%s: %s: %v: %s", at, path, err, raw)
	}
}

// judgeOldAPIs holds what v1 and v2 answer of every node, user and auth key to
// what v0 is held to.
func (fd *frontDoor) judgeOldAPIs(at string, nodes map[string]apiNode) {
	var (
		v1nodes struct{ Nodes []apiv1.Node }
		v1users struct{ Users []apiv1.User }
		v1keys  struct{ PreAuthKeys []apiv1.PreAuthKey }
		v2nodes struct{ Devices []apiv2.Device }
		v2users struct{ Users []apiv2.User }
		v2keys  struct{ Keys []apiv2.Key }
	)

	asked := statemodel.Window{From: time.Now()}

	fd.strict(at, "/api/v1/node", &v1nodes)
	fd.strict(at, "/api/v2/tailnet/-/devices?fields=all", &v2nodes)
	fd.strict(at, "/api/v1/user", &v1users)
	fd.strict(at, "/api/v2/tailnet/-/users", &v2users)
	fd.strict(at, "/api/v1/preauthkey", &v1keys)
	fd.strict(at, "/api/v2/tailnet/-/keys?all=true", &v2keys)

	asked.To = time.Now()

	var settings apiv2.TailnetSettings

	fd.strict(at, settingsPath, &settings)

	if settings != fd.settings() {
		fd.t.Fatalf("%s: the settings are %+v, not %+v", at, settings, fd.settings())
	}

	owns := map[uint][]apiNode{}
	wants := map[string]v1NodeWant{}

	for id, n := range nodes {
		n.asked = asked
		w := v1NodeWant{apiNode: n}

		if n.life.AuthKey != 0 {
			w.key = fd.v1Key(strconv.FormatUint(n.life.AuthKey, 10))
		}

		wants[id] = w

		if !n.n.Tagged() {
			owns[n.n.User] = append(owns[n.n.User], n)
		}
	}

	judgeAll(fd, at, "v1 node", &v1NodeFields, v1nodes.Nodes, wants,
		func(a *apiv1.Node) string { return a.ID })
	judgeAll(fd, at, "v2 device", &v2DeviceFields, v2nodes.Devices, wants,
		func(a *apiv2.Device) string { return a.ID })

	v1u, v2u := map[string]apiUser{}, map[string]v2UserWant{}

	for _, u := range fd.w.Topology.Users {
		w := apiUser{u: u, asked: asked}
		if c, ok := fd.userMade[u.ID]; ok {
			w.created = &c
		}

		v1u[uid(u.ID)] = w
		v2u[uid(u.ID)] = v2UserWant{apiUser: w, owns: owns[u.ID]}
	}

	judgeAll(fd, at, "v1 user", &v1UserFields, v1users.Users, v1u,
		func(a *apiv1.User) string { return a.ID })
	judgeAll(fd, at, "v2 user", &v2UserFields, v2users.Users, v2u,
		func(a *apiv2.User) string { return a.ID })

	v1k, v2k := map[string]v1KeyWant{}, map[string]v1KeyWant{}

	for id, k := range fd.authKeys {
		w := fd.v1Key(id)

		if !k.gone {
			v1k[id] = *w

			if k.valid() {
				v2k[id] = *w
			}
		}
	}

	judgeAll(fd, at, "v1 auth key", &v1KeyFields, v1keys.PreAuthKeys, v1k,
		func(a *apiv1.PreAuthKey) string { return a.ID })

	// The case's OAuth clients are listed beside the auth keys.
	auth := slices.DeleteFunc(
		v2keys.Keys,
		func(k apiv2.Key) bool { return k.KeyType == "client" },
	)
	judgeAll(fd, at, "v2 auth key", &v2KeyFields, auth, v2k,
		func(a *apiv2.Key) string { return a.ID })
}

// judgeAll holds a list to the wants by ID, one for one.
func judgeAll[H, W any](
	fd *frontDoor,
	at, what string,
	f *statemodel.Fields[*H, W],
	have []H,
	want map[string]W,
	id func(*H) string,
) {
	if len(have) != len(want) {
		fd.t.Fatalf(
			"%s: %d of %s listed, the model has %d",
			at,
			len(have),
			what,
			len(want),
		)
	}

	for i := range have {
		a := &have[i]

		w, ok := want[id(a)]
		if !ok {
			fd.t.Fatalf("%s: %s %s is listed, and the model has none", at, what, id(a))
		}

		if d := f.Diff(a, w); d != "" {
			fd.t.Fatalf("%s: %s %s: %s", at, what, id(a), d)
		}

		if !fd.run.seen[what] {
			fd.sees(what, f.Blind(a, w, time.Time{}))
		}
	}
}

// TestEveryOldAPIFieldIsJudged fails when a field of a v1 or v2 answer has no
// rule here and no reason to have none.
func TestEveryOldAPIFieldIsJudged(t *testing.T) {
	for name, f := range map[string]interface {
		Unjudged() ([]string, []string)
	}{
		"v1 Node": &v1NodeFields, "v1 NodePreAuthKey": &v1NodeKeyFields, "v1 User": &v1UserFields,
		"v1 PreAuthKey": &v1KeyFields, "v2 Device": &v2DeviceFields, "v2 User": &v2UserFields,
		"v2 Key":         &v2KeyFields,
		"v0 OAuthClient": &v0ClientFields, "v2 Key of a client": &v2ClientFields,
	} {
		unjudged, stale := f.Unjudged()
		assert.Empty(t, unjudged, "%s: fields nobody judges", name)
		assert.Empty(t, stale, "%s: judged fields it does not have", name)
	}
}
