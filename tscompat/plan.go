package tscompat

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	apiv0 "github.com/juanfont/headscale/hscontrol/api/headscale/v0"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
)

// Plan is the import of a tailnet: the body of `POST /import`, made field by
// field from the snapshot. It is the one mapping from Tailscale to Headscale;
// Verify checks the policy against the tailnet it leaves.
//
// What it leaves out, the matrix reports as Lost, by the same predicates:
// shared users, and ephemeral and external devices.
func Plan(s *Snapshot) clientv0.ImportBody {
	body := clientv0.ImportBody{
		Users: []clientv0.ImportUserBody{},
		Nodes: []clientv0.ImportNodeBody{},
	}

	for _, u := range importedUsers(s) {
		body.Users = append(body.Users, importUser(u))
	}

	if strings.TrimSpace(s.Policy) != "" {
		body.Policy = new(s.Policy)
	}

	owners := ownerNames(s)
	for _, d := range importedDevices(s) {
		body.Nodes = append(body.Nodes, importNode(d, owners))
	}

	return body
}

// importUser is a Tailscale user as a Headscale user. The policy names users
// by login, and Headscale resolves `alice@example.com` by email, else by
// name; with the login as email, or as name when it is no email, the policy
// resolves as it is written.
func importUser(u User) clientv0.ImportUserBody {
	return clientv0.ImportUserBody{
		Name:          userName(u.LoginName),
		DisplayName:   u.DisplayName,
		Email:         loginEmail(u.LoginName),
		ProfilePicUrl: u.ProfilePicURL,
	}
}

// importNode is a Tailscale device as a Headscale node, its owner named
// by owners.
func importNode(d Device, owners map[string]string) clientv0.ImportNodeBody {
	ipv4, ipv6 := addresses(d.Addresses)

	return clientv0.ImportNodeBody{
		// A client that moves without a restart refuses a peer whose key
		// it knows under another ID; for one Headscale cannot keep the
		// server picks, as device.id-lost says.
		Id:         numericID(d.ID),
		StableId:   stableID(d.NodeID),
		MachineKey: d.MachineKey,
		NodeKey:    d.NodeKey,
		// name is the MagicDNS FQDN; Headscale keeps the label and adds its
		// own base_domain.
		Name:     label(d.Name),
		Hostname: d.Hostname,
		Ipv4:     ipv4,
		Ipv6:     ipv6,
		// A tagged device names the user who tagged it; tags own it.
		User:           owner(d, owners),
		Tags:           orEmpty(d.Tags),
		ApprovedRoutes: orEmpty(d.EnabledRoutes),
		// The server's policy check judges routes as announced, as verify
		// does; an approval alone does not serve.
		AnnouncedRoutes: new(orEmpty(d.AdvertisedRoutes)),
		// Tailscale sends year 1 for "never"; Headscale reads none as never.
		Expiry:            timeOrNil(d.Expires),
		KeyExpiryDisabled: d.KeyExpiryDisabled,
		Created:           timeOf(d.Created),
		Approved:          d.Authorized,
	}
}

// The users and devices an import leaves out. Their rows are Lost, and
// TestPlanLeavesOutWhatIsLost holds the two together.

// sharedUser is a user of another tailnet: Headscale has no sharing.
func sharedUser(u User) bool { return u.Type == "shared" }

// ephemeralDevice would be deleted by Headscale before its client returns.
func ephemeralDevice(d Device) bool { return d.IsEphemeral }

// externalDevice belongs to another tailnet: Headscale has no sharing.
func externalDevice(d Device) bool { return d.IsExternal }

func importedUser(u User) bool { return !sharedUser(u) }

func importedDevice(d Device) bool { return !ephemeralDevice(d) && !externalDevice(d) }

// importedUsers are the users of s the import makes, in the order of its body.
func importedUsers(s *Snapshot) []User {
	return slices.DeleteFunc(
		slices.Clone(s.Users),
		func(u User) bool { return !importedUser(u) },
	)
}

// importedDevices are the devices of s the import makes, in the order of its
// body.
func importedDevices(s *Snapshot) []Device {
	return slices.DeleteFunc(
		slices.Clone(s.Devices),
		func(d Device) bool { return !importedDevice(d) },
	)
}

// providerLogin is a login of GitHub or a passkey, which looks like an email
// and is none.
func providerLogin(login string) bool {
	return strings.HasSuffix(login, "@github") || strings.HasSuffix(login, "@passkey")
}

// loginEmail is the login as an email address, or "" for a login that is
// none: a provider login, or a Headscale user name crawled from Headscale.
func loginEmail(login string) string {
	if providerLogin(login) || types.ValidateEmail(login) != nil {
		return ""
	}

	return login
}

// userName is the Headscale name of a login: the login, or for an email
// that is no valid name, such as one with a '+', the login with '_' for
// each character a name cannot hold, less those a name cannot start with.
// Two logins can get one name that way; the row user.login-name-clash
// blocks those.
func userName(login string) string {
	if types.ValidateUsername(login) == nil || loginEmail(login) == "" {
		return login
	}

	name := strings.Map(func(r rune) rune {
		// After a letter, a character is valid when the two are a name.
		if types.ValidateUsername("a"+string(r)) != nil {
			return '_'
		}

		return r
	}, login)

	return strings.TrimLeftFunc(name, func(r rune) bool {
		return types.ValidateUsername(string(r)+"a") != nil
	})
}

var decimal = regexp.MustCompile(`^[1-9][0-9]*$`)

// numericID is id when it has the form of a node ID, else "". One too high
// for Headscale stays, so that the import refuses it.
func numericID(id string) string {
	if !decimal.MatchString(id) {
		return ""
	}

	return id
}

// stableID is id when Headscale can keep it, else "": one of only digits
// reads as a node ID, and a Headscale source gives its node ID, which the
// node keeps as its ID.
func stableID(id string) string {
	if types.ValidateStableID(id) != nil {
		return ""
	}

	return id
}

// ownerNames are the names of the users the import makes, by login.
func ownerNames(s *Snapshot) map[string]string {
	names := map[string]string{}
	for _, u := range importedUsers(s) {
		names[u.LoginName] = userName(u.LoginName)
	}

	return names
}

// owner is the name of the user that owns d, as [importUser] names it. A
// login the import makes no user of stays as it is, never renamed onto the
// user another login is named as; [refused] blocks it.
func owner(d Device, owners map[string]string) string {
	if len(d.Tags) > 0 {
		return ""
	}

	if name, ok := owners[d.User]; ok {
		return name
	}

	return d.User
}

func label(fqdn string) string {
	l, _, _ := strings.Cut(fqdn, ".")

	return l
}

// addresses are the first IPv4 and IPv6 of addrs, "" when none.
func addresses(addrs []string) (string, string) {
	var v4, v6 string

	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)

		switch {
		case err != nil:
		case ip.Is4() && v4 == "":
			v4 = a
		case ip.Is6() && v6 == "":
			v6 = a
		}
	}

	return v4, v6
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}

	return s
}

// timeOf is an RFC 3339 time of the API; the zero time when it is none.
func timeOf(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)

	return t
}

func timeOrNil(s string) *time.Time {
	t := timeOf(s)
	if t.Year() <= 1 {
		return nil
	}

	return &t
}

// tailnetAfter is the users and nodes body makes, as the server makes them,
// for a check of the policy without a server. A node owned by a user names
// no user of body when the body is wrong; the server refuses that body.
func tailnetAfter(body clientv0.ImportBody) (types.Users, types.Nodes) {
	users := make(types.Users, len(body.Users))
	for i, u := range body.Users {
		users[i] = types.User{
			ID:          uint(i + 1), //nolint:gosec // bounded by the body
			Name:        u.Name,
			DisplayName: u.DisplayName,
			Email:       u.Email,
		}
	}

	nodes := make(types.Nodes, len(body.Nodes))
	for i, n := range body.Nodes {
		node := &types.Node{
			ID:        types.NodeID(i + 1), //nolint:gosec // bounded by the body
			Hostname:  n.Hostname,
			GivenName: n.Name,
			Tags:      n.Tags,
		}

		v4, err := netip.ParseAddr(n.Ipv4)
		if err == nil {
			node.IPv4 = &v4
		}

		v6, err := netip.ParseAddr(n.Ipv6)
		if err == nil {
			node.IPv6 = &v6
		}

		node.ApprovedRoutes = routes(n.ApprovedRoutes)
		// As apiv0 approves them: one exit prefix approves both.
		if slices.ContainsFunc(node.ApprovedRoutes, tsaddr.IsExitRoute) {
			node.ApprovedRoutes = append(
				node.ApprovedRoutes,
				tsaddr.AllIPv4(),
				tsaddr.AllIPv6(),
			)
			slices.SortFunc(node.ApprovedRoutes, netip.Prefix.Compare)
			node.ApprovedRoutes = slices.Compact(node.ApprovedRoutes)
		}

		// A route serves once its router, back, announces it again, as it
		// did on the tailnet; an approval it no longer announces serves
		// nothing. As the server reads them: announcements as given, and
		// left out, the approvals.
		announced := node.ApprovedRoutes
		if n.AnnouncedRoutes != nil {
			announced = routes(*n.AnnouncedRoutes)
		}

		node.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: announced}

		if j := slices.IndexFunc(
			users,
			func(u types.User) bool { return u.Name == n.User },
		); n.User != "" && j >= 0 {
			node.User = &users[j]
			node.UserID = &users[j].ID
		}

		nodes[i] = node
	}

	return users, nodes
}

// routes are the prefixes of rs that parse.
func routes(rs []string) []netip.Prefix {
	var out []netip.Prefix

	for _, r := range rs {
		p, err := netip.ParsePrefix(r)
		if err == nil {
			out = append(out, p)
		}
	}

	return out
}

// importLocation is a field of an import as the server names it:
// body.nodes[2].ipv4.
var importLocation = regexp.MustCompile(`^body\.(nodes|users)\[(\d+)\]\.?(.*)$`)

// refused finds the fields of the import of s that the server refuses
// before it reads its own state, of the users or else of the nodes, by the
// server's own check: verify then blocks what the import would. A user's
// name is user.login-name-clash's, which says why.
func refused(users bool) Detector {
	return func(s *Snapshot) []Use {
		b, err := json.Marshal(Plan(s))
		if err != nil {
			return []Use{{Where: "import", What: err.Error()}}
		}

		errs, err := apiv0.CheckImport(b)
		if err != nil {
			return []Use{{Where: "import", What: err.Error()}}
		}

		us, ds := importedUsers(s), importedDevices(s)
		owners := ownerNames(s)

		// A name user.login-name-clash already blocks, with why.
		clashed := map[string]bool{}
		for _, u := range renamed(true)(s) {
			clashed[u.Where] = true
		}

		var uses []Use

		// The server's error names a user of the body; this one, the login.
		unowned := map[int]bool{}

		for i, d := range ds {
			if _, ok := owners[d.User]; !users && !ok && len(d.Tags) == 0 {
				unowned[i] = true

				what := "user " + d.User + " is no user the import makes"
				if d.User == "" {
					what = "it has neither user nor tags"
				}

				uses = append(uses, Use{Where: "device " + deviceName(d), What: what})
			}
		}

		if !users {
			// The body holds a time, so the server never sees one that
			// does not parse.
			for _, d := range ds {
				for _, t := range []struct{ field, value string }{
					{"created", d.Created},
					{"expires", d.Expires},
				} {
					_, err := time.Parse(time.RFC3339, t.value)
					if t.value != "" && err != nil {
						uses = append(uses, Use{
							Where: "device " + deviceName(d),
							What:  t.field + " " + t.value + " is not an RFC 3339 time",
						})
					}
				}
			}
		}

		for _, e := range errs {
			m := importLocation.FindStringSubmatch(e.Location)
			if m == nil {
				// The whole body, or the policy, which policyCheck judges.
				if !users && !strings.HasPrefix(e.Location, "body.policy") {
					uses = append(uses, Use{
						Where: "import",
						What:  strings.TrimSpace(e.Location + " " + e.Message),
					})
				}

				continue
			}

			i, _ := strconv.Atoi(m[2])
			what := m[3] + " " + e.Message

			switch {
			case users && m[1] == "users" && i < len(us):
				where := "user " + us[i].LoginName
				if m[3] != "name" || !clashed[where] {
					uses = append(uses, Use{Where: where, What: what})
				}
			case !users && m[1] == "nodes" && i < len(ds) && (!unowned[i] || m[3] != "user"):
				uses = append(uses, Use{Where: "device " + deviceName(ds[i]), What: what})
			}
		}

		return uses
	}
}
