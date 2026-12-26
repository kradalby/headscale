package statemodel

import (
	"cmp"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
)

// entryWant is what a served entry is held to: the node the State stores,
// itself held to the model by [Stored], and the configuration.
type entryWant struct {
	l    Level
	cfg  *types.Config
	dns  types.DNSView
	nv   types.NodeView
	self bool
}

type entryRule = Rule[*tailcfg.Node, entryWant]

// entryFields hold an entry a client holds, its own or a peer's.
var entryFields = Fields[*tailcfg.Node, entryWant]{
	Rules: []entryRule{
		{
			[]string{"ID"},
			func(e *tailcfg.Node, w entryWant) string { return same("ID", e.ID, w.nv.ID().NodeID()) },
		},
		{
			[]string{"StableID"},
			func(e *tailcfg.Node, w entryWant) string {
				return same("stable ID", e.StableID, w.nv.ID().StableID())
			},
		},
		{
			[]string{"Name"},
			func(e *tailcfg.Node, w entryWant) string {
				fqdn, err := w.nv.GetFQDN(w.dns.BaseDomain())
				if err != nil {
					return fmt.Sprintf("no name: %v", err)
				}

				return same("name", e.Name, fqdn)
			},
		},
		{
			[]string{"User"},
			func(e *tailcfg.Node, w entryWant) string {
				return same("user", e.User, entryUser(w.nv, w.self))
			},
		},
		{
			[]string{"Key"},
			func(e *tailcfg.Node, w entryWant) string { return same("node key", e.Key, w.nv.NodeKey()) },
		},
		{
			[]string{"DiscoKey"},
			func(e *tailcfg.Node, w entryWant) string {
				return same("disco key", e.DiscoKey, w.nv.DiscoKey())
			},
		},
		{
			[]string{"KeyExpiry"},
			func(e *tailcfg.Node, w entryWant) string {
				// Never, while expiry is off (CHANGELOG #3707).
				want := time.Time{}
				if at, ok := w.nv.Expiry().GetOk(); ok && !w.nv.KeyExpiryDisabled() {
					want = at.UTC()
				}

				if e.KeyExpiry.Equal(want) {
					return ""
				}

				return differs("key expiry", e.KeyExpiry, want)
			},
		},
		{
			[]string{"Endpoints", "HomeDERP"},
			func(e *tailcfg.Node, w entryWant) string {
				endpoints, derp := w.nv.Endpoints().AsSlice(), tailcfg.DERPRegionID(0)
				if hi := w.nv.Hostinfo(); hi.Valid() && hi.NetInfo().Valid() {
					derp = hi.NetInfo().PreferredDERP()
				}

				// An expired peer is not to be reached.
				if !w.self && w.nv.ExpiryApplied() {
					endpoints, derp = nil, 0
				}

				d := same("home DERP", e.HomeDERP, derp)
				if !slices.Equal(e.Endpoints, endpoints) {
					d = all(d, differs("endpoints", e.Endpoints, endpoints))
				}

				return d
			},
		},
		{
			[]string{"Hostinfo"},
			entryHostinfoDiff,
		},
		{
			[]string{"Created"},
			func(e *tailcfg.Node, w entryWant) string {
				if e.Created.Equal(w.nv.CreatedAt()) {
					return ""
				}

				return differs("created", e.Created, w.nv.CreatedAt())
			},
		},
		{
			[]string{"Cap"},
			func(e *tailcfg.Node, w entryWant) string {
				// A peer's entry carries the version the peer speaks, its own
				// none.
				want := w.nv.CapVer()
				if w.self {
					want = 0
				}

				return same("capability version", e.Cap, want)
			},
		},
		{
			[]string{"Tags"},
			func(e *tailcfg.Node, w entryWant) string {
				if slices.Equal(e.Tags, w.nv.Tags().AsSlice()) {
					return ""
				}

				return differs("tags", e.Tags, w.nv.Tags().AsSlice())
			},
		},
		{
			[]string{"LastSeen", "Online"},
			func(e *tailcfg.Node, w entryWant) string {
				if w.self {
					// An own entry says neither.
					return all(
						same("online", e.Online == nil, true),
						same("last seen", e.LastSeen == nil, true),
					)
				}

				// An expired peer that still polls shows online (CHANGELOG
				// #3619: "Connected expired peers can appear online").
				d := same(
					"online",
					deref(e.Online),
					w.nv.IsOnline().Get() ||
						w.nv.ExpiryApplied() && w.nv.ActiveSessions() > 0,
				)
				if e.LastSeen != nil && e.LastSeen.IsZero() {
					d = all(d, "last seen the zero time")
				}

				return all(d, lastSeenDiff(w.l, e.View(), false))
			},
		},
		{
			[]string{"MachineAuthorized"},
			func(e *tailcfg.Node, w entryWant) string {
				// No peer entry of a SaaS capture carries it
				// (servertest/testdata/steps); an own entry says whether the
				// device waits.
				return same(
					"machine authorized",
					e.MachineAuthorized,
					w.self && w.nv.Approved(),
				)
			},
		},
		{
			[]string{"CapMap"},
			entryCapsDiff,
		},
		{
			[]string{"Expired"},
			func(e *tailcfg.Node, w entryWant) string {
				// An own entry leaves it to its key expiry.
				return same("expired", e.Expired, !w.self && w.nv.ExpiryApplied())
			},
		},
	},
	Elsewhere: map[string]string{
		"Addresses":     "policymodel.Held.peers",
		"AllowedIPs":    "policymodel.Held.routes",
		"PrimaryRoutes": "policymodel.Held.peers and routes",
	},
	Empty: []string{
		// No client of a headscale tailnet is told of them.
		"Sharer",
		"KeySignature",
		"LegacyDERPString",
		"Capabilities",
		"UnsignedPeerAPIOnly",
		"DataPlaneAuditLogID",
		"SelfNodeV4MasqAddrForThisPeer",
		"SelfNodeV6MasqAddrForThisPeer",
		"IsWireGuardOnly",
		"IsJailed",
		"ExitNodeDNSResolvers",
		"StableTailnetID",
		// Nor of a peer's machine key: no entry carries one.
		"Machine",
	},
	Open: map[string]string{
		"ComputedName":            "the client's own, made of Name",
		"ComputedNameWithHost":    "the client's own, made of Name and Hostinfo",
		"computedHostIfDifferent": "the client's own",
	},
}

// entryUser is the user an entry belongs to: its owner; the tagged devices'
// for a tagged peer; a user of its own for a tagged node itself, so that it
// tells itself from its tagged peers.
func entryUser(nv types.NodeView, self bool) tailcfg.UserID {
	switch {
	case nv.IsTagged() && self:
		//nolint:gosec // small
		return tailcfg.UserID(types.TaggedDevicesUserID) + 1 + tailcfg.UserID(nv.ID())
	case nv.IsTagged():
		return tailcfg.UserID(types.TaggedDevicesUserID)
	}

	return tailcfg.UserID(nv.UserID().Get()) //nolint:gosec // small
}

// entryHostinfoDiff holds what an entry says of its node's host to what the
// node reported, less what stays with the server (CHANGELOG #3619: "Peer
// Hostinfo contains hostname, OS, services except peerapi-dns-proxy, SSH
// host keys, and AppConnector. Self Hostinfo contains hostname, requested
// tags, advertised routes, and services").
func entryHostinfoDiff(e *tailcfg.Node, w entryWant) string {
	hi := w.nv.Hostinfo()
	if !hi.Valid() || !e.Hostinfo.Valid() {
		return same("a hostinfo", e.Hostinfo.Valid(), hi.Valid())
	}

	stored := hi.AsStruct()
	want := &tailcfg.Hostinfo{Hostname: stored.Hostname, Services: stored.Services}

	if w.self {
		want.RequestTags, want.RoutableIPs = stored.RequestTags, stored.RoutableIPs
	} else {
		want.OS, want.SSH_HostKeys = stored.OS, stored.SSH_HostKeys
		want.Services = slices.DeleteFunc(
			slices.Clone(want.Services),
			func(s tailcfg.Service) bool { return s.Proto == tailcfg.PeerAPIDNS },
		)

		if stored.AppConnector.EqualBool(true) {
			want.AppConnector.Set(true)
		}
	}

	return same(
		"hostinfo",
		policymodel.JSON(e.Hostinfo.AsStruct()),
		policymodel.JSON(want),
	)
}

// entryCapsDiff holds the capabilities an entry carries that no policy
// grants: a peer's carries only its source stamps and, for an approved exit
// node, the exit-node suggestion, none with values; an own entry the
// baseline ones, headscale having no user roles. What the policy grants
// beside is held by policymodel.Held.stamps and baseline.
func entryCapsDiff(e *tailcfg.Node, w entryWant) string {
	if !w.self {
		for _, c := range slices.Sorted(maps.Keys(e.CapMap)) {
			if n := len(e.CapMap[c]); n > 0 {
				return fmt.Sprintf(
					"capability %s with %d values, a peer's entry carries none",
					c,
					n,
				)
			}

			if c != nodecap.SuggestExitNode &&
				!strings.Contains(
					string(c),
					strings.TrimPrefix(policymodel.StampPrefix, "https://"),
				) {
				return fmt.Sprintf(
					"capability %s, which a peer's entry does not carry",
					c,
				)
			}
		}

		return ""
	}

	_, certDomain := w.nv.CertDomain(w.dns)

	d := all(
		same("the SSH capability", e.CapMap.Contains(nodecap.SSH), true),
		same(
			"the SSH environment capability",
			e.CapMap.Contains(nodecap.SSHEnvironmentVariables),
			true,
		),
		same(
			"file sharing",
			e.CapMap.Contains(nodecap.FileSharing),
			w.cfg.Taildrop.Enabled,
		),
		same("HTTPS", e.CapMap.Contains(nodecap.HTTPS), certDomain),
	)

	want := tailcfg.RawMessage(strconv.FormatBool(w.cfg.AutoUpdate.Enabled))
	if got := e.CapMap[nodecap.DefaultAutoUpdate]; len(got) != 1 || got[0] != want {
		d = all(d, differs("default auto-update", got, want))
	}

	return d
}

// MapWant is what a node's first map is held to, beside its entries, filter
// and SSH rules.
type MapWant struct {
	Cfg   *types.Config
	World policymodel.World
	Node  policymodel.Node
	// Name is the label of a node's MagicDNS name, by ID.
	Name func(types.NodeID) string
	// Peers are the peers it is shown.
	Peers []types.NodeID
	// Records are the extra DNS records in force; DERP the DERP map.
	Records []tailcfg.DNSRecord
	DERP    *tailcfg.DERPMap
}

// mapFields hold the first map of a node's session, which every held map is
// in turn held to (policymodel.NetmapDiff).
var mapFields = Fields[*tailcfg.MapResponse, MapWant]{
	Rules: []Rule[*tailcfg.MapResponse, MapWant]{
		{
			[]string{"DERPMap"},
			func(m *tailcfg.MapResponse, w MapWant) string {
				return same(
					"DERP map",
					policymodel.JSON(policymodel.ScoredRelays(m.DERPMap)),
					policymodel.JSON(policymodel.ScoredRelays(w.DERP)),
				)
			},
		},
		{
			[]string{"DNSConfig"},
			func(m *tailcfg.MapResponse, w MapWant) string {
				if m.DNSConfig == nil {
					return "no DNS configuration"
				}

				if d := dnsFields.Diff(m.DNSConfig, w); d != "" {
					return "DNS: " + d
				}

				return ""
			},
		},
		{
			[]string{"Domain"},
			func(m *tailcfg.MapResponse, w MapWant) string {
				u, err := url.Parse(w.Cfg.ServerURL)
				if err != nil {
					return err.Error()
				}

				return same("domain", m.Domain, u.Hostname())
			},
		},
		{
			[]string{"CollectServices"},
			func(m *tailcfg.MapResponse, _ MapWant) string {
				return same("collect services", string(m.CollectServices), "false")
			},
		},
		{
			[]string{"Debug"},
			func(m *tailcfg.MapResponse, w MapWant) string {
				// logtail.enabled: off, clients are told to keep their logs.
				var want *tailcfg.Debug
				if !w.Cfg.LogTail.Enabled {
					want = &tailcfg.Debug{DisableLogTail: true}
				}

				return same("debug", policymodel.JSON(m.Debug), policymodel.JSON(want))
			},
		},
		{
			[]string{"UserProfiles"},
			profilesDiff,
		},
		{
			[]string{"Node", "Peers"},
			func(m *tailcfg.MapResponse, w MapWant) string {
				// The entries are held as the client reads them ([Served],
				// policymodel.Held); this is what it does not show.
				if m.Node == nil || m.Node.ID != w.Node.ID.NodeID() ||
					len(m.Peers) != len(w.Peers) {
					return fmt.Sprintf(
						"an entry of its own and %d peers, the model %d",
						len(m.Peers),
						len(w.Peers),
					)
				}

				for _, e := range append([]*tailcfg.Node{m.Node}, m.Peers...) {
					if s := reflect.ValueOf(e).
						Elem().
						FieldByName("LegacyDERPString").
						String(); s != "" {
						return fmt.Sprintf("n%d with the legacy DERP string %q", e.ID, s)
					}

					// Only an offline peer shows when it was last seen (SaaS
					// captures, servertest/testdata/steps).
					if deref(e.Online) && e.LastSeen != nil {
						return fmt.Sprintf("online n%d last seen %s", e.ID, e.LastSeen)
					}
				}

				return ""
			},
		},
	},
	Elsewhere: map[string]string{
		"PacketFilters": "policymodel.Held.filter",
		"SSHPolicy":     "policymodel.Held.ssh",
	},
	Empty: []string{
		// A first map is whole: it says no change of what came before.
		"KeepAlive",
		"PeersChanged",
		"PeersRemoved",
		"PeersChangedPatch",
		"PeerSeenChange",
		"OnlineChange",
		"PacketFilter",
		// Nothing asks the client for anything here: no ping, no client
		// update, no message.
		"PingRequest",
		"PopBrowserURL",
		"Health",
		"DisplayMessages",
		"ControlDialPlan",
		"ClientVersion",
		// What headscale has not: map session handles, tailnet lock, flow
		// logs.
		"MapSessionHandle",
		"Seq",
		"TKAInfo",
		"DomainDataPlaneAuditLogID",
		"DeprecatedDefaultAutoUpdate",
	},
	Open: map[string]string{
		"ControlTime": "the moment it was rendered; mapper.FirstMapForTest cuts it",
	},
}

// FirstMap is how m, the first map of a session, differs from w, or "".
func FirstMap(m *tailcfg.MapResponse, w MapWant) string { return mapFields.Diff(m, w) }

// profilesDiff holds the profiles a client is given: its own user's and its
// peers' owners', no others, each as the user is shown (v0 User.loginName:
// "the email, else the name, else the provider ID"; displayName, else that).
func profilesDiff(m *tailcfg.MapResponse, w MapWant) string {
	want := map[tailcfg.UserID]tailcfg.UserProfile{}

	add := func(n policymodel.Node, self bool) {
		if n.Tagged() {
			p := types.TaggedDevices.TailscaleUserProfile()
			want[p.ID] = p

			if self {
				id := p.ID + 1 + tailcfg.UserID(n.ID) //nolint:gosec // small
				name := w.Name(n.ID)
				login := name

				if d := w.Cfg.DNSConfig.BaseDomain; d != "" {
					login += "." + d
				}

				want[id] = tailcfg.UserProfile{
					ID:          id,
					LoginName:   login,
					DisplayName: name,
				}
			}

			return
		}

		u, _ := w.World.Topology.User(n.User)
		id := tailcfg.UserID(u.ID) //nolint:gosec // small
		login := cmp.Or(u.Email, u.Name, u.Provider, strconv.FormatUint(uint64(u.ID), 10))
		want[id] = tailcfg.UserProfile{
			ID:            id,
			LoginName:     login,
			DisplayName:   cmp.Or(u.DisplayName, login),
			ProfilePicURL: u.Picture,
		}
	}

	add(w.Node, true)

	for _, id := range w.Peers {
		if n, ok := w.World.Topology.Node(id); ok {
			add(n, false)
		}
	}

	wants := make([]tailcfg.UserProfile, 0, len(want))
	for _, id := range slices.Sorted(maps.Keys(want)) {
		wants = append(wants, want[id])
	}

	if have := policymodel.JSON(m.UserProfiles); have != policymodel.JSON(wants) {
		return differs("profiles", have, policymodel.JSON(wants))
	}

	return ""
}

// dnsFields hold the DNS configuration of a map to the server's and to the
// node (docs/ref/configuration-options.md, "dns"). A waiting device is given
// none.
var dnsFields = Fields[*tailcfg.DNSConfig, MapWant]{
	Rules: []Rule[*tailcfg.DNSConfig, MapWant]{
		{
			[]string{"Resolvers", "FallbackResolvers"},
			func(d *tailcfg.DNSConfig, w MapWant) string {
				var over, fall []string

				switch {
				case w.Node.Pending:
				case w.Cfg.DNSConfig.OverrideLocalDNS:
					over = w.Cfg.DNSConfig.Nameservers.Global
				default:
					fall = w.Cfg.DNSConfig.Nameservers.Global
				}

				var have [2][]string

				for _, r := range d.Resolvers {
					have[0] = append(have[0], r.Addr)
				}

				for _, r := range d.FallbackResolvers {
					have[1] = append(have[1], r.Addr)
				}

				return same(
					"resolvers",
					policymodel.JSON(have),
					policymodel.JSON([2][]string{nonEmpty(over), nonEmpty(fall)}),
				)
			},
		},
		{
			[]string{"Routes"},
			func(d *tailcfg.DNSConfig, w MapWant) string {
				split := w.Cfg.DNSConfig.Nameservers.Split
				if w.Node.Pending {
					split = nil
				}

				have, want := slices.Sorted(
					maps.Keys(d.Routes),
				), slices.Sorted(
					maps.Keys(split),
				)
				if slices.Equal(have, want) {
					return ""
				}

				return differs("split DNS", have, want)
			},
		},
		{
			[]string{"Domains"},
			func(d *tailcfg.DNSConfig, w MapWant) string {
				var want []string

				if c := w.Cfg.DNSConfig; !w.Node.Pending {
					if c.MagicDNS {
						want = append(want, c.BaseDomain)
					}

					want = append(want, c.SearchDomains...)
				}

				if slices.Equal(d.Domains, want) {
					return ""
				}

				return differs("search domains", d.Domains, want)
			},
		},
		{
			[]string{"Proxied"},
			func(d *tailcfg.DNSConfig, w MapWant) string {
				return same(
					"MagicDNS",
					d.Proxied,
					w.Cfg.DNSConfig.MagicDNS && !w.Node.Pending,
				)
			},
		},
		{
			[]string{"CertDomains"},
			func(d *tailcfg.DNSConfig, w MapWant) string {
				// dns.certificates: nodes get certificates "for their MagicDNS
				// names"; not for a name an extra record answers for.
				var want []string

				if c := w.Cfg.DNSConfig; c.Certificates.Enabled && c.MagicDNS &&
					!w.Node.Pending {
					name := w.Name(w.Node.ID) + "." + c.BaseDomain
					if !slices.ContainsFunc(
						w.Records,
						func(r tailcfg.DNSRecord) bool { return r.Name == name || strings.HasSuffix(r.Name, "."+name) },
					) {
						want = []string{name}
					}
				}

				if slices.Equal(d.CertDomains, want) {
					return ""
				}

				return differs("certificate domains", d.CertDomains, want)
			},
		},
		{
			[]string{"ExtraRecords"},
			func(d *tailcfg.DNSConfig, w MapWant) string {
				want := w.Records
				if w.Node.Pending {
					want = nil
				}

				return same(
					"extra records",
					policymodel.JSON(sortedRecords(d.ExtraRecords)),
					policymodel.JSON(sortedRecords(want)),
				)
			},
		},
		{
			[]string{"ExitNodeFilteredSet"},
			func(d *tailcfg.DNSConfig, w MapWant) string {
				// An exit node answers no client for the tailnet's names.
				var want []string
				if c := w.Cfg.DNSConfig; c.MagicDNS && !w.Node.Pending {
					want = []string{"." + strings.ToLower(c.BaseDomain)}
				}

				if slices.Equal(d.ExitNodeFilteredSet, want) {
					return ""
				}

				return differs("names an exit node keeps", d.ExitNodeFilteredSet, want)
			},
		},
	},
	Empty: []string{"Nameservers", "TempCorpIssue13969"},
}

// ServedBlind are the fields of entry e that could change with [Served] and
// everything it holds silent.
func ServedBlind(l Level, cfg *types.Config, e *tailcfg.Node, self bool) []string {
	snap := l.State().Snapshot()
	nv, _ := snap.GetNode(types.NodeID(e.ID)) //nolint:gosec // small

	return entryFields.Blind(
		e,
		entryWant{l: l, cfg: cfg, dns: snap.DNS(), nv: nv, self: self},
		time.Now(),
	)
}

// FirstMapBlind are the fields of m and of its DNS configuration that could
// change with [FirstMap] silent.
func FirstMapBlind(m *tailcfg.MapResponse, w MapWant) []string {
	return append(
		mapFields.Blind(m, w, time.Time{}),
		dnsFields.Blind(m.DNSConfig, w, time.Time{})...)
}

func nonEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}

	return s
}

func sortedRecords(rs []tailcfg.DNSRecord) []tailcfg.DNSRecord {
	return slices.SortedFunc(slices.Values(rs), func(a, b tailcfg.DNSRecord) int {
		return cmp.Or(
			cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Type, b.Type),
			cmp.Compare(a.Value, b.Value),
		)
	})
}
