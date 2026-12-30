package servertest

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	apiv0 "github.com/juanfont/headscale/hscontrol/api/headscale/v0"
	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"pgregory.net/rapid"
	"tailscale.com/net/tsaddr"
)

// The answers of API v0 held whole to the model: every node, user and auth
// key it lists, each field to what its description promises. A field no
// rule names must be absent or empty ([statemodel.Fields]).

// fdMicro is a time as v0 writes it: to the microsecond, truncated.
func fdMicro(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

// fdFiner is a time to ask for as an expiry, which every write cuts to t.
func fdFiner(t time.Time) time.Time { return t.Add(time.Microsecond - time.Nanosecond) }

// within is how have is outside [from, to] at v0's microsecond, or "".
func within(what string, have *time.Time, w statemodel.Window) string {
	if have != nil && !have.Before(fdMicro(w.From)) && !have.After(fdMicro(w.To)) {
		return ""
	}

	return fmt.Sprintf(
		"%s %v, the model between %s and %s",
		what,
		have,
		fdMicro(w.From),
		fdMicro(w.To),
	)
}

func sameJSON(what string, have, want any) string {
	if h, w := policymodel.JSON(have), policymodel.JSON(want); h != w {
		return fmt.Sprintf("%s %s, the model %s", what, h, w)
	}

	return ""
}

func join(diffs ...string) string {
	return strings.Join(
		slices.DeleteFunc(diffs, func(d string) bool { return d == "" }),
		"; ",
	)
}

// apiNode is what a v0 node is held to.
type apiNode struct {
	n       policymodel.Node
	built   *types.Node
	j       statemodel.Joined
	life    *statemodel.Life
	domain  string
	owner   policymodel.User
	creator policymodel.User
	// serving are the subnet routes the election gives it; unjudged those
	// it does not decide.
	serving, unjudged []netip.Prefix
	ended             *statemodel.Window
	asked             statemodel.Window
}

// loginName is what Headscale shows for u (v0 User.loginName).
func loginName(u policymodel.User) string {
	return cmp.Or(u.Email, u.Name, u.Provider, strconv.FormatUint(uint64(u.ID), 10))
}

func routeList(ps []netip.Prefix) []string {
	ps = slices.SortedFunc(slices.Values(ps), netip.Prefix.Compare)
	out := make([]string, 0, len(ps))

	for _, p := range slices.Compact(ps) {
		out = append(out, p.String())
	}

	return out
}

type nodeRule = statemodel.Rule[*apiv0.Node, apiNode]

var apiNodeFields = statemodel.Fields[*apiv0.Node, apiNode]{
	Rules: []nodeRule{
		{
			Fields: []string{"ID"},
			Diff:   func(a *apiv0.Node, w apiNode) string { return sameJSON("id", a.ID, w.n.ID.String()) },
		},
		{
			Fields: []string{"Name", "Hostname"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				return join(
					sameJSON("name", a.Name, w.life.Name),
					sameJSON("hostname", a.Hostname, w.life.Host.Hostname),
				)
			},
		},
		{
			Fields: []string{"FQDN"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				want := ""
				if w.domain != "" {
					want = w.life.Name + "." + w.domain
				}

				return sameJSON("fqdn", a.FQDN, want)
			},
		},
		{
			Fields: []string{"Owner"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				return sameJSON("owner", a.Owner, wantOwner(w.n.Tags, w.owner))
			},
		},
		{
			Fields: []string{"Addresses"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				want := make([]string, 0, len(w.n.Addrs()))
				for _, ip := range w.n.Addrs() {
					want = append(want, ip.String())
				}

				return sameJSON("addresses", a.Addresses, want)
			},
		},
		{
			Fields: []string{"ConnectedToControl"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				return sameJSON(
					"connectedToControl",
					a.ConnectedToControl,
					w.life.Sessions > 0,
				)
			},
		},
		{
			Fields: []string{"LastSeen"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				seen := w.life.Contact

				switch {
				case w.life.Sessions > 0:
					seen = w.asked
				case w.ended != nil && w.ended.From.After(seen.From):
					seen.From = w.ended.From
				}

				return within("lastSeen", a.LastSeen, seen)
			},
		},
		{
			Fields: []string{"Expiry", "Expired"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				e := w.life.Expiry
				if w.life.NoExpiry || !e.Set || e.OrNone && a.Expiry == nil {
					return join(
						sameJSON("expiry", a.Expiry, nil),
						sameJSON("expired", a.Expired, false),
					)
				}

				d := within("expiry", a.Expiry, e.At)

				// Decided by the clock, strictly after; inside the window or
				// the request either answer is right.
				switch {
				case w.asked.From.After(e.At.To):
					d = join(d, sameJSON("expired", a.Expired, true))
				case w.asked.To.Before(e.At.From):
					d = join(d, sameJSON("expired", a.Expired, false))
				}

				return d
			},
		},
		{
			Fields: []string{"Created"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				return within("created", &a.Created, w.life.Created)
			},
		},
		{
			Fields: []string{"ClientVersion", "OS"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				short, _, _ := strings.Cut(w.life.Host.IPNVersion, "-")

				return join(
					sameJSON("clientVersion", a.ClientVersion, short),
					sameJSON("os", a.OS, w.life.Host.OS),
				)
			},
		},
		{
			Fields: []string{"EnabledRoutes", "AdvertisedRoutes"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				return join(
					sameJSON(
						"enabledRoutes",
						a.EnabledRoutes,
						routeList(w.built.ApprovedRoutes),
					),
					sameJSON(
						"advertisedRoutes",
						a.AdvertisedRoutes,
						routeList(w.built.Hostinfo.RoutableIPs),
					),
				)
			},
		},
		{
			Fields: []string{"ServingRoutes"},
			Diff:   servingDiff,
		},
		{
			Fields: []string{"Ephemeral", "Approved"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				return join(
					sameJSON("ephemeral", a.Ephemeral, w.j.Ephemeral),
					sameJSON("approved", a.Approved, !w.n.Pending),
				)
			},
		},
		{
			Fields: []string{"RegisterMethod"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				want := w.j.Method
				if want == util.RegisterMethodAuthKey {
					want = "authKey"
				}

				return sameJSON("registerMethod", a.RegisterMethod, want)
			},
		},
		{
			Fields: []string{"AuthKeyID"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				var want *string
				if w.life.AuthKey != 0 {
					want = new(strconv.FormatUint(w.life.AuthKey, 10))
				}

				return sameJSON("authKeyId", a.AuthKeyID, want)
			},
		},
		{
			Fields: []string{"CreatedBy"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				var want *apiv0.UserReference
				if w.life.Login != 0 {
					want = &apiv0.UserReference{
						ID:        strconv.FormatUint(uint64(w.life.Login), 10),
						LoginName: loginName(w.creator),
					}
				}

				return sameJSON("createdBy", a.CreatedBy, want)
			},
		},
		{
			Fields: []string{"MachineKey", "NodeKey", "DiscoKey"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				return join(
					sameJSON("machineKey", a.MachineKey, w.life.Machine.String()),
					sameJSON("nodeKey", a.NodeKey, w.life.Node.String()),
					sameJSON("discoKey", a.DiscoKey, w.life.Disco.String()),
				)
			},
		},
		{
			Fields: []string{"Attributes"},
			Diff: func(a *apiv0.Node, w apiNode) string {
				// Where a client connects from its map requests tell.
				want := map[string]string{}
				if w.life.Address.IsValid() {
					want["ip:publicAddress"] = w.life.Address.String()
				}

				return sameJSON("attributes", a.Attributes, want)
			},
		},
		{
			Fields: []string{"Problems"},
			Diff: func(a *apiv0.Node, _ apiNode) string {
				return sameJSON("problems", a.Problems, []string{})
			},
		},
	},
	Elsewhere: map[string]string{"Revision": "frontDoor.revised, from read to read"},
	Open: map[string]string{
		"UpdateAvailable": "the server checks no client versions here (auto_update.check_client_versions): reach",
	},
}

func wantOwner(tags []int, u policymodel.User) *apiv0.UserOrTags {
	if len(tags) > 0 {
		return &apiv0.UserOrTags{Tags: slices.Sorted(slices.Values(tagNames(tags)))}
	}

	return &apiv0.UserOrTags{Tags: []string{}, User: &apiv0.OwnerUser{
		ID: strconv.FormatUint(
			uint64(u.ID),
			10,
		),
		Name:        u.Name,
		LoginName:   loginName(u),
		DisplayName: u.DisplayName,
		Email:       u.Email,
	}}
}

// servingDiff holds servingRoutes: "approved, offered, and with this node
// chosen to serve them; exit routes too"; none for a device that waits.
func servingDiff(a *apiv0.Node, w apiNode) string {
	return w.servingDiff("servingRoutes", a.ServingRoutes)
}

// servingDiff is how the routes an API says the node serves differ from those
// it serves, or "".
func (w apiNode) servingDiff(what string, routes []string) string {
	want := slices.Clone(w.serving)

	for _, r := range w.built.ApprovedRoutes {
		if tsaddr.IsExitRoute(r) && slices.Contains(w.built.Hostinfo.RoutableIPs, r) {
			want = append(want, r)
		}
	}

	if w.n.Pending {
		want = nil
	}

	have := slices.DeleteFunc(slices.Clone(routes), func(r string) bool {
		return slices.ContainsFunc(
			w.unjudged,
			func(p netip.Prefix) bool { return p.String() == r },
		)
	})

	if routes == nil {
		return what + " null"
	}

	return sameJSON(what, append([]string{}, have...), routeList(want))
}

// apiUser is what a v0 user is held to.
type apiUser struct {
	u     policymodel.User
	nodes []apiv0.NodeReference
	// created is its creation time as first read.
	created *time.Time
	asked   statemodel.Window
}

var apiUserFields = statemodel.Fields[*apiv0.User, apiUser]{
	Rules: []statemodel.Rule[*apiv0.User, apiUser]{
		{
			Fields: []string{
				"ID",
				"Name",
				"LoginName",
				"DisplayName",
				"Email",
				"ProfilePicURL",
			},
			Diff: func(a *apiv0.User, w apiUser) string {
				return join(
					sameJSON(
						"id",
						a.ID,
						strconv.FormatUint(uint64(w.u.ID), 10),
					),
					sameJSON("name", a.Name, w.u.Name),
					sameJSON(
						"loginName",
						a.LoginName,
						loginName(w.u),
					),
					sameJSON("displayName", a.DisplayName, w.u.DisplayName),
					sameJSON(
						"email",
						a.Email,
						w.u.Email,
					),
					sameJSON("profilePicUrl", a.ProfilePicURL, w.u.Picture),
				)
			},
		},
		{
			Fields: []string{"Provider", "ProviderID"},
			Diff: func(a *apiv0.User, w apiUser) string {
				provider := "local"
				if w.u.OIDC() {
					provider = "oidc"
				}

				return join(
					sameJSON("provider", a.Provider, provider),
					sameJSON("providerId", a.ProviderID, w.u.Provider),
				)
			},
		},
		{
			Fields: []string{"NodeCount", "Nodes"},
			Diff: func(a *apiv0.User, w apiUser) string {
				return join(
					sameJSON("nodeCount", a.NodeCount, len(w.nodes)),
					sameJSON("nodes", a.Nodes, w.nodes),
				)
			},
		},
		{
			Fields: []string{"Created"},
			Diff: func(a *apiv0.User, w apiUser) string {
				if w.created != nil {
					return sameJSON("created", a.Created, *w.created)
				}

				if a.Created.IsZero() || a.Created.After(w.asked.To) {
					return fmt.Sprintf("created %s, asked at %s", a.Created, w.asked.To)
				}

				return ""
			},
		},
	},
}

// apiKey is what a v0 auth key is held to.
type apiKey struct {
	id  string
	k   *fdKey
	own policymodel.User
	// first is its first use as first read; referred whether a node refers
	// to it.
	first    *time.Time
	referred bool
	// kept is how long a revoked record is kept, 0 for ever.
	kept  time.Duration
	about string
	// by owns the credential that made it.
	by *apiv0.UserReference
	// asked is when it was read; expired is when an administrator had it
	// expire, instead of its own time.
	asked   time.Time
	expired statemodel.Window
}

var apiKeyFields = statemodel.Fields[*apiv0.AuthKey, apiKey]{
	Rules: []statemodel.Rule[*apiv0.AuthKey, apiKey]{
		{
			Fields: []string{"ID"},
			Diff:   func(a *apiv0.AuthKey, w apiKey) string { return sameJSON("id", a.ID, w.id) },
		},
		{
			Fields: []string{"Prefix"},
			Diff: func(a *apiv0.AuthKey, w apiKey) string {
				// "The part of the key that is not secret."
				if a.Prefix == "" || !strings.Contains(w.k.secret, a.Prefix) ||
					len(a.Prefix)*2 > len(w.k.secret) {
					return fmt.Sprintf(
						"prefix %q is no part of the key, or most of it",
						a.Prefix,
					)
				}

				return ""
			},
		},
		{
			Fields: []string{"Description"},
			Diff:   func(a *apiv0.AuthKey, w apiKey) string { return sameJSON("description", a.Description, w.about) },
		},
		{
			Fields: []string{"Owner"},
			Diff: func(a *apiv0.AuthKey, w apiKey) string {
				return sameJSON("owner", a.Owner, wantOwner(w.k.tags, w.own))
			},
		},
		{
			Fields: []string{"CreatedBy"},
			Diff: func(a *apiv0.AuthKey, w apiKey) string {
				if w.by == nil {
					return sameJSON("createdBy", a.CreatedBy, nil)
				}

				return sameJSON("createdBy", a.CreatedBy, w.by)
			},
		},
		{
			Fields: []string{"State"},
			Diff: func(a *apiv0.AuthKey, w apiKey) string {
				want := apiv0.AuthKeyValid

				switch {
				case w.k.revoked.From != (time.Time{}):
					want = apiv0.AuthKeyRevoked
				case w.k.used && !w.k.reusable:
					want = apiv0.AuthKeyUsed
				case !w.k.over.From.IsZero(),
					!w.k.expiry.IsZero() && w.k.expiry.Before(w.asked):
					want = apiv0.AuthKeyExpired
				}

				return sameJSON("state", a.State, want)
			},
		},
		{
			Fields: []string{"Used", "FirstUsed"},
			Diff: func(a *apiv0.AuthKey, w apiKey) string {
				d := sameJSON("used", a.Used, w.k.used)
				if (a.FirstUsed != nil) != w.k.used ||
					w.first != nil && !a.FirstUsed.Equal(*w.first) {
					d = join(
						d,
						fmt.Sprintf(
							"firstUsed %v, the model used %t, first at %v",
							a.FirstUsed,
							w.k.used,
							w.first,
						),
					)
				}

				if use := w.k.firstUse; w.first == nil && !use.From.IsZero() {
					d = join(d, within("firstUsed", a.FirstUsed, use))
				}

				return d
			},
		},
		{
			Fields: []string{"Reusable", "Ephemeral", "Preapproved"},
			Diff: func(a *apiv0.AuthKey, w apiKey) string {
				return join(
					sameJSON("reusable", a.Reusable, w.k.reusable),
					sameJSON("ephemeral", a.Ephemeral, w.k.ephemeral),
					sameJSON("preapproved", a.Preapproved, w.k.preapproved),
				)
			},
		},
		{
			Fields: []string{"Expiry"},
			Diff: func(a *apiv0.AuthKey, w apiKey) string {
				switch {
				case !w.expired.From.IsZero():
					return within("expiry", a.Expiry, w.expired)
				case w.k.anyExpiry:
					// v2 expirySeconds: "omitted means 90 days".
					const days = 90 * 24 * time.Hour

					return within(
						"expiry",
						a.Expiry,
						statemodel.Window{
							From: w.k.made.From.Add(days),
							To:   w.k.made.To.Add(days),
						},
					)
				case w.k.expiry.IsZero():
					return sameJSON("expiry", a.Expiry, nil)
				}

				return sameJSON("expiry", a.Expiry, fdMicro(w.k.expiry))
			},
		},
		{
			Fields: []string{"Created"},
			Diff:   func(a *apiv0.AuthKey, w apiKey) string { return within("created", a.Created, w.k.made) },
		},
		{
			Fields: []string{"Revoked", "Removal"},
			Diff: func(a *apiv0.AuthKey, w apiKey) string {
				if w.k.revoked.From.IsZero() {
					return join(
						sameJSON("revoked", a.Revoked, nil),
						sameJSON("removal", a.Removal, nil),
					)
				}

				d := within("revoked", a.Revoked, w.k.revoked)

				switch {
				case w.referred || w.kept == 0:
					d = join(d, sameJSON("removal", a.Removal, nil))
				case a.Revoked != nil:
					d = join(
						d,
						sameJSON("removal", a.Removal, fdMicro(a.Revoked.Add(w.kept))),
					)
				}

				return d
			},
		},
	},
}

// fdRevision is a node's revision, and what it promises to change with, as
// last read.
type fdRevision struct{ of, revision string }

// revised holds a node's revision to its promise since the last read: it
// "changes when the owner, the tags, the enabled routes, the name, the
// expiry or device approval changes" (v0 Node.revision).
func (fd *frontDoor) revised(id types.NodeID, a *apiv0.Node) string {
	owner := ""
	if a.Owner != nil && a.Owner.User != nil {
		owner = a.Owner.User.ID
	} else if a.Owner != nil {
		owner = policymodel.JSON(a.Owner.Tags)
	}

	now := fdRevision{
		of: policymodel.JSON(
			[]any{owner, a.EnabledRoutes, a.Name, a.Expiry, a.Approved},
		),
		revision: a.Revision,
	}
	was, seen := fd.revisions[id]
	fd.revisions[id] = now

	if now.revision == "" || seen && was.of != now.of && was.revision == now.revision {
		return fmt.Sprintf(
			"its revision %s stayed while %s became %s",
			now.revision,
			was.of,
			now.of,
		)
	}

	return ""
}

// sees fails a run whose judge of what would let one of its fields change
// unseen, asked once a run of a real answer.
func (fd *frontDoor) sees(what string, blind []string) {
	fd.run.seen[what] = true

	if len(blind) > 0 {
		fd.t.Fatalf("the judge of a %s does not look at %v", what, blind)
	}
}

// list reads all of a v0 list, an unknown member an error.
func (fd *frontDoor) list(at, path string, out any) {
	raw := fd.pages(at, path, func(path string, out any) {
		fd.mustAPI(at, http.MethodGet, path, nil, out)
	})

	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()

	err := d.Decode(out)
	if err != nil {
		fd.t.Fatalf("%s: v0 %s: %v: %s", at, path, err, raw)
	}
}

// pages is a v0 list of all its pages, as get reads each. They are of the largest size, or
// now and then of a few rows.
func (fd *frontDoor) pages(at, list string, get func(path string, out any)) []byte {
	size := 1000
	if uniform(fd.t, 8, "small pages") == 0 {
		size = rapid.IntRange(1, 5).Draw(fd.t, "page size")
	}

	const next = "nextPageToken"

	var (
		field string
		rows  = []json.RawMessage{}
		seen  = map[string]bool{}
		query = url.Values{"pageSize": {strconv.Itoa(size)}}
	)

	for {
		var (
			page  map[string]json.RawMessage
			token string
			here  []json.RawMessage
		)

		get("/api/headscale/v0/"+list+"?"+query.Encode(), &page)

		for f, raw := range page {
			into := any(&here)
			if f == next {
				into = &token
			} else {
				field = f
			}

			err := json.Unmarshal(raw, into)
			if err != nil {
				fd.t.Fatalf("%s: a page of %s: %s: %v: %s", at, list, f, err, raw)
			}
		}

		rows = append(rows, here...)

		if len(here) > size || seen[token] {
			fd.t.Fatalf(
				"%s: a page of %d %s has %d rows, and the token %q again %t",
				at,
				size,
				list,
				len(here),
				token,
				seen[token],
			)
		}

		if token == "" {
			break
		}

		seen[token] = true

		query.Set("pageToken", token)
	}

	if size < len(rows) {
		fd.run.tally.step("a list of v0 read in pages")
	}

	all, err := json.Marshal(map[string][]json.RawMessage{field: rows})
	if err != nil {
		fd.t.Fatal(err)
	}

	return all
}

// judgeAPI holds every node, user and auth key v0 lists to the model.
func (fd *frontDoor) judgeAPI(at string) {
	if !fd.run.slice.Judges("api") {
		return
	}

	var (
		nodes apiv0.NodeList
		users apiv0.UserList
		keys  apiv0.AuthKeyList
		asked = statemodel.Window{From: time.Now()}
	)

	all := map[string]apiNode{}

	fd.list(at, "nodes", &nodes)

	asked.To = time.Now()

	fd.list(at, "users", &users)
	fd.list(at, "auth-keys", &keys)

	w := fd.w
	if len(nodes.Nodes) != len(w.Topology.Nodes) ||
		len(users.Users) != len(w.Topology.Users) {
		fd.t.Fatalf(
			"%s: v0 lists %d nodes and %d users, the model %d and %d",
			at,
			len(
				nodes.Nodes,
			),
			len(users.Users),
			len(w.Topology.Nodes),
			len(w.Topology.Users),
		)
	}

	ref := policymodel.RefOf(w).WithElections(fd.elections)
	owned := map[uint][]apiv0.NodeReference{}
	referred := map[uint64]bool{}

	for i, n := range w.Topology.Nodes {
		l := fd.Life(n.ID)
		referred[l.AuthKey] = true

		want := apiNode{
			n:      n,
			built:  w.Topology.BuildNode(n),
			j:      fd.nodes[n.ID].Joined,
			life:   l,
			domain: fd.srv.cfg.DNSConfig.BaseDomain,
			asked:  asked,
		}
		want.owner, _ = w.Topology.User(n.User)
		want.creator, _ = w.Topology.User(l.Login)

		if e, ok := fd.Ended(n.ID); ok {
			want.ended = &e
		}

		for _, q := range want.built.ApprovedRoutes {
			if q.Bits() == 0 || !slices.Contains(want.built.Hostinfo.RoutableIPs, q) {
				continue
			}

			switch primary, decided := ref.Primary(q); {
			case !decided || fd.unheld[q]:
				want.unjudged = append(want.unjudged, q)
			case primary == n.ID:
				want.serving = append(want.serving, q)
			}
		}

		a := &nodes.Nodes[i]
		all[n.ID.String()] = want

		if d := join(apiNodeFields.Diff(a, want), fd.revised(n.ID, a)); d != "" {
			fd.t.Fatalf("%s: v0 answers n%d: %s", at, n.ID, d)
		}

		// Asked of a node whose own times all lie behind: a judge that takes
		// the present for one of them is blind.
		past := l.Sessions == 0 && l.Contact.To.Before(asked.From) &&
			l.Created.To.Before(asked.From) &&
			(!l.Expiry.Set || !l.Expiry.Holds(asked.To))

		if !fd.run.seen["node"] && past {
			fd.sees(
				"node",
				append(
					apiNodeFields.Blind(a, want, asked.To),
					statemodel.StoredBlind(fd, n.ID, asked.To)...),
			)
		}

		if !n.Tagged() {
			owned[n.User] = append(
				owned[n.User],
				apiv0.NodeReference{ID: n.ID.String(), Name: l.Name},
			)
		}
	}

	for i, u := range w.Topology.Users {
		want := apiUser{u: u, nodes: owned[u.ID], asked: asked}
		if want.nodes == nil {
			want.nodes = []apiv0.NodeReference{}
		}

		if c, ok := fd.userMade[u.ID]; ok {
			want.created = &c
		}

		a := &users.Users[i]
		if d := apiUserFields.Diff(a, want); d != "" {
			fd.t.Fatalf("%s: v0 answers u%d: %s", at, u.ID, d)
		}

		if want.created != nil && !fd.run.seen["user"] {
			fd.sees("user", apiUserFields.Blind(a, want, asked.To))
		}

		fd.userMade[u.ID] = a.Created
	}

	fd.judgeAPIKeys(at, keys.AuthKeys, referred)
	fd.judgeOldAPIs(at, all)
	fd.run.tally.step("api: every node, user and key read")
}

func (fd *frontDoor) judgeAPIKeys(
	at string,
	keys []apiv0.AuthKey,
	referred map[uint64]bool,
) {
	stored := 0

	for id, k := range fd.authKeys {
		if k.gone && k.revoked.From.IsZero() {
			continue
		}

		stored++

		i := slices.IndexFunc(keys, func(a apiv0.AuthKey) bool { return a.ID == id })
		if i < 0 {
			fd.t.Fatalf("%s: v0 lists no auth key %s", at, id)
		}

		want := apiKey{
			id:       id,
			k:        k,
			referred: referred[keyID(id)],
			kept:     fd.srv.cfg.Credentials.RevokedRetention,
			about:    k.about,
			asked:    time.Now(),
			expired:  k.over,
		}
		want.own, _ = fd.w.Topology.User(k.user)

		if u, there := fd.w.Topology.User(k.by); there && k.by != 0 {
			want.by = &apiv0.UserReference{
				ID: strconv.FormatUint(uint64(u.ID), 10), LoginName: loginName(u),
			}
		}

		if first, ok := fd.firstUsed[k.secret]; ok {
			want.first = &first
		}

		if d := apiKeyFields.Diff(&keys[i], want); d != "" {
			fd.t.Fatalf("%s: v0 answers auth key %s: %s", at, id, d)
		}

		if !fd.run.seen["auth key"] {
			fd.sees("auth key", apiKeyFields.Blind(&keys[i], want, time.Time{}))
		}
	}

	if stored != len(keys) {
		fd.t.Fatalf("%s: v0 lists %d auth keys, the case holds %d", at, len(keys), stored)
	}
}

// TestEveryAPIFieldIsJudged fails when a field is added to a v0 node, user
// or auth key, or to the record behind a key, and nothing here says who
// judges it.
func TestEveryAPIFieldIsJudged(t *testing.T) {
	for name, f := range map[string]interface {
		Unjudged() ([]string, []string)
	}{
		"v0 Node": &apiNodeFields, "v0 User": &apiUserFields, "v0 AuthKey": &apiKeyFields, "v0 APIKey": &v0APIKeyFields, "types.Credential": &credentialFields,
	} {
		unjudged, stale := f.Unjudged()
		assert.Empty(t, unjudged, "%s: fields nobody judges", name)
		assert.Empty(t, stale, "%s: judged fields it does not have", name)
	}
}

// credentialFields says who judges the record of a key: a client of v0 for
// an auth key, nobody for most of the rest.
//
//nolint:gosec // field names, no credentials
var credentialFields = statemodel.Fields[*types.Credential, struct{}]{
	Elsewhere: map[string]string{
		"ID":              "v0 AuthKey",
		"Identifier":      "v0 AuthKey.prefix",
		"UserID":          "v0 AuthKey.owner",
		"User":            "v0 AuthKey.owner",
		"Description":     "v0 AuthKey",
		"Tags":            "v0 AuthKey.owner",
		"Reusable":        "v0 AuthKey",
		"Ephemeral":       "v0 AuthKey",
		"Preapproved":     "v0 AuthKey",
		"Used":            "v0 AuthKey.state",
		"FirstUsed":       "v0 AuthKey",
		"CreatedAt":       "v0 AuthKey",
		"Expiration":      "v0 AuthKey",
		"Revoked":         "v0 AuthKey",
		"CreatedByUserID": "v0 AuthKey.createdBy",
		"Kind":            "the list it is in",
		"Hash":            "every login with the key",
		"LastSeen":        "v0 APIKey",
		"CreatedByToken":  "frontDoor.v2Keys: a token lists the keys tokens made",
	},
	Open: map[string]string{
		"Scopes":   "an OAuth client's: no property reads one back in a history",
		"ClientID": "an access token's: no property reads one back in a history",
		"LastSeen": "an API key's last use: nobody judges it",
	},
}

// fdPages are the pages the server answers without a credential, each with a
// text it must hold: the docs' status and version (docs/ref/debug.md,
// docs/ref/api.md) and the clients' setup pages. /admin is left out, whose
// answer follows a setting.
var fdPages = map[string]string{
	"/health":  `"status":"pass"`,
	"/version": `"version"`,
	"/apple":   "tailscale login --login-server ",
	"/windows": "tailscale login --login-server ",
}

// judgePages holds the pages to what they must answer: /admin shows how to
// approve a device while node.device_approval is on, and is 404 while it is
// off, whatever device waits (docs/ref/registration.md).
func (fd *frontDoor) judgePages(at string) {
	if !fd.run.slice.Judges("api") {
		return
	}

	pages := maps.Clone(fdPages)
	pages["/admin"] = ""

	if fd.approval {
		pages["/admin"] = "headscale nodes approve"
	}

	for _, path := range slices.Sorted(maps.Keys(pages)) {
		status, body := fd.page(path)

		want := http.StatusOK
		if pages[path] == "" {
			want = http.StatusNotFound
		}

		if status != want || !strings.Contains(body, pages[path]) {
			fd.t.Fatalf(
				"%s: GET %s: %d, want %d with %q; device approval on: %t; %.200s",
				at,
				path,
				status,
				want,
				pages[path],
				fd.approval,
				body,
			)
		}
	}
}

// page is the answer to a GET of path without a credential.
func (fd *frontDoor) page(path string) (int, string) {
	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fd.srv.URL+path, nil)
	if err != nil {
		fd.t.Fatal(err)
	}

	resp, err := fd.http.Do(req)
	if err != nil {
		fd.t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fd.t.Fatalf("GET %s: %v", path, err)
	}

	return resp.StatusCode, string(body)
}
