package statemodel

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// differs is how a failure says that what is have, not want.
func differs(what string, have, want any) string {
	return fmt.Sprintf("%s %v, the model %v", what, have, want)
}

// same is differs where have is not want, else "".
func same[T comparable](what string, have, want T) string {
	if have == want {
		return ""
	}

	return differs(what, have, want)
}

func all(diffs ...string) string {
	return strings.Join(
		slices.DeleteFunc(diffs, func(d string) bool { return d == "" }),
		"; ",
	)
}

func deref[T any](p *T) T {
	if p == nil {
		var zero T

		return zero
	}

	return *p
}

// nodeWant is what a stored node is held to: the model's node, built as
// headscale holds it; how it joined; its life, nil where the level keeps
// none; when its last session ended, if none is open; and the moment.
type nodeWant struct {
	n     policymodel.Node
	built *types.Node
	j     Joined
	life  *Life
	ended *Window
	now   time.Time
}

// says reports whether the level can say fact of the node.
func (w nodeWant) says(fact string) bool { return w.life.says(fact) }

type nodeRule = Rule[*types.Node, nodeWant]

// nodeFields hold a node the State holds to the model.
var nodeFields = Fields[*types.Node, nodeWant]{
	Rules: []nodeRule{
		{
			[]string{"ID"},
			func(n *types.Node, w nodeWant) string { return same("ID", n.ID, w.built.ID) },
		},
		{
			[]string{"IPv4", "IPv6"},
			func(n *types.Node, w nodeWant) string {
				have, want := [2]netip.Addr{
					deref(n.IPv4),
					deref(n.IPv6),
				}, [2]netip.Addr{
					w.n.V4,
					w.n.V6,
				}

				return same("addresses", have, want)
			},
		},
		{
			[]string{"Tags"},
			func(n *types.Node, w nodeWant) string {
				if have := slices.Sorted(
					slices.Values(n.Tags),
				); !slices.Equal(
					have,
					w.built.Tags,
				) {
					return differs("tags", have, w.built.Tags)
				}

				return ""
			},
		},
		{
			[]string{"UserID", "User"},
			func(n *types.Node, w nodeWant) string {
				loaded := uint(0)
				if n.User != nil {
					loaded = n.User.ID
				}

				return all(
					same("user", deref(n.UserID), w.n.User),
					same("user loaded", loaded, w.n.User),
				)
			},
		},
		{
			[]string{"Hostinfo"},
			hostinfoDiff,
		},
		{
			[]string{"ApprovedRoutes"},
			func(n *types.Node, w nodeWant) string {
				return samePrefixes("approved", n.ApprovedRoutes, w.built.ApprovedRoutes)
			},
		},
		{
			[]string{"AutoApprovedRoutes"},
			func(n *types.Node, w nodeWant) string {
				return samePrefixes(
					"auto-approved",
					n.AutoApprovedRoutes,
					w.built.AutoApprovedRoutes,
				)
			},
		},
		{
			[]string{"ExpiryApplied"},
			func(n *types.Node, w nodeWant) string {
				return same("expired", n.ExpiryApplied, w.n.Expired)
			},
		},
		{
			[]string{"Approved"},
			func(n *types.Node, w nodeWant) string {
				return same("device approved", n.Approved, !w.n.Pending)
			},
		},
		{
			[]string{"IsOnline"},
			func(n *types.Node, w nodeWant) string {
				return same("online", n.Online(), !w.n.Offline && !w.n.Expired)
			},
		},
		{
			[]string{"RegisterMethod", "Ephemeral"},
			func(n *types.Node, w nodeWant) string {
				if n.RegisterMethod == w.j.Method && n.Ephemeral == w.j.Ephemeral {
					return ""
				}

				return differs(
					"registration",
					fmt.Sprintf("%s ephemeral=%t", n.RegisterMethod, n.Ephemeral),
					fmt.Sprintf(
						"%s ephemeral=%t (as it joined)",
						w.j.Method,
						w.j.Ephemeral,
					),
				)
			},
		},
		// What follows is the node's life, which a level that keeps none
		// does not hold.
		{
			[]string{"MachineKey"},
			func(n *types.Node, w nodeWant) string {
				return sameKey(
					"machine key",
					n.MachineKey,
					w,
					func(l *Life) key.MachinePublic { return l.Machine },
				)
			},
		},
		{
			[]string{"NodeKey"},
			func(n *types.Node, w nodeWant) string {
				return sameKey(
					"node key",
					n.NodeKey,
					w,
					func(l *Life) key.NodePublic { return l.Node },
				)
			},
		},
		{
			[]string{"DiscoKey"},
			func(n *types.Node, w nodeWant) string {
				return sameKey(
					"disco key",
					n.DiscoKey,
					w,
					func(l *Life) key.DiscoPublic { return l.Disco },
				)
			},
		},
		{
			[]string{"Hostname"},
			func(n *types.Node, w nodeWant) string {
				if !w.says("Host") {
					return ""
				}

				return same("hostname", n.Hostname, w.life.Host.Hostname)
			},
		},
		{
			[]string{"GivenName"},
			func(n *types.Node, w nodeWant) string {
				if !w.says("Name") {
					return ""
				}

				return same("name", n.GivenName, w.life.Name)
			},
		},
		{
			[]string{"Endpoints"},
			func(n *types.Node, w nodeWant) string {
				if !w.says("Endpoints") || slices.Equal(n.Endpoints, w.life.Endpoints) {
					return ""
				}

				return differs("endpoints", n.Endpoints, w.life.Endpoints)
			},
		},
		{
			[]string{"CreatedByUserID"},
			func(n *types.Node, w nodeWant) string {
				if !w.says("Login") {
					return ""
				}

				return same(
					"last logged in by user",
					deref(n.CreatedByUserID),
					w.life.Login,
				)
			},
		},
		{
			[]string{"AuthKeyID", "AuthKey"},
			func(n *types.Node, w nodeWant) string {
				if !w.says("AuthKey") {
					return ""
				}

				d := same("auth key", deref(n.AuthKeyID), w.life.AuthKey)

				loaded := uint64(0)
				if n.AuthKey != nil {
					loaded = n.AuthKey.ID
				}

				d = all(d, same("auth key loaded", loaded, w.life.AuthKey))

				return d
			},
		},
		{
			[]string{"Expiry"},
			func(n *types.Node, w nodeWant) string {
				if !w.says("Expiry") {
					return ""
				}

				if d := w.life.Expiry.Diff(n.Expiry); d != "" {
					return "expiry " + d
				}

				return ""
			},
		},
		{
			[]string{"KeyExpiryDisabled"},
			func(n *types.Node, w nodeWant) string {
				if !w.says("NoExpiry") {
					return ""
				}

				return same("key expiry off", n.KeyExpiryDisabled, w.life.NoExpiry)
			},
		},
		{
			[]string{"AskRefused"},
			func(n *types.Node, w nodeWant) string {
				return same("ask refused", n.AskRefused, w.built.AskRefused)
			},
		},
		{
			[]string{"CreatedAt"},
			func(n *types.Node, w nodeWant) string {
				if !w.says("Created") || w.life.Created.Holds(n.CreatedAt) {
					return ""
				}

				return differs("created", n.CreatedAt, w.life.Created)
			},
		},
		{
			[]string{"DeletedAt"},
			func(n *types.Node, _ nodeWant) string {
				if n.DeletedAt != nil {
					return differs("deleted at", *n.DeletedAt, "never: it holds the node")
				}

				return ""
			},
		},
		{
			[]string{"LastSeen", "OfflineSince"},
			seenDiff,
		},
		{
			[]string{"LastControlAddress"},
			func(n *types.Node, w nodeWant) string {
				if !w.says("Address") {
					return ""
				}

				return same(
					"control address",
					deref(n.LastControlAddress),
					w.life.Address,
				)
			},
		},
		{
			[]string{"CapVer"},
			func(n *types.Node, w nodeWant) string {
				if !w.says("CapVer") {
					return ""
				}

				return same("capability version", n.CapVer, w.life.CapVer)
			},
		},
		{
			[]string{"Unhealthy"},
			func(n *types.Node, w nodeWant) string {
				// Only the HA prober fails a router.
				if !w.says("Health") {
					return ""
				}

				return same("unhealthy", n.Unhealthy, false)
			},
		},
		{
			[]string{"ActiveSessions", "SessionStart"},
			func(n *types.Node, w nodeWant) string {
				if !w.says("Sessions") {
					return ""
				}

				d := same("sessions", n.ActiveSessions, w.life.Sessions)

				// The run of sessions it says began since the node joined, and
				// not in the future, nor after its client was last heard.
				since, last := n.SessionStart, w.now
				if w.life.Sessions == 0 && w.says("Contact") {
					last = w.life.Contact.To
				}

				if n.ActiveSessions > 0 && since.IsZero() ||
					!since.IsZero() &&
						(since.Before(w.life.Created.From) || since.After(last)) {
					d = all(
						d,
						differs(
							"sessions since",
							since,
							"a time since it joined up to "+last.String(),
						),
					)
				}

				return d
			},
		},
	},
	Open: map[string]string{
		"UpdatedAt":    "gorm's bookkeeping, which nothing reads or serves",
		"SessionEpoch": "a counter of the running server; what it decides (sessions, health) is judged",
		"LeftKeys":     "kept for the sessions of the running server; what it decides (which streams go on) is judged",
		"ReportGen":    "a counter of the running server; what it decides (the row) is judged",
	},
	Implied: map[string]string{
		"SessionStart": "it orders routers by the age of their session: with none open it says nothing, and with one its rule wants it",
		"OfflineSince": "a node loaded offline shows its LastSeen (Node.PeerLastSeen), which is then held to the same time",
	},
}

func sameKey[K comparable](what string, have K, w nodeWant, want func(*Life) K) string {
	if !w.says("Keys") {
		return ""
	}

	return same(what, have, want(w.life))
}

func samePrefixes(what string, have, want []netip.Prefix) string {
	sorted := func(ps []netip.Prefix) []netip.Prefix {
		return slices.SortedFunc(slices.Values(ps), netip.Prefix.Compare)
	}

	if h, w := sorted(have), sorted(want); !slices.Equal(h, w) {
		return differs(what, h, w)
	}

	return ""
}

// hostinfoUnjudged are the parts of a stored hostinfo nobody predicts.
var hostinfoUnjudged = map[string]string{
	"BackendLogID": "the client's own log stream, which nothing reads",
	"RequestTags":  "what a login asked; what it was granted is judged as the tags",
	"NetInfo":      "carried over reports that leave it out; its home DERP is judged as Endpoints are served",
}

// hostinfoDiff holds the whole of what a node reported: its routes and its
// client always, the rest where the level keeps it.
func hostinfoDiff(n *types.Node, w nodeWant) string {
	client := func(hi *tailcfg.Hostinfo) string {
		if hi == nil {
			return "none"
		}

		return fmt.Sprintf(
			"go=%q ipn=%q app=%q connector=%v",
			hi.GoVersion,
			hi.IPNVersion,
			hi.App,
			hi.AppConnector,
		)
	}

	d := all(
		samePrefixes("announced", n.AnnouncedRoutes(), w.built.Hostinfo.RoutableIPs),
		same("client", client(n.Hostinfo), client(w.built.Hostinfo)),
	)
	if d != "" || !w.says("Host") || n.Hostinfo == nil {
		return d
	}

	have, want := n.Hostinfo.Clone(), w.life.Host.Clone()
	for f := range hostinfoUnjudged {
		for _, hi := range []*tailcfg.Hostinfo{have, want} {
			reflect.ValueOf(hi).Elem().FieldByName(f).SetZero()
		}
	}

	// Routes are held above, in any order.
	have.RoutableIPs, want.RoutableIPs = nil, nil

	// A race's reasons are cut short: say only what differs.
	h, says := reflect.ValueOf(have).Elem(), reflect.ValueOf(want).Elem()
	for i := range h.NumField() {
		if reflect.DeepEqual(h.Field(i).Interface(), says.Field(i).Interface()) {
			h.Field(i).SetZero()
			says.Field(i).SetZero()
		}
	}

	return same("hostinfo", policymodel.JSON(have), policymodel.JSON(want))
}

// seenDiff holds when a node was last heard: no later than now, never
// before it joined, and for one with no session open no earlier than the
// end of its last (v0 Node.lastSeen: "its last connection, or its
// registration if it has not connected since"). What peers are shown,
// OfflineSince, is that end (DECISIONS.md, "An offline peer shows its
// disconnect time").
func seenDiff(n *types.Node, w nodeWant) string {
	if !w.says("Contact") {
		return ""
	}

	heard := w.life.Contact
	if w.ended != nil && w.ended.From.After(heard.From) {
		heard.From = w.ended.From
	}

	if w.ended != nil && w.ended.To.After(heard.To) {
		heard.To = w.ended.To
	}

	if n.LastSeen == nil || !heard.Holds(*n.LastSeen) {
		return differs(
			"last seen",
			n.LastSeen,
			fmt.Sprintf("between %s and %s", heard.From, heard.To),
		)
	}

	since := n.OfflineSince
	if since == nil && !n.Online() && w.life.Sessions == 0 {
		since = n.LastSeen
	}

	if since != nil && !since.IsZero() {
		at := w.life.Contact
		if w.ended != nil {
			at = *w.ended
		}

		if !at.Holds(*since) {
			return differs(
				"offline since",
				*since,
				fmt.Sprintf("between %s and %s", at.From, at.To),
			)
		}
	}

	return ""
}

// gormsOwn is why no judge reads a column that only gorm writes and reads.
const gormsOwn = "gorm's bookkeeping, which nothing reads or serves"

// rowFields hold a node's row to the node in memory: every column to the
// same field, but for those named here, and the user and the key it hangs on
// to theirs.
var rowFields = Fields[*types.Node, *types.Node]{
	Rules: columnRules(map[string]func(row, n *types.Node) string{
		"LastSeen": rowSeenDiff,
		"User": func(row, n *types.Node) string {
			return hangsDiff("its user", &rowUserFields, row.User, n.User)
		},
		"AuthKey": func(row, n *types.Node) string {
			return hangsDiff("its key", &rowKeyFields, row.AuthKey, n.AuthKey)
		},
		"UpdatedAt": nil,
		"DeletedAt": nil,
	}),
	Open: map[string]string{
		"UpdatedAt": gormsOwn,
		"DeletedAt": "a deleted node has no row: the list of rows is held to the model's",
	},
	Loose: map[string]string{
		"LastSeen": "a contact alone is no write: a connected node's rides along with the next, so it may be older",
	},
}

// rowUserFields hold the row of a user to the user that a node or a key in
// memory carries.
var rowUserFields = Fields[*types.User, *types.User]{
	Rules: append(
		columnRules(map[string]func(row, u *types.User) string{"Model": nil}),
		Rule[*types.User, *types.User]{
			[]string{"Model"},
			func(row, u *types.User) string {
				return all(
					columnDiff("ID", row.ID, u.ID),
					columnDiff("CreatedAt", row.CreatedAt, u.CreatedAt),
				)
			},
		},
	),
}

// rowKeyFields hold the row of an auth key to the key that a node in memory
// carries.
var rowKeyFields = Fields[*types.Credential, *types.Credential]{
	Rules: columnRules(map[string]func(row, k *types.Credential) string{
		"User": func(row, k *types.Credential) string {
			return hangsDiff("its user", &rowUserFields, row.User, k.User)
		},
		"Expiration": nil,
		"Revoked":    nil,
		"Used":       nil,
		"FirstUsed":  nil,
	}),
	Open: map[string]string{
		"Expiration": keysOwnRow,
		"Revoked":    keysOwnRow,
		"Used":       keysOwnRow,
		"FirstUsed":  keysOwnRow,
	},
}

// TODO(kradalby): state/node-key-id: a node is to carry the ID of its key and what
// the key gave it, and no copy of the key. Then rowKeyFields goes too.
const keysOwnRow = "the copy that a node carries never learns of it: whoever asks reads the " +
	"row, which the answers of each API are held to"

// hangsDiff is how the row of what a record hangs on differs from the copy that the
// record in memory carries, or "".
func hangsDiff[T any](what string, f *Fields[*T, *T], row, have *T) string {
	d := ""

	switch {
	case row == nil && have == nil:
	case row == nil:
		d = "no row, in memory one"
	case have == nil:
		d = "a row, in memory none"
	default:
		d = f.Diff(row, have)
	}

	if d != "" {
		d = what + ": " + d
	}

	return d
}

// columnRules hold each column of a row to the same field in memory. special has the
// rules of the fields that differ in more than that, nil for one with none.
func columnRules[T any](special map[string]func(row, have *T) string) []Rule[*T, *T] {
	var out []Rule[*T, *T]

	t := reflect.TypeFor[T]()

	for i := range t.NumField() {
		f := t.Field(i)

		diff, ok := special[f.Name]

		switch {
		case ok:
		case f.Tag.Get("gorm") == "-":
			// Runtime only: no row holds it.
			diff = func(_, _ *T) string { return "" }
		default:
			diff = func(row, have *T) string {
				return columnDiff(
					f.Name,
					reflect.ValueOf(row).Elem().Field(i).Interface(),
					reflect.ValueOf(have).Elem().Field(i).Interface(),
				)
			}
		}

		if diff != nil {
			out = append(out, Rule[*T, *T]{[]string{f.Name}, diff})
		}
	}

	return out
}

// columnDiff is how a column of a row differs from the field in memory, or "".
func columnDiff(name string, row, have any) string {
	if h, w := column(row), column(have); h != w {
		return fmt.Sprintf("%s %s, in memory %s", name, h, w)
	}

	return ""
}

// column is v as a row can hold it: no nil apart from empty, times in UTC.
func column(v any) string {
	switch v := v.(type) {
	case time.Time:
		return v.UTC().Format(time.RFC3339Nano)
	case *time.Time:
		if v == nil {
			return "none"
		}

		return v.UTC().Format(time.RFC3339Nano)
	}

	s := policymodel.JSON(v)
	if s == "null" || s == "[]" {
		return "none"
	}

	return s
}

// rowSeenDiff holds the LastSeen of a row: that of a node with no session
// stores what its peers are shown, so a restart shows it still
// (DECISIONS.md, "An offline peer shows its disconnect time"); any other
// rides along with the next write that persists something, so it lags. An
// expired node that still polls has not disconnected yet.
func rowSeenDiff(row, n *types.Node) string {
	since := n.OfflineSince
	if n.Online() || n.ActiveSessions > 0 || since == nil || since.IsZero() {
		if n.LastSeen == nil {
			return ""
		}

		if row.LastSeen == nil || row.LastSeen.After(*n.LastSeen) {
			return fmt.Sprintf(
				"LastSeen %v, the %s in memory or before",
				row.LastSeen,
				n.LastSeen,
			)
		}

		return ""
	}

	if row.LastSeen == nil || !row.LastSeen.Equal(*since) {
		return fmt.Sprintf("LastSeen %v, its peers are shown %s", row.LastSeen, since)
	}

	return ""
}

// userWant is a user as the model has it, built as headscale holds it.
type userWant struct {
	built *types.User
	now   time.Time
}

// userFields hold a stored user to the model.
var userFields = Fields[*types.User, userWant]{
	Rules: []Rule[*types.User, userWant]{
		{
			[]string{"Model"},
			func(u *types.User, w userWant) string {
				d := same("ID", u.ID, w.built.ID)
				if u.CreatedAt.IsZero() || u.CreatedAt.After(w.now) {
					d = all(
						d,
						differs("created", u.CreatedAt, "a time up to "+w.now.String()),
					)
				}

				if u.DeletedAt.Valid {
					d = all(
						d,
						differs(
							"deleted at",
							u.DeletedAt.Time,
							"never: it holds the user",
						),
					)
				}

				return d
			},
		},
		{
			[]string{"Name"},
			func(u *types.User, w userWant) string { return same("name", u.Name, w.built.Name) },
		},
		{
			[]string{"Email"},
			func(u *types.User, w userWant) string { return same("e-mail", u.Email, w.built.Email) },
		},
		{
			[]string{"DisplayName"},
			func(u *types.User, w userWant) string {
				return same("display name", u.DisplayName, w.built.DisplayName)
			},
		},
		{
			[]string{"ProfilePicURL"},
			func(u *types.User, w userWant) string {
				return same("picture", u.ProfilePicURL, w.built.ProfilePicURL)
			},
		},
		{
			[]string{"ProviderIdentifier"},
			func(u *types.User, w userWant) string {
				return same(
					"identity",
					u.ProviderIdentifier.String,
					w.built.ProviderIdentifier.String,
				)
			},
		},
		{
			[]string{"Provider"},
			func(u *types.User, w userWant) string {
				// A local user's provider is stored empty or as cli.
				return same("provider", u.Provider == "oidc", w.built.Provider == "oidc")
			},
		},
	},
}
