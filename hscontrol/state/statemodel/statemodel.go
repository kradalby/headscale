// Package statemodel holds what headscale's State stores, and what its
// clients are served, to policymodel's model: the judges that read
// production types, which every level of the system below the policy
// shares. policymodel imports none of it, which keeps it an oracle.
package statemodel

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// Joined is how a node registered, as a level registered it: what a
// login or a restart needs, and what production must hold of it.
type Joined struct {
	Method string
	// Key is the pre-auth key it registered with, "" when it has none to
	// log in again with; KeyUser the key's user, or the user who made a
	// tagged key, 0 for a tags-only key.
	Key       string
	KeyUser   uint
	Ephemeral bool
	// Tagged is set for a tagged key, which outlives the user who made
	// it; a user's own key goes with the user.
	Tagged bool
}

// Stored holds what l's State stored to the model l was driven to: every
// node equals the model's on what the model holds and on how it joined,
// the users equal the model's, and every database row equals its node in
// memory, and the check period the State resolves for an SSH check is
// the policy's. It says how they differ, or "".
func Stored(l Level) string {
	s, w := l.State(), l.Model()
	snap := s.Snapshot()
	users, nodes := w.Topology.Build()

	held, want := make([]types.NodeID, 0, len(nodes)), make([]types.NodeID, 0, len(nodes))

	for _, nv := range snap.ListNodes().All() {
		held = append(held, nv.ID())
	}

	for _, tn := range nodes {
		want = append(want, tn.ID)
	}

	if !slices.Equal(held, want) {
		return fmt.Sprintf("stored: the State holds nodes %v, the model %v", held, want)
	}

	keys := make(map[key.NodePublic]types.NodeID, len(nodes))

	for _, nv := range snap.ListNodes().All() {
		if other, taken := keys[nv.NodeKey()]; taken && !nv.NodeKey().IsZero() {
			return fmt.Sprintf("stored: n%d and n%d have one node key", other, nv.ID())
		}

		keys[nv.NodeKey()] = nv.ID()
	}

	for i, tn := range nodes {
		nv, _ := snap.GetNode(tn.ID)

		if d := storedDiff(
			l,
			nv.AsStruct(),
			tn,
			w.Topology.Nodes[i],
			l.Joined(tn.ID),
			l.Life(tn.ID),
		); d != "" {
			return fmt.Sprintf("stored: n%d: %s", tn.ID, d)
		}
	}

	stored, err := s.ListAllUsers()
	if err != nil {
		return fmt.Sprintf("stored: users: %v", err)
	}

	if h, m := usersOf(stored), usersOf(users); h != m {
		return fmt.Sprintf("stored: the State holds users\n%s\nthe model\n%s", h, m)
	}

	for i := range users {
		k := slices.IndexFunc(
			stored,
			func(u types.User) bool { return u.ID == users[i].ID },
		)
		if d := userFields.Diff(
			&stored[k],
			userWant{built: &users[i], now: time.Now()},
		); d != "" {
			return fmt.Sprintf("stored: u%d: %s", users[i].ID, d)
		}
	}

	if d := Persisted(s); d != "" {
		return d
	}

	if d := policymodel.RefOf(w).JudgeCheckParams(s.SSHCheckParams); d != "" {
		return "SSH check: " + d
	}

	return ""
}

// AdminNameDiff is how node nv's name differs from name, the one an admin
// gave it, or "". The admin's name stands through hostname reports and
// logins: a name follows a new hostname only when no administrator set it
// (CHANGELOG, "A node name follows a new hostname at login").
func AdminNameDiff(nv types.NodeView, name string) string {
	if nv.GivenName() != name {
		return fmt.Sprintf(
			"named %q (hostname %q), the admin named it %q",
			nv.GivenName(),
			nv.Hostname(),
			name,
		)
	}

	return ""
}

// usersOf is users as the policy reads them and profiles show them, in
// ID order.
func usersOf(users []types.User) string {
	users = slices.Clone(users)
	//nolint:gosec // small
	slices.SortFunc(users, func(a, b types.User) int { return int(a.ID) - int(b.ID) })

	var sb strings.Builder

	for _, u := range users {
		fmt.Fprintf(
			&sb,
			"u%d %q <%s> %s display=%q\n",
			u.ID,
			u.Name,
			u.Email,
			u.ProviderIdentifier.String,
			u.DisplayName,
		)
	}

	return sb.String()
}

// NodeDiff is how got, as production holds it, differs from model node n
// of w, from how it joined, and from its life, nil where the caller has
// none, or "".
func NodeDiff(
	got *types.Node,
	w policymodel.World,
	n policymodel.Node,
	j Joined,
	life *Life,
) string {
	return storedDiff(nil, got, w.Topology.BuildNode(n), n, j, life)
}

// reportedFields are the fields of a node that a map request of its client writes.
var reportedFields = []string{"Hostinfo", "Hostname", "DiscoKey", "Endpoints", "CapVer"}

// Reported is how what got has of the reports of its client differs from model node n of w
// and its life, or "".
func Reported(
	got *types.Node,
	w policymodel.World,
	n policymodel.Node,
	life *Life,
) string {
	want := nodeWant{n: n, built: w.Topology.BuildNode(n), life: life, now: time.Now()}

	var out []string

	for _, r := range nodeFields.Rules {
		if slices.ContainsFunc(r.Fields, func(f string) bool {
			return slices.Contains(reportedFields, f)
		}) {
			out = append(out, r.Diff(got, want))
		}
	}

	if life.Home != 0 {
		have := tailcfg.DERPRegionID(0)
		if got.Hostinfo != nil && got.Hostinfo.NetInfo != nil {
			have = got.Hostinfo.NetInfo.PreferredDERP
		}

		out = append(out, same("home DERP", have, life.Home))
	}

	return all(out...)
}

// RowDiff is how the row of n in s differs from n in memory, or "".
func RowDiff(s *state.State, n types.NodeView) string {
	row, err := s.DB().GetNodeByID(n.ID())
	if err != nil {
		return err.Error()
	}

	return rowDiff(row, asStored(n.AsStruct()))
}

// Served holds the wire entries a client holds — its own first, then its
// peers' — to what the State stores and the config fixed: the fields no
// model judge reads (a stable ID, a name, endpoints, a home DERP, a last
// seen, a creation time, the baseline capabilities an own entry carries,
// what a peer's hostinfo says of it, the version a peer speaks and the
// capabilities its entry carries), which a render drops or
// invents for held and fresh sessions alike, so only the store can say.
// It says how they differ, or "".
func Served(
	l Level,
	cfg *types.Config,
	self tailcfg.NodeView,
	peers []tailcfg.NodeView,
) string {
	snap := l.State().Snapshot()

	for i, e := range append([]tailcfg.NodeView{self}, peers...) {
		if !e.Valid() {
			continue
		}

		id := types.NodeID(e.ID()) //nolint:gosec // small

		nv, ok := snap.GetNode(id)
		if !ok {
			// A peer the client has not learned is gone yet.
			continue
		}

		w := entryWant{l: l, cfg: cfg, dns: snap.DNS(), nv: nv, self: i == 0}
		if d := entryFields.Diff(e.AsStruct(), w); d != "" {
			return fmt.Sprintf("served: n%d: %s", id, d)
		}
	}

	return ""
}

// lastSeenDiff holds a peer entry's LastSeen to the ledger of the level's
// sessions, by DECISIONS.md ("An offline peer shows its disconnect time"):
// a peer with no session open shows when its last one ended, whatever it
// sent since and however its key expired. Before any session ended, and
// while one is open, the contract names no time.
func lastSeenDiff(l Level, e tailcfg.NodeView, self bool) string {
	id := types.NodeID(e.ID()) //nolint:gosec // small
	ended, ok := l.Ended(id)

	// Offline with no session before, it was last seen at its registration
	// or a contact since (v0 Node.lastSeen).
	if life := l.Life(
		id,
	); !self && !ok && life.says("Created") &&
		!e.Online().GetOr(false) {
		seen, has := e.LastSeen().GetOk()
		// PostgreSQL stores microseconds, and a restart reads them.
		from := life.Created.From.Truncate(time.Microsecond)
		if !has || seen.Before(from) || seen.After(time.Now()) {
			return fmt.Sprintf(
				"last seen %v (%t), and it joined between %s and %s",
				seen,
				has,
				life.Created.From,
				life.Created.To,
			)
		}
	}

	if self || !ok {
		return ""
	}

	if seen, has := e.LastSeen().GetOk(); !has || !ended.Holds(seen) {
		return fmt.Sprintf(
			"last seen %v (%t), its last session ended between %s and %s",
			seen.Format(
				time.StampMicro,
			),
			has,
			ended.From.Format(time.StampMicro),
			ended.To.Format(time.StampMicro),
		)
	}

	return ""
}

// storedDiff is how got, as production holds it, differs from tn, model
// node n built, from how it joined, and from its life, nil for none.
func storedDiff(
	l Level,
	got, tn *types.Node,
	n policymodel.Node,
	j Joined,
	life *Life,
) string {
	w := nodeWant{n: n, built: tn, j: j, life: life, now: time.Now()}

	if l != nil {
		if e, ok := l.Ended(n.ID); ok {
			w.ended = &e
		}
	}

	return nodeFields.Diff(got, w)
}

// StoredTo is the step of the times the database keeps, zero for exact ones:
// PostgreSQL drops what is below a microsecond, SQLite nothing. A level on
// PostgreSQL whose clock is finer sets it before its cases. An expiry is cut
// before it is stored ([Expiry.Holds]).
var StoredTo time.Duration

// asStored has n's times as the database keeps them.
func asStored(n *types.Node) *types.Node {
	n.CreatedAt = n.CreatedAt.Truncate(StoredTo)

	times := []**time.Time{&n.LastSeen, &n.OfflineSince}

	if n.User != nil {
		n.User.CreatedAt = n.User.CreatedAt.Truncate(StoredTo)
	}

	for _, at := range times {
		if *at != nil {
			*at = new((*at).Truncate(StoredTo))
		}
	}

	return n
}

// rowDiff is how row, as the database holds it, differs from n in memory.
func rowDiff(row, n *types.Node) string { return rowFields.Diff(row, n) }

// Persisted is how the rows of the nodes differ from the nodes in memory, or "".
func Persisted(s *state.State) string {
	snap := s.Snapshot()

	rows, err := s.DB().ListNodes()
	if err != nil {
		return fmt.Sprintf("persisted: %v", err)
	}

	ids, held := make([]types.NodeID, 0, len(rows)), make([]types.NodeID, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ID)
	}

	for _, nv := range snap.ListNodes().All() {
		held = append(held, nv.ID())
	}

	// PostgreSQL has rows in no order.
	slices.Sort(ids)

	if !slices.Equal(ids, held) {
		return fmt.Sprintf("persisted: the database holds nodes %v, memory %v", ids, held)
	}

	for _, row := range rows {
		nv, _ := snap.GetNode(row.ID)

		if d := rowDiff(row, asStored(nv.AsStruct())); d != "" {
			return fmt.Sprintf(
				"persisted: n%d's row differs from the node in memory: %s",
				row.ID,
				d,
			)
		}
	}

	if held := s.HeldNamesForTest(); len(held) > 0 {
		return fmt.Sprintf("persisted: every row is stored, and names are held: %v", held)
	}

	return ""
}

// StoredBlind are the fields of node id and of its user, as the State holds
// them, that could change with [Stored] silent.
func StoredBlind(l Level, id types.NodeID, now time.Time) []string {
	w := l.Model()
	nv, _ := l.State().Snapshot().GetNode(id)
	n, _ := w.Topology.Node(id)
	want := nodeWant{
		n:     n,
		built: w.Topology.BuildNode(n),
		j:     l.Joined(id),
		life:  l.Life(id),
		now:   time.Now(),
	}

	if e, ok := l.Ended(id); ok {
		want.ended = &e
	}

	return nodeFields.Blind(nv.AsStruct(), want, now)
}

// ElectionNodes is what the documented election reads of each node snap
// holds: its routes, whether it is online, and the HA prober's mark. An
// expired key counts once a write or the expiry sweep takes it offline.
func ElectionNodes(snap *state.Snapshot) ([]policymodel.RefNode, map[types.NodeID]bool) {
	var (
		nodes     []policymodel.RefNode
		unhealthy = map[types.NodeID]bool{}
	)

	for _, nv := range snap.ListNodes().All() {
		// A device that waits for approval serves no route.
		if !nv.Approved() {
			continue
		}

		n := nv.AsStruct()
		nodes = append(nodes, policymodel.RefNode{
			ID:          n.ID,
			Tags:        n.Tags,
			Announced:   n.AnnouncedRoutes(),
			Approved:    n.ApprovedRoutes,
			Unavailable: !n.Online(),
		})

		if n.Unhealthy {
			unhealthy[n.ID] = true
		}
	}

	return nodes, unhealthy
}
