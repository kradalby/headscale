package v2

import (
	"cmp"
	"encoding/binary"
	"iter"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unique"

	"github.com/juanfont/headscale/hscontrol/graph"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/views"
)

// roleKind says what a [Role] is membership of.
type roleKind uint8

const (
	roleSelector roleKind = iota
	roleOwner

	// Side atoms, held in a [Sides] set. There roleSelector and roleOwner
	// mean holding an address of a member, or routing over one, which is
	// how the compile's address sets put a node on a rule's side.
	roleNamedPort  // an address of an owner a port self grant's source names
	roleNamedApp   // the same for an app self grant
	roleLiteral    // in an address selector's literal, by address or route
	roleAll        // any address or subnet route: inside "*" as written
	roleApproved   // inside an approved subnet route, which "*" sources add
	roleExit       // an exit node
	roleClique     // untagged with that UserID: the same-user clique
	roleHeldNamed  // an owner itself named by its user's self grants
	roleHeldOwner  // an owner holding an address of its user's owners
	roleViaSeen    // a router of that via grant template
	roleSibling    // an owner of that user
	roleCovered    // a named owner a subnet route of that user's router holds
	roleLoneSource // a lone exit route over a source of that via grant
)

// Role is one membership a node holds: a selector of a table, or, under
// autogroup:self, being one of a user's untagged nodes. Roles order by
// kind, then value.
type Role struct {
	kind  roleKind
	value uint64
}

// SelectorRole is membership of selector id.
func SelectorRole(
	id SelectorID,
) Role {
	return Role{kind: roleSelector, value: uint64(id)}
}

// OwnerRole is being an untagged node of the user with uid: what
// autogroup:self names for that user.
func OwnerRole(uid uint) Role { return Role{kind: roleOwner, value: uint64(uid)} }

// Selector returns the selector of a selector role.
func (r Role) Selector() (SelectorID, bool) {
	//nolint:gosec // a selector role holds a SelectorID
	return SelectorID(r.value), r.kind == roleSelector
}

// Owner returns the user of an owner role.
func (r Role) Owner() (uint, bool) { return uint(r.value), r.kind == roleOwner }

func compareRoles(a, b Role) int {
	return cmp.Or(cmp.Compare(a.kind, b.kind), cmp.Compare(a.value, b.value))
}

func (r Role) String() string {
	name := "selector"
	if int(r.kind) < len(roleKindNames) {
		name = roleKindNames[r.kind]
	}

	return name + ":" + strconv.FormatUint(r.value, 10)
}

var roleKindNames = [...]string{
	roleSelector: "selector", roleOwner: "owner",
	roleNamedPort: "named-port", roleNamedApp: "named-app",
	roleLiteral: "literal", roleAll: "all", roleApproved: "approved", roleExit: "exit",
	roleClique: "clique", roleHeldNamed: "held-named", roleHeldOwner: "held-owner",
	roleViaSeen: "via-seen",
	roleSibling: "sibling", roleCovered: "covered",
	roleLoneSource: "lone-source",
}

// RoleSet is the roles one node holds, interned: two sets are equal
// exactly when they are the same value, so a set compares and keys a map
// by identity. A set is meaningful only with the table it was built from,
// and sets from different tables are never equal.
type RoleSet struct{ h unique.Handle[roleSetKey] }

// roleSetKey is a set's table and its roles, ascending, as a kind byte and
// eight bytes of value each, so byte order is role order.
type roleSetKey struct {
	table uint64
	roles string
}

const roleBytes = 9

func newRoleSet(table uint64, roles []Role) RoleSet {
	slices.SortFunc(roles, compareRoles)
	roles = slices.Compact(roles)

	buf := make([]byte, 0, roleBytes*len(roles))
	for _, r := range roles {
		buf = binary.BigEndian.AppendUint64(append(buf, byte(r.kind)), r.value)
	}

	return RoleSet{h: unique.Make(roleSetKey{table: table, roles: string(buf)})}
}

func (rs RoleSet) packed() string {
	if rs == (RoleSet{}) {
		return ""
	}

	return rs.h.Value().roles
}

// Len returns the number of roles.
func (rs RoleSet) Len() int { return len(rs.packed()) / roleBytes }

// All returns the roles, ascending.
func (rs RoleSet) All() iter.Seq[Role] {
	return func(yield func(Role) bool) {
		p := rs.packed()
		for i := range len(p) / roleBytes {
			if !yield(roleAt(p, i)) {
				return
			}
		}
	}
}

// Roles returns the roles, ascending, in a new slice.
func (rs RoleSet) Roles() []Role { return slices.AppendSeq(make([]Role, 0, rs.Len()), rs.All()) }

// Has reports whether the set holds r.
func (rs RoleSet) Has(r Role) bool {
	p := rs.packed()

	_, found := sort.Find(
		len(p)/roleBytes,
		func(i int) int { return compareRoles(r, roleAt(p, i)) },
	)

	return found
}

// roleAt decodes the ith role of a packed set.
func roleAt(packed string, i int) Role {
	at := packed[i*roleBytes : (i+1)*roleBytes]

	var v uint64
	for _, b := range []byte(at[1:]) {
		v = v<<8 | uint64(b)
	}

	return Role{kind: roleKind(at[0]), value: v}
}

func (rs RoleSet) String() string {
	parts := make([]string, 0, rs.Len())
	for r := range rs.All() {
		parts = append(parts, r.String())
	}

	return "{" + strings.Join(parts, " ") + "}"
}

// roleSetOf returns the roles n holds under us. Tagged nodes are owned by
// their tags, so only untagged ones are members, have users or own: and
// only by the user they carry, not the UserID they record, as the
// compile matches users through the loaded user.
func (us *UserSets) roleSetOf(n *types.Node) RoleSet {
	var uid uint
	if n.User != nil {
		uid = n.User.ID
	}

	return us.roleSetFor(n.IsTagged(), views.SliceOf(n.Tags), uid, n.User != nil)
}

// roleSetFor is the roles of a node tagged with tags, or untagged with the
// loaded user uid when it has one.
func (us *UserSets) roleSetFor(
	tagged bool,
	tags views.Slice[string],
	uid uint,
	hasUser bool,
) RoleSet {
	t := us.table

	var buf [8]Role

	roles := buf[:0]

	if tagged {
		for _, tag := range tags.All() {
			if id, ok := t.tags[tag]; ok {
				roles = append(roles, SelectorRole(id))
			}
		}

		if t.hasTagged {
			roles = append(roles, SelectorRole(t.tagged))
		}
	} else {
		if t.hasMember {
			roles = append(roles, SelectorRole(t.member))
		}

		if hasUser {
			sels, _ := us.byUser.Get(uid)
			for _, id := range sels {
				roles = append(roles, SelectorRole(id))
			}

			if t.self {
				roles = append(roles, OwnerRole(uid))
			}
		}
	}

	return newRoleSet(t.id, roles)
}

// sameRoleFacts reports whether a and b hold the same roles under any
// user sets: they read only tags and the loaded user's ID.
func sameRoleFacts(a, b *types.Node) bool {
	if !slices.Equal(a.Tags, b.Tags) || (a.User == nil) != (b.User == nil) {
		return false
	}

	return a.User == nil || a.User.ID == b.User.ID
}

// NodeMap is the node table as the world holds it.
type NodeMap = graph.Map[types.NodeID, *types.Node]

// Roles holds each node's role set. Updating it recomputes only the nodes
// whose tags or user changed, and those of users whose user selectors
// moved; a write to anything else, an endpoint or Hostinfo, recomputes
// none.
type Roles struct {
	sets  *graph.Map[types.NodeID, RoleSet]
	users *UserSets
	from  *NodeMap

	// computed counts the role sets the update that built this computed.
	computed int
}

// Same reports whether a and b give every node the same role set.
func (r Roles) Same(o Roles) bool { return r.sets == o.sets }

// Of returns the role set of node id.
func (r Roles) Of(id types.NodeID) (RoleSet, bool) { return r.sets.Get(id) }

// Sets returns every node's role set, for a reader to diff two of them.
func (r Roles) Sets() *graph.Map[types.NodeID, RoleSet] { return r.sets }

// All returns every node's role set.
func (r Roles) All() iter.Seq2[types.NodeID, RoleSet] { return r.sets.All() }

// Computed returns how many role sets the update that built r computed.
func (r Roles) Computed() int { return r.computed }

// UserSets returns the user sets r was built from.
func (r Roles) UserSets() *UserSets { return r.users }

// Update returns the role sets of nodes under us, recomputing from r only
// what changed. holders returns, for a user ID, at least every node whose
// loaded user has that ID; nil scans every node.
func (r Roles) Update(
	us *UserSets,
	nodes *NodeMap,
	holders func(uid uint) []types.NodeID,
) Roles {
	if r.from == nil || r.users == nil || r.users.table != us.table {
		return buildRoles(us, nodes)
	}

	var touched []types.NodeID

	for _, id := range graph.Changes(r.from, nodes) {
		old, had := r.from.Get(id)
		cur, has := nodes.Get(id)

		if had && has && sameRoleFacts(old, cur) {
			continue
		}

		touched = append(touched, id)
	}

	if us != r.users {
		if holders == nil {
			var all []types.NodeID
			for id := range nodes.All() {
				all = append(all, id)
			}

			holders = func(uint) []types.NodeID { return all }
		}

		for _, uid := range graph.Changes(r.users.byUser, us.byUser) {
			for _, id := range holders(uid) {
				// Only an untagged node's role set reads its user's selectors.
				if n, ok := nodes.Get(
					id,
				); ok && !n.IsTagged() && n.User != nil &&
					n.User.ID == uid {
					touched = append(touched, id)
				}
			}
		}
	}

	if len(touched) == 0 {
		return Roles{sets: r.sets, users: us, from: nodes}
	}

	slices.Sort(touched)
	touched = slices.Compact(touched)

	e := r.sets.Edit()
	computed := 0

	for _, id := range touched {
		n, ok := nodes.Get(id)
		if !ok {
			e.Delete(id)

			continue
		}

		e.Set(id, us.roleSetOf(n))

		computed++
	}

	return Roles{sets: e.Done(), users: us, from: nodes, computed: computed}
}

// buildRoles computes every node's role set.
func buildRoles(us *UserSets, nodes *NodeMap) Roles {
	sets := make(map[types.NodeID]RoleSet, nodes.Len())
	for id, n := range nodes.All() {
		sets[id] = us.roleSetOf(n)
	}

	return Roles{
		sets:     graph.NewMap(graph.Same[RoleSet], sets),
		users:    us,
		from:     nodes,
		computed: len(sets),
	}
}

// Postings holds, for each role, the nodes holding it: the members of
// each selector, and each owner's untagged nodes. Updating it edits only
// the lists of the roles a node entered or left.
type Postings struct {
	byRole graph.Grouped[types.NodeID, RoleSet, Role]
	table  *SelectorTable
}

// Same reports whether a and b list the same nodes for every role.
func (p Postings) Same(o Postings) bool { return p.byRole.Groups == o.byRole.Groups }

// Nodes returns the nodes holding r, sorted. It is shared.
func (p Postings) Nodes(r Role) []types.NodeID {
	ids, _ := p.byRole.Groups.Get(r)

	return ids
}

// All returns every role held by a node, with its nodes.
func (p Postings) All() iter.Seq2[Role, []types.NodeID] { return p.byRole.Groups.All() }

// Changed returns the roles whose nodes differ between old and p, or all
// when they were built for different tables: a selector role's ID names
// another selector in each, so no role can be compared across them.
func (p Postings) Changed(old Postings) ([]Role, bool) {
	if p.table != old.table {
		return nil, true
	}

	return graph.Changes(old.byRole.Groups, p.byRole.Groups), false
}

// edited returns the roles whose lists the edits from old to p touched,
// possibly with lists changed back, without comparing them; as
// [Postings.Changed] when old is outside p's edit log.
func (p Postings) edited(old Postings) []Role {
	if old.table == p.table {
		if roles, ok := p.byRole.Groups.ChangedSince(old.byRole.Groups); ok {
			return roles
		}
	}

	roles, _ := p.Changed(old)

	return roles
}

// Update returns the postings of roles, moving from p only the nodes
// whose role set changed. A new table starts over: its selector IDs mean
// other selectors.
func (p Postings) Update(roles Roles) Postings {
	// TODO(kradalby): cost/posting-copies: a node entering or leaving a
	// role copies that role's sorted list whole, so a join costs the size
	// of every list it enters (autogroup:member's is the tailnet's); the
	// sides' holder lists and the peer classes' member lists copy the same
	// way. Accepted: one copy per list a node moves in, no work per node.
	// Fixing it takes persistent sets every reader walks instead of a
	// slice: views, peer classes and the hub's sent views. No upstream
	// reference: headscale's own graph.
	prev := p.byRole
	if p.table != roles.users.table {
		prev = graph.Grouped[types.NodeID, RoleSet, Role]{}
	}

	return Postings{
		byRole: graph.GroupBy(
			prev,
			roles.sets,
			func(_ types.NodeID, rs RoleSet) []Role { return rs.Roles() },
			func(was, is RoleSet) bool { return was == is },
		),
		table: roles.users.table,
	}
}

// SubnetApprovals are the approved subnet routes of every node, which a *
// source adds to its addresses: approved, announced or not, as SaaS keeps
// a route an admin approved after its node withdrew it. They are route
// facts, apart from roles, so only a change of approvals reaches them.
type SubnetApprovals struct {
	byRoute graph.Grouped[types.NodeID, *types.Node, netip.Prefix]
	strs    []string
}

// Same reports whether a and b hold the same routes: the list is kept
// while the routes stay, so its identity says.
func (a SubnetApprovals) Same(b SubnetApprovals) bool {
	return len(a.strs) == len(b.strs) && (len(a.strs) == 0 || &a.strs[0] == &b.strs[0])
}

// Strings returns the routes as the compile writes them: sorted as text,
// each once. It is shared.
func (a SubnetApprovals) Strings() []string { return a.strs }

// Update returns the approvals of nodes, moving only the nodes whose
// approved routes changed since a.
func (a SubnetApprovals) Update(nodes *NodeMap) SubnetApprovals {
	next := graph.GroupBy(
		a.byRoute,
		nodes,
		func(_ types.NodeID, n *types.Node) []netip.Prefix {
			var out []netip.Prefix

			for _, p := range n.ApprovedRoutes {
				if !tsaddr.IsExitRoute(p) {
					out = append(out, p)
				}
			}

			return out
		},
		func(was, is *types.Node) bool { return slices.Equal(was.ApprovedRoutes, is.ApprovedRoutes) },
	)

	if a.byRoute.Groups != nil {
		moved := false

		for _, p := range graph.Changes(a.byRoute.Groups, next.Groups) {
			_, was := a.byRoute.Groups.Get(p)
			if _, is := next.Groups.Get(p); was != is {
				moved = true

				break
			}
		}

		if !moved {
			return SubnetApprovals{byRoute: next, strs: a.strs}
		}
	}

	strs := []string{}
	for p := range next.Groups.All() {
		strs = append(strs, p.String())
	}

	slices.Sort(strs)

	return SubnetApprovals{byRoute: next, strs: strs}
}
