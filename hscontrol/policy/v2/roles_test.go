package v2

import (
	"slices"
	"testing"

	"github.com/juanfont/headscale/hscontrol/graph"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRoleSetIdentity pins interning: equal sets of one table are the same
// value, sets of different tables never are.
func TestRoleSetIdentity(t *testing.T) {
	a := newRoleSet(
		1,
		[]Role{SelectorRole(3), OwnerRole(7), SelectorRole(1), SelectorRole(3)},
	)
	b := newRoleSet(1, []Role{OwnerRole(7), SelectorRole(1), SelectorRole(3)})

	assert.Equal(t, a, b)
	assert.NotEqual(
		t,
		a,
		newRoleSet(2, []Role{OwnerRole(7), SelectorRole(1), SelectorRole(3)}),
	)
	assert.NotEqual(t, a, newRoleSet(1, []Role{SelectorRole(1), SelectorRole(3)}))

	assert.Equal(t, 3, a.Len())
	assert.Equal(t, []Role{SelectorRole(1), SelectorRole(3), OwnerRole(7)}, a.Roles())
	assert.True(t, a.Has(OwnerRole(7)))
	assert.False(t, a.Has(SelectorRole(7)))
	assert.False(t, a.Has(OwnerRole(1)))
	assert.Equal(t, "{selector:1 selector:3 owner:7}", a.String())

	var zero RoleSet
	assert.Zero(t, zero.Len())
	assert.False(t, zero.Has(SelectorRole(0)))

	id, ok := SelectorRole(5).Selector()
	assert.True(t, ok)
	assert.Equal(t, SelectorID(5), id)

	_, ok = SelectorRole(5).Owner()
	assert.False(t, ok)

	uid, ok := OwnerRole(5).Owner()
	assert.True(t, ok)
	assert.Equal(t, uint(5), uid)

	// User IDs keep every bit: no two users share an owner role.
	big := uint(1)<<56 + 5
	assert.NotEqual(t, OwnerRole(5), OwnerRole(big))

	uid, _ = OwnerRole(big).Owner()
	assert.Equal(t, big, uid)
	assert.NotEqual(
		t,
		newRoleSet(1, []Role{OwnerRole(5)}),
		newRoleSet(1, []Role{OwnerRole(big)}),
	)
}

// TestSelectorsKeepTableAcrossRuleEdits checks the table's cutoff: an edit
// that names the same selectors keeps the table, so nothing built from it
// moves, while a group's members are definitions, read by the user sets.
func TestSelectorsKeepTableAcrossRuleEdits(t *testing.T) {
	sel, err := NewSelectors(
		nil,
		[]byte(
			`{"groups":{"group:eng":["alice@"]},"tagOwners":{"tag:web":["alice@"],"tag:ci":["alice@"]},"acls":[{"action":"accept","src":["group:eng"],"dst":["tag:web:22"]}]}`,
		),
	)
	require.NoError(t, err)

	ports, err := NewSelectors(
		sel,
		[]byte(
			`{"groups":{"group:eng":["alice@"]},"tagOwners":{"tag:web":["alice@"],"tag:ci":["alice@"]},"acls":[{"action":"accept","src":["group:eng"],"dst":["tag:web:443"]}]}`,
		),
	)
	require.NoError(t, err)
	assert.Same(t, sel.Table(), ports.Table(), "a port edit keeps the table")

	members, err := NewSelectors(
		ports,
		[]byte(
			`{"groups":{"group:eng":["bob@"]},"tagOwners":{"tag:web":["alice@"],"tag:ci":["alice@"]},"acls":[{"action":"accept","src":["group:eng"],"dst":["tag:web:443"]}]}`,
		),
	)
	require.NoError(t, err)
	assert.Same(
		t,
		sel.Table(),
		members.Table(),
		"a group's members do not name selectors",
	)

	more, err := NewSelectors(
		members,
		[]byte(
			`{"groups":{"group:eng":["bob@"]},"tagOwners":{"tag:web":["alice@"],"tag:ci":["alice@"]},"acls":[{"action":"accept","src":["group:eng","tag:ci"],"dst":["tag:web:443"]}]}`,
		),
	)
	require.NoError(t, err)
	assert.NotSame(t, sel.Table(), more.Table())

	bad, err := NewSelectors(more, []byte(`{`))
	require.Error(t, err)
	assert.Same(t, more, bad, "a document that does not parse keeps the last")

	users := types.Users{{Name: "alice"}, {Name: "bob"}}
	users[0].ID, users[1].ID = 1, 2

	before := NewUserSets(nil, sel, users)
	assert.Same(t, before, NewUserSets(before, ports, users), "same table, same users")

	after := NewUserSets(before, members, users)
	require.NotSame(t, before, after)
	assert.ElementsMatch(
		t,
		[]uint{1, 2},
		graph.Changes(before.byUser, after.byUser),
		"only alice and bob moved",
	)

	// A user no selector names is no change.
	more3 := append(slices.Clone(users), types.User{Name: "zed"})
	more3[2].ID = 3
	assert.Same(t, after, NewUserSets(after, members, more3))
}

func nodeMapOf(nodes types.Nodes) *NodeMap {
	byID := make(map[types.NodeID]*types.Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}

	return graph.NewMap(graph.Same[*types.Node], byID)
}
