package v2

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestExpansionCostFollowsReceiver holds one receiver's filter to the rules
// that reach it: every receiver of a rule shares its sources expanded once,
// so a member's filter under a mesh costs the same at any tailnet size.
// Expanding them again per receiver made every filter cost the tailnet.
func TestExpansionCostFollowsReceiver(t *testing.T) {
	const mesh = `{"acls": [{"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:member:*"]}]}`

	allocs := map[int]float64{}

	for _, n := range []int{100, 1000} {
		users, nodes := benchNodes(n)

		sel, err := NewSelectors(nil, []byte(mesh))
		require.NoError(t, err)

		all := nodeMapOf(nodes)
		roles := Roles{}.Update(NewUserSets(nil, sel, users), all, nil)

		x, err := NewExpansion(
			BuildTemplates(nil, sel),
			Postings{}.Update(roles),
			SubnetApprovals{}.Update(all).Strings(),
			lookupIn(all),
		)
		require.NoError(t, err)

		member := nodes[1].View()
		require.False(t, member.IsTagged())
		addressRules := x.FilterForNode(member)
		require.Len(t, addressRules, 1)

		var reasons formLog

		selected := x.cutFor(member, AddressSources, ReceiverFacts{}, &reasons)
		require.Equal(t, reasonAddressMode, reasons.layout)
		require.Equal(t, addressRules, expandCapSources(selected, nil, x.holders))

		allocs[n] = testing.AllocsPerRun(20, func() { x.FilterForNode(member) })
	}

	t.Logf("allocations of one member's filter: %v", allocs)
	assert.LessOrEqual(
		t,
		allocs[1000],
		allocs[100]+2,
		"a receiver's filter grows with the tailnet",
	)
}
