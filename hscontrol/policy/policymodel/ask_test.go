package policymodel

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestAsks holds the rule for tags asked for in a map request to what Tailscale did
// in the node-tags-ask captures, whose step each case is named for.
func TestAsks(t *testing.T) {
	const a, b, c = 0, 1, 2

	tag := func(i int) Sel { return Sel{Kind: SelTag, I: i} }
	member, tagged := []Sel{{Kind: SelMember}}, []Sel{{Kind: SelTagged}}
	keeps, expires := Asked{}, Asked{Expires: true}

	for _, tt := range []struct {
		name   string
		owners [numTags][]Sel
		// has are the device's tags; none is a user's device.
		has, was, now []int
		want          Asked
	}{
		{
			"tg-first",
			[numTags][]Sel{},
			[]int{a},
			nil,
			[]int{a},
			keeps,
		},
		{
			"tg-present",
			[numTags][]Sel{},
			[]int{b},
			[]int{a},
			[]int{b},
			keeps,
		},
		{
			"tg-order",
			[numTags][]Sel{},
			[]int{a, b},
			[]int{a, b},
			[]int{b, a, b},
			keeps,
		},
		{
			"ta-set-foreign",
			[numTags][]Sel{},
			[]int{a},
			[]int{a},
			[]int{b},
			expires,
		},
		{
			"ta-set-none",
			[numTags][]Sel{},
			[]int{a},
			[]int{a},
			nil,
			expires,
		},
		{
			"tg-moved-none",
			[numTags][]Sel{},
			[]int{b},
			[]int{a},
			nil,
			expires,
		},
		{
			"tg-fewer",
			[numTags][]Sel{},
			[]int{a, b},
			[]int{a, b},
			[]int{a},
			expires,
		},
		{
			"tg-owned",
			[numTags][]Sel{b: {tag(a)}},
			[]int{a},
			[]int{a},
			[]int{b},
			Asked{Tags: []int{b}},
		},
		{
			"tk-add",
			[numTags][]Sel{b: {tag(a)}},
			[]int{a},
			[]int{a},
			[]int{a, b},
			expires,
		},
		{
			"tk-add-owner",
			[numTags][]Sel{b: {tag(a)}},
			[]int{b},
			[]int{b},
			[]int{a, b},
			expires,
		},
		{
			"tk-drop-owned",
			[numTags][]Sel{b: {tag(a)}},
			[]int{a, b},
			[]int{a, b},
			[]int{a},
			expires,
		},
		{
			"tk-drop-owner",
			[numTags][]Sel{b: {tag(a)}},
			[]int{a, b},
			[]int{a, b},
			[]int{b},
			Asked{Tags: []int{b}},
		},
		{
			"tk-self",
			[numTags][]Sel{c: {tag(c)}},
			[]int{b, c},
			[]int{b, c},
			[]int{c},
			Asked{Tags: []int{c}},
		},
		{
			"tb-now-ask",
			[numTags][]Sel{a: member},
			nil,
			nil,
			[]int{a},
			Asked{Tags: []int{a}},
		},
		{
			"tbm-now-ask",
			[numTags][]Sel{},
			nil,
			nil,
			[]int{a},
			Asked{Expires: true, Refused: true},
		},
		{
			"tbm-now-back",
			[numTags][]Sel{},
			nil,
			[]int{a},
			nil,
			keeps,
		},
		{
			"a report again",
			[numTags][]Sel{},
			[]int{b},
			[]int{a},
			[]int{a},
			keeps,
		},
		{
			"a tag of autogroup:tagged beside its own",
			[numTags][]Sel{b: tagged},
			[]int{a},
			[]int{a},
			[]int{a, b},
			expires,
		},
		{
			"a tag of autogroup:tagged",
			[numTags][]Sel{b: tagged},
			[]int{a},
			[]int{a},
			[]int{b},
			Asked{Tags: []int{b}},
		},
		{
			"its own of autogroup:tagged alone",
			[numTags][]Sel{b: tagged},
			[]int{a, b},
			[]int{a, b},
			[]int{b},
			Asked{Tags: []int{b}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := Node{ID: 1, User: 1, Tags: tt.has}
			if n.Tagged() {
				n.User = 0
			}

			v := NewView(World{
				Topology: Topology{
					Users: []User{{ID: 1, Name: "alice"}},
					Nodes: []Node{n},
				},
				Policy: Policy{TagOwners: tt.owners},
			})
			assert.Equal(t, tt.want, v.Asks(n, tt.was, tt.now))
		})
	}
}

// TestAsksRefused: what ends a refusal, and what does not (node-policy-ask captures).
func TestAsksRefused(t *testing.T) {
	const a, b = 0, 1

	member := []Sel{{Kind: SelMember}}

	for _, tt := range []struct {
		name   string
		owners [numTags][]Sel
		now    []int
		want   Asked
	}{
		{
			"the same",
			[numTags][]Sel{},
			[]int{a},
			Asked{Refused: true},
		},
		{
			"the same, allowed by now",
			[numTags][]Sel{a: member},
			[]int{a},
			Asked{Refused: true},
		},
		{
			"dropped",
			[numTags][]Sel{},
			nil,
			Asked{},
		},
		{
			"another refused one",
			[numTags][]Sel{a: member},
			[]int{b},
			Asked{Expires: true, Refused: true},
		},
		{
			"an allowed one",
			[numTags][]Sel{b: member},
			[]int{b},
			Asked{Tags: []int{b}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := Node{ID: 1, User: 1, Refused: true}
			v := NewView(World{
				Topology: Topology{
					Users: []User{{ID: 1, Name: "alice"}},
					Nodes: []Node{n},
				},
				Policy: Policy{TagOwners: tt.owners},
			})
			assert.Equal(t, tt.want, v.Asks(n, []int{a}, tt.now))
		})
	}
}

// The auto-approvers take a device whose tags are refused for its user's, the rest of
// the policy for nobody's.
func TestARefusedDeviceServesRoutes(t *testing.T) {
	member := []Sel{{Kind: SelMember}}
	n := Node{ID: 1, User: 1, Refused: true, V4: netip.MustParseAddr("100.64.0.1")}
	v := NewView(World{
		Topology: Topology{Users: []User{{ID: 1, Name: "alice"}}, Nodes: []Node{n}},
		Policy: Policy{
			AutoApprovers: AutoApprovers{Routes: []RouteApproval{{Route: 1, By: member}}},
		},
	})

	assert.True(t, v.Approvable(n, 1))
	assert.False(t, v.holds(member, n))
}

// TestMayNotGive holds what a holder of tags may give to what Tailscale answered in the
// tag-part, tag-part-again and tag-current captures.
func TestMayNotGive(t *testing.T) {
	const a, b, c = 0, 1, 2

	gives := [numTags][]Sel{c: {{Kind: SelTag, I: a}}}
	itself := [numTags][]Sel{a: {{Kind: SelTag, I: a}}}
	tagged := [numTags][]Sel{b: {{Kind: SelTagged}}}

	for _, tt := range []struct {
		name              string
		owners            [numTags][]Sel
		held, asked, want []int
	}{
		{"all", gives, []int{a, b}, []int{a, b}, nil},
		{"all, the other way round", gives, []int{a, b}, []int{b, a}, nil},
		{"a part", gives, []int{a, b}, []int{a}, []int{a}},
		{"a part that owns itself", itself, []int{a, b}, []int{a}, nil},
		{"an owned one", gives, []int{a, b}, []int{c}, nil},
		{"an owned one beside all", gives, []int{a, b}, []int{b, c, a}, []int{b, a}},
		{"an owned one beside its owner", gives, []int{a}, []int{a, c}, []int{a}},
		{"its only one twice", gives, []int{a}, []int{a, a}, []int{a, a}},
		{"every tagged one's", tagged, []int{a}, []int{b}, nil},
		{"every tagged one's, by none", tagged, nil, []int{b}, []int{b}},
		{"none", gives, []int{a}, nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := NewView(World{Policy: Policy{TagOwners: tt.owners}})
			assert.Equal(t, tt.want, v.MayNotGive(tt.held, tt.asked))
		})
	}
}
