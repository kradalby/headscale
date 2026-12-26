package v2

import (
	"fmt"
	"slices"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"pgregory.net/rapid"
)

// TestRapidTagOwnersFollowReference holds who may give a device a tag to the
// plain reading of tagOwners: for every tag of a drawn world, every user,
// every device and a credential holding each set of tags. The
// front door asks the same reference what a login and an API write get.
func TestRapidTagOwnersFollowReference(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		w := compiled(policymodel.Worlds().Draw(t, "world"))
		v := policymodel.NewView(w)

		users, nodes := w.Topology.Build()

		pm, err := NewPolicyManager(w.Policy.HuJSON(), users, nodes.ViewSlice())
		if err != nil {
			t.Fatalf("the generated policy is refused: %v", err)
		}

		hold := func(who string, tag int, got, want bool) {
			if want = want && w.Policy.DefinesTag(tag); got != want {
				t.Fatalf(
					"%s may give %s: %t, want %t; owners %v",
					who,
					policymodel.Tags[tag],
					got,
					want,
					w.Policy.TagOwners[tag],
				)
			}
		}

		for tag, name := range policymodel.Tags {
			for _, u := range users {
				hold(
					fmt.Sprintf("user %d", u.ID),
					tag,
					pm.UserCanHaveTag(u.View(), name),
					v.UserOwnsTag(u.ID, tag),
				)
			}

			for _, n := range nodes {
				m, _ := w.Topology.Node(n.ID)
				hold(
					fmt.Sprintf("n%d", n.ID),
					tag,
					deviceMayGive(pm, n.View(), name),
					v.DeviceOwnsTag(m, tag),
				)
			}
		}

		for set := range 1 << len(policymodel.Tags) {
			var (
				held       []int
				names, own []string
			)

			for tag, name := range policymodel.Tags {
				if set&(1<<tag) != 0 {
					held, names = append(held, tag), append(names, name)
				}
			}

			for tag, name := range policymodel.Tags {
				if v.TagsOwnTag(held, tag) {
					own = append(own, name)
				}
			}

			slices.Sort(own)

			if got := pm.TagsOwnedByTags(names); !slices.Equal(got, own) {
				t.Fatalf("a credential of %v has %v to give, want %v", names, got, own)
			}

			// Each tag of the asked ones not at all, once or twice, either way round.
			for n := range 27 {
				var asked []int

				for tag, left := 0, n; tag < len(policymodel.Tags); tag++ {
					asked = append(asked, slices.Repeat([]int{tag}, left%3)...)
					left /= 3
				}

				if set%2 == 0 {
					slices.Reverse(asked)
				}

				gives := tagNames(asked)
				not := tagNames(v.MayNotGive(held, asked))

				if got := pm.TagsRefused(names, gives); !slices.Equal(got, not) {
					t.Fatalf("%v give %v: refused %v, want %v", names, gives, got, not)
				}
			}
		}
	})
}

func tagNames(tags []int) []string {
	out := make([]string, 0, len(tags))
	for _, tag := range tags {
		out = append(out, policymodel.Tags[tag])
	}

	return out
}
