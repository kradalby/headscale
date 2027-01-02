package policymodel

import (
	"slices"

	"pgregory.net/rapid"
)

// DrawGive draws tags that a holder of held asks to give, each kind that
// [View.MayNotGive] tells apart as often as the next: all it holds, a part of them, tags
// that they own, one of those beside its own, tags that only those own, or any.
func (v *View) DrawGive(t *rapid.T, held []int) []int {
	owned := v.ownedBy(held)

	some := func(from []int, label string) []int {
		if len(from) == 0 {
			return nil
		}

		first := index(t, len(from), label)

		return slices.DeleteFunc(slices.Clone(from), func(tag int) bool {
			return tag != from[first] && !chance(t, 2, label+" too")
		})
	}

	var asked []int

	switch index(t, 6, "gives") {
	case 0:
		asked = slices.Clone(held)
	case 1:
		asked = some(held, "a held tag")
	case 2:
		asked = some(owned, "an owned tag")
	case 3:
		asked = append(some(held, "a held tag"), some(owned, "an owned tag")...)
		slices.Sort(asked)
		asked = slices.Compact(asked)
	case 4:
		asked = some(allTags, "a tag")
	case 5:
		asked = some(
			slices.DeleteFunc(v.ownedBy(owned), func(tag int) bool {
				return slices.Contains(owned, tag) || slices.Contains(held, tag)
			}),
			"a tag two steps away",
		)
	}

	if chance(t, 2, "the other way round") {
		slices.Reverse(asked)
	}

	return asked
}

// ownedBy are the tags that one of held owns.
func (v *View) ownedBy(held []int) []int {
	return slices.DeleteFunc(
		slices.Clone(allTags),
		func(tag int) bool { return !v.tagsMayGive(held, tag) },
	)
}

// DrawGiver draws the edit that has a tag of held, one that they own, or every tagged
// device, own a tag: few policies drawn do.
func (v *View) DrawGiver(t *rapid.T, held []int) SetTagOwners {
	e := SetTagOwners{
		Tag:     index(t, len(Tags), "the given tag"),
		Owners:  []Sel{{Kind: SelTagged}},
		Defined: true,
	}

	from := held
	if owned := v.ownedBy(held); len(owned) > 0 && chance(t, 2, "an owned tag gives") {
		from = owned
	}

	if len(from) > 0 && !chance(t, 4, "every tag gives") {
		e.Owners[0] = Sel{Kind: SelTag, I: pick(t, from, "the giving tag")}
	}

	return e
}
