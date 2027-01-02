package policymodel

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
)

// coverageSamples is how many drawn cases the coverage test classifies,
// at coverageSteps, the step count builders run.
const (
	coverageSamples = 1000
	coverageSteps   = 10
)

// TestCoverage classifies drawn cases and fails when a required shape
// falls below its floor: a generator that stops reaching a shape fails
// here, not in review. Run with -v for the table.
func TestCoverage(t *testing.T) {
	t.Parallel()

	worlds, scenarios := map[string]int{}, map[string]int{}
	gen := Scenarios(coverageSteps)

	for i := range coverageSamples {
		for _, name := range Classify(Scenario{Start: Worlds().Example(i)}, Required) {
			worlds[name]++
		}

		for _, name := range Classify(gen.Example(i), Required) {
			scenarios[name]++
		}
	}

	var table strings.Builder

	fmt.Fprintf(
		&table,
		"%-36s %8s %10s %6s  %s\n",
		"shape",
		"worlds",
		"scenarios",
		"floor",
		"why",
	)

	for _, sh := range Required {
		w := "-"
		if sh.World != nil {
			w = strconv.Itoa(worlds[sh.Name])
		}

		fmt.Fprintf(
			&table,
			"%-36s %8s %10d %6.0f  %s\n",
			sh.Name,
			w,
			scenarios[sh.Name],
			sh.Min*coverageSamples,
			sh.Why,
		)

		if floor := int(sh.Min * coverageSamples); scenarios[sh.Name] < floor {
			t.Errorf(
				"%s in %d of %d scenarios, floor %d",
				sh.Name,
				scenarios[sh.Name],
				coverageSamples,
				floor,
			)
		}
	}

	t.Logf("cases out of %d containing each shape:\n%s", coverageSamples, table.String())
}

// findAnchor returns the first drawn world, as fix rewrites it, holding an
// anchor ok accepts whose receiver reads in address form, and the index
// in its first rule's list of another rule ok names.
func findAnchor(
	t *testing.T,
	fix func(World) World,
	ok func(v *View, an anchor) (int, bool),
) (World, anchor, int) {
	t.Helper()

	for i := range 5000 {
		w := fix(Worlds().Example(i))
		v := NewView(w)

		for _, an := range v.anchors() {
			n, _ := w.Topology.Node(an.recv)
			if v.Eligible(n) {
				continue
			}

			if x, found := ok(v, an); found {
				return w, an, x
			}
		}
	}

	t.Fatal("no drawn world holds such an anchor")

	return World{}, anchor{}, 0
}

// swapPartner is a rule of first's list outside the anchor that differs
// from first and shares no key with then: swapped into first's index, the
// index holds a rule of another key, though first never changed.
func swapPartner(v *View, an anchor) (int, bool) {
	p := v.World.Policy
	l := p.List(an.first.Grant)

	for x := range l {
		r := RuleRef{Grant: an.first.Grant, I: x}
		if r == an.first || r == an.between || r == an.then ||
			reflect.DeepEqual(l[x], l[an.first.I]) ||
			sameSourcesAndProtocol(l[x], an.first.Grant, p.Rule(an.then), an.then.Grant) {
			continue
		}

		return x, true
	}

	return 0, false
}

// A same-length reorder keeps every list's length and every selector, yet
// moves first's index onto another rule: no anchor's key moved.
func TestAnchorMovedIgnoresReorder(t *testing.T) {
	w, an, x := findAnchor(t, func(w World) World { return w }, swapPartner)

	st := Step{
		Edits: []Edit{SwapRules{Grant: an.first.Grant, I: x, J: an.first.I}},
		Reads: []types.NodeID{an.recv},
	}
	b, a := NewView(w), NewView(w.Apply(st.Edits...))

	if reflect.DeepEqual(b.World.Policy.Rule(an.first), a.World.Policy.Rule(an.first)) {
		t.Fatalf("swapping %s with %d left its index as it was", an.first, x)
	}

	if anchorMoved(b, a, st) {
		t.Errorf("%v: a reorder counted as moving the key of %s", st, an.first)
	}
}

// The soak's F37: first's list keeps its length while then's list loses a
// rule before then, a duplicate, so the selector table stays; then's index
// is past the end after.
func TestAnchorMovedPastAShortenedList(t *testing.T) {
	// Then's list ends at then, after a copy of it at the front.
	cut := func(w World) World {
		v := NewView(w)
		for _, an := range v.anchors() {
			if an.first.Grant == an.then.Grant {
				continue
			}

			l := ruleList(&w.Policy, an.then.Grant)
			*l = append(
				[]Rule{(*l)[an.then.I].clone()},
				cloneEach((*l)[:an.then.I+1], Rule.clone)...)

			return w
		}

		return w
	}

	w, an, x := findAnchor(t, cut, func(v *View, an anchor) (int, bool) {
		if an.first.Grant == an.then.Grant ||
			an.then.I != len(v.World.Policy.List(an.then.Grant))-1 {
			return 0, false
		}

		return swapPartner(v, an)
	})

	st := Step{
		Edits: []Edit{
			SwapRules{Grant: an.first.Grant, I: x, J: an.first.I},
			RemoveRule{Ref: RuleRef{Grant: an.then.Grant}},
		},
		Reads: []types.NodeID{an.recv},
	}
	b, a := NewView(w), NewView(w.Apply(st.Edits...))

	if !sameSet(b.World.Policy.Selectors(), a.World.Policy.Selectors()) {
		t.Fatalf("%v changed the selector table", st)
	}

	if an.then.I < len(a.World.Policy.List(an.then.Grant)) {
		t.Fatalf("%s is still in its list after %v", an.then, st)
	}

	if anchorMoved(b, a, st) {
		t.Errorf("%v: counted as moving the key of %s", st, an.first)
	}
}

func TestKeptFollowsRuleEdits(t *testing.T) {
	g := func(i int) RuleRef { return RuleRef{Grant: true, I: i} }
	acl := RuleRef{I: 1}

	for _, tc := range []struct {
		name  string
		edits []Edit
		ref   RuleRef
		want  bool
	}{
		{"in place", []Edit{SetPorts{Rule: g(1)}}, g(1), true},
		{"swapped away", []Edit{SwapRules{Grant: true, I: 0, J: 1}}, g(1), false},
		{"swapped back", []Edit{SwapRules{Grant: true, I: 0, J: 1}, SwapRules{Grant: true, I: 1, J: 0}}, g(1), true},
		{"swap in the other list", []Edit{SwapRules{I: 0, J: 1}}, g(1), true},
		{"added before", []Edit{AddRule{Ref: g(0)}}, g(1), false},
		{"added after", []Edit{AddRule{Ref: g(2)}}, g(1), true},
		{"removed", []Edit{RemoveRule{Ref: g(1)}}, g(1), false},
		{"removed before, added before", []Edit{RemoveRule{Ref: g(0)}, AddRule{Ref: g(0)}}, g(1), true},
		{"removed before, added after", []Edit{RemoveRule{Ref: g(0)}, AddRule{Ref: g(3)}}, g(1), false},
		{"lists replaced", []Edit{SetRules{}}, acl, false},
		{"allow all", []Edit{AllowAll{}}, acl, false},
	} {
		if got := kept(Step{Edits: tc.edits}, tc.ref); got != tc.want {
			t.Errorf("%s: kept %s = %t, want %t", tc.name, tc.ref, got, tc.want)
		}
	}
}
