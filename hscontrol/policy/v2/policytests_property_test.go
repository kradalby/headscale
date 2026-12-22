// The tests and sshTests of a policy, run over generated worlds: every
// assertion is judged by policymodel's reference, whether they run on a
// write, at boot or without a tailnet, and so is what is said of a refusal.

package v2

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"pgregory.net/rapid"
	"tailscale.com/util/multierr"
)

// testsReach are what [TestRapidPolicyTestsFollowReference] must reach, by
// the share of cases that do, far under what its draws give.
var testsReach = map[string]float64{
	"acl-got-accept":               0.1,
	"acl-got-deny":                 0.1,
	"acl-in-part-want-accept":      0.005,
	"acl-untestable":               0.1,
	"dst-several-nodes":            0.06,
	"dst-unheld":                   0.1,
	"src-unheld":                   0.015,
	"src-several-nodes":            0.06,
	"proto-omitted":                0.15,
	"proto-sctp":                   0.02,
	"port-above-range":             0.01,
	"ssh-got-accept":               0.02,
	"ssh-got-check":                0.007,
	"ssh-got-deny":                 0.1,
	"ssh-check-and-accept":         0.003,
	"ssh-root-by-nonroot-alone":    0.007,
	"ssh-self-of-two-users":        0.002,
	"ssh-two-dsts":                 0.15,
	"ssh-untestable":               0.1,
	"misshapen-acl":                0.01,
	"misshapen-ssh":                0.01,
	"misshapen-loads-acl":          0.01,
	"misshapen-loads-ssh":          0.01,
	"undefined-tag-used-twice":     0.02,
	"shared-user-name":             0.05,
	"early-error-with-both-blocks": 0.06,
	"offline-user-only-denied":     0.01,
	"holding":                      0.15,
	"judged":                       0.3,
}

// TestRapidPolicyTestsFollowReference draws a world and tests for its
// policy, at times with a defect that refuses the policy before any runs,
// and holds the write ([ValidatePolicy]), the boot
// ([PolicyManager.RunTests], [PolicyManager.RunSSHTests]) and the check
// without a tailnet ([CheckPolicy]) to the reference: refused exactly when
// an assertion does not hold, and [Explain] naming each such assertion, its
// place, what it wants and what it gets, and nothing else; a policy loads at
// boot whatever its tests say, but for the forms the parse refuses; with the
// assertions that hold alone it is accepted. An assertion that
// no document or capture decides (PBT.md) may go either way, alone.
func TestRapidPolicyTestsFollowReference(t *testing.T) {
	t.Parallel()

	var reach reachTally

	count := reach.count

	rapid.Check(t, func(t *rapid.T) {
		defect := rapid.IntRange(0, 5).Draw(t, "defect")
		w, pt := policymodel.DrawPolicyTests(
			t,
			compiled(policymodel.Worlds().Draw(t, "world")),
		)

		var (
			early     bool
			kind, tok string
			index     int
		)

		switch defect {
		case 3:
			pt, kind, index, early = pt.Misshape(t)
		case 5:
			w, tok = policymodel.ShareName(t, w)
		}

		doc, places := pt.Document(w.Policy.HuJSON())

		var tag string
		if defect == 4 {
			doc, tag = policymodel.UndefineTag(t, w, doc)
		}

		users, nodes := w.Topology.Build()
		write := ValidatePolicy(doc, users, nodes.ViewSlice())

		reach.oneCase()

		entries := len(pt.Tests) + len(pt.SSH)

		if len(pt.Tests) > 0 && len(pt.SSH) > 0 && (early || tag != "" || tok != "") {
			count("early-error-with-both-blocks")
		}

		// A policy with one of these is refused before its tests run.
		var refused string

		if kind != "" && !early {
			count("misshapen-loads-" + kind)
		}

		switch {
		case early:
			count("misshapen-" + kind)

			for _, err := range []error{write, CheckPolicy(doc)} {
				refused = cmp.Or(
					refused,
					refusedEarly(doc, err, entries),
					entriesNamed(Explain(doc, err), places, []entryAt{{kind, index}}),
				)
			}
		case tag != "":
			count("undefined-tag")

			for _, err := range []error{write, CheckPolicy(doc)} {
				uses, msg := namedAt(
					Explain(doc, err),
					doc,
					fmt.Sprintf("unknown tag %q", tag),
					tag,
				)
				if uses > 1 {
					count("undefined-tag-used-twice")
				}

				refused = cmp.Or(refused, refusedEarly(doc, err, entries), msg)
			}
		case tok != "":
			count("shared-user-name")

			refused = cmp.Or(
				refusedEarly(doc, write, entries),
				sharedNamesDiffer(doc, write, w.AmbiguousTokens()),
			)

			// Users a stored policy names may come to share a name.
			_, msg := boots(doc, w)
			refused = cmp.Or(refused, msg)
		}

		if refused != "" {
			t.Fatalf(
				"misshapen %s[%d], undefined %q, shared %q: %s\n%s%s",
				kind,
				index,
				tag,
				tok,
				refused,
				doc,
				w.Topology.GoString(),
			)
		}

		if early || tag != "" || tok != "" {
			return
		}

		pm, msg := boots(doc, w)
		if msg != "" {
			t.Fatalf("%s\n%s%s", msg, doc, w.Topology.GoString())
		}

		ref := policymodel.RefOf(w)
		want := ref.Assert(pt)

		count(ref.TestReach(pt)...)

		if slices.ContainsFunc(
			want,
			func(a policymodel.Assertion) bool { return a.Open == "" },
		) {
			count("judged")
		}

		if msg := testsDiffer(doc, places, write, want); msg != "" {
			t.Fatalf("a write: %s\n%s%s", msg, doc, w.Topology.GoString())
		}

		if holding := pt.Holding(want); len(holding.Tests)+len(holding.SSH) > 0 {
			count("holding")

			doc, _ := holding.Document(w.Policy.HuJSON())

			err := ValidatePolicy(doc, users, nodes.ViewSlice())
			if err != nil {
				t.Fatalf(
					"a policy whose tests all hold is refused: %s\n%s%s",
					err,
					doc,
					w.Topology.GoString(),
				)
			}
		}

		if msg := testsDiffer(
			doc,
			places,
			multierr.New(pm.RunTests(), pm.RunSSHTests()),
			want,
		); msg != "" {
			t.Fatalf("at boot: %s\n%s%s", msg, doc, w.Topology.GoString())
		}

		if names := pt.UsersOnlyDenied(w.Policy); len(names) > 0 {
			count("offline-user-only-denied")
		}

		if msg := testsDiffer(
			doc,
			places,
			CheckPolicy(doc),
			policymodel.StandIns(w.Policy, pt).Assert(pt),
		); msg != "" {
			t.Fatalf("without a tailnet: %s\n%s", msg, doc)
		}
	})

	reach.require(t, testsReach)
}

// reachTally counts the cases of a property and what they reached.
type reachTally struct {
	mu    sync.Mutex
	cases int
	n     map[string]int
}

func (r *reachTally) oneCase() {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.cases++
}

func (r *reachTally) count(names ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.n == nil {
		r.n = map[string]int{}
	}

	for _, n := range names {
		r.n[n]++
	}
}

// require fails t for each of rates reached by too few cases.
func (r *reachTally) require(t *testing.T, rates map[string]float64) {
	t.Helper()

	var table strings.Builder
	for _, n := range slices.Sorted(maps.Keys(r.n)) {
		fmt.Fprintf(&table, "%-32s %d\n", n, r.n[n])
	}

	t.Logf("of %d cases:\n%s", r.cases, table.String())

	for n, rate := range rates {
		if floor := policymodel.Floor(r.cases, rate); r.n[n] < floor {
			t.Errorf("%s in %d of %d cases, under %d", n, r.n[n], r.cases, floor)
		}
	}
}

// boots loads doc, w's policy with tests, as the server does at boot: it
// must load whatever its tests say, and serve what it does without them.
func boots(doc []byte, w policymodel.World) (*PolicyManager, string) {
	users, nodes := w.Topology.Build()

	pm, err := NewPolicyManager(doc, users, nodes.ViewSlice())
	if err != nil {
		return nil, "at boot the policy is refused for its tests: " + stableError(err)
	}

	plain, err := NewPolicyManager(w.Policy.HuJSON(), users, nodes.ViewSlice())
	if err != nil {
		return nil, "at boot the policy without tests is refused: " + stableError(err)
	}

	for _, n := range nodes {
		got, gotErr := pm.FilterForNode(n.View())
		want, wantErr := plain.FilterForNode(n.View())
		gotSSH, gotSSHErr := pm.SSHPolicy("", n.View())
		wantSSH, wantSSHErr := plain.SSHPolicy("", n.View())

		err := cmp.Or(gotErr, wantErr, gotSSHErr, wantSSHErr)
		if err != nil {
			return nil, fmt.Sprintf("n%d's policy does not compile: %v", n.ID, err)
		}

		if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(gotSSH, wantSSH) {
			return nil, fmt.Sprintf("at boot the tests change what n%d is served", n.ID)
		}
	}

	return pm, ""
}

// refusedEarly holds err to refuse doc before its tests run, all of its
// entries counted.
func refusedEarly(doc []byte, err error, entries int) string {
	if err == nil {
		return "the policy is accepted"
	}

	e := Explain(doc, err)

	switch {
	case len(e.Errors) == 0:
		return "no problem is named: " + err.Error()
	case len(e.FailedTests) != 0 || e.FailedTestCount != 0:
		return fmt.Sprintf("tests failed that did not run: %+v", e.FailedTests)
	case e.TestsNotRun != entries:
		return fmt.Sprintf(
			"%d of %d entries are counted as not run",
			e.TestsNotRun,
			entries,
		)
	}

	return ""
}

// namedAt counts the problems of e that say what, and says when one is not
// where doc names name, or two are at one place.
func namedAt(e Explanation, doc []byte, what, name string) (int, string) {
	lines := bytes.Split(doc, []byte("\n"))
	seen := map[policymodel.Place]bool{}

	for _, p := range e.Errors {
		if !strings.HasPrefix(p.Message, what) {
			continue
		}

		at := policymodel.Place{Line: p.Line, Column: p.Column}
		if seen[at] || p.Line == 0 ||
			!bytes.HasPrefix(lines[p.Line-1][p.Column-1:], []byte(`"`+name)) {
			return 0, fmt.Sprintf("%q is placed at %+v", p.Message, at)
		}

		seen[at] = true
	}

	return len(seen), ""
}

// sharedNamesDiffer holds err to name each of tokens once, and nothing else.
func sharedNamesDiffer(doc []byte, err error, tokens []string) string {
	e := Explain(doc, err)

	for _, tok := range tokens {
		n, msg := namedAt(e, doc, fmt.Sprintf("%q matches more than one user", tok), tok)
		if msg != "" || n != 1 {
			return cmp.Or(msg, fmt.Sprintf("%s is named %d times: %+v", tok, n, e.Errors))
		}
	}

	if len(e.Errors) != len(tokens) {
		return fmt.Sprintf(
			"%d problems for the shared names %v: %+v",
			len(e.Errors),
			tokens,
			e.Errors,
		)
	}

	return ""
}

// entryAt is an entry of a block, by kind and index.
type entryAt struct {
	kind  string
	index int
}

// entriesNamed holds e's problems to be of exactly entries, each at its place.
func entriesNamed(
	e Explanation,
	places map[string][]policymodel.Place,
	entries []entryAt,
) string {
	named := map[entryAt]bool{}

	for _, p := range e.Errors {
		var (
			at entryAt
			ok bool
		)

		for kind, block := range map[string]string{"acl": testsBlock, "ssh": sshTestsBlock} {
			_, err := fmt.Sscanf(p.Message, block+"[%d]: ", &at.index)
			if err == nil {
				at.kind, ok = kind, true
			}
		}

		if !ok || !slices.Contains(entries, at) {
			return fmt.Sprintf("%q is no problem of %v", p.Message, entries)
		}

		if where := (policymodel.Place{Line: p.Line, Column: p.Column}); where != places[at.kind][at.index] {
			return fmt.Sprintf(
				"%q is placed at %+v, the entry is at %+v",
				p.Message,
				where,
				places[at.kind][at.index],
			)
		}

		named[at] = true
	}

	for _, at := range entries {
		if !named[at] {
			return fmt.Sprintf("%v cannot be tested and is not named: %+v", at, e.Errors)
		}
	}

	return ""
}

// testsDiffer holds err, what running the tests of doc gave, to want.
func testsDiffer(
	doc []byte,
	places map[string][]policymodel.Place,
	err error,
	want []policymodel.Assertion,
) string {
	e := Explain(doc, err)

	if (err == nil) != (len(e.Errors)+len(e.FailedTests) == 0) ||
		e.ErrorCount != len(e.Errors) ||
		e.FailedTestCount != len(e.FailedTests) ||
		e.TestsNotRun != 0 {
		return fmt.Sprintf("the error %v is explained as %+v", err, e)
	}

	var (
		untestable []entryAt
		expected   = map[FailedTest]policymodel.Assertion{}
		times      = map[FailedTest]int{}
	)

	for _, a := range want {
		if at := (entryAt{a.Kind, a.Index}); a.Untestable &&
			!slices.Contains(untestable, at) {
			untestable = append(untestable, at)
		}

		at := places[a.Kind][a.Index]
		key := FailedTest{
			Kind:   a.Kind,
			Index:  a.Index,
			Src:    a.Src,
			Dst:    a.Dst,
			User:   a.User,
			Want:   a.Want,
			Line:   at.Line,
			Column: at.Column,
		}
		expected[key] = a
		times[key]++
	}

	if msg := entriesNamed(e, places, untestable); msg != "" {
		return msg
	}

	got := map[FailedTest]int{}

	for _, f := range e.FailedTests {
		key := f
		key.Got = ""
		got[key]++

		a, ok := expected[key]

		switch {
		case !ok:
			return fmt.Sprintf("%+v is no assertion of the policy", f)
		case f.Got == f.Want || a.Open == "" && !slices.Contains(a.Got, f.Got):
			return fmt.Sprintf("%+v is reported, the policy gives %v", f, a)
		case !failureRendered(err.Error(), f):
			return fmt.Sprintf("%+v is not in the text:\n%s", f, err)
		}
	}

	keys := slices.SortedFunc(maps.Keys(expected), func(a, b FailedTest) int {
		return cmp.Or(
			cmp.Compare(a.Kind, b.Kind),
			cmp.Compare(a.Index, b.Index),
			cmp.Compare(a.Dst, b.Dst),
			cmp.Compare(a.User, b.User),
			cmp.Compare(a.Want, b.Want),
		)
	})

	for _, key := range keys {
		a, n := expected[key], got[key]

		switch {
		case a.Open != "" && !a.Untestable:
			if n != 0 && n != times[key] {
				return fmt.Sprintf("%v is reported %d of %d times", a, n, times[key])
			}
		case !a.Untestable && a.Fails() && n != times[key]:
			return fmt.Sprintf(
				"%v fails and is reported %d of %d times",
				a,
				n,
				times[key],
			)
		case (a.Untestable || !a.Fails()) && n != 0:
			return fmt.Sprintf("%v is reported as failed", a)
		}
	}

	return ""
}

// failureRendered reports whether text has a line saying f.
func failureRendered(text string, f FailedTest) bool {
	who := f.Src
	if f.Kind == "ssh" {
		who += "/" + f.User
	}

	want := map[string]string{testAccept: "expected ALLOWED,", testDeny: "expected DENIED,", testCheck: "expected ALLOWED via check,"}[f.Want]
	got := map[string]string{testAccept: "got ALLOWED", testDeny: "got DENIED", testCheck: "got ALLOWED"}[f.Got]

	return slices.ContainsFunc(strings.Split(text, "\n"), func(l string) bool {
		return strings.HasPrefix(l, who+" -> "+f.Dst) && strings.Contains(l, want+" "+got)
	})
}

// TestRapidPolicyTextFollowsContract holds [CheckPolicyText] to what it says
// of a text, and [Explain] to where the reason is: a NUL byte anywhere, even
// in a comment, comes first; then a blank text; then a value that is not an
// object. A text that does not parse is the parse's to refuse.
func TestRapidPolicyTextFollowsContract(t *testing.T) {
	t.Parallel()

	type value struct {
		text string
		want error
	}

	var reach reachTally

	values := []value{
		{"", ErrPolicyEmpty},
		{"{}", nil},
		{"null", ErrPolicyNotObject},
		{"[]", ErrPolicyNotObject},
		{`[{"acls": []}]`, ErrPolicyNotObject},
		{`"{}"`, ErrPolicyNotObject},
		{"0", ErrPolicyNotObject},
		{"false", ErrPolicyNotObject},
		{"{", nil},
		{"{} {}", nil},
		{"policy", nil},
	}
	blanks := rapid.SliceOfN(rapid.SampledFrom([]string{" ", "\n", "\t", "\r\n"}), 0, 4)
	comments := rapid.SampledFrom([]string{"", "", "// é, a policy\n", "/* [\n] */"})

	rapid.Check(t, func(t *rapid.T) {
		v := rapid.SampledFrom(values).Draw(t, "value")
		if rapid.IntRange(0, 3).Draw(t, "whole") == 3 {
			v = value{string(policymodel.Policies().Draw(t, "policy").HuJSON()), nil}
		}

		before := strings.Join(blanks.Draw(t, "before"), "") + comments.Draw(t, "comment")
		after := strings.Join(blanks.Draw(t, "after"), "")
		text, want, at := before+v.text+after, v.want, len(before)

		// A comment alone is not blank, and no value.
		if errors.Is(want, ErrPolicyEmpty) && strings.Contains(before, "/") {
			want = nil
		}

		if rapid.IntRange(0, 3).Draw(t, "nul") == 3 {
			at = rapid.IntRange(0, len(text)).Draw(t, "nul-at")
			text, want = text[:at]+"\x00"+text[at:], ErrPolicyNUL
		}

		reach.oneCase()
		reach.count(fmt.Sprint(want))

		err := CheckPolicyText([]byte(text))
		if !errors.Is(err, want) {
			t.Fatalf("%q is %v, want %v", text, err, want)
		}

		if want == nil {
			return
		}

		var place policymodel.Place

		if !errors.Is(want, ErrPolicyEmpty) {
			lines := strings.Split(text[:at], "\n")
			place = policymodel.Place{
				Line:   len(lines),
				Column: 1 + len(lines[len(lines)-1]),
			}
		}

		e := Explain([]byte(text), err)
		if len(e.Errors) != 1 ||
			e.Errors[0] != (PolicyError{Message: want.Error(), Line: place.Line, Column: place.Column}) ||
			e.TestsNotRun != 0 {
			t.Fatalf("%q is explained as %+v, want %q at %+v", text, e, want, place)
		}
	})

	rates := map[string]float64{}
	for _, want := range []error{nil, ErrPolicyEmpty, ErrPolicyNotObject, ErrPolicyNUL} {
		rates[fmt.Sprint(want)] = 0.02
	}

	reach.require(t, rates)
}
