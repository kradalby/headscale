package servertest

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"pgregory.net/rapid"
)

// policyTestsStep writes a policy with tests and sshTests against the world as
// it stands. The server takes it exactly when the reference has every test
// hold, and says of each other what failed; a refused one changes nothing.
func (fd *frontDoor) policyTestsStep(at string) {
	// What a refusal names is only in the answers of the API.
	if fd.policyFile != "" {
		fd.run.tally.step("policy tests left out (a policy file)")

		return
	}

	fd.run.tally.steps[stepNames[stepPolicyTests]]++
	fd.model()

	// The tests see every device the policy is given, a waiting one too.
	w := fd.w

	w.Topology.Nodes = slices.Clone(w.Topology.Nodes)
	for i := range w.Topology.Nodes {
		w.Topology.Nodes[i].Pending = false
	}

	w, pt := policymodel.DrawPolicyTests(fd.t, w)
	if shared := w.AmbiguousTokens(); len(shared) > 0 {
		doc, _ := pt.Document(w.Policy.HuJSON())
		fd.refusedEarly(at, "a token names several users", doc, pt,
			func(problems []policymodel.PolicyProblem) string {
				return policymodel.SharedNamesDiffer(problems, doc, shared)
			})

		return
	}

	switch rapid.IntRange(0, 5).Draw(fd.t, "defect") {
	case 2:
		if fd.manyFailures(at, w, pt) {
			return
		}
	case 3:
		bad, kind, i, early := pt.Misshape(fd.t)
		if early {
			doc, places := bad.Document(w.Policy.HuJSON())
			fd.refusedEarly(at, "a misshapen test", doc, bad,
				func(problems []policymodel.PolicyProblem) string {
					return policymodel.EntriesNamed(
						problems,
						places,
						[]policymodel.TestEntry{{Kind: kind, Index: i}},
					)
				})

			return
		}

		pt = bad
	case 4:
		doc, _ := pt.Document(w.Policy.HuJSON())

		doc, tag := policymodel.UndefineTag(fd.t, w, doc)
		if tag != "" {
			fd.refusedEarly(at, "an undefined tag", doc, pt,
				func(problems []policymodel.PolicyProblem) string {
					_, msg := policymodel.NamedAt(
						problems,
						doc,
						fmt.Sprintf("unknown tag %q", tag),
						tag,
					)

					return msg
				})

			return
		}
	case 5:
		text := rapid.SampledFrom([]string{
			"", " \n\t", "null", "[]", "// nothing\n1", `"{}"`, "{}\x00",
		}).Draw(fd.t, "no policy")
		fd.refusedEarly(at, "no policy", []byte(text), policymodel.PolicyTests{},
			func(problems []policymodel.PolicyProblem) string {
				if len(problems) != 1 {
					return fmt.Sprintf("%q has the problems %+v", text, problems)
				}

				return ""
			})

		return
	}

	want := policymodel.RefOf(w).Assert(pt)
	fd.writeWithTests(at, w, pt, want)

	if holding := pt.Holding(want); len(holding.Tests)+len(holding.SSH) > 0 {
		fd.writeWithTests(at, w, holding, policymodel.RefOf(w).Assert(holding))
	}
}

// writeWithTests writes w's policy with pt, of which the reference makes want.
func (fd *frontDoor) writeWithTests(
	at string,
	w policymodel.World,
	pt policymodel.PolicyTests,
	want []policymodel.Assertion,
) {
	doc, places := pt.Document(w.Policy.HuJSON())
	dry := rapid.Bool().Draw(fd.t, "policy dry run")

	d, err := fd.putPolicy(at, doc, dry)
	if err != nil && (d.TestsNotRun != 0 ||
		len(d.PolicyErrors)+len(d.FailedTests) == 0 ||
		d.PolicyErrorCount != len(d.PolicyErrors) ||
		d.FailedTestCount != len(d.FailedTests)) {
		fd.t.Fatalf("%s: a policy with tests is refused by %v\n%s", at, err, doc)
	}

	msg := policymodel.AssertionsDiffer(d.PolicyErrors, d.FailedTests, places, want)
	if msg != "" {
		fd.t.Fatalf("%s: a policy with tests: %s\n%s", at, msg, doc)
	}

	outcome := ": taken"

	switch {
	case err != nil:
		outcome = ": refused"
	case dry:
		outcome = ": would be taken"
	default:
		fd.policyWritten(string(doc))
		fd.w.Policy = w.Policy
		fd.policyRelays = nil
	}

	fd.run.tally.steps[stepNames[stepPolicyTests]+outcome]++

	fd.policyHeld(at, "a policy with tests"+outcome)
}

// policyRefusal is what the server says of a policy it refuses.
type policyRefusal struct {
	PolicyErrors     []policymodel.PolicyProblem   `json:"policyErrors"`
	PolicyErrorCount int                           `json:"policyErrorCount"`
	FailedTests      []policymodel.FailedAssertion `json:"failedTests"`
	FailedTestCount  int                           `json:"failedTestCount"`
	TestsNotRun      int                           `json:"testsNotRun"`
}

const fdPolicyPath = "/api/headscale/v0/policy"

// putPolicy writes doc, and is what the server says when it refuses it.
func (fd *frontDoor) putPolicy(at string, doc []byte, dry bool) (policyRefusal, error) {
	to := fdPolicyPath
	if dry {
		to += "?dryRun=true"
	}

	var answer struct {
		Code    string        `json:"code"`
		Details policyRefusal `json:"details"`
	}

	err := fd.send(http.MethodPut, to, map[string]any{"policy": string(doc)}, nil)
	if err != nil {
		refusal, ok := errors.AsType[*fdRefusalError](err)
		if !ok || json.Unmarshal(refusal.msg, &answer) != nil ||
			answer.Code != "policy_invalid" {
			fd.t.Fatalf("%s: a policy is refused by %v\n%s", at, err, doc)
		}
	}

	return answer.Details, err
}

// policyHeld holds the server to the policy last taken, after what.
func (fd *frontDoor) policyHeld(at, what string) {
	var held struct {
		Policy string `json:"policy"`
	}

	fd.mustAPI(at, http.MethodGet, fdPolicyPath, nil, &held)

	if held.Policy != fd.policyDoc {
		fd.t.Fatalf(
			"%s: after %s, the server holds\n%s\nnot\n%s",
			at,
			what,
			held.Policy,
			fd.policyDoc,
		)
	}
}

// refusedEarly writes doc, which what makes no policy: it is refused before
// its tests pt run, each counted, for the problems differ takes, and changes
// nothing.
func (fd *frontDoor) refusedEarly(
	at, what string,
	doc []byte,
	pt policymodel.PolicyTests,
	differ func([]policymodel.PolicyProblem) string,
) {
	fd.run.tally.steps[stepNames[stepPolicyTests]+" ("+what+")"]++

	d, err := fd.putPolicy(at, doc, rapid.Bool().Draw(fd.t, "policy dry run"))

	var msg string

	switch {
	case err == nil:
		msg = "it is taken"
	case len(d.PolicyErrors) == 0 || d.PolicyErrorCount != len(d.PolicyErrors) ||
		len(d.FailedTests) != 0 || d.FailedTestCount != 0 ||
		d.TestsNotRun != len(pt.Tests)+len(pt.SSH):
		msg = fmt.Sprintf("it is refused by %+v", d)
	default:
		msg = differ(d.PolicyErrors)
	}

	if msg != "" {
		fd.t.Fatalf("%s: a policy with %s: %s\n%s", at, what, msg, doc)
	}

	fd.policyHeld(at, "a policy with "+what)
}

// policyLinesCap is how many problems, failed tests and lines of text a
// refusal lists; it counts the rest.
const policyLinesCap = 100

// manyFailures writes one block of pt so many times over that more fails than
// a refusal lists, and holds each count to the block's own times over; false
// when nothing of it fails.
func (fd *frontDoor) manyFailures(
	at string,
	w policymodel.World,
	pt policymodel.PolicyTests,
) bool {
	if len(pt.Tests) > 0 {
		pt.SSH = nil
	}

	doc, _ := pt.Document(w.Policy.HuJSON())

	one, err := fd.putPolicy(at, doc, true)
	if err != nil && one.TestsNotRun != 0 {
		fd.t.Fatalf("%s: the tests of a policy did not run: %v\n%s", at, err, doc)
	}

	least := max(one.PolicyErrorCount, one.FailedTestCount)
	if err == nil || least == 0 {
		return false
	}

	fd.run.tally.steps[stepNames[stepPolicyTests]+" (more failures than listed)"]++

	times := policyLinesCap/least + rapid.IntRange(1, 3).Draw(fd.t, "times over")
	lines := fd.checkedLines(at, doc)

	many := pt
	many.Tests = slices.Repeat(pt.Tests, times)
	many.SSH = slices.Repeat(pt.SSH, times)

	doc, places := many.Document(w.Policy.HuJSON())
	got, _ := fd.putPolicy(at, doc, rapid.Bool().Draw(fd.t, "policy dry run"))

	want := policyRefusal{
		PolicyErrorCount: times * one.PolicyErrorCount,
		FailedTestCount:  times * one.FailedTestCount,
	}

	if got.PolicyErrorCount != want.PolicyErrorCount ||
		got.FailedTestCount != want.FailedTestCount || got.TestsNotRun != 0 ||
		len(got.PolicyErrors) != min(want.PolicyErrorCount, policyLinesCap) ||
		len(got.FailedTests) != min(want.FailedTestCount, policyLinesCap) {
		fd.t.Fatalf(
			"%s: %d times the tests that gave %+v give %+v\n%s",
			at,
			times,
			one,
			got,
			doc,
		)
	}

	entries := len(pt.Tests) + len(pt.SSH)

	for i, f := range got.FailedTests {
		n := len(one.FailedTests)
		same := one.FailedTests[i%n]
		same.Index += i / n * entries
		same.Line = places[same.Kind][same.Index].Line
		same.Column = places[same.Kind][same.Index].Column

		if f != same {
			fd.t.Fatalf("%s: failure %d is %+v, not %+v\n%s", at, i, f, same, doc)
		}
	}

	if n := fd.checkedLines(at, doc); n != times*lines {
		fd.t.Fatalf(
			"%s: %d times the tests that fail in %d lines fail in %d\n%s",
			at,
			times,
			lines,
			n,
			doc,
		)
	}

	fd.policyHeld(at, "a policy of many failures")

	return true
}

// checkedLines is how many lines the older API gives, or says it leaves out,
// for the failed tests of doc.
func (fd *frontDoor) checkedLines(at string, doc []byte) int {
	err := fd.send(
		http.MethodPost,
		"/api/v1/policy/check",
		map[string]any{"policy": string(doc)},
		nil,
	)

	refusal, ok := errors.AsType[*fdRefusalError](err)

	var answer struct {
		Message string `json:"message"`
	}

	if !ok || json.Unmarshal(refusal.msg, &answer) != nil || answer.Message == "" {
		fd.t.Fatalf("%s: a check of failing tests: %v\n%s", at, err, doc)
	}

	// The first line says that tests failed.
	lines := strings.Split(strings.TrimSpace(answer.Message), "\n")[1:]
	n, more := len(lines), 0

	if n > 0 {
		_, err = fmt.Sscanf(lines[n-1], "... and %d more", &more)
		if err == nil {
			n += more - 1
		}
	}

	return n
}
