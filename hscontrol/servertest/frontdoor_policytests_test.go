package servertest

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"pgregory.net/rapid"
)

// policyTestsStep writes a policy with tests and sshTests against the world as
// it stands. The server takes it exactly when the reference has every test
// hold, and says of each other what failed; a refused one changes nothing.
func (fd *frontDoor) policyTestsStep(at string) {
	fd.run.tally.steps[stepNames[stepPolicyTests]]++
	fd.model()

	// The tests see every device the policy is given, a waiting one too.
	w := fd.w

	w.Topology.Nodes = slices.Clone(w.Topology.Nodes)
	for i := range w.Topology.Nodes {
		w.Topology.Nodes[i].Pending = false
	}

	w, pt := policymodel.DrawPolicyTests(fd.t, w)
	if len(policymodel.NewView(w).AmbiguousRefs()) > 0 {
		fd.run.tally.steps[stepNames[stepPolicyTests]+" (a token names several users)"]++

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
	const path = "/api/headscale/v0/policy"

	doc, places := pt.Document(w.Policy.HuJSON())
	dry := rapid.Bool().Draw(fd.t, "policy dry run")

	to := path
	if dry {
		to += "?dryRun=true"
	}

	err := fd.send(http.MethodPut, to, map[string]any{"policy": string(doc)}, nil)

	var answer struct {
		Code    string `json:"code"`
		Details struct {
			PolicyErrors     []policymodel.PolicyProblem   `json:"policyErrors"`
			PolicyErrorCount int                           `json:"policyErrorCount"`
			FailedTests      []policymodel.FailedAssertion `json:"failedTests"`
			FailedTestCount  int                           `json:"failedTestCount"`
			TestsNotRun      int                           `json:"testsNotRun"`
		} `json:"details"`
	}

	if err != nil {
		refusal, ok := errors.AsType[*fdRefusalError](err)
		if !ok || json.Unmarshal(refusal.msg, &answer) != nil {
			fd.t.Fatalf("%s: a policy with tests: %v", at, err)
		}
	}

	d := answer.Details
	if err != nil && (answer.Code != "policy_invalid" || d.TestsNotRun != 0 ||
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
		fd.derp = false
	}

	fd.run.tally.steps[stepNames[stepPolicyTests]+outcome]++

	var held struct {
		Policy string `json:"policy"`
	}

	fd.mustAPI(at, http.MethodGet, path, nil, &held)

	if held.Policy != fd.policyDoc {
		fd.t.Fatalf(
			"%s: after a policy with tests%s, the server holds\n%s\nnot\n%s",
			at,
			outcome,
			held.Policy,
			fd.policyDoc,
		)
	}
}
