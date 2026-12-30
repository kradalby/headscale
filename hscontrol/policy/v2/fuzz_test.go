package v2

import (
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/rapidfuzz"
	"github.com/juanfont/headscale/hscontrol/types"
	"pgregory.net/rapid"
)

// FuzzPolicyServed holds all that the policy serves over one drawn scenario to
// the reference.
func FuzzPolicyServed(f *testing.F) {
	rapidfuzz.Seed(f)
	f.Fuzz(func(t *testing.T, in []byte) { rapidfuzz.Run(t, in, servedCase) })
}

func TestFuzzCasesAreWhole(t *testing.T) {
	t.Parallel()

	rapidfuzz.RequireWhole(t, servedCase)
}

// servedCase walks one scenario under every judge.
func servedCase(t *rapid.T) {
	var (
		filters filterJudge
		capForm capFormJudge
		stamps  stampJudge
		ssh     sshJudge
	)

	peers := peerJudge{contested: map[policymodel.Contested]int{}}

	drive(t, func(t *rapid.T, step int, sv *served, reads []types.NodeID) {
		filters.judge(t, step, sv, reads)
		capForm.judge(t, step, sv, reads)
		peers.judge(t, step, sv, reads)
		stamps.judge(t, step, sv, reads)
		ssh.judge(t, step, sv, reads)
	})
}
