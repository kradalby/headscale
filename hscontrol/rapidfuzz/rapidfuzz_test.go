package rapidfuzz

import (
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
)

const failEnv = "HEADSCALE_RAPIDFUZZ_FAIL"

func judge(t *rapid.T) { t.Fatalf("drew %d", rapid.Int().Draw(t, "n")) }

func crash(*rapid.T) {
	var p *int

	*p = 1 //nolint:govet,staticcheck // the crash
}

// TestRunNamesTheJudge runs failing cases in a child process, as a failure
// ends the test it is in.
func TestRunNamesTheJudge(t *testing.T) {
	if name := os.Getenv(failEnv); name != "" {
		Run(t, nil, map[string]func(*rapid.T){"judge": judge, "crash": crash}[name])

		return
	}

	t.Parallel()

	for _, name := range []string{"judge", "crash"} {
		//nolint:gosec // this very binary
		cmd := exec.CommandContext(
			t.Context(),
			os.Args[0],
			"-test.run=^TestRunNamesTheJudge$",
			"-test.v",
		)

		cmd.Env = append(os.Environ(), failEnv+"="+name)

		out, err := cmd.CombinedOutput()
		require.Error(t, err, "a failing case passed:\n%s", out)
		require.Contains(t, string(out), "failed in rapidfuzz."+name)
	}
}

func TestRunEndsACaseOnARejectedDraw(t *testing.T) {
	t.Parallel()

	rejects := func(t *rapid.T) {
		rapid.Int().Filter(func(int) bool { return false }).Draw(t, "none")
	}
	draws := func(t *rapid.T) { rapid.SliceOf(rapid.Int()).Draw(t, "ints") }

	require.False(t, Run(t, nil, rejects))
	require.True(t, Run(t, nil, draws), "an empty input is no whole case")
}

func TestSeedsAreTheSameEachTime(t *testing.T) {
	t.Parallel()

	first, again := Seeds(), Seeds()
	require.Equal(t, first, again)
	require.NotEqual(t, first[0], first[1])
}
