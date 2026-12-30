package servertest

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// replaySeed and replayCases are the cases that [TestTheFrontDoorReplays] plays.
	replaySeed  = "2051000000"
	replayCases = "4"
	// replayDraws is what each play draws at least, or there is little to compare.
	replayDraws = 2000
)

var (
	replayCase = regexp.MustCompile(`\[rapid\] test #\d+ start`)
	// replayLine is a draw, or a step of the schedule with the bubble's clock.
	replayLine = regexp.MustCompile(
		`\[rapid\] (draw .*)|(step \d+: .*: release .* at \S+)$`,
	)
	// replayAddress is where a drawn value is in memory.
	replayAddress = regexp.MustCompile(`\(0x[0-9a-f]+\)`)
	// replayLate are the draws of a COMMIT that arrives late. PostgreSQL then ends the
	// wait for its row by the real clock, or the schedule has it arrive before.
	replayLate = regexp.MustCompile(
		`^draw (it arrives late: true|it arrives at any time|after points)`,
	)
	// replayBreaks is a race in which connections break. A session that ends as it is
	// woken goes on with either, as Go's select takes any case that is ready.
	replayBreaks = regexp.MustCompile(`^draw step \d+: .*the connections break`)
)

// TestTheFrontDoorReplays plays cases of the front door twice, each time in a process of
// its own, and has every draw and the clock at every step of a race be the same: a
// failure found by luck of the machine can else be neither replayed nor shrunk.
func TestTheFrontDoorReplays(t *testing.T) {
	if testing.Short() {
		t.Skip("a server and real clients per case")
	}

	first, second := playsFrontDoor(t), playsFrontDoor(t)
	assert.Greater(t, len(first), replayDraws)

	for i := range min(len(first), len(second)) {
		if first[i] != second[i] {
			t.Fatalf(
				"line %d of two plays:\n%s\n%s\nafter:\n%s",
				i,
				first[i],
				second[i],
				first[max(0, i-1)],
			)
		}
	}

	assert.Len(t, second, len(first))
}

// playsFrontDoor plays the cases and returns what they drew and when.
func playsFrontDoor(t *testing.T) []string {
	t.Helper()

	self, err := os.Executable()
	require.NoError(t, err)

	//nolint:gosec // this test's own binary
	out, err := exec.CommandContext(
		t.Context(),
		self,
		"-test.run=^TestRapidFrontDoorClientsFollowTheModel$",
		"-test.v",
		"-rapid.v",
		"-rapid.nofailfile",
		"-rapid.checks="+replayCases,
		"-rapid.seed="+replaySeed,
	).CombinedOutput()
	require.NoError(t, err, "%s", out[max(0, len(out)-4000):])

	return replayed(out)
}

// replayed are the lines of out that another play has to repeat. Of a case in which a
// COMMIT arrives late, or connections break, it has those before that is drawn.
func replayed(out []byte) []string {
	var (
		lines []string
		luck  bool
		in    = bufio.NewScanner(bytes.NewReader(out))
	)

	in.Buffer(nil, len(out)+1)

	for in.Scan() {
		if replayCase.Match(in.Bytes()) {
			luck = false
		}

		m := replayLine.FindStringSubmatch(in.Text())
		if m == nil || luck {
			continue
		}

		line := replayAddress.ReplaceAllString(m[1]+m[2], "")
		luck = replayBreaks.MatchString(line) ||
			testDatabase != nil && replayLate.MatchString(line)

		lines = append(lines, line)
	}

	return slices.Clip(lines)
}
