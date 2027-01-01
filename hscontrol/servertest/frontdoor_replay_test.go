package servertest

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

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

	args := []string{"-rapid.checks=" + replayCases, "-rapid.seed=" + replaySeed}
	first := replayed(playsFrontDoor(t, args...))
	second := replayed(playsFrontDoor(t, args...))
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

// TestAServerClosesOnAWholeMoment: how long the server waits for a connection in use has
// a random part, which the clock of a case does not keep.
func TestAServerClosesOnAWholeMoment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := NewServer(t, ForSynctest())

		conn, err := srv.MemNet().Dial(t.Context(), "tcp", srv.ln.Addr().String())
		require.NoError(t, err)

		time.AfterFunc(20*time.Millisecond, func() { conn.Close() })

		// A case starts on such a moment.
		<-time.After(789 * time.Nanosecond)
		srv.Close()

		assert.Equal(t, 789, time.Now().Nanosecond()%int(100*time.Millisecond))
	})
}

// faultCases are cases that a fault of the server made red. A change of the draws makes
// other cases of them; PBT.md says how to find new ones.
var faultCases = []struct {
	fault, seed string
	// postgres is the database it is a case of.
	postgres bool
	// race is one that the case has with the fault and without, at or before the step where
	// the fault shows: the case can go another way with it before that.
	race string
}{
	{
		fault: "a change of many nodes leaves one out",
		seed:  "2790000136",
		race: "step 29: a login with a key × a login with a tagged key × " +
			"a login with a tagged key of a new profile × the address backfill",
	},
	{
		fault:    "a change of many nodes leaves one out",
		seed:     "2796000091",
		postgres: true,
		race:     "step 8: a deletion × a decision on the device",
	},
}

// TestTheFrontDoorKeepsItsFaultsOut plays the cases that once found a fault which is seldom
// drawn.
func TestTheFrontDoorKeepsItsFaultsOut(t *testing.T) {
	if testing.Short() {
		t.Skip("a server and real clients per case")
	}

	for _, tt := range faultCases {
		if tt.postgres != (testDatabase != nil) {
			continue
		}

		t.Run(tt.fault, func(t *testing.T) {
			out := playsFrontDoor(
				t,
				"-rapid.checks=1",
				// With other steps it is another case.
				"-rapid.steps=60",
				"-rapid.seed="+tt.seed,
			)
			assert.True(
				t,
				bytes.Contains(out, []byte(tt.race)),
				"the draws moved: the case has no longer %q",
				tt.race,
			)
		})
	}
}

// playsFrontDoor plays cases, which must be green, and returns what they logged.
func playsFrontDoor(t *testing.T, args ...string) []byte {
	t.Helper()

	self, err := os.Executable()
	require.NoError(t, err)

	//nolint:gosec // this test's own binary
	cmd := exec.CommandContext(
		t.Context(),
		self,
		append(
			[]string{
				"-test.run=^TestRapidFrontDoorClientsFollowTheModel$",
				"-test.v",
				"-rapid.v",
				"-rapid.nofailfile",
			},
			args...,
		)...,
	)
	// rapid plays the fail files of a run before first, which are other cases. The property
	// reads the poll loop's source beside its own directory.
	poll, err := filepath.Abs(filepath.Join("..", "poll.go"))
	require.NoError(t, err)

	beside := t.TempDir()
	cmd.Dir = filepath.Join(beside, "servertest")
	require.NoError(t, os.Mkdir(cmd.Dir, 0o700))
	require.NoError(t, os.Symlink(poll, filepath.Join(beside, "poll.go")))

	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", failure(out))

	return out
}

func TestAReplayLeavesOutWhatNoSeedKeeps(t *testing.T) {
	const (
		first  = "[rapid] test #1 start"
		second = "[rapid] test #2 start"
		drawn  = "draw step 1: a key: 1"
		breaks = "draw step 1: the connections break: 1"
		other  = "step 1: a stop: release unlock at 1s"
		row    = "step 1: a stop: release " + fdStoresRow + " at 1s"
		later  = "step 1: a stop: release " + fdStoresRow + " at 2s"
	)

	for name, tt := range map[string]struct{ out, want []string }{
		"all is kept":              {[]string{first, drawn, other}, []string{drawn, other}},
		"a row is tried again":     {[]string{first, row, later}, []string{row, later}},
		"two rows at one moment":   {[]string{first, drawn, row, other, row, drawn}, []string{drawn}},
		"the next case":            {[]string{first, row, row, second, drawn}, []string{drawn}},
		"a row in each of two":     {[]string{first, row, second, row}, []string{row, row}},
		"what comes after a break": {[]string{first, drawn, breaks, other}, []string{drawn, breaks}},
	} {
		t.Run(name, func(t *testing.T) {
			out := strings.ReplaceAll(strings.Join(tt.out, "\n"), "draw", "[rapid] draw")
			assert.Equal(t, tt.want, replayed([]byte(out)))
		})
	}
}

// failure is what out says of the case that failed, or its end.
func failure(out []byte) []byte {
	const most = 4000

	from := bytes.Index(out, []byte("[rapid] failed after"))
	if from < 0 {
		from = max(0, len(out)-most)
	}

	return out[from:min(len(out), from+most)]
}

// replayed are the lines of out that another play has to repeat. Of a case in which
// connections break, it has those before that is drawn, and of one in which the server
// stores several rows at one moment, those before the first.
func replayed(out []byte) []string {
	var (
		lines []string
		luck  bool
		// row is where the last row was that the server turned to.
		row int
		in  = bufio.NewScanner(bytes.NewReader(out))
	)

	in.Buffer(nil, len(out)+1)

	for in.Scan() {
		if replayCase.Match(in.Bytes()) {
			luck, row = false, len(lines)
		}

		m := replayLine.FindStringSubmatch(in.Text())
		if m == nil || luck {
			continue
		}

		line := replayAddress.ReplaceAllString(m[1]+m[2], "")
		luck = replayBreaks.MatchString(line)

		if strings.Contains(line, fdStoresRow) {
			if row < len(lines) && lines[row] == line {
				lines, luck = lines[:row], true

				continue
			}

			row = len(lines)
		}

		lines = append(lines, line)
	}

	return slices.Clip(lines)
}
