package servertest

import (
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestQuietWaitsForCommands holds a command whose output is still to come
// to be work, though every goroutine waiting for it is parked.
func TestQuietWaitsForCommands(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)

	// The shell exits at once; what it left behind holds its output open.
	cmd := exec.CommandContext(t.Context(), "sh", "-c", "cat <&3 &")
	cmd.ExtraFiles = []*os.File{r}
	cmd.Stdout = struct{ io.Writer }{io.Discard}

	require.NoError(t, cmd.Start())
	require.NoError(t, r.Close())

	done := make(chan error, 1)

	go func() { done <- cmd.Wait() }()

	fd := &frontDoor{stacks: make([]byte, 1<<20)}

	require.Eventually(t, func() bool {
		return slices.ContainsFunc(goroutines(fd.dump()), func(g goroutine) bool {
			return g.state == "chan receive" &&
				strings.Contains(g.stack, "os/exec.(*Cmd).Wait(")
		})
	}, 10*time.Second, time.Millisecond)

	require.Contains(
		t,
		strings.Join(pending(goroutines(fd.dump()), 0), "\n"),
		"a command running: ",
	)

	require.NoError(t, w.Close())
	require.NoError(t, <-done)
}
