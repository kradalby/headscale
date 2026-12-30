package v2

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/stretchr/testify/require"
)

// TestMain ensures the working directory is set to the package source directory
// so that relative testdata/ paths resolve correctly when the test binary is
// executed from an arbitrary location (e.g., via "go tool stress").
func TestMain(m *testing.M) {
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		panic("could not determine test source directory")
	}

	// A fuzz binary may run where the tree is not, with its corpus in the
	// directory it is started from.
	err := os.Chdir(filepath.Dir(filename))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		panic("could not chdir to test source directory: " + err.Error())
	}

	code := m.Run()

	err = capturesUnchanged()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)

		code = 1
	}

	os.Exit(code)
}

// captures holds each capture's parser, keyed by path: many tests replay the
// same corpus, and parsing it dominates their run time under -race.
var (
	capturesMu sync.Mutex
	captures   = map[string]func() (*testcapture.Capture, error){}

	// captureSums holds each capture's digest as parsed, so a caller that
	// modifies a shared capture fails the run rather than its neighbours.
	captureSums sync.Map
)

// readCapture parses the capture at path once per test binary. Callers share
// the result and must not modify it.
func readCapture(t *testing.T, path string) *testcapture.Capture {
	t.Helper()

	capturesMu.Lock()

	read, ok := captures[path]
	if !ok {
		read = sync.OnceValues(func() (*testcapture.Capture, error) {
			c, err := testcapture.Read(path)
			if err == nil {
				captureSums.Store(path, captureSum(c))
			}

			return c, err
		})
		captures[path] = read
	}

	capturesMu.Unlock()

	c, err := read()
	require.NoError(t, err, "reading %s", path)

	return c
}

func captureSum(c *testcapture.Capture) [sha256.Size]byte {
	b, err := json.Marshal(c)
	if err != nil {
		panic(err)
	}

	return sha256.Sum256(b)
}

var errCaptureModified = errors.New("a test modified the shared capture")

// capturesUnchanged reports the captures a test modified.
func capturesUnchanged() error {
	var errs []error

	for path, read := range captures {
		c, err := read()
		if err != nil {
			continue
		}

		want, _ := captureSums.Load(path)
		if captureSum(c) != want {
			errs = append(errs, fmt.Errorf("%s: %w", path, errCaptureModified))
		}
	}

	return errors.Join(errs...)
}
