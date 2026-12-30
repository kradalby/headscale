package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/rapidfuzz"
	"github.com/stretchr/testify/require"
)

func TestASeedReplaysAsItself(t *testing.T) {
	t.Parallel()

	dir, target := t.TempDir(), filepath.Join(t.TempDir(), "FuzzX")
	require.NoError(t, run([]string{"seeds", dir}))
	require.NoError(t, run([]string{"replay", filepath.Join(dir, "seed-03"), target}))

	got, err := os.ReadFile(filepath.Join(target, "seed-03"))
	require.NoError(t, err)

	quoted, ok := strings.CutPrefix(string(got), "go test fuzz v1\n[]byte(")
	require.True(t, ok)

	in, err := strconv.Unquote(strings.TrimSuffix(quoted, ")\n"))
	require.NoError(t, err)
	require.Equal(t, string(rapidfuzz.Seeds()[3]), in)
}
