package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A passing run keeps its logs and drops the bulky per-container dumps.
func TestCleanupSuccessfulTestArtifacts(t *testing.T) {
	dir := t.TempDir()

	kept := []string{"hs-t-1.stderr.log", "ts-c-1.stdout.log", "other_status.json"}
	removed := []string{"hs-t-1.db", "hs-t-1_metrics.txt", "ts-c-1_status.json"}

	for _, name := range append(kept, removed...) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600))
	}

	require.NoError(t, cleanupSuccessfulTestArtifacts(dir, false))

	for _, name := range kept {
		assert.FileExists(t, filepath.Join(dir, name))
	}

	for _, name := range removed {
		assert.NoFileExists(t, filepath.Join(dir, name))
	}
}
