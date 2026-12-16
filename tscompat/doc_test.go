package tscompat

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestPageIsCurrent: the committed page is what the matrix makes; run
// `go generate ./tscompat` after changing a row.
func TestPageIsCurrent(t *testing.T) {
	b, err := os.ReadFile("../docs/ref/tailscale-compat.md")
	require.NoError(t, err)
	require.Equal(t, Markdown(), string(b))
}
