package mapper

import (
	"context"

	"github.com/stretchr/testify/require"
)

// pbtT is what the world driver needs of a test: a *testing.T or a
// *rapid.T, so a property's failures stay rapid's to shrink.
type pbtT interface {
	Context() context.Context
	require.TestingT
	Helper()
	Fatalf(format string, args ...any)
	Logf(format string, args ...any)
	Cleanup(f func())
}
