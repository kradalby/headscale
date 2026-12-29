// Package pgtest starts the PostgreSQL server of a test.
package pgtest

import (
	"context"
	"errors"
	"os/exec"
	"testing"
	"time"

	"zombiezen.com/go/postgrestest"
)

// startLimit is how long a server may take to answer. [postgrestest.Start] asks until its
// context ends, also a server that died, as when another took its port: it does not look.
const startLimit = time.Minute

// Start is [postgrestest.Start] with a limit. The error has what the server logged.
func Start(ctx context.Context) (*postgrestest.Server, error) {
	ctx, cancel := context.WithTimeout(ctx, startLimit)
	defer cancel()

	return postgrestest.Start(ctx)
}

// New starts the server of tb and stops it after. Only a machine without PostgreSQL's
// programs skips tb: a server that fails to start would else be a test that checks nothing.
func New(tb testing.TB) *postgrestest.Server {
	tb.Helper()

	srv, err := Start(tb.Context())
	if errors.Is(err, exec.ErrNotFound) {
		tb.Skipf("no PostgreSQL here: %s", err)
	}

	if err != nil {
		tb.Fatalf("start PostgreSQL: %s", err)
	}

	tb.Cleanup(srv.Cleanup)

	return srv
}
