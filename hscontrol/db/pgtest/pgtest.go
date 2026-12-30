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

const (
	// startLimit is how long a server may take to answer.
	startLimit = time.Minute
	// portLimit is how long the first try may take. [postgrestest.Start] asks until its
	// context ends, also a server that died as another took its port: it does not look.
	portLimit = 20 * time.Second
)

// Start is [postgrestest.Start] with a limit, once more with another port and more time if
// the first try reached its own. The error has what the server logged.
func Start(ctx context.Context) (*postgrestest.Server, error) {
	srv, err := startWithin(ctx, portLimit)
	if errors.Is(err, context.DeadlineExceeded) {
		return startWithin(ctx, startLimit)
	}

	return srv, err
}

func startWithin(
	ctx context.Context,
	limit time.Duration,
) (*postgrestest.Server, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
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
