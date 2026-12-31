// Package pgtest starts the PostgreSQL server of a test.
package pgtest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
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

// startTries is how often [Start] begins again: another process can take a port again.
const startTries = 4

// errNotOurs: another test's server answers on the port that ours was to have.
var errNotOurs = errors.New("another server has the port")

// Start is [postgrestest.Start] with a limit, again with another port and more time if a
// try reached its own, or if another server has the port. The error has what the server
// logged.
func Start(ctx context.Context) (*postgrestest.Server, error) {
	srv, err := startWithin(ctx, portLimit)

	for range startTries - 1 {
		if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, errNotOurs) {
			break
		}

		srv, err = startWithin(ctx, startLimit)
	}

	return srv, err
}

func startWithin(
	ctx context.Context,
	limit time.Duration,
) (*postgrestest.Server, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	srv, err := postgrestest.Start(ctx)
	if err != nil {
		return nil, err
	}

	err = checkOurs(ctx, srv.DefaultDatabase())
	if err != nil {
		srv.Cleanup()

		return nil, err
	}

	return srv, nil
}

// checkOurs reports [errNotOurs] unless the server at dsn is the one that was started
// with its password. Such a server lets any password in, so a login proves nothing:
// [postgrestest.Start] takes whoever answers for the server it started, and the test
// would lose its database when the other test ends. The password is in a file beside
// the data.
func checkOurs(ctx context.Context, dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return err
	}

	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	var ours bool

	want, _ := u.User.Password()

	err = db.QueryRowContext(
		ctx,
		`SELECT pg_read_file(current_setting('data_directory') || '/../password') = $1`,
		want,
	).Scan(&ours)
	if err != nil {
		return fmt.Errorf("%w: %w", errNotOurs, err)
	}

	if !ours {
		return errNotOurs
	}

	return nil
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
