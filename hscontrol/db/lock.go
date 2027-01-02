package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/rs/zerolog/log"
)

// ErrDatabaseInUse is a database another headscale server holds. Two servers
// on one database each keep their own NodeStore and overwrite each other.
var ErrDatabaseInUse = errors.New("database is in use by another headscale server")

// postgresLockKey names headscale's advisory lock in its database.
const postgresLockKey int64 = 0x68656164736361 // "headsca"

// lockPostgres holds a session advisory lock on a connection of its own,
// taken from sqlDB and released when the returned closer closes it.
// A lost connection drops the lock without telling the server: see
// [HSDatabase.HoldLock].
func lockPostgres(ctx context.Context, sqlDB *sql.DB) (io.Closer, error) {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("connection for the database lock: %w", err)
	}

	ctx, cancel := outlasting(ctx)
	defer cancel()

	// If the network is cut, PostgreSQL else keeps the session, with the lock, until TCP
	// gives it up, by default hours later, and nobody gets the lock before.
	_, err = conn.ExecContext(ctx, fmt.Sprintf(
		"SET tcp_keepalives_idle = %d; SET tcp_keepalives_interval = %[1]d; SET tcp_keepalives_count = 2",
		int(deadConnTimeout.Seconds())/2,
	))
	if err != nil {
		log.Warn().Err(err).
			Msg("the database lock can outlive its connection for long after a network failure")
	}

	var locked bool

	err = conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", postgresLockKey).
		Scan(&locked)
	if err != nil {
		_ = conn.Close()

		return nil, fmt.Errorf("taking the database lock: %w", err)
	}

	if !locked {
		_ = conn.Close()

		return nil, ErrDatabaseInUse
	}

	return postgresLock{conn}, nil
}

// postgresLock is the connection that holds the lock.
type postgresLock struct{ *sql.Conn }

// Close gives the lock up before the connection goes: PostgreSQL frees what a
// closed connection held only some time later, and refuses a server that starts
// in between.
func (l postgresLock) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := l.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", postgresLockKey)

	return errors.Join(err, l.Conn.Close())
}

// lockGrace is how long a statement on the connection with the lock may go on after its
// caller has given up. A server that stops waits for it, so it is short; a connection that
// takes longer hangs, and PostgreSQL has to find that out.
const lockGrace = time.Second

// outlasting ends [lockGrace] after ctx does. A context that ends during a statement breaks
// the connection. With the lock on it, nobody can give the lock up any more, and PostgreSQL
// refuses the next server until it notices.
func outlasting(ctx context.Context) (context.Context, context.CancelFunc) {
	longer, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() {
		select {
		case <-longer.Done():
		case <-time.After(lockGrace):
			cancel()
		}
	})

	return longer, func() {
		stop()
		cancel()
	}
}

// HoldLock has this server hold the database still. A lost connection drops the lock of
// PostgreSQL unseen, and another server can have taken it, for which it fails with
// [ErrDatabaseInUse]: also as long as PostgreSQL has not noticed the loss. It cannot tell
// that another server came and went since. The connection can hang while all others answer:
// the caller must hold no lock that others wait for.
func (hsdb *HSDatabase) HoldLock(ctx context.Context) error {
	// Acquire fails if ctx has ended.
	err := hsdb.locking.Acquire(ctx, 1)
	if err != nil {
		return fmt.Errorf("asking for the database lock: %w", err)
	}
	defer hsdb.locking.Release(1)

	lock, ok := hsdb.lock.(postgresLock)
	if !ok {
		return nil
	}

	asking, cancel := outlasting(ctx)
	defer cancel()

	_, err = lock.ExecContext(asking, "SELECT 1")
	if err == nil {
		return nil
	}

	_ = lock.Conn.Close()

	sqlDB, err := hsdb.DB.DB()
	if err != nil {
		return err
	}

	again, err := lockPostgres(ctx, sqlDB)
	if errors.Is(err, ErrDatabaseInUse) {
		return fmt.Errorf(
			"the connection with the database lock broke: %w, "+
				"or PostgreSQL has not noticed yet that the connection is gone",
			err,
		)
	}

	if err != nil {
		return err
	}

	hsdb.lock = again

	return nil
}
