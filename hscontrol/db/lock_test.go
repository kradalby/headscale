package db

import (
	"bytes"
	"context"
	"database/sql"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/semaphore"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// TestDatabaseRefusesASecondServer: two servers on one database would each
// keep their own NodeStore and overwrite each other's writes, so a second
// open fails until the first one closes.
func TestDatabaseRefusesASecondServer(t *testing.T) {
	check := func(t *testing.T, cfg *types.Config) {
		t.Helper()

		first, err := NewHeadscaleDatabase(t.Context(), cfg)
		require.NoError(t, err)

		_, err = NewHeadscaleDatabase(t.Context(), cfg)
		require.ErrorIs(t, err, ErrDatabaseInUse)

		require.NoError(t, first.Close())

		again, err := NewHeadscaleDatabase(t.Context(), cfg)
		require.NoError(t, err, "the lock outlived Close")
		require.NoError(t, again.Close())
	}

	t.Run("sqlite", func(t *testing.T) {
		check(t, &types.Config{
			Database: types.DatabaseConfig{
				Type: types.DatabaseSqlite,
				Sqlite: types.SqliteConfig{
					Path:          t.TempDir() + "/headscale.db",
					WriteAheadLog: true,
				},
			},
			Policy: types.PolicyConfig{Mode: types.PolicyModeDB},
		})
	})

	t.Run("postgres", func(t *testing.T) {
		check(t, postgresConfigForTest(t))
	})
}

func postgresConfigForTest(t *testing.T) *types.Config {
	t.Helper()

	pu := newPostgresDBForTest(t)
	pass, _ := pu.User.Password()
	port, _ := strconv.Atoi(pu.Port())

	return &types.Config{
		Database: types.DatabaseConfig{
			Type: types.DatabasePostgres,
			Postgres: types.PostgresConfig{
				Host:               pu.Hostname(),
				User:               pu.User.Username(),
				Name:               strings.TrimLeft(pu.Path, "/"),
				Pass:               types.Secret(pass),
				Port:               port,
				Ssl:                "disable",
				MaxOpenConnections: 1,
			},
		},
		Policy: types.PolicyConfig{Mode: types.PolicyModeDB},
	}
}

// TestPostgresLockGivenUpBeforeItsConnection: the lock is free once it is
// closed, though its connection still ends, as here in the open pool.
func TestPostgresLockGivenUpBeforeItsConnection(t *testing.T) {
	dsn := newPostgresDBForTest(t).String()
	open := func() *sql.DB {
		pool, err := sql.Open("pgx", dsn)
		require.NoError(t, err)
		t.Cleanup(func() { _ = pool.Close() })

		return pool
	}

	first, second := open(), open()

	lock, err := lockPostgres(t.Context(), first)
	require.NoError(t, err)

	_, err = lockPostgres(t.Context(), second)
	require.ErrorIs(t, err, ErrDatabaseInUse)

	held, ok := lock.(postgresLock)
	require.True(t, ok)

	// The network can be cut: PostgreSQL has to notice soon.
	var idle, interval, count int

	require.NoError(t, held.QueryRowContext(
		t.Context(),
		"SELECT current_setting('tcp_keepalives_idle')::int, "+
			"current_setting('tcp_keepalives_interval')::int, "+
			"current_setting('tcp_keepalives_count')::int",
	).Scan(&idle, &interval, &count))
	require.Equal(t, []int{5, 5, 2}, []int{idle, interval, count})

	require.NoError(t, lock.Close())

	lock, err = lockPostgres(t.Context(), second)
	require.NoError(t, err)

	// A server closes its pool first.
	require.NoError(t, second.Close())
	require.NoError(t, lock.Close())

	lock, err = lockPostgres(t.Context(), first)
	require.NoError(t, err)
	require.NoError(t, lock.Close())
}

func TestPrivateSQLiteDatabasesOpenTogether(t *testing.T) {
	t.Chdir(t.TempDir())

	cfg := sqliteTestConfig(":memory:")
	first, err := NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, first.Close()) })
	first.CreateUserForTest("first")

	second, err := NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, second.Close()) })

	users, err := second.ListUsers(nil)
	require.NoError(t, err)
	require.Empty(t, users)
	require.NoFileExists(t, ":memory:.lock")
}

// TestHoldLockAfterItsConnectionBroke: the server has the lock again, unless another one
// took it in between.
func TestHoldLockAfterItsConnectionBroke(t *testing.T) {
	cfg := postgresConfigForTest(t)
	first, err := NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = first.Close() })

	breakLock := func() {
		require.NoError(t, first.DB.Exec(
			"SELECT pg_terminate_backend(pid, 5000) FROM pg_locks "+
				"WHERE locktype = 'advisory' AND pid <> pg_backend_pid()",
		).Error)
	}

	require.NoError(t, first.HoldLock(t.Context()))
	breakLock()
	require.NoError(t, first.HoldLock(t.Context()))

	_, err = NewHeadscaleDatabase(t.Context(), cfg)
	require.ErrorIs(t, err, ErrDatabaseInUse)

	breakLock()

	second, err := NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = second.Close() })

	require.ErrorIs(t, first.HoldLock(t.Context()), ErrDatabaseInUse)
}

// TestHoldLockWithAnEndedContext: who came too late does not cost the server its lock, nor
// does it wait for another who asks.
func TestHoldLockWithAnEndedContext(t *testing.T) {
	server, err := NewHeadscaleDatabase(t.Context(), postgresConfigForTest(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })

	ended, cancel := context.WithCancel(t.Context())
	cancel()

	held, ok := server.lock.(postgresLock)
	require.True(t, ok)
	require.ErrorIs(t, server.HoldLock(ended), context.Canceled)
	require.NoError(t, server.HoldLock(t.Context()))

	still, ok := server.lock.(postgresLock)
	require.True(t, ok)
	require.Same(t, held.Conn, still.Conn)

	require.NoError(t, server.locking.Acquire(t.Context(), 1))
	defer server.locking.Release(1)

	soon, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()

	require.ErrorIs(t, server.HoldLock(soon), context.DeadlineExceeded)
}

// endingConn has its caller give up during the statement that contains during.
type endingConn struct {
	net.Conn

	during *atomic.Pointer[string]
	giveUp func()
}

func (c endingConn) Write(b []byte) (int, error) {
	during := c.during.Load()
	if during != nil && bytes.Contains(b, []byte(*during)) {
		c.during.Store(nil)
		c.giveUp()
		// The driver breaks the connection from another goroutine.
		<-time.After(100 * time.Millisecond)
	}

	return c.Conn.Write(b)
}

// TestLockGivenUpAfterItsCallerGaveUp: a server that stops while it asks for its lock can
// still give it up, and the next one starts at once.
func TestLockGivenUpAfterItsCallerGaveUp(t *testing.T) {
	for name, tt := range map[string]struct {
		during string
		broken bool
	}{
		"still held":  {during: "SELECT 1"},
		"taken again": {during: "pg_try_advisory_lock", broken: true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := pgx.ParseConfig(newPostgresDBForTest(t).String())
			require.NoError(t, err)

			other := stdlib.OpenDB(*cfg)
			defer other.Close()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var during atomic.Pointer[string]

			dial := cfg.DialFunc
			cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dial(ctx, network, addr)

				return endingConn{Conn: conn, during: &during, giveUp: cancel}, err
			}

			pool := stdlib.OpenDB(*cfg)
			defer pool.Close()

			orm, err := gorm.Open(postgres.New(postgres.Config{Conn: pool}))
			require.NoError(t, err)

			lock, err := lockPostgres(t.Context(), pool)
			require.NoError(t, err)

			server := &HSDatabase{DB: orm, lock: lock, locking: semaphore.NewWeighted(1)}

			if tt.broken {
				_, err = other.ExecContext(
					t.Context(),
					"SELECT pg_terminate_backend(pid, 5000) FROM pg_locks "+
						"WHERE locktype = 'advisory'",
				)
				require.NoError(t, err)
			}

			during.Store(&tt.during)
			require.NoError(t, server.HoldLock(ctx))
			require.Error(t, ctx.Err())

			_, err = lockPostgres(t.Context(), other)
			require.ErrorIs(t, err, ErrDatabaseInUse)

			require.NoError(t, server.lock.Close())

			next, err := lockPostgres(t.Context(), other)
			require.NoError(t, err)
			require.NoError(t, next.Close())
		})
	}
}
