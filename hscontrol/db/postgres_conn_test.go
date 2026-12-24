package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// TestTransactionsAreBounded: each transaction has the timeouts of the server,
// its connection has none, and a value of the administrator stays.
func TestTransactionsAreBounded(t *testing.T) {
	t.Parallel()

	u := newPostgresDBForTest(t)
	cfg := postgresTestConfig(u)

	hsdb, err := NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	show := func(tx *gorm.DB, name string) string {
		var value string
		require.NoError(t, tx.Raw("SHOW "+name).Scan(&value).Error)

		return value
	}

	require.NoError(t, hsdb.Write(func(tx *gorm.DB) error {
		assert.Equal(t, "10s", show(tx, "idle_in_transaction_session_timeout"))
		assert.Equal(t, "15s", show(tx, "lock_timeout"))

		return nil
	}))
	assert.Equal(t, "0", show(hsdb.DB, "idle_in_transaction_session_timeout"))
	assert.Equal(t, "0", show(hsdb.DB, "lock_timeout"))

	require.NoError(t, hsdb.DB.Exec(
		"DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET lock_timeout = ''1min''', current_database()); END $$",
	).Error)
	require.NoError(t, hsdb.Close())

	hsdb, err = NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = hsdb.Close() })

	require.NoError(t, hsdb.Write(func(tx *gorm.DB) error {
		assert.Equal(t, "10s", show(tx, "idle_in_transaction_session_timeout"))
		assert.Equal(t, "1min", show(tx, "lock_timeout"))

		return nil
	}))
}

// TestCutTransactionGivesUpItsRows: a transaction that never goes on, as when the
// network is cut, does not keep others from its rows.
func TestCutTransactionGivesUpItsRows(t *testing.T) {
	t.Parallel()

	hsdb, err := NewHeadscaleDatabase(
		t.Context(),
		postgresTestConfig(newPostgresDBForTest(t)),
	)
	require.NoError(t, err)

	user := types.User{Name: "alice"}
	require.NoError(t, hsdb.DB.Create(&user).Error)

	rename := func(tx *gorm.DB, name string) error {
		return tx.Model(&user).Update("name", name).Error
	}

	cut := hsdb.DB.Begin()

	t.Cleanup(func() {
		cut.Rollback()

		_ = hsdb.Close()
	})
	require.NoError(t, rename(cut, "cut"))

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	_, err = Write(hsdb.DB.WithContext(ctx), func(tx *gorm.DB) (struct{}, error) {
		return struct{}{}, rename(tx, "bobby")
	})
	require.NoError(t, err)
}

// TestWriteFailsBeforeCommit: a write that cannot be brought to its COMMIT
// answers an error, and stores nothing.
func TestWriteFailsBeforeCommit(t *testing.T) {
	hsdb, err := NewHeadscaleDatabase(
		t.Context(),
		postgresTestConfig(newPostgresDBForTest(t)),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = hsdb.Close() })

	ended, end := context.WithCancel(t.Context())
	end()

	for name, tt := range map[string]struct {
		ctx context.Context //nolint:containedctx
		// spoil fails if the case is not what its name says.
		spoil func(tx *gorm.DB) error
	}{
		"connection-gone": {
			ctx: t.Context(),
			spoil: func(tx *gorm.DB) error {
				var pid int

				err := tx.Raw("SELECT pg_backend_pid()").Scan(&pid).Error
				if err != nil {
					return err
				}

				return hsdb.DB.Exec("SELECT pg_terminate_backend(?, 5000)", pid).Error
			},
		},
		// The server refuses every query after one that failed.
		"refused": {
			ctx: t.Context(),
			spoil: func(tx *gorm.DB) error {
				if tx.Exec("SELECT 1/0").Error == nil {
					return errNotSpoiled
				}

				return nil
			},
		},
		"no-transaction": {
			ctx: ended,
			spoil: func(tx *gorm.DB) error {
				if tx.Error == nil {
					return errNotSpoiled
				}

				return nil
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			var spoiled error

			_, err := Write(
				hsdb.DB.WithContext(tt.ctx),
				func(tx *gorm.DB) (struct{}, error) {
					_ = tx.Create(&types.User{Name: name})
					spoiled = tt.spoil(tx)

					return struct{}{}, nil
				},
			)

			require.NoError(t, spoiled)
			require.ErrorContains(t, err, "before COMMIT")
			require.NotErrorIs(t, err, ErrCommitUnknown)

			var users int64

			require.NoError(
				t,
				hsdb.DB.Model(&types.User{}).Where("name = ?", name).Count(&users).Error,
			)
			assert.Zero(t, users)
		})
	}
}

var errNotSpoiled = errors.New("the transaction still works")
