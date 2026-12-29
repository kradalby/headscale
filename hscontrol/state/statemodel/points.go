package statemodel

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"sync/atomic"

	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"gorm.io/gorm"
)

// Points makes the database s writes through a source of points: at is
// called, on the goroutine that runs it, before every statement takes a
// connection ("query users"), before every transaction commits ("commit")
// and once it has ("committed"), the one moment between a write's
// transaction and what it then does in memory with the connection free.
// An error at returns before a statement or a commit fails it, as the
// database would. One after a commit is what a caller gets whose connection
// broke when the write was stored, and before the database said so; a
// [LateCommitError] before it is one whose COMMIT was still on its way.
//
// freed, if not nil, is called whenever the database may have let go of a row: once
// a transaction ended or a statement ran outside one.
func Points(s *state.State, at func(point string) error, freed func()) error {
	gdb := s.DB().DB

	sqlDB, err := gdb.DB()
	if err != nil {
		return err
	}

	if freed == nil {
		freed = func() {}
	}

	pool := &pointPool{
		db: sqlDB, at: at, freed: freed, postgres: gdb.Name() == "postgres",
	}
	gdb.ConnPool = pool
	gdb.Statement.ConnPool = pool

	before := func(kind string) func(*gorm.DB) {
		return func(tx *gorm.DB) {
			err := at(kind + " " + tx.Statement.Table)
			if err != nil {
				_ = tx.AddError(err)
			}
		}
	}

	cb := gdb.Callback()

	return errors.Join(
		cb.Create().
			Before("gorm:begin_transaction").
			Register("points:create", before("create")),
		cb.Update().
			Before("gorm:begin_transaction").
			Register("points:update", before("update")),
		cb.Delete().
			Before("gorm:begin_transaction").
			Register("points:delete", before("delete")),
		cb.Query().Before("gorm:query").Register("points:query", before("query")),
		cb.Row().Before("gorm:row").Register("points:row", before("row")),
		cb.Raw().Before("gorm:raw").Register("points:raw", before("raw")),
	)
}

// Births calls born with every node that s stores a first time, as its row was written
// then, before the transaction commits.
func Births(s *state.State, born func(n types.Node)) error {
	return s.DB().DB.Callback().Create().
		After("gorm:create").
		Register("births:node", func(tx *gorm.DB) {
			if n, ok := tx.Statement.Dest.(*types.Node); ok && tx.Error == nil {
				born(*n)
			}
		})
}

// pointPool hands gorm transactions whose commit is a point.
type pointPool struct {
	db       *sql.DB
	at       func(string) error
	freed    func()
	postgres bool
	// late counts the commits on their way.
	late atomic.Int64
}

func (p *pointPool) PrepareContext(ctx context.Context, q string) (*sql.Stmt, error) {
	return p.db.PrepareContext(ctx, q)
}

func (p *pointPool) ExecContext(
	ctx context.Context,
	q string,
	a ...any,
) (sql.Result, error) {
	defer p.freed()

	return p.db.ExecContext(ctx, q, a...)
}

func (p *pointPool) QueryContext(
	ctx context.Context,
	q string,
	a ...any,
) (*sql.Rows, error) {
	return p.db.QueryContext(ctx, q, a...)
}

func (p *pointPool) QueryRowContext(ctx context.Context, q string, a ...any) *sql.Row {
	return p.db.QueryRowContext(ctx, q, a...)
}

func (p *pointPool) GetDBConn() (*sql.DB, error) { return p.db, nil }

func (p *pointPool) BeginTx(
	ctx context.Context,
	opts *sql.TxOptions,
) (gorm.ConnPool, error) {
	// The end of ctx takes back what was not committed yet, which no request or server
	// that ends does with a COMMIT on its way.
	tx, err := p.db.BeginTx(context.WithoutCancel(ctx), opts)
	if err != nil {
		return nil, err
	}

	// at may hold a transaction for as long as other writes take, on a clock of
	// its own. PostgreSQL reads the real one, and would cut the session.
	if p.postgres {
		_, err = tx.ExecContext(
			ctx,
			"SET LOCAL idle_in_transaction_session_timeout = '5min'; "+
				"SET LOCAL lock_timeout = '5min'",
		)
		if err != nil {
			return nil, errors.Join(err, tx.Rollback())
		}
	}

	return &pointTx{Tx: tx, at: p.at, freed: p.freed, lates: &p.late}, nil
}

// LateCommitError fails a commit with Err at once and has the database do it once
// Arrives is closed: what the write locked stays so until then.
type LateCommitError struct {
	Err     error
	Arrives <-chan struct{}
	// Landed, if set, is closed once the database did it.
	Landed chan<- struct{}
}

func (l *LateCommitError) Error() string { return l.Err.Error() }

func (l *LateCommitError) Unwrap() error { return l.Err }

type pointTx struct {
	*sql.Tx

	at    func(string) error
	freed func()
	// late: the commit is on its way, and nothing takes it back. lates counts those of
	// the pool.
	late  bool
	lates *atomic.Int64
}

// boundsLockWait starts the statement of [hsdb.BoundLockWait].
const boundsLockWait = "SELECT set_config('lock_timeout'"

// ExecContext leaves out a limit that the server sets for its wait for a lock: at holds
// who has the lock on its own clock, as in [pointPool.BeginTx]. Only a commit on its way
// is waited for no longer than the server wants, as it may come after all that waits.
func (t *pointTx) ExecContext(
	ctx context.Context,
	q string,
	a ...any,
) (sql.Result, error) {
	if strings.HasPrefix(q, boundsLockWait) && t.lates.Load() == 0 {
		return driver.RowsAffected(0), nil
	}

	return t.Tx.ExecContext(ctx, q, a...)
}

func (t *pointTx) Rollback() error {
	if t.late {
		return nil
	}

	defer t.freed()

	return t.Tx.Rollback()
}

func (t *pointTx) Commit() error {
	err := t.at("commit")
	if late, ok := errors.AsType[*LateCommitError](err); ok {
		t.late = true
		t.lates.Add(1)

		go func() {
			<-late.Arrives

			_ = t.Tx.Commit()

			t.lates.Add(-1)

			t.freed()

			if late.Landed != nil {
				close(late.Landed)
			}
		}()

		return late
	}

	if err != nil {
		return errors.Join(err, t.Rollback())
	}

	err = t.Tx.Commit()

	t.freed()

	if err != nil {
		return err
	}

	return t.at("committed")
}
