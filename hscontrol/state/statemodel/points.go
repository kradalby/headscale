package statemodel

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"sync"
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
// SQLite has one connection, which database/sql gives to any of those that wait, by a
// random number of its own. So they wait here, and at is called for each ("connection")
// when it comes free: who goes on first has it.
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
	if !pool.postgres {
		pool.one = &oneConn{at: at}
	}

	gdb.ConnPool = pool
	gdb.Statement.ConnPool = pool

	before := func(kind string) func(*gorm.DB) {
		return func(tx *gorm.DB) {
			tx.Statement.Context = context.WithValue(
				tx.Statement.Context,
				connHeld{},
				new(func()),
			)

			err := at(kind + " " + tx.Statement.Table)
			if err != nil {
				_ = tx.AddError(err)
			}
		}
	}

	cb := gdb.Callback()

	return errors.Join(
		cb.Create().After("gorm:create").Before("gorm:save_after_associations").
			Register("points:created", rowsRead),
		cb.Update().After("gorm:update").Before("gorm:save_after_associations").
			Register("points:updated", rowsRead),
		cb.Delete().After("gorm:delete").Before("gorm:after_delete").
			Register("points:deleted", rowsRead),
		cb.Query().After("gorm:query").Before("gorm:preload").
			Register("points:queried", rowsRead),
		cb.Row().After("gorm:row").Register("points:rowed", rowsRead),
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

// oneConn is the turn at the one connection of a database.
type oneConn struct {
	at func(string) error

	mu    sync.Mutex
	taken bool
	// free is closed when the connection comes free, nil while nobody waits.
	free chan struct{}
}

// take waits for the connection until ctx ends, and returns what gives it back.
func (c *oneConn) take(ctx context.Context) (func(), error) {
	if c == nil {
		return func() {}, nil
	}

	for {
		c.mu.Lock()

		if !c.taken {
			c.taken = true
			c.mu.Unlock()

			return sync.OnceFunc(c.give), nil
		}

		if c.free == nil {
			c.free = make(chan struct{})
		}

		free := c.free
		c.mu.Unlock()

		select {
		case <-free:
		case <-ctx.Done():
			return nil, ctx.Err()
		}

		err := c.at("connection")
		if err != nil {
			return nil, err
		}
	}
}

func (c *oneConn) give() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.taken = false

	if c.free != nil {
		close(c.free)
		c.free = nil
	}
}

// connHeld is the key of what gives back the connection that a statement reads rows on.
type connHeld struct{}

// rowsRead gives back the connection of a statement outside a transaction.
// shortcut: gorm's Rows and Row read on after it, so the next may wait in database/sql
// for these; wrap the driver if a race with one does not repeat.
func rowsRead(tx *gorm.DB) {
	give, ok := tx.Statement.Context.Value(connHeld{}).(*func())
	if ok && *give != nil {
		(*give)()
		*give = nil
	}
}

// pointPool hands gorm transactions whose commit is a point.
type pointPool struct {
	db *sql.DB
	// one is nil if the database has more connections than one.
	one      *oneConn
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

	give, err := p.one.take(ctx)
	if err != nil {
		return nil, err
	}
	defer give()

	return p.db.ExecContext(ctx, q, a...)
}

func (p *pointPool) QueryContext(
	ctx context.Context,
	q string,
	a ...any,
) (*sql.Rows, error) {
	give, err := p.one.take(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := p.db.QueryContext(ctx, q, a...)

	held, ok := ctx.Value(connHeld{}).(*func())
	if err != nil || !ok {
		give()

		return rows, err
	}

	*held = give

	return rows, nil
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
	whole := context.WithoutCancel(ctx)

	give, err := p.one.take(whole)
	if err != nil {
		return nil, err
	}

	tx, err := p.db.BeginTx(whole, opts)
	if err != nil {
		give()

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

	return &pointTx{Tx: tx, at: p.at, freed: p.freed, give: give, lates: &p.late}, nil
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
	// give gives the connection back.
	give func()
	// late: the commit is on its way, and nothing takes it back. lates counts those of
	// the pool.
	late  bool
	lates *atomic.Int64
	// soon: what waits for a lock now gives up at once.
	soon bool
}

// boundsLockWait starts the statement of [hsdb.BoundLockWait].
const boundsLockWait = "SELECT set_config('lock_timeout'"

// What the limit of a wait for a lock does while a commit is on its way, for at to return
// at the point "limit". It is of the real clock, so by itself it ends by luck.
var (
	// ErrNoLimit has it wait for as long as it takes.
	ErrNoLimit = errors.New("the wait has no limit")
	// ErrLimitEnds has it end at once if another has the lock.
	ErrLimitEnds = errors.New("the wait ends")
)

// ExecContext leaves out a limit that the server sets for its wait for a lock: at holds
// who has the lock on its own clock, as in [pointPool.BeginTx]. Only a commit on its way
// is waited for no longer than the server wants, as it may come after all that waits, or
// as at says ("limit").
func (t *pointTx) ExecContext(
	ctx context.Context,
	q string,
	a ...any,
) (sql.Result, error) {
	if !strings.HasPrefix(q, boundsLockWait) {
		return t.Tx.ExecContext(ctx, q, a...)
	}

	if t.lates.Load() == 0 {
		return driver.RowsAffected(0), nil
	}

	err := t.at("limit")
	switch {
	case errors.Is(err, ErrNoLimit):
		return driver.RowsAffected(0), nil
	case errors.Is(err, ErrLimitEnds):
		t.soon = true

		return t.Tx.ExecContext(ctx, "SET LOCAL lock_timeout = '1ms'")
	case err != nil:
		return nil, err
	}

	return t.Tx.ExecContext(ctx, q, a...)
}

// QueryContext has a read that is to give up at once say so, as even the shortest limit
// is one of the real clock.
func (t *pointTx) QueryContext(
	ctx context.Context,
	q string,
	a ...any,
) (*sql.Rows, error) {
	if t.soon && strings.HasSuffix(q, " FOR UPDATE") {
		q += " NOWAIT"
	}

	return t.Tx.QueryContext(ctx, q, a...)
}

func (t *pointTx) Rollback() error {
	if t.late {
		return nil
	}

	defer t.freed()
	defer t.give()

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

			t.give()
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

	t.give()
	t.freed()

	if err != nil {
		return err
	}

	return t.at("committed")
}
