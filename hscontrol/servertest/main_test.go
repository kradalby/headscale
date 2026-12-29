package servertest

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db/pgtest"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog/log"
	"tailscale.com/envknob"
	"zombiezen.com/go/postgrestest"
)

// postgresEnv, set to a boolean, has every server of [NewServer] keep its
// database on PostgreSQL; unset, on SQLite.
const postgresEnv = "HEADSCALE_TEST_POSTGRES"

// creates orders the cases that make a database.
var creates sync.Mutex

// panicked are the lines of the log that tell of a panic of the server. It recovers
// from one in a request and answers 500, as it does for a database that is away.
var panicked = &panicLog{to: os.Stderr}

type panicLog struct {
	to    io.Writer
	mu    sync.Mutex
	lines []string
}

var aPanic = regexp.MustCompile(`"panic":|panicked|policy store panic`)

func (p *panicLog) Write(line []byte) (int, error) {
	if aPanic.Match(line) {
		p.mu.Lock()
		p.lines = append(p.lines, string(line))
		p.mu.Unlock()
	}

	n, err := p.to.Write(line)
	if err != nil {
		return n, fmt.Errorf("writing the log: %w", err)
	}

	return n, nil
}

// take returns the lines since it was last called.
func (p *panicLog) take() []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	lines := p.lines
	p.lines = nil

	return lines
}

func TestMain(m *testing.M) {
	log.Logger = log.Output(panicked)

	if !envknob.Bool(postgresEnv) {
		os.Exit(state.RunAudited(m))
	}

	// Started here, outside the bubble of any case.
	pg, err := pgtest.Start(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", postgresEnv, err)
		os.Exit(1)
	}

	testDatabase = func(tb testing.TB, cfg *types.DatabaseConfig) {
		tb.Helper()
		onPostgres(tb, pg, cfg)
	}
	statemodel.StoredTo = time.Microsecond

	code := state.RunAudited(m)

	pg.Cleanup()
	os.Exit(code)
}

// onPostgres has cfg name a new database on pg, dropped when tb ends.
func onPostgres(tb testing.TB, pg *postgrestest.Server, cfg *types.DatabaseConfig) {
	tb.Helper()

	// The server makes databases on one connection. A case that waits for it on a
	// channel, not on a mutex, looks to its bubble as if nothing could wake it.
	creates.Lock()

	dsn, err := pg.CreateDatabase(context.Background())

	creates.Unlock()

	if err != nil {
		tb.Fatalf("a database: %v", err)
	}

	u, err := url.Parse(dsn)
	if err != nil {
		tb.Fatalf("%s: %v", dsn, err)
	}

	port, err := strconv.Atoi(u.Port())
	if err != nil {
		tb.Fatalf("%s: %v", dsn, err)
	}

	pass, _ := u.User.Password()
	name := strings.TrimLeft(u.Path, "/")

	cfg.Type = types.DatabasePostgres
	cfg.Postgres = types.PostgresConfig{
		Host: u.Hostname(), Port: port, Name: name,
		User: u.User.Username(), Pass: types.Secret(pass), Ssl: "disable",
		MaxOpenConnections: 5, MaxIdleConnections: 2,
	}

	// A deep run makes thousands.
	tb.Cleanup(func() {
		db, err := sql.Open("pgx", pg.DefaultDatabase())
		if err != nil {
			tb.Errorf("dropping %s: %v", name, err)

			return
		}
		defer db.Close()

		_, err = db.ExecContext(
			context.Background(),
			`DROP DATABASE "`+name+`" WITH (FORCE)`,
		)
		if err != nil {
			tb.Errorf("dropping %s: %v", name, err)
		}
	})
}
