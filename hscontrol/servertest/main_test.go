package servertest

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/envknob"
	"zombiezen.com/go/postgrestest"
)

// postgresEnv, set to a boolean, has every server of [NewServer] keep its
// database on PostgreSQL; unset, on SQLite.
const postgresEnv = "HEADSCALE_TEST_POSTGRES"

// creates orders the cases that make a database.
var creates sync.Mutex

func TestMain(m *testing.M) {
	if !envknob.Bool(postgresEnv) {
		os.Exit(state.RunAudited(m))
	}

	// Started here, outside the bubble of any case.
	pg, err := postgrestest.Start(context.Background())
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
