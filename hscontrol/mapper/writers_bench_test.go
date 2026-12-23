package mapper

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"net/url"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	_ "unsafe" // for go:linkname

	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"zombiezen.com/go/postgrestest"
)

// lockWitness is the switch of the lock-order witness. It runs in every test
// binary, behind one mutex of its own that each named lock takes twice, and
// would be the hottest lock a benchmark of the others sees.
//
//go:linkname lockWitness github.com/juanfont/headscale/hscontrol/lockorder.on
var lockWitness bool

const writersPolicy = `{
	"tagOwners": {"tag:a": [], "tag:b": []},
	"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
}`

// dbMeter counts what reaches the database and how long it takes, the wait
// for a connection included.
type dbMeter struct {
	*sql.DB

	commits, reads         atomic.Int64
	inTx, inCommit, inRead atomic.Int64
}

func (m *dbMeter) GetDBConn() (*sql.DB, error) { return m.DB, nil }

func (m *dbMeter) BeginTx(
	ctx context.Context,
	opts *sql.TxOptions,
) (gorm.ConnPool, error) {
	start := time.Now()

	tx, err := m.DB.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}

	return &txMeter{Tx: tx, m: m, start: start}, nil
}

func (m *dbMeter) QueryContext(
	ctx context.Context,
	query string,
	args ...any,
) (*sql.Rows, error) {
	defer m.read(time.Now())

	//nolint:sqlclosecheck // gorm closes them
	return m.DB.QueryContext(ctx, query, args...)
}

func (m *dbMeter) read(start time.Time) {
	m.reads.Add(1)
	m.inRead.Add(int64(time.Since(start)))
}

type txMeter struct {
	*sql.Tx

	m     *dbMeter
	start time.Time
}

func (t *txMeter) Commit() error {
	start := time.Now()
	err := t.Tx.Commit()

	t.m.commits.Add(1)
	t.m.inCommit.Add(int64(time.Since(start)))
	t.m.inTx.Add(int64(time.Since(t.start)))

	return err
}

// writersConfig is the default configuration on a database of its own.
func writersConfig(b *testing.B, database string) *types.Config {
	b.Helper()

	cfg := config.Default()
	cfg.ServerURL = "https://headscale.test"
	cfg.Policy.Mode = types.PolicyModeDB

	if database == "sqlite" {
		cfg.Database.Sqlite.Path = filepath.Join(b.TempDir(), "h.db")

		return &cfg
	}

	srv, err := postgrestest.Start(b.Context())
	if errors.Is(err, exec.ErrNotFound) {
		b.Skipf("no PostgreSQL here: %s", err)
	}

	require.NoError(b, err)
	b.Cleanup(srv.Cleanup)

	raw, err := srv.CreateDatabase(b.Context())
	require.NoError(b, err)

	u, err := url.Parse(raw)
	require.NoError(b, err)

	pass, _ := u.User.Password()
	port, err := strconv.Atoi(u.Port())
	require.NoError(b, err)

	pg := &cfg.Database.Postgres
	pg.Host, pg.Port, pg.Name = u.Hostname(), port, strings.TrimLeft(u.Path, "/")
	pg.User, pg.Pass = u.User.Username(), types.Secret(pass)
	pg.Ssl = "disable"
	cfg.Database.Type = types.DatabasePostgres

	return &cfg
}

// writersRun is a tailnet that writers work on at once.
type writersRun struct {
	s     *state.State
	meter *dbMeter

	user           types.UserID
	userKey, taKey string
	clients        []types.NodeView
}

func newWritersRun(
	b *testing.B,
	database string,
	nodes, owners int,
) (*writersRun, *types.Config) {
	b.Helper()

	cfg := writersConfig(b, database)

	fixture, err := db.NewHeadscaleDatabase(b.Context(), cfg)
	require.NoError(b, err)

	// The fixture's own writes need not reach the disk.
	if database == "sqlite" {
		require.NoError(b, fixture.DB.Exec("PRAGMA synchronous = OFF").Error)
	}

	users := fixture.CreateUsersForTest(owners, "u")
	for i, u := range users {
		fixture.CreateRegisteredNodesForTest(u, nodes/owners, fmt.Sprintf("client%d", i))
	}

	// postgrestest starts its server with every sync off.
	if database == "postgres" {
		for _, q := range []string{
			"ALTER SYSTEM SET fsync = on",
			"ALTER SYSTEM SET synchronous_commit = on",
			"SELECT pg_reload_conf()",
		} {
			require.NoError(b, fixture.DB.Exec(q).Error)
		}
	}

	require.NoError(b, fixture.Close())

	s, err := state.NewState(b.Context(), cfg)
	require.NoError(b, err)
	b.Cleanup(func() { _ = s.Close() })

	_, _, err = s.UpdatePolicyContext(b.Context(), []byte(writersPolicy))
	require.NoError(b, err)

	r := &writersRun{s: s, user: types.UserID(users[0].ID)}

	userKey, err := s.CreatePreAuthKey(&r.user, true, false, nil, nil)
	require.NoError(b, err)

	taKey, err := s.CreatePreAuthKey(nil, true, false, nil, []string{"tag:a"})
	require.NoError(b, err)

	r.userKey, r.taKey = userKey.Key, taKey.Key
	r.clients = s.ListNodes().AsSlice()

	pool, err := s.DB().DB.DB()
	require.NoError(b, err)

	r.meter = &dbMeter{DB: pool}
	s.DB().DB.ConnPool = r.meter
	s.DB().DB.Statement.ConnPool = r.meter

	return r, cfg
}

// connect gives every client a session that renders as poll runs one, and
// returns what ends them.
func (r *writersRun) connect(b *testing.B, cfg *types.Config) func() {
	b.Helper()

	hub := NewHub()
	hub.Watch(r.s)

	var wg sync.WaitGroup

	quit := make(chan struct{})

	for _, nv := range r.clients {
		require.NotZero(b, r.s.Connect(nv.ID()))

		sess := hub.Join(nv.ID(), func() {})
		st := NewStream(cfg, hub, nv.ID(), capVer)
		st.Attach(sess)

		_, err := st.Initial(r.s.Snapshot())
		require.NoError(b, err)
		st.Delivered()

		wg.Go(func() {
			var last time.Time

			for {
				select {
				case <-quit:
					return
				case <-sess.Wakes():
				}

				select {
				case <-quit:
					return
				case <-time.After(cfg.Tuning.BatchChangeDelay - time.Since(last)):
				}

				last = time.Now()

				_, err := st.Update(r.s.Snapshot())
				if err == nil {
					st.Delivered()
				}
			}
		})
	}

	return func() {
		close(quit)
		wg.Wait()
		hub.Close()
	}
}

// machine is one device writers log in, out and delete.
type machine struct {
	key    key.MachinePublic
	name   string
	tagged bool
}

// draw picks what a machine does next, from the state it is in, and returns
// the operation's name and the operation.
func (r *writersRun) draw(
	rng *rand.Rand,
	m machine,
	target string,
) (string, func() error) {
	if target == "admin" {
		switch n := rng.IntN(1000); {
		case n < 2:
			return "policy", r.writePolicy(rng)
		case n < 12:
			return "delete-key", r.deleteKey()
		}
	}

	var node types.NodeView

	for _, n := range r.s.GetNodesByMachineKey(m.key) {
		node = n
	}

	byKey := rng.IntN(2) == 0 || m.tagged

	if !node.Valid() {
		if m.tagged && rng.IntN(2) == 0 {
			once, err := r.s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:a"})
			if err != nil {
				return "mint", func() error { return err }
			}

			return "join-once", r.keyLogin(m, once.Key, key.NodePublic{})
		}

		if byKey {
			return "join-key", r.keyLogin(m, r.authKey(m), key.NodePublic{})
		}

		return "join-web", r.webLogin(m)
	}

	relogin := func() (string, func() error) {
		if byKey {
			return "relogin-key", r.keyLogin(m, r.authKey(m), node.NodeKey())
		}

		return "relogin-web", r.webLogin(m)
	}

	if node.IsExpired() {
		return relogin()
	}

	switch n := rng.IntN(100); {
	case n < 20:
		return relogin()
	case n < 28:
		return "logout", func() error {
			_, err := r.s.LogoutNode(node, new(time.Now().Add(-time.Second)))

			return err
		}
	case n < 36:
		return "delete", func() error { return r.s.DeleteNode(node) }
	case n < 46 && m.tagged:
		tag := []string{"tag:a", "tag:b"}[rng.IntN(2)]

		return "retag", func() error {
			_, err := r.s.SetNodeTags(node.ID(), []string{tag})

			return err
		}
	case target == "hot":
		return "report", r.report(node, rng)
	default:
		return "report", r.report(r.clients[rng.IntN(len(r.clients))], rng)
	}
}

// writePolicy moves one rule's port, which recompiles the policy.
func (r *writersRun) writePolicy(rng *rand.Rand) func() error {
	pol := strings.Replace(
		writersPolicy,
		"*:*",
		fmt.Sprintf("*:%d", 1+rng.IntN(60000)),
		1,
	)

	return func() error {
		_, _, err := r.s.UpdatePolicyContext(context.Background(), []byte(pol))

		return err
	}
}

// deleteKey deletes a key nobody used, which excludes every login.
func (r *writersRun) deleteKey() func() error {
	k, err := r.s.CreatePreAuthKey(&r.user, true, false, nil, nil)
	if err != nil {
		return func() error { return err }
	}

	return func() error { return r.s.DeletePreAuthKey(k.ID) }
}

func (r *writersRun) authKey(m machine) string {
	if m.tagged {
		return r.taKey
	}

	return r.userKey
}

func (r *writersRun) keyLogin(
	m machine,
	authKey string,
	old key.NodePublic,
) func() error {
	req := tailcfg.RegisterRequest{
		Auth:       &tailcfg.RegisterResponseAuth{AuthKey: authKey},
		NodeKey:    key.NewNode().Public(),
		OldNodeKey: old,
		Hostinfo:   &tailcfg.Hostinfo{Hostname: m.name},
	}

	return func() error {
		_, err := r.s.HandleNodeFromPreAuthKey(req, m.key)

		return err
	}
}

// webLogin is what an approved browser login writes; the wait for the user
// is not part of it.
func (r *writersRun) webLogin(m machine) func() error {
	req := types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: m.key,
		NodeKey:    key.NewNode().Public(),
		Hostname:   m.name,
		Hostinfo:   &tailcfg.Hostinfo{Hostname: m.name},
	})

	return func() error {
		id, err := types.NewAuthID()
		if err != nil {
			return err
		}

		err = r.s.SetAuthCacheEntry(id, req)
		if err != nil {
			return err
		}

		_, err = r.s.HandleNodeFromAuthPath(id, r.user, nil, util.RegisterMethodOIDC)

		return err
	}
}

func (r *writersRun) report(n types.NodeView, rng *rand.Rand) func() error {
	req := tailcfg.MapRequest{
		Version:  capVer,
		NodeKey:  n.NodeKey(),
		DiscoKey: n.DiscoKey(),
		Endpoints: []netip.AddrPort{
			netip.AddrPortFrom(
				//nolint:gosec // fits
				netip.AddrFrom4(
					[4]byte{192, 0, 2, byte(rng.IntN(256))},
				),
				//nolint:gosec // fits
				uint16(
					1024+rng.IntN(60000),
				),
			),
		},
	}

	return func() error { return r.s.UpdateNodeFromMapRequest(context.Background(), n.ID(), req) }
}

// refused reports an answer that another writer on the same machine explains.
func refused(err error) bool {
	_, pak := errors.AsType[types.PAKError](err)

	return pak ||
		errors.Is(err, state.ErrNodeNotInNodeStore) ||
		errors.Is(err, state.ErrNodeNotFound) ||
		errors.Is(err, state.ErrNodeKeyChanged)
}

// BenchmarkConcurrentWriters measures many writers at once on a database on
// disk: logins by auth key and by browser, logins again under a new node key,
// logouts, deletes, retags and clients' endpoint reports. Each writer has
// machines of its own (spread), or all work on one (hot); admin is spread with a
// few policy writes and auth key deletes, which exclude logins. With clients=all
// every other node holds a session that renders what it is woken for.
//
// Every operation reports its own p50 and p99. conn-wait is the time an
// operation waited for a database connection, db the time it spent there
// besides, and conn-busy how much of the connections' time was used.
// HEADSCALE_SCALE_NODES sets the tailnet's size. TMPDIR must be on a disk.
func BenchmarkConcurrentWriters(b *testing.B) {
	witness := lockWitness
	lockWitness = false

	b.Cleanup(func() { lockWitness = witness })

	for _, database := range []string{"sqlite", "postgres"} {
		for _, nodes := range benchSizes(b, 1000) {
			for _, clients := range []string{"none", "all"} {
				for _, target := range []string{"spread", "hot", "admin"} {
					for _, writers := range []int{1, 16, 64, 256} {
						name := fmt.Sprintf(
							"db=%s/nodes=%d/clients=%s/%s/writers=%d",
							database,
							nodes,
							clients,
							target,
							writers,
						)
						b.Run(name, func(b *testing.B) {
							r, cfg := newWritersRun(b, database, nodes, 10)
							if clients == "all" {
								defer r.connect(b, cfg)()
							}

							r.run(b, writers, target)
							r.requireDurable(b)
						})
					}
				}
			}
		}
	}
}

func (r *writersRun) run(b *testing.B, writers int, target string) {
	b.Helper()

	const perWriter = 8

	hot := target == "hot"

	shared := key.NewMachine().Public()
	took := make([]map[string][]time.Duration, writers)
	ops := make(chan struct{})

	var (
		wg      sync.WaitGroup
		refusal atomic.Int64
	)

	for w := range writers {
		took[w] = make(map[string][]time.Duration)

		machines := make([]machine, perWriter)
		for i := range machines {
			machines[i] = machine{
				key:    key.NewMachine().Public(),
				name:   fmt.Sprintf("w%d-m%d", w, i),
				tagged: i%2 == 0,
			}
			if hot {
				machines[i].key, machines[i].name = shared, "hot"
			}
		}

		//nolint:gosec // the same draws every run
		rng := rand.New(rand.NewPCG(uint64(w), 1))

		wg.Go(func() {
			for range ops {
				name, do := r.draw(rng, machines[rng.IntN(perWriter)], target)
				start := time.Now()
				err := do()

				took[w][name] = append(took[w][name], time.Since(start))

				switch {
				case err == nil:
				case hot && refused(err):
					refusal.Add(1)
				default:
					b.Errorf("%s: %v", name, err)
				}
			}
		})
	}

	pool := r.meter.Stats()
	rev, start := r.s.Snapshot().Rev(), time.Now()
	before := [...]int64{
		r.meter.commits.Load(), r.meter.reads.Load(),
		r.meter.inTx.Load(), r.meter.inCommit.Load(), r.meter.inRead.Load(),
	}

	n := 0

	for b.Loop() {
		ops <- struct{}{}

		n++
	}

	close(ops)
	wg.Wait()

	elapsed := time.Since(start)
	waited := r.meter.Stats().WaitDuration - pool.WaitDuration
	inDB := time.Duration(
		r.meter.inTx.Load() - before[2] + r.meter.inRead.Load() - before[4],
	)
	conns := max(1, pool.MaxOpenConnections)

	per := func(v float64, unit string) { b.ReportMetric(v/float64(n), unit) }
	perMs := func(d time.Duration, unit string) { per(float64(d)/1e6, unit) }

	// The loop's own time ends when the last operation is handed out.
	per(float64(elapsed), "ns/op")
	b.ReportMetric(float64(n)/elapsed.Seconds(), "ops/s")
	per(float64(refusal.Load()), "refused/op")
	per(float64(r.s.Snapshot().Rev()-rev), "commits/op")
	per(float64(r.meter.commits.Load()-before[0]), "tx/op")
	per(float64(r.meter.reads.Load()-before[1]), "reads/op")
	perMs(waited, "conn-wait-ms/op")
	perMs(inDB-waited, "db-ms/op")
	perMs(time.Duration(r.meter.inCommit.Load()-before[3]), "sqlcommit-ms/op")
	b.ReportMetric(
		100*float64(inDB-waited)/float64(elapsed)/float64(conns),
		"conn-busy-%",
	)

	all := make(map[string][]time.Duration)

	for _, t := range took {
		for name, d := range t {
			all[name] = append(all[name], d...)
			all["all"] = append(all["all"], d...)
		}
	}

	for name, d := range all {
		slices.Sort(d)
		b.ReportMetric(float64(d[len(d)/2])/1e6, name+"-p50-ms")
		b.ReportMetric(float64(d[len(d)*99/100])/1e6, name+"-p99-ms")
	}
}

// requireDurable holds the rows to memory once the writers are done.
func (r *writersRun) requireDurable(b *testing.B) {
	b.Helper()

	rows, err := r.s.DB().ListNodes()
	require.NoError(b, err)

	snap := r.s.Snapshot()
	require.Len(b, rows, snap.ListNodes().Len())

	for _, row := range rows {
		nv, ok := snap.GetNode(row.ID)
		require.True(b, ok, "row %d is not in memory", row.ID)
		require.Equal(b, nv.NodeKey(), row.NodeKey)
		require.Equal(b, nv.Endpoints().AsSlice(), []netip.AddrPort(row.Endpoints))
		require.Equal(b, nv.Tags().AsSlice(), []string(row.Tags))
	}
}

// BenchmarkRowsPerTransaction measures what sharing a transaction saves: one
// op writes rows node rows in one transaction, and ns/row is a row's share.
// sync=FULL is the SQLite setting under which a commit survives a power loss.
func BenchmarkRowsPerTransaction(b *testing.B) {
	for _, database := range []string{"sqlite", "sqlite-full", "postgres"} {
		for _, rows := range []int{1, 4, 16, 64} {
			b.Run(fmt.Sprintf("db=%s/rows=%d", database, rows), func(b *testing.B) {
				kind, full := strings.CutSuffix(database, "-full")
				r, _ := newWritersRun(b, kind, 200, 10)

				if full {
					require.NoError(
						b,
						r.s.DB().DB.Exec("PRAGMA synchronous = FULL").Error,
					)
				}

				for b.Loop() {
					require.NoError(b, r.s.DB().Write(func(tx *gorm.DB) error {
						for _, nv := range r.clients[:rows] {
							err := tx.Omit("AuthKey", "User").Save(nv.AsStruct()).Error
							if err != nil {
								return err
							}
						}

						return nil
					}))
				}

				b.ReportMetric(
					float64(b.Elapsed().Nanoseconds())/float64(b.N*rows),
					"ns/row",
				)
			})
		}
	}
}

// fewPolicy lets the tagged machines reach each other and leaves the clients
// out of every rule, so a tagged machine's join concerns no client.
const fewPolicy = `{
	"tagOwners": {"tag:a": [], "tag:b": []},
	"acls": [{"action": "accept", "src": ["tag:a", "tag:b"], "dst": ["tag:a:*", "tag:b:*"]}]
}`

// BenchmarkMembershipWrites measures one writer whose tagged machine joins,
// changes tag and is deleted, under a policy where that concerns every node
// (reach=all) and one where it concerns a few (reach=few), with clients'
// reports between the joins. What still grows
// with the tailnet under reach=few, or with its users, does not follow from
// the change.
func BenchmarkMembershipWrites(b *testing.B) {
	witness := lockWitness
	lockWitness = false

	b.Cleanup(func() { lockWitness = witness })

	policies := map[string]string{"all": writersPolicy, "few": fewPolicy}

	for _, reach := range []string{"all", "few"} {
		for _, nodes := range benchSizes(b, 1000, 10000) {
			for _, users := range []int{10, 200} {
				name := fmt.Sprintf("reach=%s/nodes=%d/users=%d", reach, nodes, users)
				b.Run(name, func(b *testing.B) {
					r, _ := newWritersRun(b, "sqlite", nodes, users)

					_, _, err := r.s.UpdatePolicyContext(
						b.Context(),
						[]byte(policies[reach]),
					)
					require.NoError(b, err)

					// The few it concerns.
					for i := range 10 {
						m := machine{
							key:    key.NewMachine().Public(),
							name:   fmt.Sprintf("few%d", i),
							tagged: true,
						}
						require.NoError(b, r.keyLogin(m, r.taKey, key.NodePublic{})())
					}

					took := make(map[string][]time.Duration)
					timed := func(name string, do func() error) {
						start := time.Now()

						require.NoError(b, do())

						took[name] = append(took[name], time.Since(start))
					}

					//nolint:gosec // the same reports every run
					rng := rand.New(rand.NewPCG(1, 1))
					reported := r.clients[:min(len(r.clients), 600)]

					for b.Loop() {
						// Clients report far more often than machines join.
						b.StopTimer()

						for _, nv := range reported {
							require.NoError(b, r.report(nv, rng)())
						}

						b.StartTimer()

						m := machine{
							key:    key.NewMachine().Public(),
							name:   "m",
							tagged: true,
						}
						timed("join", r.keyLogin(m, r.taKey, key.NodePublic{}))

						var node types.NodeView
						for _, n := range r.s.GetNodesByMachineKey(m.key) {
							node = n
						}

						timed("retag", func() error {
							_, err := r.s.SetNodeTags(node.ID(), []string{"tag:b"})

							return err
						})
						timed("delete", func() error { return r.s.DeleteNode(node) })
					}

					for name, d := range took {
						slices.Sort(d)
						b.ReportMetric(float64(d[len(d)/2])/1e6, name+"-p50-ms")
					}
				})
			}
		}
	}
}
