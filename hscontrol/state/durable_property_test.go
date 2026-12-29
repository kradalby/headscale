package state_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/db/pgtest"
	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"pgregory.net/rapid"
	"zombiezen.com/go/postgrestest"
)

// dbLevel is the State on a database file of its own, written by the
// model's edits it can make through the State's entry points, and by
// pre-auth key writes, a few at once under the case's schedule. Every
// statement is a point of the schedule and may be failed; at any moment
// between the writes' steps the committed database may be copied, as a
// crash leaves it, and the State restarted from the copy.
//
// What it holds, none of it shaped by a bug:
//   - after the writes, the memory and the database hold one world (users,
//     the policy, nodes), the one some order of the writes gives in which
//     each write that answered took effect, each refused with no fault
//     injected changed nothing and each a fault failed did either;
//   - every read of the stored policy answers the text before the writes
//     or one a write that was not refused stored;
//   - every crash copy starts, and holds such a world as far as what was
//     answered by then says;
//   - and what [statemodel.Stored] holds of every level.
type dbLevel struct {
	t   *rapid.T
	dir string
	cfg *types.Config
	s   *state.State
	w   policymodel.World
	// doc is the policy text in force and stored; keys the pre-auth keys
	// stored.
	doc   string
	keys  []dbKey
	reg   map[types.NodeID]statemodel.Joined
	sched *policymodel.Schedule
	tally *dbTally

	// faults says which of a batch's statements fail, in the order they
	// come; opFaults which of each op's own; armed while a batch runs.
	faults   []bool
	opFaults []dbFault
	// lost says of which ops the answer to the first commit is lost.
	lost map[int]bool
	// asks are the goroutines whose next statement asks how a commit ended.
	asks    map[uint64]bool
	armed   atomic.Bool
	npoints atomic.Int64

	mu sync.Mutex
	// op is the op each goroutine runs, by goroutine; faulted the
	// goroutines a fault failed a statement of.
	op      map[uint64]int
	faulted map[uint64]bool
	// stmts counts each op's statements, from its start and from its
	// first commit (-1 before it).
	stmts, sinceCommit map[int]int
	images             int
	// closers close every State the level started, inside the case's
	// bubble, whose goroutines they wait for.
	closers []func()
	closing map[*state.State]func()
}

func (l *dbLevel) close() {
	for _, c := range slices.Backward(l.closers) {
		c()
	}
}

// dbKey is a pre-auth key: its ID, 0 when a failed write may have stored
// it, and its user.
type dbKey struct {
	id   uint64
	user uint
}

var _ statemodel.Level = (*dbLevel)(nil)

func (l *dbLevel) Model() policymodel.World                 { return l.w }
func (l *dbLevel) State() *state.State                      { return l.s }
func (l *dbLevel) Joined(id types.NodeID) statemodel.Joined { return l.reg[id] }

// Life: the level writes its start behind the server, so a node has none.
func (l *dbLevel) Life(types.NodeID) *statemodel.Life { return nil }

func (l *dbLevel) Elections() *policymodel.Elections { return policymodel.NewElections() }

// Ended: the level opens no session.
func (l *dbLevel) Ended(
	types.NodeID,
) (statemodel.Window, bool) {
	return statemodel.Window{}, false
}

var (
	errInjected = errors.New("injected statement failure")
	errLost     = errors.New("injected loss of the answer to COMMIT")
	errGone     = errors.New("gone")
)

// dbConfig is a database at path, in a journal mode drawn per case.
func dbConfig(path string, wal bool) *types.Config {
	cfg := persistConfig(path)
	cfg.Database.Sqlite.WriteAheadLog = wal

	return cfg
}

// newDBLevel writes start straight into a new database, as a server that
// ran before left it, and starts a State on it: no session survives that,
// so every node is offline.
//
// pg is the server to make the database on, nil for SQLite.
func newDBLevel(
	t *rapid.T,
	start policymodel.World,
	tally *dbTally,
	pg *postgrestest.Server,
) *dbLevel {
	state.RequireAuditClean(t)

	dir := policymodel.MemDir(t)
	wal := rapid.Bool().Draw(t, "write-ahead log")

	cfg := dbConfig(filepath.Join(dir, "headscale.db"), wal)
	if pg != nil {
		cfg.Database = pgDatabase(t, pg)
	}

	db, err := hsdb.NewHeadscaleDatabase(context.Background(), cfg)
	if err != nil {
		t.Fatalf("database: %v", err)
	}

	users, nodes := start.Topology.Build()
	reg := map[types.NodeID]statemodel.Joined{}

	for i := range users {
		err = errors.Join(err, db.DB.Create(&users[i]).Error)
	}

	for _, n := range nodes {
		n.User = nil
		err = errors.Join(err, db.DB.Create(n).Error)
		reg[n.ID] = statemodel.Joined{Method: n.RegisterMethod}
	}

	doc := string(start.Policy.HuJSON())
	_, perr := db.SetPolicy(doc)

	err = errors.Join(err, perr, db.Close())
	if err != nil {
		t.Fatalf("the start: %v", err)
	}

	for _, n := range start.Topology.Nodes {
		start = start.Apply(policymodel.SetOnline{ID: n.ID, Online: false})
	}

	l := &dbLevel{
		t:     t,
		dir:   dir,
		cfg:   cfg,
		w:     start,
		doc:   doc,
		reg:   reg,
		tally: tally,
		sched: policymodel.NewSchedule(
			t,
		),
		op:          map[uint64]int{},
		faulted:     map[uint64]bool{},
		stmts:       map[int]int{},
		sinceCommit: map[int]int{},
		closing:     map[*state.State]func(){},
	}

	l.s = l.boot(cfg)

	if d := statemodel.Stored(l); d != "" {
		t.Fatalf("at the start: %s", d)
	}

	return l
}

// boot starts a State on cfg's database, its statements points of l.
func (l *dbLevel) boot(cfg *types.Config) *state.State {
	s, err := state.NewState(context.Background(), cfg)
	if err != nil {
		l.t.Fatalf(
			"the State does not start on %s: %v",
			filepath.Base(cfg.Database.Sqlite.Path),
			err,
		)
	}

	l.closers = append(l.closers, sync.OnceFunc(func() { _ = s.Close() }))
	l.closing[s] = l.closers[len(l.closers)-1]

	err = statemodel.Points(s, l.point, l.sched.Freed)
	if err != nil {
		l.t.Fatalf("points: %v", err)
	}

	return s
}

// point is a statement's or a commit's point: held while the schedule
// says so, then failed if the batch's faults say so.
func (l *dbLevel) point(point string) error {
	if !l.armed.Load() {
		return nil
	}

	l.sched.Yield("db: " + point)

	g := gid()

	l.mu.Lock()
	defer l.mu.Unlock()

	op, mine := l.op[g]

	if point == "committed" {
		if mine && l.sinceCommit[op] < 0 {
			l.sinceCommit[op] = 0
		}

		// Stored, and the answer lost: the write asks PostgreSQL how it
		// ended, so its caller is told of no fault. SQLite is no server
		// whose answer can be lost.
		if mine && l.lost[op] && l.cfg.Database.Type == types.DatabasePostgres {
			l.lost[op], l.asks[g] = false, true
			l.tally.add("fault: a commit's answer lost")

			return errLost
		}

		return nil
	}

	// The write asks how its commit ended, holding locks. Failed, it would ask
	// again by the clock, which cannot move while others wait for those.
	if l.asks[g] {
		l.asks[g] = false

		return nil
	}

	i := int(l.npoints.Add(1)) - 1
	fail := i < len(l.faults) && l.faults[i]

	if mine {
		fail = fail || l.opFaults[op].fails(l.stmts[op], l.sinceCommit[op])
		l.stmts[op]++

		if l.sinceCommit[op] >= 0 {
			l.sinceCommit[op]++
		}
	}

	if !fail {
		return nil
	}

	l.faulted[g] = true

	// A commit that fails without the server's word on it is asked for too.
	if point == "commit" && l.cfg.Database.Type == types.DatabasePostgres {
		l.asks[g] = true
	}

	l.tally.add("fault: " + point)

	return errInjected
}

// dbFault fails an op's n-th statement, counted from the op's start or,
// with afterCommit, from its first commit: by position in the op, a fault
// reaches what one op does late, such as the refresh after its commit,
// as often as what it does first.
type dbFault struct {
	on, afterCommit bool
	n               int
}

func (f dbFault) fails(stmt, sinceCommit int) bool {
	if !f.on {
		return false
	}

	if f.afterCommit {
		return sinceCommit == f.n
	}

	return stmt == f.n
}

// dbOp is a write or a read the level makes: run makes it; apply is what
// it does to the model, false where it cannot take effect; nil for a read,
// which changes nothing.
type dbOp struct {
	name string
	// user is the user a user write writes, 0 for none.
	user uint
	// memoryFirst: the write reaches memory before its row, so a fault
	// failing the row may leave it served and not stored.
	memoryFirst bool
	run         func() (any, error)
	apply       func(m dbWorld, res any) (dbWorld, bool)
}

// dbWorld is the model the level holds.
type dbWorld struct {
	w    policymodel.World
	doc  string
	keys []dbKey
}

// dbResult is what an op answered, and whether a fault failed one of its
// statements; done once it answered.
type dbResult struct {
	done, faulted bool
	res           any
	err           error
}

// class is what an answered op says of its write: in (it answered
// success, so it took effect, fault or not), out (refused with no fault:
// it changed nothing), or either.
func (r dbResult) class() int {
	switch {
	case !r.done:
		return classEither
	case r.err == nil:
		return classIn
	case r.faulted:
		return classEither
	default:
		return classOut
	}
}

const (
	classEither = iota
	classIn
	classOut
)

// ops draws the batch's writes from the model's edits the level can make
// and pre-auth key writes, then reads of the stored policy.
func (l *dbLevel) ops() []*dbOp {
	var ops []*dbOp

	// Each write is drawn from the world before the batch, as clients
	// that each saw it and write at once; a step's edits build on each
	// other, as one client's. The database numbers users: two made at once
	// never share an ID.
	nextUser := l.w.Topology.NextUserID

	for range rapid.IntRange(1, 3).Draw(l.t, "writes") {
		if rapid.IntRange(0, 3).Draw(l.t, "write kind") == 0 {
			ops = append(ops, l.keyOp(l.w))

			continue
		}

		cur := l.w
		cur.Topology.NextUserID = max(cur.Topology.NextUserID, nextUser)

		for _, e := range policymodel.Steps(cur).Draw(l.t, "step").Edits {
			if op := l.editOp(cur, e); op != nil {
				ops = append(ops, op)
				cur = cur.Apply(e)
			}
		}

		nextUser = cur.Topology.NextUserID
	}

	// Now and then a write meets another on its user.
	if u, ok := l.userOf(ops); ok && rapid.IntRange(0, 2).Draw(l.t, "conflict") == 0 {
		ops = append(
			ops,
			l.editOp(l.w, policymodel.Contending(l.w, u).Draw(l.t, "contending")),
		)
	}

	for range rapid.IntRange(0, 2).Draw(l.t, "reads") {
		ops = append(ops, l.readOp())
	}

	return ops
}

// userOf is a user of the model a user write among ops writes.
func (l *dbLevel) userOf(ops []*dbOp) (uint, bool) {
	for _, op := range ops {
		if op.user != 0 {
			if _, ok := l.w.Topology.User(op.user); ok {
				return op.user, true
			}
		}
	}

	return 0, false
}

// editOp is the write of e, drawn for w, or nil when the level cannot
// make it.
func (l *dbLevel) editOp(w policymodel.World, e policymodel.Edit) *dbOp {
	s := l.s
	next := w.Apply(e)
	name := strings.TrimPrefix(fmt.Sprintf("%T %v", e, e), "policymodel.")
	edit := func(m dbWorld, _ any) (dbWorld, bool) {
		m.w = m.w.Apply(e)

		return m, true
	}

	switch e := e.(type) {
	case policymodel.AddUser:
		users, _ := next.Topology.Build()
		u := users[slices.IndexFunc(users, func(u types.User) bool { return u.ID == e.User.ID })]

		return &dbOp{
			name:  name,
			user:  u.ID,
			apply: edit,
			run:   func() (any, error) { return s.CreateUser(u) },
		}
	case policymodel.RenameUser:
		return &dbOp{name: name, user: e.ID, apply: edit, run: func() (any, error) {
			return s.UpdateUser(types.UserID(e.ID), func(cur *types.User) error {
				cur.Name = e.Name

				return nil
			})
		}}
	case policymodel.SetEmail:
		return &dbOp{name: name, user: e.ID, apply: edit, run: func() (any, error) {
			return s.UpdateUser(types.UserID(e.ID), func(cur *types.User) error {
				cur.Email = e.Email

				return nil
			})
		}}
	case policymodel.SetDisplayName:
		return &dbOp{name: name, user: e.ID, apply: edit, run: func() (any, error) {
			return s.UpdateUser(types.UserID(e.ID), func(cur *types.User) error {
				cur.DisplayName = e.Name

				return nil
			})
		}}
	case policymodel.DeleteUser:
		return &dbOp{
			name: name,
			user: e.ID,
			apply: func(m dbWorld, _ any) (dbWorld, bool) {
				m.w = m.w.Apply(e)
				m.keys = slices.DeleteFunc(
					slices.Clone(m.keys),
					func(k dbKey) bool { return k.user == e.ID },
				)

				return m, true
			},
			run: func() (any, error) { return nil, s.DeleteUser(types.UserID(e.ID)) },
		}
	case policymodel.Leave:
		return &dbOp{name: name, apply: edit, run: func() (any, error) {
			nv, ok := s.Snapshot().GetNode(e.ID)
			if !ok {
				return nil, fmt.Errorf("n%d: %w", e.ID, errGone)
			}

			return nil, s.DeleteNode(nv)
		}}
	case policymodel.SetPending:
		return &dbOp{name: name, apply: edit, run: func() (any, error) {
			return s.SetNodeApproval(e.ID, "", !e.Pending)
		}}
	case policymodel.SetExpired:
		if !e.Expired {
			return nil
		}

		return &dbOp{
			name:        name,
			memoryFirst: true,
			apply:       edit,
			run: func() (any, error) {
				return s.ExpireNodeAt(e.ID, time.Now().Add(-time.Second))
			},
		}
	}

	if !reflect.DeepEqual(w.Topology, next.Topology) ||
		reflect.DeepEqual(w.Policy, next.Policy) {
		return nil
	}

	doc := policymodel.Renderings(next.Policy).Draw(l.t, "policy doc")

	return &dbOp{
		name: name,
		apply: func(m dbWorld, _ any) (dbWorld, bool) {
			m.w.Policy, m.doc = next.Policy, doc

			return m, true
		},
		run: func() (any, error) {
			_, _, err := s.UpdatePolicy([]byte(doc))

			return nil, err
		},
	}
}

// keyOp creates a pre-auth key for a user of w, or deletes a key held.
func (l *dbLevel) keyOp(w policymodel.World) *dbOp {
	s := l.s

	if len(l.keys) > 0 && rapid.Bool().Draw(l.t, "delete key") {
		k := l.keys[rapid.IntRange(0, len(l.keys)-1).Draw(l.t, "key")]

		return &dbOp{
			name: fmt.Sprintf("delete key %d", k.id),
			apply: func(m dbWorld, _ any) (dbWorld, bool) {
				i := slices.Index(m.keys, k)
				if i < 0 {
					return m, false
				}

				m.keys = slices.Delete(slices.Clone(m.keys), i, i+1)

				return m, true
			},
			run: func() (any, error) { return nil, s.DeletePreAuthKey(k.id) },
		}
	}

	if len(w.Topology.Users) == 0 {
		return l.readOp()
	}

	u := w.Topology.Users[rapid.IntRange(0, len(w.Topology.Users)-1).Draw(l.t, "key user")].ID
	reusable := rapid.Bool().Draw(l.t, "reusable")

	return &dbOp{
		name: fmt.Sprintf("create key of u%d", u),
		apply: func(m dbWorld, res any) (dbWorld, bool) {
			if _, ok := m.w.Topology.User(u); !ok {
				return m, false
			}

			k := dbKey{user: u}
			if res != nil {
				k.id = res.(uint64) //nolint:forcetypeassert // the op's own
			}

			m.keys = append(slices.Clone(m.keys), k)

			return m, true
		},
		run: func() (any, error) {
			uid := types.UserID(u)

			k, err := s.CreatePreAuthKey(&uid, reusable, false, nil, nil)
			if err != nil {
				return nil, err
			}

			return k.ID, nil
		},
	}
}

func (l *dbLevel) readOp() *dbOp {
	s := l.s

	return &dbOp{name: "read the policy", run: func() (any, error) {
		p, err := s.GetPolicy()
		if err != nil {
			return nil, err
		}

		return p.Data, nil
	}}
}

// dbImage is a crash copy and what the batch's ops had answered when it
// was taken.
type dbImage struct {
	path    string
	results []dbResult
}

// batch runs ops at once under the schedule, its statements failed as
// drawn, and holds the level to what they answered.
func (l *dbLevel) batch(at string) {
	ops := l.ops()
	if len(ops) == 0 {
		return
	}

	l.faults = nil
	if rapid.IntRange(0, 2).Draw(l.t, "faults") == 0 {
		l.faults = rapid.SliceOfN(rapid.Map(rapid.IntRange(0, 5), func(n int) bool { return n == 5 }), 0, 32).
			Draw(l.t, "failed statements")
	}

	l.opFaults = make([]dbFault, len(ops))
	for i := range ops {
		if rapid.IntRange(0, 3).Draw(l.t, "op fault") == 0 {
			l.opFaults[i] = dbFault{
				on:          true,
				afterCommit: rapid.Bool().Draw(l.t, "after commit"),
				n:           rapid.IntRange(0, 3).Draw(l.t, "op statement"),
			}
		}
	}

	l.lost, l.asks = map[int]bool{}, map[uint64]bool{}
	for i := range ops {
		l.lost[i] = rapid.IntRange(0, 3).Draw(l.t, "commit's answer lost") == 0
	}

	l.npoints.Store(0)
	clear(l.stmts)

	for i := range ops {
		l.sinceCommit[i] = -1
	}

	before := dbWorld{w: l.w, doc: l.doc, keys: l.keys}
	results := make([]dbResult, len(ops))

	var images []dbImage

	fns := make([]func(), len(ops))
	for i, op := range ops {
		fns[i] = func() {
			g := gid()

			l.mu.Lock()
			l.op[g] = i
			l.mu.Unlock()

			res, err := op.run()

			l.mu.Lock()
			results[i] = dbResult{done: true, faulted: l.faulted[g], res: res, err: err}
			delete(l.op, g)
			delete(l.faulted, g)
			l.mu.Unlock()
		}
	}

	idle := func() {
		if rapid.IntRange(0, 3).Draw(l.t, "crash copy") != 3 {
			return
		}

		l.mu.Lock()
		answered := slices.Clone(results)
		l.mu.Unlock()

		if p := l.image(); p != "" {
			images = append(images, dbImage{path: p, results: answered})
		}
	}

	l.armed.Store(true)
	l.sched.Run(at, idle, fns...)
	l.armed.Store(false)

	l.mu.Lock()
	clear(l.faulted)
	l.mu.Unlock()

	for i, op := range ops {
		r := results[i]
		l.t.Logf("%s: %s: %v (faulted %t)", at, op.name, r.err, r.faulted)
		l.tally.add(
			fmt.Sprintf(
				"%s answered %t faulted %t",
				strings.Fields(op.name)[0],
				r.err == nil,
				r.faulted,
			),
		)
	}

	if len(ops) > 1 {
		l.tally.add("batches of several ops")
	}

	// Every read answers a text that was in force before the writes, or
	// one a write that was not refused stored; the start stored one, so
	// only a fault fails a read.
	for i, op := range ops {
		r := results[i]

		if op.apply != nil {
			continue
		}

		if r.err != nil {
			if !r.faulted {
				l.t.Fatalf(
					"%s: a read of the stored policy failed with no fault: %v",
					at,
					r.err,
				)
			}

			continue
		}

		doc, _ := r.res.(string)
		if !slices.Contains(l.docs(before, ops, results), doc) {
			l.t.Fatalf(
				"%s: a read of the stored policy answered a text no write that was not refused stored:\n%s",
				at,
				r.res,
			)
		}
	}

	mem, db := l.quiet(at, l.s, before, ops, results)
	l.w, l.doc, l.keys = mem.w, mem.doc, mem.keys

	// Memory ahead of the database is what a crash loses and an orderly stop
	// stores; the level restarts so the next writes start from one world.
	// The model sees an expiry as expired or not, so a failed memory-first
	// write may run ahead where the projections agree (a node expired again).
	ahead := !reflect.DeepEqual(modelProjection(mem), modelProjection(db))
	for i, op := range ops {
		ahead = ahead || op.memoryFirst && results[i].err != nil && results[i].faulted
	}

	if ahead {
		l.tally.add("served ahead of the database")

		if rapid.Bool().Draw(l.t, "orderly stop") {
			l.tally.add("orderly stops")
			l.restart(at+", stopped", l.cfg.Database.Sqlite.Path, mem)
		} else {
			l.s.CrashForTest()
			l.restart(at, l.image(), db)
		}
	}

	if d := statemodel.Stored(l); d != "" {
		l.t.Fatalf("%s: %s", at, d)
	}

	restart := rapid.IntRange(0, len(images)).Draw(l.t, "restart from")

	for i, img := range images {
		l.tally.add("crash copies")

		cfg := dbConfig(img.path, l.cfg.Database.Sqlite.WriteAheadLog)
		s := l.boot(cfg)
		copyAt := fmt.Sprintf("%s, the crash copy %s", at, filepath.Base(img.path))

		// A State starts serving what its database holds.
		if d := memProjection(s).diff(l.dbProjection(copyAt, s), false); d != "" {
			l.t.Fatalf(
				"%s: a restart serves another world than its database holds: %s",
				copyAt,
				d,
			)
		}

		// A refused write puts nothing in force, so a restart never
		// sees it, whenever it crashed (DECISIONS.md, "Policy writes").
		answered := slices.Clone(img.results)
		for i, r := range results {
			if r.class() == classOut {
				answered[i] = r
			}
		}

		_, db := l.quiet(copyAt, s, before, ops, answered)

		l.closing[s]()

		if i+1 == restart {
			l.tally.add("restarts from a crash copy")
			l.restart(copyAt, img.path, db)
		}
	}
}

// restart starts the level's State anew on the database at path, its own or a copy,
// which holds m once the State has ended: no session survives. On PostgreSQL, of
// which there is no copy, it starts on the same database.
func (l *dbLevel) restart(at, path string, m dbWorld) {
	cfg := l.cfg

	switch {
	case cfg.Database.Type == types.DatabasePostgres:
	case path == "":
		l.t.Fatalf("%s: no copy to restart from", at)
	default:
		cfg = dbConfig(path, cfg.Database.Sqlite.WriteAheadLog)
	}

	l.closing[l.s]()
	l.s, l.cfg = l.boot(cfg), cfg
	l.w, l.doc, l.keys = m.w, m.doc, m.keys

	if d := statemodel.Stored(l); d != "" {
		l.t.Fatalf("%s, restarted: %s", at, d)
	}
}

// docs is every policy text a read may answer: the one before the
// writes, and those of the writes not refused.
func (l *dbLevel) docs(before dbWorld, ops []*dbOp, results []dbResult) []string {
	docs := []string{before.doc}

	for i, op := range ops {
		if op.apply == nil || results[i].class() == classOut {
			continue
		}

		if m, ok := op.apply(before, results[i].res); ok && m.doc != before.doc {
			docs = append(docs, m.doc)
		}
	}

	return docs
}

// quiet holds s, settled, to what ops answered: its database holds a
// world some order of them gives from before, each in where it answered,
// out where it was refused, either where a fault failed it or it had not
// answered; and memory serves that world, or one the same order gives
// with more of the memory-first writes a fault failed. What is durable is
// served; a write whose statement failed may be served without being
// durable only where it goes to memory first, as node writes do: a delete
// goes from its row first. It returns the worlds memory and the
// database hold.
func (l *dbLevel) quiet(
	at string,
	s *state.State,
	before dbWorld,
	ops []*dbOp,
	results []dbResult,
) (dbWorld, dbWorld) {
	mem, db := memProjection(s), l.dbProjection(at, s)

	var (
		writes []int
		tried  []string
		// ahead is the writes memory may hold and the database not.
		ahead uint
	)

	for i, op := range ops {
		if op.apply != nil {
			writes = append(writes, i)
		}

		if op.memoryFirst {
			ahead |= 1 << i
		}
	}

	for _, order := range permutations(writes) {
		all := outcomes(before, ops, results, order)

		for _, d := range all {
			if diff := modelProjection(d.m).diff(db, true); diff != "" {
				if len(tried) < 3 {
					tried = append(tried, "the database: "+diff)
				}

				continue
			}

			for _, m := range all {
				if m.in&d.in != d.in || m.in&^d.in&^ahead != 0 {
					continue
				}

				if diff := modelProjection(m.m).diff(mem, false); diff == "" {
					return m.m, d.m
				} else if len(tried) < 6 {
					tried = append(tried, "memory: "+diff)
				}
			}
		}
	}

	names := make([]string, len(ops))
	for i, op := range ops {
		names[i] = fmt.Sprintf(
			"%s: %v (faulted %t, answered %t)",
			op.name,
			results[i].err,
			results[i].faulted,
			results[i].done,
		)
	}

	l.t.Fatalf(
		"%s: what is held is no world an order of the writes gives:\n%s\nthe database holds:\n%s\nmemory:\n%s\nfirst differences:\n%s",
		at,
		strings.Join(names, "\n"),
		db,
		mem,
		strings.Join(tried, "\n"),
	)

	return dbWorld{}, dbWorld{}
}

// outcome is a world writes give, and which of them it took in, by op.
type outcome struct {
	m  dbWorld
	in uint
}

// outcomes are the worlds writes in order give from before: each in where
// it answered, out where it was refused, either where a fault failed it
// or it had not answered.
func outcomes(before dbWorld, ops []*dbOp, results []dbResult, order []int) []outcome {
	worlds := []outcome{{m: before}}

	for _, i := range order {
		var next []outcome

		for _, o := range worlds {
			c := results[i].class()
			if c != classIn {
				next = append(next, o)
			}

			if c != classOut {
				if a, ok := ops[i].apply(o.m, results[i].res); ok {
					next = append(next, outcome{m: a, in: o.in | 1<<i})
				}
			}
		}

		worlds = next
	}

	return worlds
}

func permutations(xs []int) [][]int {
	if len(xs) <= 1 {
		return [][]int{xs}
	}

	var out [][]int

	for i := range xs {
		rest := append(slices.Clone(xs[:i]), xs[i+1:]...)
		for _, p := range permutations(rest) {
			out = append(out, append([]int{xs[i]}, p...))
		}
	}

	return out
}

// projection is what the level compares of a world: users, the policy
// text, nodes and pre-auth keys.
type projection struct{ users, policy, nodes, keys string }

func (p projection) String() string {
	return fmt.Sprintf(
		"users:\n%spolicy:\n%s\nnodes: %s\nkeys: %s",
		p.users,
		p.policy,
		p.nodes,
		p.keys,
	)
}

// diff is how p differs from q; keys only with keys, memory holding none.
func (p projection) diff(q projection, keys bool) string {
	var out []string

	if p.users != q.users {
		out = append(out, fmt.Sprintf("users\n%s against\n%s", p.users, q.users))
	}

	if p.policy != q.policy {
		out = append(out, fmt.Sprintf("policy\n%s\nagainst\n%s", p.policy, q.policy))
	}

	if p.nodes != q.nodes {
		out = append(out, fmt.Sprintf("nodes %s against %s", p.nodes, q.nodes))
	}

	if keys && p.keys != q.keys {
		out = append(out, fmt.Sprintf("keys of users %s against %s", p.keys, q.keys))
	}

	return strings.Join(out, "; ")
}

func usersText(users []types.User) string {
	users = slices.Clone(users)
	//nolint:gosec // small
	slices.SortFunc(
		users,
		func(a, b types.User) int { return int(a.ID) - int(b.ID) },
	)

	var sb strings.Builder
	for _, u := range users {
		fmt.Fprintf(
			&sb,
			"u%d %q <%s> %s display=%q\n",
			u.ID,
			u.Name,
			u.Email,
			u.ProviderIdentifier.String,
			u.DisplayName,
		)
	}

	return sb.String()
}

func nodesText(nodes []*types.Node) string {
	parts := make([]string, 0, len(nodes))
	for _, n := range nodes {
		parts = append(
			parts,
			fmt.Sprintf("n%d expired=%t approved=%t", n.ID, n.IsExpired(), n.Approved),
		)
	}

	slices.Sort(parts)

	return strings.Join(parts, " ")
}

func keysText(users []uint) string {
	slices.Sort(users)

	return fmt.Sprint(users)
}

func memProjection(s *state.State) projection {
	snap := s.Snapshot()

	var nodes []*types.Node
	for _, nv := range snap.ListNodes().All() {
		nodes = append(nodes, nv.AsStruct())
	}

	return projection{
		users:  usersText(snap.Users()),
		policy: string(snap.PolicySource()),
		nodes:  nodesText(nodes),
	}
}

func (l *dbLevel) dbProjection(at string, s *state.State) projection {
	users, err := s.ListAllUsers()
	if err != nil {
		l.t.Fatalf("%s: users: %v", at, err)
	}

	var policy string

	p, err := s.GetPolicy()
	if err == nil {
		policy = p.Data
	}

	nodes, err := s.DB().ListNodes()
	if err != nil {
		l.t.Fatalf("%s: nodes: %v", at, err)
	}

	keys, err := s.ListPreAuthKeys()
	if err != nil {
		l.t.Fatalf("%s: keys: %v", at, err)
	}

	owners := make([]uint, 0, len(keys))
	for _, k := range keys {
		if k.UserID != nil {
			owners = append(owners, *k.UserID)
		}
	}

	return projection{
		users:  usersText(users),
		policy: policy,
		nodes:  nodesText(nodes),
		keys:   keysText(owners),
	}
}

func modelProjection(m dbWorld) projection {
	users, nodes := m.w.Topology.Build()

	owners := make([]uint, 0, len(m.keys))
	for _, k := range m.keys {
		owners = append(owners, k.user)
	}

	return projection{
		users:  usersText(users),
		policy: m.doc,
		nodes:  nodesText(nodes),
		keys:   keysText(owners),
	}
}

// image copies the committed database, as a crash leaves it, through a
// connection of its own: "" when the database is busy.
func (l *dbLevel) image() string {
	if l.cfg.Database.Type != types.DatabaseSqlite {
		return ""
	}

	l.images++
	p := filepath.Join(l.dir, fmt.Sprintf("crash-%d.db", l.images))

	g, err := gorm.Open(
		sqlite.Open(l.cfg.Database.Sqlite.Path),
		&gorm.Config{Logger: logger.Discard},
	)
	if err != nil {
		l.t.Fatalf("crash copy: %v", err)
	}

	sdb, err := g.DB()
	if err == nil {
		defer sdb.Close()
	}

	err = g.Exec("VACUUM INTO ?", p).Error
	if err != nil {
		l.tally.add("crash copy refused: " + err.Error())

		return ""
	}

	return p
}

func gid() uint64 {
	var b [64]byte

	f := bytes.Fields(b[:runtime.Stack(b[:], false)])
	id, _ := strconv.ParseUint(string(f[1]), 10, 64)

	return id
}

// dbTally counts what the level's cases reached.
type dbTally struct {
	mu sync.Mutex
	n  map[string]int
}

func (t *dbTally) add(k string) {
	t.mu.Lock()
	t.n[k]++
	t.mu.Unlock()
}

func (t *dbTally) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()

	var sb strings.Builder
	for _, k := range slices.Sorted(maps.Keys(t.n)) {
		fmt.Fprintf(&sb, "%s: %d\n", k, t.n[k])
	}

	return sb.String()
}

// TestRapidDurableStateFollowsAcknowledgedHistory drives the database
// level ([dbLevel]) from generated worlds: a few batches of writes each,
// run at once under drawn schedules, statements failed as drawn, crash
// copies taken and restarted from.
func TestRapidDurableStateFollowsAcknowledgedHistory(t *testing.T) {
	durableStateFollows(t, nil)
}

// TestRapidDurableStateOnPostgreSQL is the same on PostgreSQL, whose answer to
// a commit can be lost with the connection, but for crash copies: those are of
// a database file.
func TestRapidDurableStateOnPostgreSQL(t *testing.T) {
	pg, err := pgtest.Start(t.Context())
	if err != nil {
		t.Skipf("start postgres: %s", err)
	}

	t.Cleanup(pg.Cleanup)
	durableStateFollows(t, pg)
}

// pgDatabase is a new database on pg.
func pgDatabase(t *rapid.T, pg *postgrestest.Server) types.DatabaseConfig {
	dsn, err := pg.CreateDatabase(context.Background())
	if err != nil {
		t.Fatalf("a database: %v", err)
	}

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("%s: %v", dsn, err)
	}

	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("%s: %v", dsn, err)
	}

	pass, _ := u.User.Password()

	return types.DatabaseConfig{
		Type: types.DatabasePostgres,
		Postgres: types.PostgresConfig{
			Host: u.Hostname(), Port: port, Name: strings.TrimLeft(u.Path, "/"),
			User: u.User.Username(), Pass: types.Secret(pass), Ssl: "disable",
			MaxOpenConnections: 5, MaxIdleConnections: 2,
		},
	}
}

func durableStateFollows(t *testing.T, pg *postgrestest.Server) {
	t.Helper()

	tally := &dbTally{n: map[string]int{}}

	rapid.Check(t, func(rt *rapid.T) {
		policymodel.ClockCase(t, func() {
			l := newDBLevel(rt, policymodel.Worlds().Draw(rt, "start"), tally, pg)
			defer l.close()

			for i := range rapid.IntRange(1, dbBatches()).Draw(rt, "batches") {
				l.batch(fmt.Sprintf("batch %d", i+1))
			}
		})
	})

	t.Logf("reached:\n%s", tally)
}

// dbBatches is how many batches a case draws at most: half under the race
// detector, which watches the State's goroutines, not the draws.
func dbBatches() int {
	if util.RaceEnabled {
		return 2
	}

	return 4
}

// persistConfig is a State's configuration on the database at path.
func persistConfig(path string) *types.Config {
	cfg := &types.Config{
		Database: types.DatabaseConfig{
			Type:   types.DatabaseSqlite,
			Sqlite: types.SqliteConfig{Path: path},
		},
		Policy:    types.PolicyConfig{Mode: types.PolicyModeDB},
		DNSConfig: types.DNSConfig{BaseDomain: "headscale.test"},
		// A commit lingering for a batch waits on the clock holding a
		// node's lock.
		Tuning: types.Tuning{NodeStoreBatchSize: 1},
	}

	p4, p6 := netip.MustParsePrefix(
		"100.64.0.0/10",
	), netip.MustParsePrefix(
		"fd7a:115c:a1e0::/48",
	)
	cfg.Prefixes = types.PrefixesConfig{
		V4:         &p4,
		V6:         &p6,
		Allocation: types.IPAllocationStrategySequential,
	}

	return cfg
}
