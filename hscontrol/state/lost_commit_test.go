package state

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/lockorder"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// commitFault is what happens to one COMMIT on its way.
type commitFault struct {
	// drop leaves the COMMIT out: the server never gets it.
	drop bool
	// late passes it on only after the client's side is closed.
	late time.Duration
	// lands does so once it is closed.
	lands <-chan struct{}
	// answers passes the server's answer on. Else the connection breaks.
	answers bool
	// down has the database out of reach from then on.
	down bool
	// held leaves the COMMIT out as a cut network does: the server keeps the
	// session, and its locks, until held is closed.
	held <-chan struct{}
	// cancelled has PostgreSQL take the COMMIT back while it runs, as it does for the
	// cancel request that a client sends as its connection breaks, if that is in time.
	cancelled bool
	// seen runs before all that.
	seen func()
}

// commitProxy is a PostgreSQL server whose connections can break at COMMIT.
type commitProxy struct {
	back string
	// database is the one of the test: another test can take the proxy for its own server,
	// whose port was free before.
	database string

	mu    sync.Mutex
	next  *commitFault
	down  bool
	conns map[net.Conn]bool
	// broken are the sessions that a fault met, by what a cancel request names them.
	// Such a request may come in time to take back a COMMIT, by luck.
	broken map[string]bool
}

// What a cancel request begins with, and what a server says of its session after a login:
// a process and a secret, which the request repeats.
var (
	cancelRequest = []byte("\x00\x00\x00\x10\x04\xd2\x16\x2e")
	sessionKey    = []byte("K\x00\x00\x00\x0c")
)

const sessionKeyLen = 8

// sessionOf is what a cancel request names the session that answer opens, "" if it opens
// none.
func sessionOf(answer []byte) string {
	_, name, _ := bytes.Cut(answer, sessionKey)
	if len(name) < sessionKeyLen {
		return ""
	}

	return string(name[:sessionKeyLen])
}

// cancels asks the server at addr to end what the session does, until done.
func cancels(addr, session string, done <-chan struct{}) {
	for {
		c, err := new(net.Dialer).DialContext(context.Background(), "tcp", addr)
		if err == nil {
			_, _ = c.Write(slices.Concat(cancelRequest, []byte(session)))
			_ = c.Close()
		}

		select {
		case <-done:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// newCommitProxy puts a proxy in front of the server of cfg.
func newCommitProxy(t *testing.T, cfg *types.Config) *commitProxy {
	t.Helper()

	pg := &cfg.Database.Postgres
	p := &commitProxy{
		back:     net.JoinHostPort(pg.Host, strconv.Itoa(pg.Port)),
		database: pg.Name,
		conns:    map[net.Conn]bool{}, broken: map[string]bool{},
	}

	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = l.Close()

		p.reach(false)
	})

	addr, err := netip.ParseAddrPort(l.Addr().String())
	require.NoError(t, err)

	pg.Host, pg.Port = addr.Addr().String(), int(addr.Port())

	go func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}

			go p.serve(client)
		}
	}()

	return p
}

// fault has f happen to the next COMMIT.
func (p *commitProxy) fault(f commitFault) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.next = &f
}

// happened reports whether the fault was met.
func (p *commitProxy) happened() bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.next == nil
}

// databaseOf is the database that login, the first message of a session, asks for.
func databaseOf(login []byte) string {
	_, name, _ := bytes.Cut(login, []byte("\x00database\x00"))
	name, _, _ = bytes.Cut(name, []byte("\x00"))

	return string(name)
}

// take is the fault that message of the session on database meets, if any.
func (p *commitProxy) take(
	message []byte,
	session, database string,
) (commitFault, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.next == nil || database != p.database ||
		!bytes.Contains(message, []byte("commit\x00")) {
		return commitFault{}, false
	}

	f := *p.next
	p.next = nil
	p.broken[session] = true

	return f, true
}

// comesLate reports whether message is a cancel request for a session that a fault met.
func (p *commitProxy) comesLate(message []byte) bool {
	session, is := bytes.CutPrefix(message, cancelRequest)
	if !is {
		return false
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	return p.broken[string(session)]
}

// reach has the database within reach or not. Out of reach its connections
// break, but for keep, and it takes no more.
func (p *commitProxy) reach(ok bool, keep ...net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.down = !ok
	if ok {
		return
	}

	for c := range p.conns {
		if !slices.Contains(keep, c) {
			_ = c.Close()
		}
	}
}

func (p *commitProxy) add(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.down {
		return false
	}

	p.conns[c] = true

	return true
}

func (p *commitProxy) serve(client net.Conn) {
	defer client.Close()

	if !p.add(client) {
		return
	}

	server, err := new(net.Dialer).DialContext(context.Background(), "tcp", p.back)
	if err != nil {
		return
	}
	defer server.Close()

	answers := make(chan []byte)

	go func() {
		defer close(answers)

		for {
			buf := make([]byte, 1<<16)

			n, err := server.Read(buf)
			if err != nil {
				return
			}

			answers <- buf[:n]
		}
	}()

	// The client may have more to say while the server answers.
	asks := make(chan []byte)

	go func() {
		defer close(asks)

		for {
			buf := make([]byte, 1<<16)

			n, err := client.Read(buf)
			if err != nil {
				return
			}

			asks <- buf[:n]
		}
	}()

	session, database := "", ""

	for {
		select {
		case answer, ok := <-answers:
			if !ok {
				go drain(asks)

				return
			}

			session = cmp.Or(session, sessionOf(answer))
			_, _ = client.Write(answer)
		case ask, ok := <-asks:
			if !ok {
				go drain(answers)

				return
			}

			if p.comesLate(ask) {
				return
			}

			database = cmp.Or(database, databaseOf(ask))

			f, hit := p.take(ask, session, database)
			if !hit {
				_, _ = server.Write(ask)

				continue
			}

			p.breakAt(f, ask, session, client, server, answers)

			go drain(asks)
			go drain(answers)

			return
		}
	}
}

func (p *commitProxy) breakAt(
	f commitFault,
	ask []byte,
	session string,
	client, server net.Conn,
	answers <-chan []byte,
) {
	if f.seen != nil {
		f.seen()
	}

	if f.held != nil {
		_ = client.Close()

		<-f.held

		return
	}

	first := func(query string) {
		_, _ = server.Write(simpleQuery(query))

		for answer := range answers {
			if bytes.HasSuffix(answer, []byte("Z\x00\x00\x00\x05T")) {
				break
			}
		}
	}

	// PostgreSQL would end the session of one that waits too long, on a slow machine.
	if f.lands != nil || f.late > 0 {
		first("SET LOCAL idle_in_transaction_session_timeout = '5min'")
	}

	if f.cancelled {
		first(slowCommit("1 minute"))
	}

	if f.lands != nil {
		_ = client.Close()

		<-f.lands
	}

	if f.late > 0 {
		_ = client.Close()

		<-time.After(f.late)
	}

	// Before the answer: with it the test goes on, and may want the database back.
	if f.down {
		p.reach(false, client)
	}

	if !f.drop {
		_, _ = server.Write(ask)

		if f.cancelled {
			done := make(chan struct{})
			defer close(done)

			go cancels(p.back, session, done)
		}

		// The answer ends with the server ready for more, in a transaction that failed if a
		// cancel request came before the COMMIT began.
		for answer := range answers {
			if f.answers {
				_, _ = client.Write(answer)
			}

			if bytes.HasSuffix(answer, []byte("Z\x00\x00\x00\x05I")) ||
				bytes.HasSuffix(answer, []byte("Z\x00\x00\x00\x05E")) {
				break
			}
		}
	}
}

// TestTheProxyKnowsEachEndOfAnAnswer: the session is idle after a COMMIT, or still in a
// transaction that failed.
func TestTheProxyKnowsEachEndOfAnAnswer(t *testing.T) {
	for _, status := range []string{"I", "E"} {
		synctest.Test(t, func(t *testing.T) {
			client, near := net.Pipe()
			server, far := net.Pipe()

			defer client.Close()
			defer server.Close()

			go func() { _, _ = io.Copy(io.Discard, near) }()
			go func() { _, _ = io.Copy(io.Discard, far) }()

			answers := make(chan []byte, 1)
			answers <- []byte("Z\x00\x00\x00\x05" + status)

			// It would wait for more, which is a deadlock here.
			(&commitProxy{}).breakAt(
				commitFault{answers: true},
				simpleQuery("COMMIT"),
				"",
				client,
				server,
				answers,
			)
		})
	}
}

// TestAStrangerLeavesTheFault: a COMMIT of a session on another database than the test's
// does not use up the fault that the test waits for.
func TestAStrangerLeavesTheFault(t *testing.T) {
	t.Parallel()

	s, p, cfg := lostCommitState(t, nil)
	p.fault(commitFault{})

	stranger := *cfg
	stranger.Database.Postgres.Name = "postgres"

	other, err := NewState(t.Context(), &stranger)
	require.NoError(t, err)
	t.Cleanup(func() { _ = other.Close() })

	other.CreateUserForTest("alice")
	require.False(t, p.happened())

	s.CreateUserForTest("alice")
	require.True(t, p.happened())
}

// simpleQuery is the message that asks PostgreSQL for q.
func simpleQuery(q string) []byte {
	// The length counts itself and the zero at the end.
	size := uint32(len(q)) + 5 //nolint:gosec // a query of these tests

	return append(append(binary.BigEndian.AppendUint32([]byte("Q"), size), q...), 0)
}

func drain(c <-chan []byte) {
	for range c { //nolint:revive // lets the reader end
	}
}

// lostCommitState is a State behind a commitProxy, with one connection for
// queries: the question after a lost COMMIT must not need a second.
func lostCommitState(
	t *testing.T,
	change func(*types.Config),
) (*State, *commitProxy, *types.Config) {
	t.Helper()

	cfg := postgresTestConfig(t)
	cfg.Database.Postgres.MaxOpenConnections = 1
	cfg.Database.Postgres.MaxIdleConnections = 1

	if change != nil {
		change(cfg)
	}

	p := newCommitProxy(t, cfg)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	return s, p, cfg
}

// slowCommit is what has the COMMIT of the transaction that asks for it take that long.
func slowCommit(interval string) string {
	return `
		CREATE TEMP TABLE slow (interval interval);
		CREATE FUNCTION pg_temp.slow() RETURNS trigger LANGUAGE plpgsql
			AS 'BEGIN PERFORM pg_sleep_for(NEW.interval); RETURN NULL; END';
		CREATE CONSTRAINT TRIGGER slow AFTER INSERT ON slow
			DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION pg_temp.slow();
		INSERT INTO slow VALUES ('` + interval + `')`
}

// TestWriteLearnsHowItsCommitEnded: a write whose COMMIT got no answer reports
// what the database holds.
func TestWriteLearnsHowItsCommitEnded(t *testing.T) {
	s, p, _ := lostCommitState(t, nil)

	require.NoError(t, s.db.DB.Exec(
		`CREATE TABLE twins (id int UNIQUE DEFERRABLE INITIALLY DEFERRED)`,
	).Error)

	add := func(name string) func(*gorm.DB) error {
		return func(tx *gorm.DB) error {
			return tx.Create(&types.User{Name: name}).Error
		}
	}

	cancelled, cancel := context.WithCancel(t.Context())
	defer cancel()

	cut := make(chan struct{})
	defer close(cut)

	for _, tt := range []struct {
		name    string
		fault   commitFault
		ctx     context.Context //nolint:containedctx
		write   func(*gorm.DB) error
		stored  bool
		fails   bool
		unknown bool
	}{
		{
			name:   "answer-lost",
			stored: true,
		},
		{
			name:  "commit-lost",
			fault: commitFault{drop: true},
			fails: true,
		},
		{
			name:    "network-cut",
			fault:   commitFault{held: cut},
			fails:   true,
			unknown: true,
		},
		{
			name:   "commit-late",
			fault:  commitFault{late: 300 * time.Millisecond},
			stored: true,
		},
		{
			name:  "cancelled",
			fault: commitFault{cancelled: true},
			fails: true,
		},
		{
			name:   "caller-gone",
			fault:  commitFault{seen: cancel},
			ctx:    cancelled,
			stored: true,
		},
		{
			name:    "database-gone",
			fault:   commitFault{down: true},
			stored:  true,
			fails:   true,
			unknown: true,
		},
		// The database is gone in the last two as well: no question is asked.
		{
			name:  "refused",
			fault: commitFault{answers: true, down: true},
			write: func(tx *gorm.DB) error {
				return tx.Exec("INSERT INTO twins VALUES (1), (1)").Error
			},
			fails: true,
		},
		{
			name:  "nothing-written",
			fault: commitFault{down: true},
			write: func(*gorm.DB) error { return nil },
			fails: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conn := s.db.DB
			if tt.ctx != nil {
				conn = conn.WithContext(tt.ctx)
			}

			write := tt.write
			if write == nil {
				write = add(tt.name)
			}

			p.fault(tt.fault)

			_, err := db.Write(conn, func(tx *gorm.DB) (struct{}, error) {
				return struct{}{}, write(tx)
			})

			require.True(t, p.happened())
			p.reach(true)

			assert.Equal(t, tt.fails, err != nil, "%v", err)
			assert.Equal(t, tt.unknown, errorIsUnknown(err), "%v", err)

			var users int64

			require.Eventually(t, func() bool {
				return s.db.DB.Model(&types.User{}).
					Where("name = ?", tt.name).
					Count(&users).Error == nil
			}, 5*time.Second, 10*time.Millisecond)
			assert.Equal(t, tt.stored, users == 1)
		})
	}
}

// onceSettled runs write until no doubt of the device refuses it.
func onceSettled(t *testing.T, write func() error) error {
	t.Helper()

	var err error

	require.Eventually(t, func() bool {
		err = write()

		return !errors.Is(err, ErrDeviceUnsure)
	}, 15*time.Second, 20*time.Millisecond)

	return err
}

func errorIsUnknown(err error) bool { return errors.Is(err, db.ErrCommitUnknown) }

// TestWritesWithoutCommitStatus: a server without the functions that tell how a
// transaction ended works, and the outcome of a lost COMMIT is unknown there.
func TestWritesWithoutCommitStatus(t *testing.T) {
	t.Parallel()

	s, p, cfg := lostCommitState(t, nil)

	s = withoutCommitStatus(t, s, cfg)

	_, err := s.CreateUser(types.User{Name: "alice"})
	require.NoError(t, err)

	p.fault(commitFault{})

	_, err = s.CreateUser(types.User{Name: "bobby"})
	require.Error(t, err)
	require.True(t, p.happened())
	assert.True(t, errorIsUnknown(err))
}

// withoutCommitStatus is s started again on a server that cannot tell how a
// transaction ended.
func withoutCommitStatus(t *testing.T, s *State, cfg *types.Config) *State {
	t.Helper()

	require.NoError(t, s.db.DB.Exec(
		`ALTER FUNCTION pg_catalog.txid_status(bigint) RENAME TO txid_status_gone`,
	).Error)
	require.NoError(t, s.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	return s
}

// TestUnknownWithdrawalIsPublishedByARetry: an administrator who withdraws an
// approval again, after an answer that did not say if it is stored, has it
// withdrawn, though the row says so already.
func TestUnknownWithdrawalIsPublishedByARetry(t *testing.T) {
	t.Parallel()

	s, p, cfg := lostCommitState(t, nil)
	s = withoutCommitStatus(t, s, cfg)
	l := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	node, err := l.join(key.NewMachine().Public(), l.key(true))
	require.NoError(t, err)

	p.fault(commitFault{})

	_, err = s.SetNodeApproval(node.ID(), "", false)

	require.True(t, p.happened())
	require.True(t, errorIsUnknown(err), "%v", err)

	id := node.ID()

	require.NoError(t, onceSettled(t, func() error {
		node, err = s.SetNodeApproval(id, "", false)

		return err
	}))
	assert.False(t, node.Approved(), "the answer")

	held, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.False(t, held.Approved(), "in memory")
}

// TestUnknownKeyDeletionIsPublished: the deletion of an auth key was
// stored without an answer. The row says so, and memory no longer has the key.
func TestUnknownKeyDeletionIsPublished(t *testing.T) {
	t.Parallel()

	s, p, cfg := lostCommitState(t, nil)
	s = withoutCommitStatus(t, s, cfg)
	l := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	node, err := l.join(key.NewMachine().Public(), l.key(true))
	require.NoError(t, err)

	id := node.AuthKeyID().Get()

	p.fault(commitFault{})

	require.NoError(t, s.DeletePreAuthKey(id))
	require.True(t, p.happened())

	held, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.False(t, held.AuthKeyID().Valid(), "in memory")
	assert.False(t, held.AuthKey().Valid(), "in memory")

	row, err := s.db.GetNodeByID(node.ID())
	require.NoError(t, err)
	assert.Nil(t, row.AuthKeyID, "in the database")
}

// TestUnknownRefusedAsk: the refusal of the tags a client asks for, and a login that
// ends it, are the same in memory and in the row though their COMMIT got no answer.
func TestUnknownRefusedAsk(t *testing.T) {
	t.Parallel()

	for name, fault := range map[string]commitFault{
		"stored":     {},
		"not stored": {drop: true},
		"away":       {down: true},
	} {
		for _, login := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/login=%t", name, login), func(t *testing.T) {
				t.Parallel()

				s, p, cfg := lostCommitState(t, nil)
				s = withoutCommitStatus(t, s, cfg)
				l := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
				require.NoError(t, s.UpdatePolicyManagerUsersForTest())

				machine, authKey := key.NewMachine().Public(), l.key(true)
				node, err := l.join(machine, authKey)
				require.NoError(t, err)

				ask := func() error {
					return s.UpdateNodeFromMapRequest(
						t.Context(),
						node.ID(),
						tailcfg.MapRequest{
							NodeKey: node.NodeKey(),
							Hostinfo: &tailcfg.Hostinfo{
								Hostname:    "device",
								RequestTags: []string{"tag:none"},
							},
						},
					)
				}

				if login {
					require.NoError(t, ask())
					p.fault(fault)

					_, err = l.join(machine, authKey)
					require.Error(t, err)
				} else {
					p.fault(fault)

					_ = ask()
				}

				require.True(t, p.happened())
				p.reach(true)
				s.WaitLearnedForTest()

				held, ok := s.GetNodeByID(node.ID())
				require.True(t, ok)
				assert.Equal(t, !login || fault.drop, held.AskRefused())
				assert.Equal(t, !login || fault.drop, held.IsExpired())

				row, err := s.db.GetNodeByID(node.ID())
				require.NoError(t, err)
				assert.Equal(t, held.AskRefused(), row.AskRefused)
				assert.Equal(t, held.IsExpired(), row.IsExpired())
			})
		}
	}
}

// TestUnknownEndOfAKey: an auth key whose deletion is stored though its COMMIT got
// no answer is taken from its nodes without anyone asking, also if it could not be
// read at once, and one whose deletion is not stored stays.
func TestUnknownEndOfAKey(t *testing.T) {
	t.Parallel()

	for name, fault := range map[string]commitFault{
		"late":       {late: 300 * time.Millisecond},
		"not stored": {drop: true},
		"away":       {down: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, p, cfg := lostCommitState(t, nil)
			s = withoutCommitStatus(t, s, cfg)
			l := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			node, err := l.join(key.NewMachine().Public(), l.key(true))
			require.NoError(t, err)

			p.fault(fault)

			err = s.DeletePreAuthKey(node.AuthKeyID().Get())

			require.True(t, p.happened())
			require.True(t, errorIsUnknown(err), "%v", err)
			p.reach(true)

			s.WaitLearnedForTest()

			held, ok := s.GetNodeByID(node.ID())
			require.True(t, ok)
			assert.Equal(t, fault.drop, held.AuthKeyID().Valid(), "the ID in memory")
			assert.Equal(t, fault.drop, held.AuthKey().Valid(), "the key in memory")
		})
	}
}

// TestNodeOfAKeyGoneUnseen: until memory learns that the auth key of a node is
// deleted, the node is written like any other: nothing refers to the key again.
func TestNodeOfAKeyGoneUnseen(t *testing.T) {
	t.Parallel()

	for name, write := range map[string]func(l lostCommitLogins, n types.NodeView) error{
		"approval": func(l lostCommitLogins, n types.NodeView) error {
			_, err := l.s.SetNodeApproval(n.ID(), "", false)

			return err
		},
		"expiry": func(l lostCommitLogins, n types.NodeView) error {
			_, err := l.s.SetNodeExpiry(n.ID(), new(time.Now().Add(time.Hour)))

			return err
		},
		"tags": func(l lostCommitLogins, n types.NodeView) error {
			_, err := l.s.SetNodeTags(n.ID(), []string{"tag:a"})

			return err
		},
		"login": func(l lostCommitLogins, n types.NodeView) error {
			_, err := l.s.loginForTest(n.MachineKey(), l.user)

			return err
		},
		"login with another key": func(l lostCommitLogins, n types.NodeView) error {
			_, err := l.join(n.MachineKey(), l.key(true))

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, _, _ := lostCommitState(t, nil)
			l := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			_, _, err := s.UpdatePolicy([]byte(`{"tagOwners": {"tag:a": ["alice@"]}}`))
			require.NoError(t, err)

			node, err := l.join(key.NewMachine().Public(), l.key(true))
			require.NoError(t, err)

			id := node.AuthKeyID().Get()
			require.NoError(t, s.db.DeletePreAuthKey(id))

			held, _ := s.GetNodeByID(node.ID())
			require.True(t, held.AuthKeyID().Valid(), "memory does not know")
			require.NoError(t, write(l, held))

			row, err := s.db.GetNodeByID(node.ID())
			require.NoError(t, err)
			assert.NotEqual(t, &id, row.AuthKeyID)
		})
	}
}

// TestUnknownDecisionReachesAJoin: a decision on a device whose outcome the
// server missed holds for a user who joins the device next, and for the profiles
// that are there, also when the one it named is deleted first.
func TestUnknownDecisionReachesAJoin(t *testing.T) {
	t.Parallel()

	for _, decision := range []string{"withdrawn", "withdrawn, node deleted", "approved by a login"} {
		t.Run(decision, func(t *testing.T) {
			t.Parallel()

			s, p, cfg := lostCommitState(t, nil)
			s = withoutCommitStatus(t, s, cfg)
			login := func(name string) lostCommitLogins {
				return lostCommitLogins{t: t, s: s, user: s.CreateUserForTest(name)}
			}
			alice, bob, carol := login("alice"), login("bobby"), login("carol")

			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			approved := decision == "approved by a login"
			s.SetDeviceApprovalForTesting(approved)

			machine := key.NewMachine().Public()
			named, err := alice.join(machine, alice.key(true))
			require.NoError(t, err)

			stays := named
			if !approved {
				stays, err = bob.join(machine, bob.key(true))
				require.NoError(t, err)
			}

			require.Equal(t, !approved, stays.Approved())

			preapproved := bob.keyFrom(db.NewPreAuthKey{Preapproved: true})

			p.fault(commitFault{})

			if approved {
				_, err = bob.join(machine, preapproved)
			} else {
				_, err = s.SetNodeApproval(named.ID(), "", false)
			}

			require.True(t, p.happened())
			require.True(t, errorIsUnknown(err), "%v", err)

			if decision == "withdrawn, node deleted" {
				require.NoError(t, onceSettled(t, func() error {
					return s.DeleteNodeIf(named.ID(), "")
				}))
			}

			joined, err := carol.join(machine, carol.key(false))
			require.NoError(t, err)
			assert.Equal(t, approved, joined.Approved(), "the answer")

			var rows []types.Node
			require.NoError(t, s.db.DB.Find(&rows).Error)

			for _, row := range rows {
				assert.Equal(t, approved, row.Approved, "the row of node %d", row.ID)
			}

			held, ok := s.GetNodeByID(stays.ID())
			require.True(t, ok)
			assert.Equal(t, approved, held.Approved(), "in memory")
		})
	}
}

// TestNoJoinOnAnUnreadDecision: while a decision on the device may be stored and
// cannot be read, no user joins it.
func TestNoJoinOnAnUnreadDecision(t *testing.T) {
	t.Parallel()

	s, p, cfg := lostCommitState(t, nil)
	s = withoutCommitStatus(t, s, cfg)
	l := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
	bob := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("bobby")}
	theirs := bob.key(true)

	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	node, err := l.join(key.NewMachine().Public(), l.key(true))
	require.NoError(t, err)

	p.fault(commitFault{down: true})

	_, err = s.SetNodeApproval(node.ID(), "", false)
	require.True(t, errorIsUnknown(err), "%v", err)

	_, err = bob.join(node.MachineKey(), theirs)
	require.ErrorIs(t, err, ErrDeviceUnsure)
}

// TestNoDecisionBesideALateJoin: an administrator is not told that an approval
// is taken back while a node may still join the device with it.
func TestNoDecisionBesideALateJoin(t *testing.T) {
	t.Parallel()

	s, p, cfg := lostCommitState(t, nil)
	s = withoutCommitStatus(t, s, cfg)
	alice := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
	bob := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("bobby")}
	theirs := bob.key(true)

	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	machine := key.NewMachine().Public()
	node, err := alice.join(machine, alice.key(true))
	require.NoError(t, err)

	p.fault(commitFault{late: time.Second})

	_, err = bob.join(machine, theirs)
	require.True(t, errorIsUnknown(err), "%v", err)

	_, err = s.SetNodeApproval(node.ID(), "", false)
	require.ErrorIs(t, err, ErrDeviceUnsure)

	held, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.True(t, held.Approved(), "nothing was decided")

	require.NoError(t, onceSettled(t, func() error {
		_, err := s.SetNodeApproval(node.ID(), "", false)

		return err
	}))

	rows, err := s.db.ListNodes()
	require.NoError(t, err)
	require.Len(t, rows, 2)

	for _, row := range rows {
		held, ok := s.GetNodeByID(row.ID)
		require.True(t, ok)
		assert.False(t, row.Approved)
		assert.False(t, held.Approved())
	}
}

// TestLateLoginOfADeletedUser: a login that is stored after the deletion of its user
// leaves no trace of the user on a tagged node, in memory or in the row, also if how the
// deletion ended is known late.
func TestLateLoginOfADeletedUser(t *testing.T) {
	t.Parallel()

	for _, joins := range []bool{true, false} {
		for _, end := range []string{"known", "late", "later than the login"} {
			t.Run(fmt.Sprintf("joins %v, end %s", joins, end), func(t *testing.T) {
				t.Parallel()

				s, p, cfg := lostCommitState(t, nil)
				s = withoutCommitStatus(t, s, cfg)
				alice := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
				bob := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("bobby")}

				require.NoError(t, s.UpdatePolicyManagerUsersForTest())

				_, _, err := s.UpdatePolicy(
					[]byte(`{"tagOwners": {"tag:a": ["alice@", "bobby@"]}}`),
				)
				require.NoError(t, err)

				machine := key.NewMachine().Public()
				if !joins {
					require.NoError(t, alice.browser(machine, "tag:a"))
				}

				stored, ended := make(chan struct{}), make(chan struct{})
				land := sync.OnceFunc(func() { close(stored) })
				finish := sync.OnceFunc(func() { close(ended) })

				t.Cleanup(land)
				t.Cleanup(finish)

				p.fault(commitFault{lands: stored})

				err = bob.browser(machine, "tag:a")
				require.True(t, errorIsUnknown(err), "%v", err)

				if end != "known" {
					p.fault(commitFault{lands: ended})
				}

				_, err = s.DeleteUserIf(types.UserID(bob.user.ID), true, false, "")
				if end == "known" {
					require.NoError(t, err)
				} else {
					require.True(t, errorIsUnknown(err), "%v", err)
				}

				if end == "late" {
					finish()
					require.Eventually(t, func() bool {
						return len(s.userEnds()) == 0
					}, 15*time.Second, 10*time.Millisecond)
				}

				land()
				require.Eventually(t, func() bool {
					return !s.stillInDoubt(device{machine: machine})
				}, 15*time.Second, 10*time.Millisecond)
				finish()
				s.WaitLearnedForTest()

				rows, err := s.db.ListNodes()
				require.NoError(t, err)
				require.Len(t, rows, 1)
				require.True(t, rows[0].IsTagged())
				assert.Nil(t, rows[0].CreatedByUserID, "in the row")

				held, ok := s.GetNodeByID(rows[0].ID)
				require.True(t, ok)
				assert.Equal(t, rows[0].NodeKey, held.NodeKey())
				assert.False(t, held.CreatedByUserID().Valid(), "in memory")
			})
		}
	}
}

// TestUnknownLoginIsNotWrittenOver: a login whose outcome the server missed is
// not written over by the session before it, and memory shows nothing that such a
// session asked for. The first write of the node after the database is back takes
// the login over instead; a client that still has the old node key is refused.
func TestUnknownLoginIsNotWrittenOver(t *testing.T) {
	t.Parallel()

	for _, by := range []string{"report", "expiry", "logout"} {
		t.Run(by, func(t *testing.T) {
			t.Parallel()

			s, p, _ := lostCommitState(t, nil)
			l := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			machine := key.NewMachine().Public()
			before, err := l.join(machine, l.keyFrom(db.NewPreAuthKey{
				Reusable:  true,
				Ephemeral: by == "logout",
			}))
			require.NoError(t, err)

			single := l.key(false)

			p.fault(commitFault{down: true})

			_, err = l.join(machine, single)

			require.True(t, p.happened())
			require.True(t, errorIsUnknown(err), "%v", err)

			write := func() error {
				switch by {
				case "expiry":
					_, err := s.SetNodeKeyExpiryDisabled(before.ID(), true)

					return err
				case "logout":
					_, err := s.LogoutNode(before, new(time.Now()))

					return err
				}

				return s.UpdateNodeFromMapRequest(
					t.Context(),
					before.ID(),
					tailcfg.MapRequest{
						NodeKey:  before.NodeKey(),
						Hostinfo: &tailcfg.Hostinfo{Hostname: "device", OS: "linux"},
					},
				)
			}
			require.Error(t, write(), "the database is still away")

			unchanged, ok := s.GetNodeByID(before.ID())
			require.True(t, ok)
			assert.Equal(
				t,
				before.KeyExpiryDisabled(),
				unchanged.KeyExpiryDisabled(),
				"a refused decision is not served",
			)
			assert.Empty(t, unchanged.Hostinfo().OS(), "nor a refused report")

			p.reach(true)

			if by == "expiry" {
				require.NoError(t, onceSettled(t, write))
			} else {
				require.ErrorIs(t, onceSettled(t, write), ErrNodeKeyNotCurrent)
			}

			row, err := s.db.GetNodeByID(before.ID())
			require.NoError(t, err)
			assert.NotEqual(t, before.NodeKey(), row.NodeKey, "the login stands")

			held, ok := s.GetNodeByID(before.ID())
			require.True(t, ok)
			assert.Equal(t, row.NodeKey, held.NodeKey())
			require.True(t, held.AuthKeyID().Valid())
			assert.Equal(t, *row.AuthKeyID, held.AuthKeyID().Get())
			assert.NotEqual(t, before.AuthKeyID().Get(), held.AuthKeyID().Get())

			if by == "expiry" {
				assert.True(t, held.KeyExpiryDisabled())
				assert.True(t, row.KeyExpiryDisabled)
			}

			assert.Empty(t, held.Hostinfo().OS())
			assert.Empty(t, row.Hostinfo.OS)
		})
	}
}

// TestUnknownJoinIsFound: a new node whose insert the server missed is that
// device's node at its next login, and by itself once the database answers. It
// has its name and its addresses alone, also after a restart.
func TestUnknownJoinIsFound(t *testing.T) {
	t.Parallel()

	for _, by := range []string{"itself", "login", "login of another user"} {
		for name, fault := range map[string]commitFault{
			"stored":      {down: true},
			"not-stored":  {drop: true, down: true},
			"cannot-tell": {},
			// The COMMIT comes to the server after the client asks again.
			"on-its-way": {late: 300 * time.Millisecond},
		} {
			t.Run(by+"/"+name, func(t *testing.T) {
				t.Parallel()

				s, p, cfg := lostCommitState(t, nil)
				if !fault.down {
					s = withoutCommitStatus(t, s, cfg)
				}

				alice := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
				bob := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("bobby")}

				require.NoError(t, s.UpdatePolicyManagerUsersForTest())

				authKey, theirs := alice.key(true), bob.key(true)
				machine := key.NewMachine().Public()

				p.fault(fault)

				_, err := alice.join(machine, authKey)

				require.True(t, p.happened())
				require.True(t, errorIsUnknown(err), "%v", err)
				p.reach(true)

				// Another device takes the name, and what address is free.
				err = againIfUnreached(t, s, func() error {
					_, err := bob.join(key.NewMachine().Public(), theirs)

					return err
				})
				require.NoError(t, err)

				want := 2

				switch by {
				case "itself":
					if name == "not-stored" {
						want = 1
					}

					require.Eventually(t, func() bool {
						return !s.stillInDoubt(device{machine: machine})
					}, 10*time.Second, 10*time.Millisecond)
				case "login":
					_, err = alice.join(machine, authKey)
					require.NoError(t, err)
				default:
					if name != "not-stored" {
						want = 3
					}

					_, err = bob.join(machine, theirs)
					require.NoError(t, err)
				}

				var rows types.Nodes

				// A second name is stored after the doubt.
				require.Eventually(t, func() bool {
					rows, err = s.db.ListNodes()

					return err == nil &&
						!slices.ContainsFunc(rows, func(n *types.Node) bool {
							held, ok := s.GetNodeByID(n.ID)

							return ok && held.GivenName() != n.GivenName
						})
				}, 5*time.Second, 5*time.Millisecond)
				require.Len(t, rows, want)

				unique := map[string]bool{}

				for _, row := range rows {
					held, ok := s.GetNodeByID(row.ID)
					require.True(t, ok, "node %d", row.ID)
					assert.Equal(t, lostCommitNode(row.View()), lostCommitNode(held))
					assert.Equal(t, row.GivenName, held.GivenName())

					unique[row.GivenName] = true
					unique[row.IPv4.String()] = true
				}

				assert.Len(t, unique, 2*want, "names and addresses")

				taken, err := s.ipAlloc.IsUsedForTest(netip.MustParseAddr("100.64.0.1"))
				require.NoError(t, err)
				assert.Equal(t, name != "not-stored", taken)
			})
		}
	}
}

// TestHeldRowStallsNoOtherDevice: while the session of a lost login still holds
// its row, the policy is written and other devices log in.
func TestHeldRowStallsNoOtherDevice(t *testing.T) {
	t.Parallel()

	for _, lost := range []string{"join", "login"} {
		t.Run(lost, func(t *testing.T) {
			t.Parallel()

			s, p, cfg := lostCommitState(t, func(cfg *types.Config) {
				cfg.Policy.Mode = types.PolicyModeDB
			})
			s = withoutCommitStatus(t, s, cfg)
			alice := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
			bob := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("bobby")}

			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			machine, authKey, theirs := key.NewMachine().
				Public(),
				alice.key(
					true,
				), bob.key(
					true,
				)

			if lost == "login" {
				_, err := alice.join(machine, authKey)
				require.NoError(t, err)
			}

			held := make(chan struct{})
			release := sync.OnceFunc(func() { close(held) })

			t.Cleanup(release)
			p.fault(commitFault{held: held})

			_, err := alice.join(machine, authKey)
			require.True(t, errorIsUnknown(err), "%v", err)

			bounded := func(what string, do func() error) error {
				t.Helper()

				done := make(chan error, 1)

				go func() { done <- do() }()

				select {
				case err := <-done:
					return err
				case <-time.After(5 * time.Second):
					require.FailNow(t, "stalled", what)

					return nil
				}
			}

			// Past more than one try of the server to read the row.
			for range 3 {
				require.NoError(t, bounded("a policy write", func() error {
					_, _, err := s.UpdatePolicy([]byte(`{"acls":[]}`))

					return err
				}))
				require.NoError(t, bounded("the end of another user", func() error {
					user, err := s.CreateUser(types.User{Name: "carol"})
					if err != nil {
						return err
					}

					_, err = s.DeleteUserIf(types.UserID(user.ID), true, false, "")

					return err
				}))
				require.NoError(t, bounded("another device", func() error {
					_, err := bob.join(key.NewMachine().Public(), theirs)

					return err
				}))

				err = bounded("a login on the device", func() error {
					_, err := alice.join(machine, authKey)

					return err
				})
				require.ErrorIs(t, err, ErrDeviceUnsure)
			}

			release()

			require.Eventually(t, func() bool {
				_, err := alice.join(machine, authKey)

				return err == nil
			}, 10*time.Second, 50*time.Millisecond)
		})
	}
}

// TestUnknownJoinEndsWithItsUser: the addresses of a node that memory never had
// are freed once when its user is deleted.
func TestUnknownJoinEndsWithItsUser(t *testing.T) {
	t.Parallel()

	// Two addresses, so that a freed one is given out next.
	s, p, _ := lostCommitState(t, func(cfg *types.Config) {
		cfg.Prefixes.V4 = new(netip.MustParsePrefix("100.64.0.0/30"))
	})
	l := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
	bob := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("bobby")}
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	machine := key.NewMachine().Public()
	mine, theirs := l.key(true), bob.key(true)

	// So that nothing else settles it.
	s.beforeLearn = func() { <-s.stopping.Done() }

	p.fault(commitFault{down: true})

	_, err := l.join(machine, mine)
	require.True(t, errorIsUnknown(err), "%v", err)
	p.reach(true)

	var second types.NodeView

	err = againIfUnreached(t, s, func() error {
		second, err = bob.join(key.NewMachine().Public(), theirs)

		return err
	})
	require.NoError(t, err)

	_, err = s.DeleteUserIf(types.UserID(l.user.ID), true, false, "")
	require.NoError(t, err)

	first, err := bob.join(key.NewMachine().Public(), theirs)
	require.NoError(t, err)
	require.NotEqual(t, second.IPs()[0], first.IPs()[0])

	_, err = bob.join(machine, theirs)
	require.ErrorIs(t, err, db.ErrCouldNotAllocateIP)
}

// TestUnknownJoinKeepsItsNodeKey: no other device takes the node key of a new
// node that may be stored.
func TestUnknownJoinKeepsItsNodeKey(t *testing.T) {
	t.Parallel()

	s, p, _ := lostCommitState(t, nil)
	l := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	machine := key.NewMachine().Public()
	authKey := l.key(true)

	s.beforeLearn = func() { <-s.stopping.Done() }

	p.fault(commitFault{down: true})

	_, err := l.join(machine, authKey)
	require.True(t, errorIsUnknown(err), "%v", err)
	p.reach(true)

	doubt, ok := s.doubts.Load(device{machine: machine})
	require.True(t, ok)

	_, err = s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			NodeKey: doubt.join.NodeKey,
			Auth:    &tailcfg.RegisterResponseAuth{AuthKey: authKey},
		},
		key.NewMachine().Public(),
	)
	require.ErrorIs(t, err, ErrNodeKeyInUse)
}

// TestUnknownLoginIsTakenOverWhole: memory gets of a stored login whose answer
// was lost what it gets of one that was answered, and the next write of the row
// takes none of it back.
func TestUnknownLoginIsTakenOverWhole(t *testing.T) {
	t.Parallel()

	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart=%v", restart), func(t *testing.T) {
			t.Parallel()

			s, p, _ := lostCommitState(t, nil)
			l := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			machine := key.NewMachine().Public()
			authKey := l.key(true)
			before, err := l.join(machine, authKey)
			require.NoError(t, err)

			nodeKey := key.NewNode().Public()
			if restart {
				nodeKey = before.NodeKey()
			}

			p.fault(commitFault{down: true})

			_, err = s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					NodeKey: nodeKey,
					Auth:    &tailcfg.RegisterResponseAuth{AuthKey: authKey},
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: "renamed",
						OS:       "linux",
					},
				},
				machine,
			)
			require.True(t, errorIsUnknown(err), "%v", err)
			p.reach(true)

			require.NoError(t, onceSettled(t, func() error {
				_, err := s.SetNodeKeyExpiryDisabled(before.ID(), true)

				return err
			}))

			row, err := s.db.GetNodeByID(before.ID())
			require.NoError(t, err)

			held, ok := s.GetNodeByID(before.ID())
			require.True(t, ok)

			for name, n := range map[string]types.NodeView{"row": row.View(), "memory": held} {
				assert.Equal(t, nodeKey, n.NodeKey(), name)
				assert.Equal(t, "linux", n.Hostinfo().OS(), name)
				assert.Equal(t, "renamed", n.Hostname(), name)
				assert.Equal(t, "renamed", n.GivenName(), name)
			}
		})
	}
}

// doubtfulState is a State of two users where only the test ends a doubt, on a
// server that cannot tell how a transaction ended.
func doubtfulState(
	t *testing.T,
) (*State, *commitProxy, lostCommitLogins, lostCommitLogins) {
	t.Helper()

	s, p, cfg := lostCommitState(t, nil)
	s = withoutCommitStatus(t, s, cfg)
	s.beforeLearn = func() { <-s.stopping.Done() }

	alice := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
	bob := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("bobby")}
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	return s, p, alice, bob
}

// TestDeviceWriteAsksShortly: the write of a device, whose caller holds locks,
// does not wait for the outcome as long as other writes do.
func TestDeviceWriteAsksShortly(t *testing.T) {
	t.Parallel()

	s, p, _ := lostCommitState(t, nil)
	alice := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	authKey := alice.key(true)
	held := make(chan struct{})

	t.Cleanup(func() { close(held) })
	p.fault(commitFault{held: held})

	start := time.Now()
	_, err := alice.join(key.NewMachine().Public(), authKey)
	require.True(t, errorIsUnknown(err), "%v", err)
	assert.Less(t, time.Since(start), 4*time.Second)
}

// TestDeviceIsSettledInOneStep: the approval that a lost login stored and the
// rest of it come to memory together, for every profile of the device.
func TestDeviceIsSettledInOneStep(t *testing.T) {
	t.Parallel()

	s, p, alice, bob := doubtfulState(t)
	s.SetDeviceApprovalForTesting(true)

	machine := key.NewMachine().Public()
	mine, err := alice.join(machine, alice.key(true))
	require.NoError(t, err)
	theirs, err := bob.join(machine, bob.key(true))
	require.NoError(t, err)

	preapproved := alice.keyFrom(db.NewPreAuthKey{Preapproved: true})

	p.fault(commitFault{})

	_, err = alice.join(machine, preapproved)
	require.True(t, errorIsUnknown(err), "%v", err)

	// Any profile of the device is refused, not that of the login alone.
	_, err = s.SetNodeKeyExpiryDisabled(theirs.ID(), true)
	require.ErrorIs(t, err, ErrDeviceUnsure)

	rev := s.Snapshot().Rev()
	require.NoError(t, s.tryLearn(device{machine: machine}))
	assert.Equal(t, rev+1, s.Snapshot().Rev())

	for _, n := range []types.NodeView{mine, theirs} {
		held, ok := s.GetNodeByID(n.ID())
		require.True(t, ok)
		assert.True(t, held.Approved())
		assert.Equal(t, n.ID() == mine.ID(), held.NodeKey() != n.NodeKey())
	}
}

// TestDoubtEndsWithItsUser: a lost join keeps no node key from others once its
// user is deleted with the nodes that the rows have.
func TestDoubtEndsWithItsUser(t *testing.T) {
	t.Parallel()

	s, p, alice, _ := doubtfulState(t)
	machine, authKey := key.NewMachine().Public(), alice.key(true)

	p.fault(commitFault{})

	_, err := alice.join(machine, authKey)
	require.True(t, errorIsUnknown(err), "%v", err)

	doubt, ok := s.doubts.Load(device{machine: machine})
	require.True(t, ok)

	nodeKey, other := doubt.join.NodeKey, key.NewMachine().Public()
	require.True(t, s.nodeKeyTaken(nodeKey, other))

	_, err = s.DeleteUserIf(types.UserID(alice.user.ID), true, false, "")
	require.NoError(t, err)
	assert.False(t, s.nodeKeyTaken(nodeKey, other))
	require.NoError(t, s.tryLearn(device{machine: machine}))
	assert.False(t, s.stillInDoubt(device{machine: machine}))
}

// TestDoubtOfADeviceWithoutAKey: a legacy node without a machine key is settled
// by its ID.
func TestDoubtOfADeviceWithoutAKey(t *testing.T) {
	t.Parallel()

	s, p, alice, _ := doubtfulState(t)
	node, err := alice.join(key.NewMachine().Public(), alice.key(true))
	require.NoError(t, err)

	id := node.ID()
	require.NoError(t, s.db.DB.Model(&types.Node{}).Where("id = ?", id).
		Update("machine_key", nil).Error)
	s.world.UpdateNodes(map[types.NodeID]UpdateNodeFunc{
		id: func(n *types.Node) { n.MachineKey = key.MachinePublic{} },
	})

	p.fault(commitFault{})

	_, err = s.SetNodeApproval(id, "", false)
	require.True(t, errorIsUnknown(err), "%v", err)
	require.NoError(t, s.tryLearn(device{node: id}))

	held, ok := s.GetNodeByID(id)
	require.True(t, ok)
	assert.False(t, held.Approved())
}

// TestUnknownDeletionIsFinished: a node whose deletion was stored without an
// answer leaves memory, and its addresses are free.
func TestUnknownDeletionIsFinished(t *testing.T) {
	t.Parallel()

	for name, del := range map[string]func(*State, types.NodeView) error{
		"admin":    (*State).DeleteNode,
		"admin-if": func(s *State, n types.NodeView) error { return s.DeleteNodeIf(n.ID(), "") },
		"collector": func(s *State, n types.NodeView) error {
			_, err := s.DeleteEphemeralNode(n.ID())

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, p, alice, _ := doubtfulState(t)
			node, err := alice.join(
				key.NewMachine().Public(),
				alice.keyFrom(db.NewPreAuthKey{Ephemeral: true}),
			)
			require.NoError(t, err)

			p.fault(commitFault{})

			err = del(s, node)
			require.True(t, errorIsUnknown(err), "%v", err)
			require.ErrorIs(t, del(s, node), ErrDeviceUnsure)
			require.NoError(t, s.tryLearn(device{machine: node.MachineKey()}))

			_, ok := s.GetNodeByID(node.ID())
			assert.False(t, ok)

			used, err := s.ipAlloc.IsUsedForTest(node.IPv4().Get())
			require.NoError(t, err)
			assert.False(t, used)
		})
	}
}

// TestUnknownEndOfAUser: a user whose deletion is stored though its COMMIT got no
// answer is gone with all that is the user's, without anyone asking, and one whose
// deletion is not stored loses nothing.
func TestUnknownEndOfAUser(t *testing.T) {
	t.Parallel()

	for name, fault := range map[string]commitFault{
		"stored":     {},
		"late":       {late: 200 * time.Millisecond},
		"not stored": {drop: true},
		"away":       {down: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, p, alice, bob := doubtfulState(t)
			owned, err := s.loginForTest(key.NewMachine().Public(), alice.user)
			require.NoError(t, err)
			made, err := s.loginForTest(key.NewMachine().Public(), bob.user)
			require.NoError(t, err)

			// A tagged node that alice made.
			setRow(t, s, made.ID(), "created_by_user_id", alice.user.ID)
			setRow(t, s, made.ID(), "user_id", nil)
			setRow(t, s, made.ID(), "tags", `["tag:a"]`)
			s.world.UpdateNodes(map[types.NodeID]UpdateNodeFunc{
				made.ID(): func(n *types.Node) {
					n.UserID, n.User, n.Tags = nil, nil, []string{"tag:a"}
					n.CreatedByUserID = new(alice.user.ID)
				},
			})

			p.fault(fault)

			_, err = s.DeleteUserIf(types.UserID(alice.user.ID), true, false, "")

			require.True(t, p.happened())
			require.True(t, errorIsUnknown(err), "%v", err)
			p.reach(true)

			knows := func(id uint) bool {
				return slices.ContainsFunc(
					s.Snapshot().Users(),
					func(u types.User) bool { return u.ID == id },
				)
			}

			if fault.drop {
				s.WaitLearnedForTest()
				assert.True(t, knows(alice.user.ID))

				_, ok := s.GetNodeByID(owned.ID())
				assert.True(t, ok)

				held, _ := s.GetNodeByID(made.ID())
				assert.True(t, held.CreatedByUserID().Valid())
				require.NoError(t, s.DeleteNode(owned))
				assert.ErrorIs(t, s.DeleteNode(owned), ErrNodeNotInNodeStore)

				return
			}

			require.Eventually(t, func() bool {
				return !knows(alice.user.ID)
			}, 20*time.Second, 10*time.Millisecond)

			_, ok := s.GetNodeByID(owned.ID())
			assert.False(t, ok)

			held, ok := s.GetNodeByID(made.ID())
			require.True(t, ok)
			assert.False(t, held.CreatedByUserID().Valid())
			assert.False(t, s.ipAlloc.InUseForTesting(owned.IPv4().Get()))
			assert.True(t, knows(bob.user.ID))
		})
	}
}

// TestNodesOfAUserLeaveTogether: who finds the row of a node gone, while the end of its
// user is not known, does not take that node alone out of memory.
func TestNodesOfAUserLeaveTogether(t *testing.T) {
	t.Parallel()

	for name, find := range map[string]func(*State, types.NodeView, string) error{
		"its restart": func(s *State, n types.NodeView, _ string) error {
			return s.restartForTest(n, "a key that went with the user")
		},
		"its restart with another's key": func(
			s *State, n types.NodeView, others string,
		) error {
			return s.restartForTest(n, others)
		},
		"an admin": func(s *State, n types.NodeView, _ string) error {
			return s.DeleteNode(n)
		},
		"an admin who read it": func(s *State, n types.NodeView, _ string) error {
			return s.DeleteNodeIf(n.ID(), n.Revision())
		},
		"the collector": func(s *State, n types.NodeView, _ string) error {
			_, err := s.DeleteEphemeralNode(n.ID())

			return err
		},
		"the end of another doubt": func(s *State, n types.NodeView, _ string) error {
			// The learner of the first call still reads the hook in the second.
			if s.beforeLearn == nil {
				s.beforeLearn = func() { <-s.stopping.Done() }
			}

			dev := device{machine: n.MachineKey()}
			s.doubt(dev, func(d *deviceDoubt) { d.nodes[n.ID()] = nil })

			return s.tryLearn(dev)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, alice, bob := loginState(t)
			l := lostCommitLogins{t: t, s: s, user: alice}
			others := lostCommitLogins{t: t, s: s, user: bob}.key(true)

			authKey := l.keyFrom(db.NewPreAuthKey{Reusable: true, Ephemeral: true})
			one, err := l.join(key.NewMachine().Public(), authKey)
			require.NoError(t, err)
			two, err := l.join(key.NewMachine().Public(), authKey)
			require.NoError(t, err)

			del, err := s.destroyUser(types.UserID(alice.ID), true, "")
			require.NoError(t, err)

			s.userEndUnsureLocked(del)

			served := func(n types.NodeView) bool {
				_, ok := s.GetNodeByID(n.ID())

				return ok
			}

			require.ErrorIs(t, find(s, one, others), ErrDeviceUnsure)
			assert.True(t, served(one))
			assert.True(t, served(two))

			require.NoError(t, s.tryLearnUserDeletion(del))
			assert.False(t, served(one))
			assert.False(t, served(two))
			assert.NotErrorIs(t, find(s, one, others), ErrDeviceUnsure)
		})
	}
}

// TestWritesOfANodeThatMayLeaveWithItsUser: while the end of a user is not known, the
// user's nodes are served. Who writes one is told to try again, not that it is gone, and
// nothing of it changes.
func TestWritesOfANodeThatMayLeaveWithItsUser(t *testing.T) {
	t.Parallel()

	for name, write := range map[string]func(*State, types.NodeView) error{
		"rename": func(s *State, n types.NodeView) error {
			_, err := s.RenameNode(n.ID(), "renamed")

			return err
		},
		"expire": func(s *State, n types.NodeView) error {
			_, err := s.ExpireNodeAt(n.ID(), time.Now())

			return err
		},
		"tags": func(s *State, n types.NodeView) error {
			_, err := s.SetNodeTags(n.ID(), []string{"tag:alice"})

			return err
		},
		"routes": func(s *State, n types.NodeView) error {
			_, err := s.SetApprovedRoutes(
				n.ID(),
				[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
			)

			return err
		},
		"decision": func(s *State, n types.NodeView) error {
			_, err := s.SetNodeApproval(n.ID(), "", false)

			return err
		},
		"asked expiry": func(s *State, n types.NodeView) error {
			_, err := s.BringNodeExpiryForward(
				n.MachineKey(),
				n.NodeKey(),
				time.Now().Add(time.Hour),
			)

			return err
		},
		"addresses": func(s *State, _ types.NodeView) error {
			_, err := s.BackfillNodeIPs()

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, alice, bob := loginState(t)
			leaves, err := s.loginForTest(key.NewMachine().Public(), alice)
			require.NoError(t, err)
			stays, err := s.loginForTest(key.NewMachine().Public(), bob)
			require.NoError(t, err)

			stripIPv6(t, s, leaves.ID())
			stripIPv6(t, s, stays.ID())

			del, err := s.destroyUser(types.UserID(alice.ID), true, "")
			require.NoError(t, err)

			s.userEndUnsureLocked(del)

			before := s.Snapshot().Rev()

			require.ErrorIs(t, write(s, leaves), ErrDeviceUnsure)
			assert.Equal(t, before, s.Snapshot().Rev(), "nothing was changed")

			require.NoError(t, s.tryLearnUserDeletion(del))

			_, served := s.GetNodeByID(leaves.ID())
			assert.False(t, served)
			assert.NotErrorIs(t, write(s, leaves), ErrDeviceUnsure)
		})
	}
}

// TestWriteThatTheEndOfAUserOvertakes: the end of a user comes in doubt between a change
// of a node in memory and the write of its row, which finds none. The node is still served,
// so it is not answered as gone, nor as changed.
func TestWriteThatTheEndOfAUserOvertakes(t *testing.T) {
	t.Parallel()

	for name, write := range map[string]func(*State, types.NodeView) error{
		"the row": func(s *State, n types.NodeView) error {
			_, err := s.persistNodeLocked(n)

			return err
		},
		"the expiry": func(s *State, n types.NodeView) error {
			_, err := s.updateNodeExpiryLocked(n.ID(), expireAt(time.Now()))

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, alice, _ := loginState(t)
			node, err := s.loginForTest(key.NewMachine().Public(), alice)
			require.NoError(t, err)

			s.ownersMu.Lock()
			unlockOwners := sync.OnceFunc(s.ownersMu.Unlock)

			defer unlockOwners()

			del, err := s.destroyUser(types.UserID(alice.ID), true, "")
			require.NoError(t, err)

			unlock, err := s.lockRow(node.ID())
			require.NoError(t, err)

			defer unlock()

			require.ErrorIs(t, write(s, node), ErrNodeLeaving, "not known yet")

			s.userEndUnsureLocked(del)
			unlockOwners()
			require.ErrorIs(t, write(s, node), ErrNodeLeaving)

			_, served := s.GetNodeByID(node.ID())
			assert.True(t, served)
		})
	}
}

// TestCollectorDoesNotReportADeletionOfAnother: the collector that finds the row gone ends
// the node, and leaves it to the one who took the row to say so.
func TestCollectorDoesNotReportADeletionOfAnother(t *testing.T) {
	for database, newState := range map[string]func(*testing.T) *State{
		"sqlite": func(t *testing.T) *State {
			t.Helper()

			return persistTestReopen(t, t.TempDir()+"/headscale.db")
		},
		"postgres": newPostgresStateForTest,
	} {
		t.Run(database, func(t *testing.T) {
			s := newState(t)
			s.CreateUserForTest("persist-user")

			node := registerEphemeralNode(t, s, "laptop")
			require.NoError(t, s.deleteNodeRow(node))

			deleted, err := s.DeleteEphemeralNode(node.ID())
			require.NoError(t, err)
			assert.False(t, deleted)

			_, served := s.GetNodeByID(node.ID())
			assert.False(t, served)
		})
	}
}

// TestWhoFindsTheRowGoneEndsTheNode: once a write of a node is told that it is gone,
// nobody sees it, though its deletion has yet to take it out of memory. That one is still
// answered as the one that deleted it, and does not free the addresses again.
func TestWhoFindsTheRowGoneEndsTheNode(t *testing.T) {
	deletions := map[string]func(*State, types.NodeView) error{
		"an admin": func(s *State, n types.NodeView) error { return s.DeleteNode(n) },
		"the collector": func(s *State, n types.NodeView) error {
			deleted, err := s.DeleteEphemeralNode(n.ID())
			if err == nil && !deleted {
				return errNotDeleted
			}

			return err
		},
	}

	for finder, find := range map[string]func(*State, types.NodeView) error{
		"a report": func(s *State, n types.NodeView) error {
			return s.UpdateNodeFromMapRequest(
				context.Background(),
				n.ID(),
				tailcfg.MapRequest{
					NodeKey:  n.NodeKey(),
					DiscoKey: key.NewDisco().Public(),
				},
			)
		},
		"a rename": func(s *State, n types.NodeView) error {
			_, err := s.RenameNode(n.ID(), "renamed")

			return err
		},
		"an expire": func(s *State, n types.NodeView) error {
			_, err := s.ExpireNodeAt(n.ID(), time.Now())

			return err
		},
		"expiry off for a waiting login": func(s *State, n types.NodeView) error {
			_, err := s.SetNodeKeyExpiryDisabled(n.ID(), true)

			return err
		},
	} {
		for deleter, end := range deletions {
			t.Run(finder+" beside "+deleter, func(t *testing.T) {
				s, alice, _ := loginState(t)
				l := lostCommitLogins{t: t, s: s, user: alice}
				node, err := l.join(
					key.NewMachine().Public(),
					l.keyFrom(db.NewPreAuthKey{Reusable: true, Ephemeral: true}),
				)
				require.NoError(t, err)

				if finder == "expiry off for a waiting login" {
					node, err = s.ExpireNodeAt(node.ID(), time.Now().Add(-time.Hour))
					require.NoError(t, err)
					openLink(t, s, node.MachineKey(), node.NodeKey())
				}

				var ended, found atomic.Int32

				s.OnNodeDeleted(func(types.NodeID) { ended.Add(1) })

				var (
					rowDeleted atomic.Bool
					told       error
				)

				require.NoError(t, s.db.DB.Callback().Delete().After("gorm:delete").
					Register("row_deleted", func(tx *gorm.DB) {
						if tx.Statement.Table == "nodes" {
							rowDeleted.Store(true)
						}
					}))

				// The deletion has let go of the row, and memory still has the node.
				t.Cleanup(util.SetYield(func(at string) {
					if at != "unlock" || !rowDeleted.Load() ||
						rowHolders(s, node.ID()) > 0 || !found.CompareAndSwap(0, 1) {
						return
					}

					lockorder.Elsewhere(func() {
						_, served := s.GetNodeByID(node.ID())
						assert.True(t, served)

						told = find(s, node)

						_, served = s.GetNodeByID(node.ID())
						assert.False(
							t,
							served,
							"seen after somebody was told that it is gone",
						)
					})
				}))

				require.NoError(t, end(s, node))
				require.EqualValues(t, 1, found.Load())
				require.ErrorIs(t, told, ErrNodeNotInNodeStore)
				assert.EqualValues(t, 1, ended.Load(), "its addresses are freed once")
			})
		}
	}
}

var errNotDeleted = errors.New("the collector deleted nothing")

// TestStopLearnsOfTheUserThenOfTheDevice: at a stop a device that is in doubt is asked for
// before the end of the user of one of its nodes is known. What memory has
// of its other node is stored all the same.
func TestStopLearnsOfTheUserThenOfTheDevice(t *testing.T) {
	t.Parallel()

	cfg := persistTestConfig(t.TempDir() + "/headscale.db")
	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)

	alice, bob := s.CreateUserForTest("alice"), s.CreateUserForTest("bob")
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	machine := key.NewMachine().Public()
	leaves, err := s.loginForTest(machine, alice)
	require.NoError(t, err)
	stays, err := s.loginForTest(machine, bob)
	require.NoError(t, err)

	// An administrator's expire that the database refused.
	_, ok := s.world.UpdateNode(stays.ID(), expireAt(time.Now().Add(-time.Minute)))
	require.True(t, ok)
	s.rowBehind(stays.ID())

	s.beforeLearn = func() { <-s.stopping.Done() }
	del, err := s.destroyUser(types.UserID(alice.ID), true, "")
	require.NoError(t, err)
	s.userEndUnsureLocked(del)
	s.doubt(
		device{machine: machine},
		func(d *deviceDoubt) { d.nodes[leaves.ID()] = nil },
	)

	s.startLearner(func() {
		<-s.stopping.Done()

		<-time.After(500 * time.Millisecond)
		s.learnUserDeletion(del)
	})

	require.NoError(t, s.Close())

	s, err = NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	_, ok = s.GetNodeByID(leaves.ID())
	assert.False(t, ok)

	node, ok := s.GetNodeByID(stays.ID())
	require.True(t, ok)
	assert.True(t, node.IsExpired(), "the stop lost the expire")
}

// restartForTest has the client of n register under the node key that it has.
func (s *State) restartForTest(n types.NodeView, authKey string) error {
	_, err := s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			NodeKey:  n.NodeKey(),
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: authKey},
			Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
		},
		n.MachineKey(),
	)

	return err
}

// TestEndOfAUserFreesNoAddressTwice: a node of a user whose end is not known yet
// is deleted by an administrator. Its address is another node's when the end of
// the user is known.
func TestEndOfAUserFreesNoAddressTwice(t *testing.T) {
	s, alice, bob := loginState(t)
	node, err := s.loginForTest(key.NewMachine().Public(), alice)
	require.NoError(t, err)

	del, err := s.destroyUser(types.UserID(alice.ID), true, "")
	require.NoError(t, err)
	require.ErrorIs(t, s.DeleteNode(node), ErrNodeNotInNodeStore)

	heir, err := s.loginForTest(key.NewMachine().Public(), bob)
	require.NoError(t, err)

	// The allocator came round to it.
	del.Nodes[0].IPv4 = new(heir.IPv4().Get())

	require.NoError(t, s.tryLearnUserDeletion(del))
	assert.True(t, s.ipAlloc.InUseForTesting(heir.IPv4().Get()))
}

// TestUnknownWriteOfAUserIsRead: a user whose write is stored though its COMMIT
// got no answer is in force, also if the users are read before the COMMIT lands.
func TestUnknownWriteOfAUserIsRead(t *testing.T) {
	t.Parallel()

	for name, write := range map[string]func(s *State, alice uint) error{
		"rename": func(s *State, alice uint) error {
			_, err := s.RenameUser(types.UserID(alice), "carol")

			return err
		},
		"create": func(s *State, _ uint) error {
			_, err := s.CreateUser(types.User{Name: "carol"})

			return err
		},
		"create local": func(s *State, _ uint) error {
			_, err := s.CreateLocalUser(types.User{Name: "carol"})

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, p, alice, _ := doubtfulState(t)
			p.fault(commitFault{late: 300 * time.Millisecond})

			err := write(s, alice.user.ID)
			require.True(t, errorIsUnknown(err), "%v", err)
			require.NoError(t, s.refreshUsers())
			require.Eventually(t, func() bool {
				s.CatchUpPolicyUsers()

				return slices.ContainsFunc(
					s.Snapshot().Users(),
					func(u types.User) bool { return u.Name == "carol" },
				)
			}, 10*time.Second, 10*time.Millisecond)
		})
	}
}

// TestUnknownPolicyIsPutInForce: a policy that is stored though its COMMIT got no
// answer is in force without a restart, also if the row could not be read, or
// was read before the COMMIT landed.
func TestUnknownPolicyIsPutInForce(t *testing.T) {
	t.Parallel()

	for name, fault := range map[string]commitFault{
		"late": {late: 300 * time.Millisecond},
		"away": {down: true},
	} {
		for _, first := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/first=%v", name, first), func(t *testing.T) {
				t.Parallel()

				s, p, _, _ := doubtfulState(t)

				if !first {
					_, _, err := s.UpdatePolicy([]byte(loginPolicy))
					require.NoError(t, err)
				}

				wanted := `{"hosts": {"lost": "192.0.2.1"}}`

				p.fault(fault)

				_, _, err := s.UpdatePolicy([]byte(wanted))
				require.True(t, errorIsUnknown(err), "%v", err)
				p.reach(true)
				require.Eventually(t, func() bool {
					return s.Policy().Data == wanted
				}, 20*time.Second, 10*time.Millisecond)
			})
		}
	}
}

// TestStartWaitsForUnknownWrites: a server that stopped can leave a write of the policy
// or of a user whose COMMIT is still on its way. The next one has it from its start, so
// that it serves no older policy and gives no second user the same address.
func TestStartWaitsForUnknownWrites(t *testing.T) {
	t.Parallel()

	const (
		wanted = `{"hosts": {"lost": "192.0.2.1"}}`
		email  = "new@example.com"
	)

	for name, tt := range map[string]struct {
		write func(s *State, alice types.UserID) error
		has   func(t *testing.T, s *State)
	}{
		"policy": {
			write: func(s *State, _ types.UserID) error {
				_, _, err := s.UpdatePolicy([]byte(wanted))

				return err
			},
			has: func(t *testing.T, s *State) {
				t.Helper()

				assert.JSONEq(t, wanted, s.Policy().Data)
			},
		},
		"user": {
			write: func(s *State, alice types.UserID) error {
				_, err := s.UpdateUser(alice, func(u *types.User) error {
					u.Email = email

					return nil
				})

				return err
			},
			has: func(t *testing.T, s *State) {
				t.Helper()

				_, err := s.CreateLocalUser(types.User{Name: "carol", Email: email})
				require.ErrorIs(t, err, db.ErrUserEmailTaken)
			},
		},
		"addresses": {
			write: func(s *State, _ types.UserID) error {
				_, err := s.BackfillNodeIPs()

				return err
			},
			has: func(t *testing.T, s *State) {
				t.Helper()

				rows, err := s.db.ListNodes()
				require.NoError(t, err)
				require.Len(t, rows, 1)
				require.NotNil(t, rows[0].IPv6)
				assert.Equal(t, rows[0].IPs(), s.ListNodes().At(0).IPs())
				assert.True(t, s.ipAlloc.InUseForTesting(*rows[0].IPv6))
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, p, cfg := lostCommitState(t, nil)
			s = withoutCommitStatus(t, s, cfg)
			alice := s.CreateUserForTest("alice")
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			node, err := s.loginForTest(key.NewMachine().Public(), alice)
			require.NoError(t, err)
			stripIPv6(t, s, node.ID())

			lands := make(chan struct{})
			p.fault(commitFault{lands: lands})

			err = tt.write(s, types.UserID(alice.ID))
			require.True(t, errorIsUnknown(err), "%v", err)
			require.NoError(t, s.Close())

			// Long enough for a start that does not wait.
			time.AfterFunc(2*time.Second, func() { close(lands) })

			s, err = NewState(t.Context(), cfg)
			require.NoError(t, err)

			defer s.Close()

			tt.has(t, s)
		})
	}
}

// TestRowKeepsItsAddresses: a node's row gets its addresses as the node joins, also
// after a join that was not stored, and no later write of it, by a login, a learner or
// the last store at a stop, takes them away.
func TestRowKeepsItsAddresses(t *testing.T) {
	t.Parallel()

	s, p, cfg := lostCommitState(t, nil)
	s = withoutCommitStatus(t, s, cfg)
	alice := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	machine, authKey := key.NewMachine().Public(), alice.key(true)

	p.fault(commitFault{drop: true})

	_, err := alice.join(machine, authKey)
	require.True(t, errorIsUnknown(err), "%v", err)
	s.WaitLearnedForTest()
	require.Zero(t, s.ListNodes().Len(), "the join is not stored")

	joined, err := alice.join(machine, authKey)
	require.NoError(t, err)

	want := joined.IPs()
	require.Len(t, want, 2)

	keeps := func(when string) {
		t.Helper()

		row, err := s.db.GetNodeByID(joined.ID())
		require.NoError(t, err)
		assert.Equal(t, want, row.IPs(), "%s: the row", when)

		held, ok := s.GetNodeByID(joined.ID())
		require.True(t, ok)
		assert.Equal(t, want, held.IPs(), "%s: memory", when)
	}

	keeps("after the join")

	again, err := alice.join(machine, alice.key(true))
	require.NoError(t, err)
	require.Equal(t, joined.ID(), again.ID())
	keeps("after a login with a key")

	require.NoError(t, alice.browser(machine))
	keeps("after a login in a browser")

	// One failed write for the learner, one for the stop.
	var fails atomic.Bool

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("fails", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" && fails.Swap(false) {
				_ = tx.AddError(errInjectedNodeUpdate)
			}
		}))

	until := time.Now().UTC().Truncate(time.Second).Add(time.Hour)

	fails.Store(true)

	_, err = s.ExpireNodeAt(joined.ID(), until)
	require.ErrorIs(t, err, errInjectedNodeUpdate)
	s.WaitLearnedForTest()
	keeps("after a learner's write")

	fails.Store(true)

	_, err = s.ExpireNodeAt(joined.ID(), until.Add(time.Hour))
	require.ErrorIs(t, err, errInjectedNodeUpdate)
	require.NoError(t, s.Close())

	s, err = NewState(t.Context(), cfg)
	require.NoError(t, err)

	defer s.Close()

	keeps("after a restart")

	held, _ := s.GetNodeByID(joined.ID())
	assert.True(t, held.Expiry().Get().Equal(until.Add(time.Hour)), "the stop stored")
}

// TestUnknownBackfillIsServed: the addresses that a backfill stored are in memory
// though its COMMIT got no answer, and those it did not store are free. If the
// database is away then, the next backfill does it, which has nothing to store.
func TestUnknownBackfillIsServed(t *testing.T) {
	t.Parallel()

	for name, fault := range map[string]commitFault{
		"stored":     {},
		"late":       {late: 200 * time.Millisecond},
		"not stored": {drop: true},
		"away":       {down: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, p, alice, _ := doubtfulState(t)
			node, err := s.loginForTest(key.NewMachine().Public(), alice.user)
			require.NoError(t, err)
			stripIPv6(t, s, node.ID())

			var given netip.Addr

			require.NoError(t, s.db.DB.Callback().Update().After("gorm:update").
				Register("given", func(tx *gorm.DB) {
					if n, ok := tx.Statement.Model.(*types.Node); ok && n.IPv6 != nil {
						given = *n.IPv6
					}
				}))

			p.fault(fault)

			_, err = s.BackfillNodeIPs()

			require.True(t, p.happened())

			if fault.drop || fault.down {
				require.True(t, errorIsUnknown(err), "%v", err)
			} else {
				require.NoError(t, err)
			}

			if fault.down {
				p.reach(true)

				var changes []string

				err := againIfUnreached(t, s, func() error {
					var err error

					changes, err = s.BackfillNodeIPs()

					return err
				})
				require.NoError(t, err)
				require.Empty(t, changes)
			}

			held, ok := s.GetNodeByID(node.ID())
			require.True(t, ok)

			row, err := s.db.GetNodeByID(node.ID())
			require.NoError(t, err)
			assert.Equal(t, row.IPs(), held.IPs())
			assert.Equal(t, !fault.drop, held.IPv6().Valid())

			require.True(t, given.IsValid())
			assert.Equal(t, !fault.drop, s.ipAlloc.InUseForTesting(given))
		})
	}
}

// TestUnknownBackfillWhileTheDatabaseIsAway: nobody can ask how a backfill ended. A
// write of the node puts no old address back, and once the database answers, memory has
// what the row has, and an address that no row has is free.
func TestUnknownBackfillWhileTheDatabaseIsAway(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		drop bool
		// then runs before anyone asks.
		then func(*testing.T, *State, types.NodeView)
		gone bool
	}{
		"stored": {},
		"stored, the node is written": {
			then: func(t *testing.T, s *State, n types.NodeView) {
				t.Helper()

				_, err := s.RenameNode(n.ID(), "renamed")
				require.NoError(t, err)
			},
		},
		"stored, the node is deleted": {
			then: func(t *testing.T, s *State, n types.NodeView) {
				t.Helper()

				require.NoError(t, s.DeleteNode(n))
			},
			gone: true,
		},
		"stored, the user is deleted": {
			then: func(t *testing.T, s *State, n types.NodeView) {
				t.Helper()

				_, err := s.DeleteUserIf(types.UserID(n.User().ID()), true, false, "")
				require.NoError(t, err)
			},
			gone: true,
		},
		"not stored": {drop: true},
		"not stored, the node is deleted": {
			drop: true,
			then: func(t *testing.T, s *State, n types.NodeView) {
				t.Helper()

				require.NoError(t, s.DeleteNode(n))
			},
			gone: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// So small that a freed address comes again.
			s, p, cfg := lostCommitState(t, func(cfg *types.Config) {
				cfg.Prefixes.V6 = new(netip.MustParsePrefix("fd7a:115c:a1e0::/125"))
			})
			s = withoutCommitStatus(t, s, cfg)
			asks := make(chan struct{})
			s.beforeLearn = func() { <-asks }

			alice := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
			bob := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("bobby")}
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			node, err := s.loginForTest(key.NewMachine().Public(), alice.user)
			require.NoError(t, err)

			old := node.IPv6().Get()
			stripIPv6(t, s, node.ID())
			s.ipAlloc.FreeIPs([]netip.Addr{old})

			var given netip.Addr

			require.NoError(t, s.db.DB.Callback().Update().After("gorm:update").
				Register("given", func(tx *gorm.DB) {
					if n, ok := tx.Statement.Model.(*types.Node); ok &&
						n.IPv6 != nil && !given.IsValid() {
						given = *n.IPv6
					}
				}))

			p.fault(commitFault{drop: tt.drop, down: true})

			_, err = s.BackfillNodeIPs()

			require.True(t, p.happened())
			require.True(t, errorIsUnknown(err), "%v", err)
			require.True(t, given.IsValid())
			assert.True(t, s.ipAlloc.InUseForTesting(given), "a row may have it")

			p.reach(true)

			held, ok := s.GetNodeByID(node.ID())
			require.True(t, ok)
			require.False(t, held.IPv6().Valid(), "memory does not know")

			if tt.then != nil {
				tt.then(t, s, held)
			}

			if tt.gone {
				// It is another node's before anyone asks, and stays so.
				assert.False(t, s.ipAlloc.InUseForTesting(given), "the node is gone")

				for !s.ipAlloc.InUseForTesting(given) {
					_, err := s.loginForTest(key.NewMachine().Public(), bob.user)
					require.NoError(t, err)
				}
			}

			close(asks)
			s.WaitLearnedForTest()

			if tt.gone {
				assert.True(t, s.ipAlloc.InUseForTesting(given), "of the other node")

				return
			}

			row, err := s.db.GetNodeByID(node.ID())
			require.NoError(t, err)
			assert.Equal(t, !tt.drop, row.IPv6 != nil, "in the row")

			held, ok = s.GetNodeByID(node.ID())
			require.True(t, ok)
			assert.Equal(t, row.IPs(), held.IPs(), "in memory")
			assert.Equal(t, !tt.drop, s.ipAlloc.InUseForTesting(given))
		})
	}
}

// TestUnknownBackfillBesideADeletion: a node that ends during a backfill whose
// COMMIT got no answer does not have the addresses of the others taken for free.
func TestUnknownBackfillBesideADeletion(t *testing.T) {
	t.Parallel()

	s, p, alice, _ := doubtfulState(t)

	ids := make([]types.NodeID, 2)
	for i := range ids {
		node, err := s.loginForTest(key.NewMachine().Public(), alice.user)
		require.NoError(t, err)
		stripIPv6(t, s, node.ID())

		ids[i] = node.ID()
	}

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("delete", func(tx *gorm.DB) {
			if n, ok := tx.Statement.Model.(*types.Node); ok && n.ID == ids[1] {
				_ = tx.AddError(tx.Session(&gorm.Session{NewDB: true}).
					Exec("DELETE FROM nodes WHERE id = ?", n.ID).Error)
			}
		}))
	p.fault(commitFault{})

	_, err := s.BackfillNodeIPs()
	require.NoError(t, err)
	require.True(t, p.happened())

	held, ok := s.GetNodeByID(ids[0])
	require.True(t, ok)
	require.True(t, held.IPv6().Valid())
	assert.True(t, s.ipAlloc.InUseForTesting(held.IPv6().Get()))
}

// TestLostRestartWithAnEmptyList: a client that restarts under its node key and
// sends an empty list, which the row holds as none, has its report in memory.
func TestLostRestartWithAnEmptyList(t *testing.T) {
	t.Parallel()

	s, p, alice, _ := doubtfulState(t)
	machine, nodeKey := key.NewMachine().Public(), key.NewNode().Public()
	authKey := alice.key(true)
	login := func(hostname string) (types.NodeView, error) {
		return s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				NodeKey: nodeKey,
				Auth:    &tailcfg.RegisterResponseAuth{AuthKey: authKey},
				Hostinfo: &tailcfg.Hostinfo{
					Hostname: hostname,
					Services: []tailcfg.Service{},
				},
			},
			machine,
		)
	}

	node, err := login("device")
	require.NoError(t, err)

	p.fault(commitFault{})

	_, err = login("renamed")
	require.True(t, errorIsUnknown(err), "%v", err)
	require.NoError(t, s.tryLearn(device{machine: machine}))

	held, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.Equal(t, "renamed", held.Hostname())
}

// TestLearnSurvivesAPanic: a panic below the background read ends neither the
// server nor the doubt.
func TestLearnSurvivesAPanic(t *testing.T) {
	t.Parallel()

	s, p, alice, _ := doubtfulState(t)
	machine, authKey := key.NewMachine().Public(), alice.key(true)

	p.fault(commitFault{})

	_, err := alice.join(machine, authKey)
	require.True(t, errorIsUnknown(err), "%v", err)

	panicked := false

	require.NoError(t, s.db.DB.Callback().Query().Before("gorm:query").
		Register("panic_once", func(*gorm.DB) {
			if !panicked {
				panicked = true

				panic("once")
			}
		}))

	require.ErrorIs(
		t,
		notPanicking(func() error { return s.tryLearn(device{machine: machine}) }),
		errLearnPanic,
	)
	require.True(t, s.stillInDoubt(device{machine: machine}))
	require.NoError(t, s.tryLearn(device{machine: machine}))
	assert.Len(t, s.Snapshot().profiles(machine), 1)
}

// TestEveryStoredFieldOfALoginIsTakenOver fails for a stored node field that a
// login could change and memory would not get. A login that is read from the row
// later goes the same way.
func TestEveryStoredFieldOfALoginIsTakenOver(t *testing.T) {
	t.Parallel()

	unchanged := map[string]string{
		"ID":                 "names the node",
		"MachineKey":         "names the device",
		"IPv4":               "the node keeps it",
		"IPv6":               "the node keeps it",
		"LastControlAddress": "a map request's",
		"CreatedAt":          "the first login's",
		"UpdatedAt":          "the database's own",
		"DeletedAt":          "unused",
	}

	s, err := NewState(
		t.Context(),
		persistTestConfig(filepath.Join(t.TempDir(), "db.sqlite")),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	at := func(d time.Duration) *time.Time { return new(time.Unix(0, 0).Add(d)) }
	prior := &types.Node{
		ID:       1,
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "old"},
		Hostname: "old", GivenName: "old",
		Tags:     types.Strings{"tag:old"},
		LastSeen: at(1), Expiry: at(1),
		AskRefused: true, // which a login ends
	}
	routes := types.Prefixes{netip.MustParsePrefix("10.0.0.0/24")}
	candidate := &types.Node{
		ID:              1,
		NodeKey:         key.NewNode().Public(),
		DiscoKey:        key.NewDisco().Public(),
		Endpoints:       types.AddrPorts{netip.MustParseAddrPort("192.0.2.1:1")},
		Hostinfo:        &tailcfg.Hostinfo{Hostname: "new"},
		Hostname:        "new",
		GivenName:       "new",
		UserID:          new(uint(1)),
		User:            &types.User{Name: "alice"},
		RegisterMethod:  "oidc",
		CreatedByUserID: new(uint(1)),
		AuthKeyID:       new(uint64(1)),
		AuthKey:         &types.JoinKey{ID: 1},
		Ephemeral:       true,
		Approved:        true,
		Expiry:          at(2),
		LastSeen:        at(2), KeyExpiryDisabled: true,
		ApprovedRoutes: routes, AutoApprovedRoutes: routes,
	}
	candidate.User.ID = 1

	answered := prior.Clone()
	s.registered(prior, candidate)(answered)

	for f := range reflect.TypeFor[types.Node]().Fields() {
		if f.Tag.Get("gorm") == "-" || unchanged[f.Name] != "" {
			continue
		}

		field := func(n *types.Node) any {
			return reflect.ValueOf(n).Elem().FieldByIndex(f.Index).Interface()
		}

		require.NotEqual(
			t,
			field(prior),
			field(candidate),
			"%s: have the login of this test change it, or say why none does",
			f.Name,
		)
		assert.Equal(t, field(candidate), field(answered), f.Name)
	}
}

// lostCommitLogins logs devices of user in on s.
type lostCommitLogins struct {
	t    *testing.T
	s    *State
	user *types.User
}

func (l lostCommitLogins) key(reusable bool) string {
	l.t.Helper()

	return l.keyFrom(db.NewPreAuthKey{Reusable: reusable})
}

// keyFrom is a key like k of the user.
func (l lostCommitLogins) keyFrom(k db.NewPreAuthKey) string {
	l.t.Helper()

	k.User = l.user.TypedID()

	_, pak, err := l.s.CreateAuthKeyIf(k, func(TagPolicy) error { return nil })
	require.NoError(l.t, err)

	return pak.Key
}

// join logs machine in with a new node key, as a client does on every try.
func (l lostCommitLogins) join(
	machine key.MachinePublic,
	authKey string,
) (types.NodeView, error) {
	node, err := l.s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			NodeKey:  key.NewNode().Public(),
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: authKey},
			Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
		},
		machine,
	)

	return node, err
}

func (l lostCommitLogins) browser(machine key.MachinePublic, tags ...string) error {
	l.t.Helper()

	id := types.MustAuthID()
	require.NoError(l.t, l.s.SetAuthCacheEntry(
		id,
		types.NewRegisterAuthRequest(&types.RegistrationData{
			MachineKey: machine,
			NodeKey:    key.NewNode().Public(),
			Hostname:   "device",
			Hostinfo:   &tailcfg.Hostinfo{Hostname: "device", RequestTags: tags},
		}),
	))

	_, err := l.s.HandleNodeFromAuthPath(id, types.UserID(l.user.ID), nil, "oidc")

	return err
}

// TestLostCommitKeepsServerAndRowsAlike: what the server holds in memory is
// what its rows hold after each write that stores the row first, though the
// answer to its COMMIT got lost.
func TestLostCommitKeepsServerAndRowsAlike(t *testing.T) {
	s, p, _ := lostCommitState(t, nil)
	user := s.CreateUserForTest("alice")
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	l := lostCommitLogins{t: t, s: s, user: user}
	first, second := key.NewMachine().Public(), key.NewMachine().Public()
	single, again := l.key(false), l.key(false)

	// The device of the logins with a key, 0 if the server missed it.
	id := func() types.NodeID {
		for _, n := range s.ListNodes().All() {
			if n.MachineKey() == first {
				return n.ID()
			}
		}

		return 0
	}

	for _, tt := range []struct {
		name  string
		write func() error
	}{
		{
			"join-with-key",
			func() error { _, err := l.join(first, single); return err },
		},
		{
			"join-in-browser",
			func() error { return l.browser(second) },
		},
		{
			"login-with-key",
			func() error { _, err := l.join(first, again); return err },
		},
		{
			"login-in-browser",
			func() error { return l.browser(second) },
		},
		{
			"withdraw-approval",
			func() error {
				_, err := s.SetNodeApproval(id(), "", false)

				return err
			},
		},
		{
			"rename-user",
			func() error {
				_, err := s.RenameUser(types.UserID(user.ID), "alicia")

				return err
			},
		},
		{
			"create-user",
			func() error {
				_, err := s.CreateUser(types.User{Name: "bobby"})

				return err
			},
		},
		{
			"create-local-user",
			func() error {
				_, err := s.CreateLocalUser(types.User{Name: "carol"})

				return err
			},
		},
		{
			"delete-node",
			func() error { return s.DeleteNodeIf(id(), "") },
		},
		{
			"delete-user",
			func() error {
				_, err := s.DeleteUserIf(types.UserID(user.ID), true, false, "")

				return err
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p.fault(commitFault{})

			err := tt.write()

			require.True(t, p.happened(), "no COMMIT was lost")
			require.NoError(t, err)

			rows, err := s.db.ListNodes()
			require.NoError(t, err)

			stored := make([]string, 0, len(rows))
			for _, n := range rows {
				stored = append(stored, lostCommitNode(n.View()))
			}

			held := make([]string, 0, len(rows))
			for _, n := range s.ListNodes().All() {
				held = append(held, lostCommitNode(n))
			}

			slices.Sort(stored)
			slices.Sort(held)
			assert.Equal(t, stored, held)
		})
	}
}

func lostCommitNode(n types.NodeView) string {
	owner := ""
	if n.User().Valid() {
		owner = n.User().Name()
	}

	return fmt.Sprint(
		n.ID(),
		" ",
		n.NodeKey(),
		" ",
		n.IPs(),
		" approved=",
		n.Approved(),
		" ",
		owner,
	)
}

// TestLostCommitLeavesNoSharedAddress: a node whose row is stored though its
// login failed keeps its addresses. With another node on one of them the server
// would not start again.
func TestLostCommitLeavesNoSharedAddress(t *testing.T) {
	t.Parallel()

	for name, fault := range map[string]commitFault{
		"answer-lost":   {},
		"database-gone": {down: true},
		"cannot-tell":   {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Two addresses, so that a freed one is given out next.
			s, p, cfg := lostCommitState(t, func(cfg *types.Config) {
				cfg.Prefixes.V4 = new(netip.MustParsePrefix("100.64.0.0/30"))
			})
			if name == "cannot-tell" {
				s = withoutCommitStatus(t, s, cfg)
			}

			l := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			authKey, machine := l.key(true), key.NewMachine().Public()

			p.fault(fault)

			_, err := l.join(machine, authKey)

			require.True(t, p.happened())
			assert.Equal(t, name != "answer-lost", errorIsUnknown(err), "%v", err)
			p.reach(true)

			// The client tries again, and another device joins.
			_, _ = l.join(machine, authKey)
			_, _ = l.join(key.NewMachine().Public(), authKey)

			require.NoError(t, s.Close())

			s, err = NewState(t.Context(), cfg)
			require.NoError(t, err)
			require.NoError(t, s.Close())
		})
	}
}

// TestUnknownWriteOfAUserHoldsOthers: while the write of a user may be stored, no other
// is checked against users that lack it, or writes back what it replaced.
func TestUnknownWriteOfAUserHoldsOthers(t *testing.T) {
	t.Parallel()

	const email = "new@example.com"

	s, p, alice, _ := doubtfulState(t)
	id := types.UserID(alice.user.ID)
	setEmail := func(u *types.User) error {
		u.Email = email

		return nil
	}
	setDisplay := func(u *types.User) error {
		u.DisplayName = "Alice"

		return nil
	}

	lands := make(chan struct{})
	p.fault(commitFault{lands: lands})

	_, err := s.UpdateUser(id, setEmail)
	require.True(t, errorIsUnknown(err), "%v", err)

	_, err = s.CreateLocalUser(types.User{Name: "carol", Email: email})
	require.ErrorIs(t, err, ErrUserUnsure)
	_, err = s.UpdateUser(id, setDisplay)
	require.ErrorIs(t, err, ErrUserUnsure)

	close(lands)

	require.Eventually(t, func() bool {
		_, err = s.UpdateUser(id, setDisplay)

		return !errors.Is(err, ErrUserUnsure)
	}, 20*time.Second, 10*time.Millisecond)
	require.NoError(t, err)

	_, err = s.CreateLocalUser(types.User{Name: "carol", Email: email})
	require.ErrorIs(t, err, db.ErrUserEmailTaken)

	stored, err := s.GetUserByID(id)
	require.NoError(t, err)
	assert.Equal(t, email, stored.Email)
	assert.Equal(t, "Alice", stored.DisplayName)
}

// TestAHeldCommitLands: PostgreSQL does not take back a COMMIT that the proxy holds, for a
// cancel request of the client whose connection broke, nor for the wait.
func TestAHeldCommitLands(t *testing.T) {
	t.Parallel()

	s, p, cfg := lostCommitState(t, nil)

	lands, over := make(chan struct{}), make(chan struct{})
	defer close(over)

	p.fault(commitFault{lands: lands})

	_, err := db.Write(s.db.DB, func(tx *gorm.DB) (struct{}, error) {
		return struct{}{}, errors.Join(
			tx.Exec("SET LOCAL idle_in_transaction_session_timeout = '1s'").Error,
			tx.Exec(slowCommit("500 ms")).Error,
			tx.Create(&types.User{Name: "held"}).Error,
		)
	})
	require.True(t, errorIsUnknown(err), "%v", err)

	pg := cfg.Database.Postgres
	proxy := net.JoinHostPort(pg.Host, strconv.Itoa(pg.Port))

	p.mu.Lock()
	broken := slices.Collect(maps.Keys(p.broken))
	p.mu.Unlock()

	require.Len(t, broken, 1)
	require.Len(t, broken[0], sessionKeyLen)

	go cancels(proxy, broken[0], over)

	// The question what became of it takes longer than the limit.
	close(lands)

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var users int64

		assert.NoError(c, s.db.DB.Model(&types.User{}).
			Where("name = ?", "held").
			Count(&users).Error)
		assert.Equal(c, int64(1), users)
	}, 5*time.Second, 10*time.Millisecond)
}
