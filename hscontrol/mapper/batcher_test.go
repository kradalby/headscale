package mapper

import (
	"errors"
	"fmt"
	"runtime"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

func TestMapSessionOverlapLimitConcurrent(t *testing.T) {
	h := NewHub()
	defer h.Close()

	const attempts = 64

	var (
		stops atomic.Int32
		wg    sync.WaitGroup
	)
	for range attempts {
		wg.Go(func() { require.NotNil(t, h.Join(1, func() { stops.Add(1) })) })
	}

	wg.Wait()
	require.Equal(t, maxConcurrentMapSessionsPerNode, h.Connected()[1])
	require.EqualValues(t, attempts-maxConcurrentMapSessionsPerNode, stops.Load())
}

func TestEvictedSessionLeavesPeerTrackingAlone(t *testing.T) {
	cfg, s, ids := streamTestState(t, ownUserOnly)

	h := NewHub()
	defer h.Close()

	stopped := make(chan struct{})
	oldSession := h.Join(ids[0], func() { close(stopped) })
	old := NewStream(cfg, h, ids[0], capVer)
	old.Attach(oldSession)
	stale, err := old.Initial(s.Snapshot())
	require.NoError(t, err)
	require.False(t, mentions(stale, ids[2]))

	_, err = s.SetPolicy(
		[]byte(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`),
	)
	require.NoError(t, err)

	for range maxConcurrentMapSessionsPerNode {
		sess := h.Join(ids[0], func() {})
		newer := NewStream(cfg, h, ids[0], capVer)
		newer.Attach(sess)
		full, err := newer.Initial(s.Snapshot())
		require.NoError(t, err)
		require.True(t, mentions(full, ids[2]))
		newer.Delivered()
	}

	select {
	case <-stopped:
	default:
		t.Fatal("oldest session was not stopped")
	}

	old.Delivered()
	require.Contains(t, h.lastPeers(ids[0]), ids[2])
	require.True(
		t,
		h.Leave(oldSession),
		"releasing an evicted session leaves surviving streams connected",
	)
	require.Equal(t, maxConcurrentMapSessionsPerNode, h.Connected()[ids[0]])
}

func TestOlderInitialMapLeavesNewerStreamsPeers(t *testing.T) {
	for _, oldConstructedFirst := range []bool{true, false} {
		name := "old snapshot rendered after newer history"
		if oldConstructedFirst {
			name = "old initial write parked before newer delivery"
		}

		t.Run(name, func(t *testing.T) {
			cfg, s, ids := streamTestState(t, ownUserOnly)

			h := NewHub()
			defer h.Close()

			snap := s.Snapshot()
			old := NewStream(cfg, h, ids[0], capVer)
			old.Attach(h.Join(ids[0], func() {}))

			var (
				stale []*tailcfg.MapResponse
				err   error
			)

			written := make(chan []*tailcfg.MapResponse)
			finished := make(chan struct{})

			if oldConstructedFirst {
				stale, err = old.Initial(snap)
				require.NoError(t, err)

				go func() { written <- stale; old.Delivered(); close(finished) }()
			}

			_, err = s.SetPolicy(
				[]byte(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`),
			)
			require.NoError(t, err)

			newer := NewStream(cfg, h, ids[0], capVer)
			newer.Attach(h.Join(ids[0], func() {}))
			fresh, err := newer.Initial(s.Snapshot())
			require.NoError(t, err)
			require.True(t, mentions(fresh, ids[2]))
			newer.Delivered()

			if oldConstructedFirst {
				stale = <-written

				<-finished
			} else {
				stale, err = old.Initial(snap)
				require.NoError(t, err)
				old.Delivered()
			}

			if oldConstructedFirst {
				require.False(t, mentions(stale, ids[2]))
			} else {
				require.True(
					t,
					mentions(stale, ids[2]),
					"obsolete initial snapshot refreshes consistently with newer history",
				)
			}

			for _, resp := range stale {
				require.NotContains(t, resp.PeersRemoved, ids[2].NodeID())
			}

			require.Contains(
				t,
				h.lastPeers(ids[0]),
				ids[2],
				"late old delivery must not roll shared history back",
			)

			update, err := old.Update(s.Snapshot())
			require.NoError(t, err)

			if oldConstructedFirst {
				require.True(
					t,
					mentions(update, ids[2]),
					"older stream catches up to the newer peer set",
				)
			} else {
				require.Empty(t, update)
			}

			old.Delivered()

			quiet, err := newer.Update(s.Snapshot())
			require.NoError(t, err)
			require.Empty(
				t,
				quiet,
				"old stream completion must not subtract newer stream peers",
			)
		})
	}
}

func TestNodeDeletedWhileChangesPending(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")

	h := NewHub()
	defer h.Close()

	h.Watch(s)

	stopped := make(chan struct{})
	sess := h.Join(ids[0], func() { close(stopped) })
	st := NewStream(cfg, h, ids[0], capVer)
	st.Attach(sess)
	_, err := st.Initial(s.Snapshot())
	require.NoError(t, err)
	_, err = s.RenameNode(ids[1], "pending")
	require.NoError(t, err)
	require.NoError(t, s.DeleteNode(mustNode(t, s, ids[0])))

	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("deleted node's parked stream was not stopped")
	}

	out, err := st.Update(s.Snapshot())
	require.ErrorIs(t, err, ErrNodeGone)
	require.Nil(t, out)
	st.Delivered()
	require.False(
		t,
		h.HasPeerHistoryForTest(ids[0]),
		"late completion cannot resurrect deleted peer history",
	)
}

func TestDeleteWhileInitialMapInFlight(t *testing.T) {
	for _, policyChange := range []bool{true, false} {
		name := "removal_only"
		if policyChange {
			name = "with_policy_change"
		}

		t.Run(name, func(t *testing.T) {
			cfg, s, ids := streamTestState(t, "")

			h := NewHub()
			defer h.Close()

			st := NewStream(cfg, h, ids[0], capVer)
			st.Attach(h.Join(ids[0], func() {}))
			initial, err := st.Initial(s.Snapshot())
			require.NoError(t, err)
			require.Contains(t, peerSet(initial[0]), ids[2].NodeID())
			// The initial has rendered, but its delivery cannot finish until
			// the receiver below accepts it after the peer is deleted.
			written := make(chan []*tailcfg.MapResponse)
			finished := make(chan struct{})

			go func() {
				written <- initial

				st.Delivered()
				close(finished)
			}()

			require.NoError(t, s.DeleteNode(mustNode(t, s, ids[2])))

			if policyChange {
				before := s.Snapshot().PolicyRev()
				_, err = s.SetPolicy([]byte(ownUserOnly))
				require.NoError(t, err)
				require.NotEqual(t, before, s.Snapshot().PolicyRev())
			}

			old := <-written

			<-finished
			require.NotNil(t, old[0].Node, "first delivered frame is the old initial")
			require.Contains(
				t,
				peerSet(old[0]),
				ids[2].NodeID(),
				"old initial predates peer deletion",
			)

			out, err := st.Update(s.Snapshot())
			require.NoError(t, err)
			require.NotEmpty(t, out)
			require.Equal(
				t,
				[]tailcfg.NodeID{ids[2].NodeID()},
				out[0].PeersRemoved,
				"same session must explicitly remove the peer exposed by the blocked initial",
			)

			client := newModelClient(old[0])
			for _, response := range out {
				client.apply(response)
			}

			require.NotContains(t, client.peers, ids[2].NodeID())
		})
	}

	// Deleting self independently stops the stream and discards its history.
	cfg, s, ids := streamTestState(t, "")

	h := NewHub()
	defer h.Close()

	st := NewStream(cfg, h, ids[0], capVer)
	st.Attach(h.Join(ids[0], func() {}))
	_, err := st.Initial(s.Snapshot())
	require.NoError(t, err)
	require.NoError(t, s.DeleteNode(mustNode(t, s, ids[0])))
	h.forget(ids[0])
	st.Delivered()
	require.False(t, h.HasPeerHistoryForTest(ids[0]))

	out, err := st.Update(s.Snapshot())
	require.ErrorIs(t, err, ErrNodeGone)
	require.Empty(t, out)
}

func TestSelfSentOnlyWhenChanged(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")
	st := NewStream(cfg, NewHub(), ids[0], capVer)
	_, err := st.Initial(s.Snapshot())
	require.NoError(t, err)
	s.Connect(ids[1])
	out, err := st.Update(s.Snapshot())
	require.NoError(t, err)
	require.NotEmpty(t, out)

	for _, resp := range out {
		require.Nil(t, resp.Node, "unchanged self is stripped from peer updates")
	}

	_, err = s.RenameNode(ids[0], "self-renamed")
	require.NoError(t, err)
	out, err = st.Update(s.Snapshot())
	require.NoError(t, err)
	require.Len(t, out, 1)
	require.Equal(t, "self-renamed.headscale.test.", out[0].Node.Name)
	out, err = st.Update(s.Snapshot())
	require.NoError(t, err)
	require.Empty(t, out)

	_, err = s.RenameNode(ids[0], "self-renamed-again")
	require.NoError(t, err)

	newer := NewStream(cfg, st.hub, ids[0], capVer)
	first, err := newer.Initial(s.Snapshot())
	require.NoError(t, err)
	require.Equal(t, "self-renamed-again.headscale.test.", first[0].Node.Name)
	newer.Delivered()

	olderUpdate, err := st.Update(s.Snapshot())
	require.NoError(t, err)
	require.Len(t, olderUpdate, 1)
	require.NotNil(t, olderUpdate[0].Node, "older stream still holds the first rename")
	require.Equal(t, first[0].Node.Name, olderUpdate[0].Node.Name)

	newerUpdate, err := newer.Update(s.Snapshot())
	require.NoError(t, err)
	require.Empty(t, newerUpdate, "new stream already holds the second rename")
}

func TestSSHPolicyEmptyOnWire(t *testing.T) {
	const withSSH = `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}],"ssh":[{"action":"accept","src":["u1@"],"dst":["autogroup:self"],"users":["root"]}]}`

	for _, revoke := range []bool{false, true} {
		name := "no ssh rules"

		policy := ""
		if revoke {
			name, policy = "rules revoked", withSSH
		}

		t.Run(name, func(t *testing.T) {
			cfg, s, ids := streamTestState(t, policy)
			st := NewStream(cfg, NewHub(), ids[0], capVer)
			out, err := st.Initial(s.Snapshot())
			require.NoError(t, err)

			if revoke {
				require.NotEmpty(t, out[0].SSHPolicy.Rules)
				st.Delivered()

				_, err = s.SetPolicy(
					[]byte(
						`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}],"ssh":[]}`,
					),
				)
				require.NoError(t, err)
				out, err = st.Update(s.Snapshot())
				require.NoError(t, err)
			}

			require.Len(t, out, 1)
			require.NotNil(t, out[0].SSHPolicy)
			require.NotNil(t, out[0].SSHPolicy.Rules)
			wire, err := Marshal(out[0])
			require.NoError(t, err)
			require.Contains(t, string(wire), `"SSHPolicy":{"rules":[]}`)

			fresh, err := NewStream(cfg, NewHub(), ids[0], capVer).Initial(s.Snapshot())
			require.NoError(t, err)
			wire, err = Marshal(fresh[0])
			require.NoError(t, err)
			require.Contains(t, string(wire), `"SSHPolicy":{"rules":[]}`)
		})
	}
}

func TestSSHPolicySentOnlyWhenChanged(t *testing.T) {
	cfg, s, ids := streamTestState(
		t,
		`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}],"ssh":[{"action":"accept","src":["u1@"],"dst":["autogroup:self"],"users":["root"]}]}`,
	)
	st := NewStream(cfg, NewHub(), ids[0], capVer)
	initial, err := st.Initial(s.Snapshot())
	require.NoError(t, err)
	require.NotNil(t, initial[0].SSHPolicy)
	s.Connect(ids[1])
	out, err := st.Update(s.Snapshot())
	require.NoError(t, err)

	for _, resp := range out {
		require.Nil(t, resp.SSHPolicy)
	}

	_, err = s.SetPolicy(
		[]byte(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}],"ssh":[]}`),
	)
	require.NoError(t, err)
	out, err = st.Update(s.Snapshot())
	require.NoError(t, err)
	require.Len(t, out, 1)
	require.NotNil(t, out[0].SSHPolicy, "revocation must clear the old SSH rules")
	require.Empty(t, out[0].SSHPolicy.Rules)
}

func TestInvisiblePeerChangeSendsNoFrame(t *testing.T) {
	cfg, s, ids := streamTestState(t, ownUserOnly)
	st := NewStream(cfg, NewHub(), ids[0], capVer)
	_, err := st.Initial(s.Snapshot())
	require.NoError(t, err)
	s.Connect(ids[2])
	_, err = s.RenameNode(ids[2], "hidden-change")
	require.NoError(t, err)
	out, err := st.Update(s.Snapshot())
	require.NoError(t, err)
	require.Empty(t, out)
}

// stopAtTB is the test object of a setup that [stopEach] stops: it keeps
// the cleanups to run them itself as the test's end would, and records each
// failure the setup reports.
type stopAtTB struct {
	testing.TB

	cleanups []func()
	failure  []string
}

func (s *stopAtTB) Helper() {}

func (s *stopAtTB) Cleanup(f func()) { s.cleanups = append(s.cleanups, f) }

func (s *stopAtTB) Errorf(format string, args ...any) {
	s.failure = append(s.failure, fmt.Sprintf(format, args...))
}

func (s *stopAtTB) Fatalf(format string, args ...any) {
	s.Errorf(format, args...)
	runtime.Goexit()
}

func (s *stopAtTB) FailNow() {
	if len(s.failure) == 0 {
		s.failure = append(s.failure, "FailNow")
	}

	runtime.Goexit()
}

// errSetupNeverDone: the setup made more parts than [stopMarks].
var errSetupNeverDone = errors.New("the setup did not finish")

// stopMarks bounds the walk if setup cannot finish.
const stopMarks = 50

// stopEach runs setup once stopped just before each part it makes, and once
// in full. The stop comes from the making of a part, not from where the
// setup registers a close, so a close registered late leaves its part open
// at the next stop. After each run it runs the registered cleanups; a
// failure the setup reported ends the walk with its own message, and
// otherwise nothing started by the setup may still be running.
func stopEach(t *testing.T, setup func(tb testing.TB, before func(part string))) error {
	t.Helper()

	for n := 1; n <= stopMarks; n++ {
		tb := &stopAtTB{TB: t}

		var (
			gid      string
			parts    int
			finished bool
			done     = make(chan struct{})
		)

		go func() {
			defer close(done)

			buf := make([]byte, 64)
			gid = strings.Fields(string(buf[:runtime.Stack(buf, false)]))[1]

			setup(tb, func(string) {
				parts++
				if parts == n {
					runtime.Goexit()
				}
			})

			finished = true
		}()

		<-done

		for _, f := range slices.Backward(tb.cleanups) {
			f()
		}

		if len(tb.failure) > 0 {
			//nolint:err113
			return fmt.Errorf("the setup failed: %s", strings.Join(tb.failure, "; "))
		}

		left := func() []string {
			var buf strings.Builder

			require.NoError(t, pprof.Lookup("goroutine").WriteTo(&buf, 2))

			var left []string

			for g := range strings.SplitSeq(buf.String(), "\n\n") {
				if strings.Contains(g, " in goroutine "+gid+"\n") {
					left = append(left, g)
				}
			}

			return left
		}

		if !assert.Eventually(
			t,
			func() bool { return len(left()) == 0 },
			5*time.Second,
			10*time.Millisecond,
			"stopped before part %d: still running: %v",
			n,
			left(),
		) {
			return nil
		}

		if finished {
			return nil
		}
	}

	return fmt.Errorf("%w within %d parts", errSetupNeverDone, stopMarks)
}

// TestStopEachReportsTheSetup: a setup that fails for a reason of its own,
// once or every time, fatally or not, ends the walk at once with that
// reason, after the cleanups it registered have run; one that never
// finishes ends it at the bound.
func TestStopEachReportsTheSetup(t *testing.T) {
	// openDB opens a database, at a path that is a directory when fail says
	// so for this open, so SQLite really refuses it.
	var opens int

	openDB := func(tb testing.TB, fail func(open int) bool) error {
		tb.Helper()

		opens++

		path := tb.TempDir()
		if !fail(opens) {
			path += "/headscale.db"
		}

		database, err := db.NewHeadscaleDatabaseShared(t.Context(), &types.Config{
			Database: types.DatabaseConfig{
				Type:   types.DatabaseSqlite,
				Sqlite: types.SqliteConfig{Path: path, WriteAheadLog: true},
			},
		})
		if err != nil {
			return err
		}

		tb.Cleanup(func() { _ = database.Close() })

		return nil
	}

	for _, tt := range []struct {
		name  string
		fails func(open int) bool
		check func(tb testing.TB, err error)
		want  string
	}{
		{
			name:  "the first open fails",
			fails: func(open int) bool { return open == 1 },
			check: func(tb testing.TB, err error) {
				tb.Helper()

				if err != nil {
					tb.Fatalf("setting up database: %s", err)
				}
			},
			want: "the setup failed: setting up database: unable to open database file",
		},
		{
			name:  "every open fails",
			fails: func(int) bool { return true },
			check: func(tb testing.TB, err error) {
				tb.Helper()

				if err != nil {
					tb.Fatalf("setting up database: %s", err)
				}
			},
			want: "the setup failed: setting up database: unable to open database file",
		},
		{
			name:  "a require fails",
			fails: func(int) bool { return true },
			check: func(tb testing.TB, err error) {
				tb.Helper()

				require.NoError(tb, err, "opening the database")
			},
			want: "opening the database",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var registered, cleaned int

			opens = 0

			err := stopEach(t, func(tb testing.TB, before func(string)) {
				tb.Helper()

				registered++

				tb.Cleanup(func() { cleaned++ })
				before("database")
				tt.check(tb, openDB(tb, tt.fails))
			})
			require.ErrorContains(t, err, tt.want)
			assert.Equal(
				t,
				registered,
				cleaned,
				"every run's cleanups ran, the failed one's too",
			)
		})
	}

	t.Run("a check that fails, then a stop", func(t *testing.T) {
		var cleaned int

		err := stopEach(t, func(tb testing.TB, before func(string)) {
			tb.Helper()

			tb.Cleanup(func() { cleaned++ })
			tb.Errorf("a check that failed")
			before("state")
		})
		require.EqualError(t, err, "the setup failed: a check that failed")
		assert.Equal(t, 1, cleaned, "one run, and its cleanup ran")
	})

	t.Run("a setup that never finishes", func(t *testing.T) {
		err := stopEach(t, func(tb testing.TB, before func(string)) {
			tb.Helper()

			for {
				before("part")
			}
		})
		require.ErrorIs(t, err, errSetupNeverDone)
	})
}
