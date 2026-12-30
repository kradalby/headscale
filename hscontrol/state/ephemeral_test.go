package state

import (
	"bytes"
	"database/sql"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestEphemeralNodeDeleteWithConcurrentUpdate races UpdateNode against
// DeleteNode, as UpdateNodeFromMapRequest races an ephemeral node's logout.
// Whichever commits first, the node ends deleted: an update never re-inserts
// a node, and one that runs after the delete reports the node gone.
func TestEphemeralNodeDeleteWithConcurrentUpdate(t *testing.T) {
	for i := range 20 {
		id := types.NodeID(i + 1) //nolint:gosec // small test ids
		node := createTestNode(id, 1, "test-user", "test-node")
		w := newTestWorld(t)

		resultNode := w.PutNode(node)
		require.True(t, resultNode.Valid(), "initial PutNode should return valid node")

		retrievedNode, found := w.snapshot().GetNode(id)
		require.True(t, found)
		require.Equal(t, node.ID, retrievedNode.ID())

		var (
			wg      sync.WaitGroup
			updated types.NodeView
			ok      bool
		)

		start := make(chan struct{})

		wg.Go(func() {
			<-start

			updated, ok = w.UpdateNode(
				id,
				func(n *types.Node) { n.LastSeen = new(time.Now()) },
			)
		})
		wg.Go(func() {
			<-start

			w.DeleteNode(id)
		})
		close(start)
		wg.Wait()

		_, found = w.snapshot().GetNode(id)
		require.False(t, found, "node must stay deleted")
		require.Equal(
			t,
			ok,
			updated.Valid(),
			"UpdateNode must report the node it wrote, or none",
		)
	}
}

// registerEphemeralNode registers a node with an ephemeral pre-auth key, as
// a container joining with one does.
func registerEphemeralNode(t *testing.T, s *State, hostname string) types.NodeView {
	t.Helper()

	user, err := s.GetUserByName("persist-user")
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, true, nil, nil)
	require.NoError(t, err)

	node, err := s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: hostname},
		},
		key.NewMachine().Public(),
	)
	require.NoError(t, err)
	require.True(t, node.IsEphemeral(), "precondition: node is ephemeral")

	return node
}

// registerPersistedNode registers a non-ephemeral node, for tests that need
// an ordinary persisted node besides the ephemeral one.
func registerPersistedNode(t *testing.T, s *State, hostname string) types.NodeView {
	t.Helper()

	user, err := s.GetUserByName("persist-user")
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	node, err := s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: hostname},
		},
		key.NewMachine().Public(),
	)
	require.NoError(t, err)

	return node
}

// stackContains reports whether any goroutine dump contains both want frames.
// The buffer grows until the whole dump fits, so a busy process cannot hide
// the target goroutine past the cut.
func stackContains(want ...string) bool {
	buf := make([]byte, 64<<10)

	n := runtime.Stack(buf, true)
	for n == len(buf) {
		buf = make([]byte, 2*len(buf))
		n = runtime.Stack(buf, true)
	}

	for g := range strings.SplitSeq(string(buf[:n]), "\n\n") {
		all := true
		for _, w := range want {
			all = all && strings.Contains(g, w)
		}

		if all {
			return true
		}
	}

	return false
}

// TestLifetimeDeletesShareBatchWithoutBlockingUnrelatedAdmission catches a
// global admission lock held across graph publication: independent deletes
// and admission must reach the next batch while an earlier commit is held.
func TestLifetimeDeletesShareBatchWithoutBlockingUnrelatedAdmission(t *testing.T) {
	for _, mode := range []string{"logout", "gc"} {
		t.Run(mode, func(t *testing.T) {
			_, s, id := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			a := registerEphemeralNode(t, s, "admission-a")
			b := registerEphemeralNode(t, s, "admission-b")
			before := s.Snapshot().s.Rev()

			entered, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })

			var wg sync.WaitGroup

			t.Cleanup(func() { unblock(); wg.Wait() })
			wg.Go(func() {
				s.world.update(func(*nodeEdit) { close(entered); <-release })
			})
			<-entered

			deleteNode := func(node types.NodeView) error {
				if mode == "logout" {
					_, err := s.LogoutNode(node, new(time.Now().Add(-time.Hour)))

					return err
				}

				_, err := s.DeleteEphemeralNode(node.ID())

				return err
			}
			queued := func() int {
				s.world.writeMu.Lock()
				defer s.world.writeMu.Unlock()

				return len(s.world.writes)
			}

			deletedA, deletedB := make(chan error, 1), make(chan error, 1)
			connected := make(chan uint64, 1)

			wg.Go(func() { deletedA <- deleteNode(a) })
			require.Eventually(
				t,
				func() bool { return queued() == 1 },
				5*time.Second,
				time.Millisecond,
				"first delete must reach graph publication",
			)

			wg.Go(func() { connected <- s.Connect(id) })
			wg.Go(func() { deletedB <- deleteNode(b) })
			require.Eventually(
				t,
				func() bool { return queued() == 3 },
				5*time.Second,
				time.Millisecond,
				"unrelated admission and deletion must join the pending graph batch",
			)

			unblock()
			wg.Wait()
			require.NoError(t, <-deletedA)
			require.NoError(t, <-deletedB)
			require.NotZero(t, <-connected)
			requireNodeGone(t, s, a.ID())
			requireNodeGone(t, s, b.ID())
			assert.Equal(
				t,
				before+1,
				s.Snapshot().s.Rev(),
				"both deletes and admission must share one commit",
			)
		})
	}
}

// TestGCWaitingOnSessionsKeepsTheControlPlaneRunning pins the lock order of
// DeleteEphemeralNode: a Connect whose world write queues behind a held batch
// keeps that node's admission lock, and the GC delete waiting on session admission
// must not be holding a row lock while it waits — or every persist, expiry and
// registration in the tailnet stalls behind one inactivity timer.
func TestGCWaitingOnSessionsKeepsTheControlPlaneRunning(t *testing.T) {
	dbPath, s, _ := persistTestSetup(t)
	_ = dbPath

	t.Cleanup(func() { _ = s.Close() })

	eph := registerEphemeralNode(t, s, "gc-stall-target")
	require.Zero(
		t,
		eph.ActiveSessions(),
		"precondition: the ephemeral node has no session",
	)

	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })

	var wg sync.WaitGroup

	t.Cleanup(func() { unblock(); wg.Wait() })

	wg.Go(func() {
		s.world.update(func(*nodeEdit) { close(entered); <-release })
	})
	<-entered

	// A session queues its world write behind the held batch, holding
	// that node's admission lock while it waits.
	epoch := make(chan uint64, 1)

	wg.Go(func() { epoch <- s.Connect(eph.ID()) })

	require.Eventually(t, func() bool {
		s.world.writeMu.Lock()
		defer s.world.writeMu.Unlock()

		return len(s.world.writes) == 1
	}, 5*time.Second, time.Millisecond, "the session's world write must queue behind the held batch")

	gcDone := make(chan error, 1)

	wg.Go(func() {
		_, err := s.DeleteEphemeralNode(eph.ID())
		gcDone <- err
	})

	require.Eventually(t, func() bool {
		return stackContains("(*State).DeleteEphemeralNode(", "[sync.Mutex.Lock")
	}, 5*time.Second, time.Millisecond, "the GC must park on session admission")

	// While the GC waits, a same-node persist must complete: a row lock may
	// not be held across the wait.
	persistDone := make(chan error, 1)

	go func() {
		err := s.persistNode(eph)
		persistDone <- err
	}()

	select {
	case err := <-persistDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("a GC delete waiting on session admission stalled every persist")
	}

	unblock()
	wg.Wait()
	require.NoError(t, <-gcDone)
	require.NotZero(t, <-epoch, "the blocked session itself must still be admitted")

	live, ok := s.GetNodeByID(eph.ID())
	require.True(t, ok, "the GC must recheck and preserve the newly admitted session")
	assert.Equal(t, 1, live.ActiveSessions())
}

// TestEphemeralDeletePanicReleasesTheNodeRowLock pins that a panicking
// lifetime delete cannot leak its row lock: the row write is scoped with a
// deferred unlock, so a driver or callback panic leaves the control plane
// writable instead of wedging every registration and persist for the life
// of the process.
func TestEphemeralDeletePanicReleasesTheNodeRowLock(t *testing.T) {
	dbPath, s, id := persistTestSetup(t)
	_ = dbPath

	t.Cleanup(func() { _ = s.Close() })

	eph := registerEphemeralNode(t, s, "panic-delete-target")

	require.NoError(
		t,
		s.db.DB.Callback().
			Delete().
			Before("gorm:delete").
			Register("panic_gc_delete", func(tx *gorm.DB) {
				if tx.Statement.Table == "nodes" {
					panic("boom")
				}
			}),
	)
	t.Cleanup(func() { _ = s.db.DB.Callback().Delete().Remove("panic_gc_delete") })

	assert.Panics(t, func() { _, _ = s.DeleteEphemeralNode(eph.ID()) })

	live, ok := s.GetNodeByID(eph.ID())
	require.True(t, ok, "a failed delete must leave the node in memory")
	require.True(t, live.IsEphemeral())

	persistDone := make(chan error, 1)

	view, ok := s.GetNodeByID(id)
	require.True(t, ok)

	go func() {
		err := s.persistNode(view)
		persistDone <- err
	}()

	select {
	case err := <-persistDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("the panicking delete leaked its row lock; every write is wedged")
	}

	require.NotZero(
		t,
		s.Connect(eph.ID()),
		"same-node session admission must be released too",
	)
}

// TestLogoutDeletePanicReleasesSessionAdmission pins the same panic safety on
// the logout-driven delete: the ephemeral branch takes admission around
// DeleteNode, and a panicking row write must not leak it — leaked, every
// Connect for this node blocks for the life of the process.
func TestLogoutDeletePanicReleasesSessionAdmission(t *testing.T) {
	dbPath, s, _ := persistTestSetup(t)
	_ = dbPath

	t.Cleanup(func() { _ = s.Close() })

	eph := registerEphemeralNode(t, s, "logout-panic-target")

	require.NoError(
		t,
		s.db.DB.Callback().
			Delete().
			Before("gorm:delete").
			Register("panic_logout_delete", func(tx *gorm.DB) {
				if tx.Statement.Table == "nodes" {
					panic("boom")
				}
			}),
	)
	t.Cleanup(func() { _ = s.db.DB.Callback().Delete().Remove("panic_logout_delete") })

	assert.Panics(t, func() { _, _ = s.LogoutNode(eph, new(time.Now().Add(-time.Hour))) })

	live, ok := s.GetNodeByID(eph.ID())
	require.True(t, ok, "a failed logout delete must leave the node in memory")
	require.True(t, live.IsEphemeral())

	// Session admission must not be wedged by the leaked lock.
	connected := make(chan uint64, 1)

	go func() { connected <- s.Connect(eph.ID()) }()

	select {
	case epoch := <-connected:
		require.NotZero(t, epoch)
	case <-time.After(2 * time.Second):
		t.Fatal(
			"the panicking logout leaked admission; same-node session admission is wedged",
		)
	}
}

// TestLogoutEphemeralDeletionExcludesSessions pins that the logout-driven
// ephemeral delete excludes session admission for its whole length, as the
// GC delete does: a Connect arriving while the row is being deleted must
// either wait or find the node gone, never acquire a live epoch for a node
// the row no longer has.
func TestLogoutEphemeralDeletionExcludesSessions(t *testing.T) {
	dbPath, s, _ := persistTestSetup(t)
	_ = dbPath

	t.Cleanup(func() { _ = s.Close() })

	eph := registerEphemeralNode(t, s, "logout-exclude-target")

	sqlEntered, sqlRelease := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(sqlRelease) })

	defer unblock()

	require.NoError(
		t,
		s.db.DB.Callback().
			Delete().
			Before("gorm:delete").
			Register("pause_logout_delete", func(tx *gorm.DB) {
				if tx.Statement.Table == "nodes" {
					close(sqlEntered) //nolint:govet // single delete in the window
					<-sqlRelease
				}
			}),
	)
	t.Cleanup(func() { _ = s.db.DB.Callback().Delete().Remove("pause_logout_delete") })

	logoutDone := make(chan error, 1)

	go func() {
		_, err := s.LogoutNode(eph, new(time.Now().Add(-time.Hour)))
		logoutDone <- err
	}()

	<-sqlEntered

	epoch := make(chan uint64, 1)
	go func() { epoch <- s.Connect(eph.ID()) }()

	// While the delete is in flight, Connect must park on session
	// admission instead of acquiring the vanishing node.
	require.Eventually(t, func() bool {
		return stackContains("(*State).Connect(", "[sync.Mutex.Lock")
	}, 5*time.Second, time.Millisecond, "Connect must wait out the delete")

	unblock()
	require.NoError(t, <-logoutDone)
	assert.Zero(t, <-epoch, "admission released after the delete must find the node gone")
	requireNodeGone(t, s, eph.ID())
}

// TestLogoutAndGCTakeOwnersBeforeAdmission: an ephemeral logout and the GC
// of the same node must take ownersMu and admission in one order. With a
// user delete queued on ownersMu, a logout holding admission cannot get its
// read lock, and a GC holding the read lock cannot get admission: all three
// would hang for good. The test holds the node's row lock, as a persist in
// flight does, to stop the GC between its read lock and admission.
func TestLogoutAndGCTakeOwnersBeforeAdmission(t *testing.T) {
	_, s, _ := persistTestSetup(t)

	eph := registerEphemeralNode(t, s, "logout-gc-order")
	other := s.CreateUserForTest("logout-gc-other")

	unlockRow := sync.OnceFunc(s.rows.lock(eph.ID()))
	defer unlockRow()

	done := make(chan string, 3)

	go func() {
		_, _ = s.DeleteEphemeralNode(eph.ID())

		done <- "gc"
	}()

	require.Eventually(t, func() bool {
		return parkedIn("(*State).ephemeralDeleteCandidate", "sync.Mutex.Lock")
	}, 5*time.Second, time.Millisecond, "GC holds ownersMu and waits for the row")

	go func() {
		_, _ = s.DeleteUserIf(types.UserID(other.ID), false, false, "")

		done <- "delete user"
	}()

	require.Eventually(t, func() bool {
		return parkedIn("(*State).DeleteUserIf", "sync.RWMutex.Lock")
	}, 5*time.Second, time.Millisecond, "user delete queues on ownersMu")

	go func() {
		_, _ = s.LogoutNode(eph, new(time.Now().Add(-time.Hour)))

		done <- "logout"
	}()

	require.Eventually(t, func() bool {
		return parkedIn("(*State).LogoutNode", "sync.RWMutex.RLock")
	}, 5*time.Second, time.Millisecond, "logout waits behind the queued user delete")

	unlockRow()

	timeout := time.After(10 * time.Second)

	for range 3 {
		select {
		case <-done:
		case <-timeout:
			t.Fatal("deadlock: logout, ephemeral GC and user delete never finish")
		}
	}

	requireNodeGone(t, s, eph.ID())
}

// requireNodeGone asserts the node is absent from memory and the database.
func requireNodeGone(t *testing.T, s *State, id types.NodeID) {
	t.Helper()

	_, ok := s.GetNodeByID(id)
	require.False(t, ok, "node must be gone from memory")

	_, err := s.db.GetNodeByID(id)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound, "node must be gone from the database")
}

// TestPersistNodeToDBPreventsRaceCondition persists a view taken before the
// node left memory. persistNode re-reads memory and must refuse, so a stale
// caller cannot write a node memory no longer holds.
func TestPersistNodeToDBPreventsRaceCondition(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	updated, ok := s.world.UpdateNode(nodeID, func(n *types.Node) {
		n.Hostname = "renamed-before-delete"
	})
	require.True(t, ok)
	require.True(t, updated.Valid(), "UpdateNode should return valid node")

	s.world.DeleteNode(nodeID)

	err := s.persistNode(updated)
	require.ErrorIs(t, err, ErrNodeNotInNodeStore)

	row, err := s.db.GetNodeByID(nodeID)
	require.NoError(t, err)
	assert.NotEqual(
		t,
		"renamed-before-delete",
		row.Hostname,
		"the stale view must not be written",
	)
}

// TestPersistNodeToDBChecksMemoryBeforePersist persists a view of an
// ephemeral node taken before its logout deleted it. The deleted row must
// not come back.
func TestPersistNodeToDBChecksMemoryBeforePersist(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node := registerEphemeralNode(t, s, "ephemeral-node")

	stale, ok := s.world.UpdateNode(
		node.ID(),
		func(n *types.Node) { n.LastSeen = new(time.Now()) },
	)
	require.True(t, ok)
	require.True(t, stale.Valid(), "updated node should be valid")

	require.NoError(t, s.DeleteNode(stale))
	assert.True(t, stale.Valid(), "UpdateNode returned a valid node view")

	err := s.persistNode(stale)
	require.ErrorIs(t, err, ErrNodeNotInNodeStore)
	requireNodeGone(t, s, node.ID())
}

// TestEphemeralNodeLogoutRaceCondition races a map request against the
// logout of an ephemeral node. Persisting the map request after the logout
// would re-insert the node the logout deleted.
func TestEphemeralNodeLogoutRaceCondition(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	for range 10 {
		node := registerEphemeralNode(t, s, "ephemeral-node")

		req := tailcfg.MapRequest{
			NodeKey:   node.NodeKey(),
			Endpoints: []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:41641")},
			Hostinfo:  &tailcfg.Hostinfo{Hostname: "ephemeral-node"},
		}

		var (
			wg        sync.WaitGroup
			deleteErr error
		)

		start := make(chan struct{})

		wg.Go(func() {
			<-start

			// Fails when the logout won; either order is fine.
			_ = s.UpdateNodeFromMapRequest(t.Context(), node.ID(), req)
		})
		wg.Go(func() {
			<-start

			deleteErr = s.DeleteNode(node)
		})
		close(start)
		wg.Wait()

		require.NoError(t, deleteErr)
		requireNodeGone(t, s, node.ID())
	}
}

// TestUpdateNodeFromMapRequestEphemeralLogoutSequence delivers a map request
// that was in flight when its ephemeral node logged out. It must fail and
// leave the node deleted.
func TestUpdateNodeFromMapRequestEphemeralLogoutSequence(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node := registerEphemeralNode(t, s, "ephemeral-node")

	require.NoError(t, s.DeleteNode(node))

	err := s.UpdateNodeFromMapRequest(t.Context(), node.ID(), tailcfg.MapRequest{
		NodeKey:   node.NodeKey(),
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:41641")},
		Hostinfo:  &tailcfg.Hostinfo{Hostname: "ephemeral-node"},
	})
	require.ErrorIs(t, err, ErrNodeNotInNodeStore)
	requireNodeGone(t, s, node.ID())
}

// TestUpdateAfterDeleteInOneBatch holds a commit open, queues a delete and
// then an update of the same node behind it, and lets both commit in one
// batch, in that order: the update must report the node gone, with no
// view of it. Results are the batch's committed state, so the other order
// reports the node gone too.
func TestUpdateAfterDeleteInOneBatch(t *testing.T) {
	const id = types.NodeID(1)

	queued := func(w *world) int {
		w.writeMu.Lock()
		defer w.writeMu.Unlock()

		return len(w.writes)
	}

	// batch runs first and then second, both queued behind a commit held
	// open, so they commit together in that order.
	batch := func(w *world, first, second func()) {
		inCommit, release := make(chan struct{}), make(chan struct{})

		go w.update(func(*nodeEdit) {
			close(inCommit)
			<-release
		})

		<-inCommit

		var wg sync.WaitGroup

		wg.Go(first)
		require.Eventually(
			t,
			func() bool { return queued(w) == 1 },
			time.Second,
			time.Millisecond,
		)

		wg.Go(second)
		require.Eventually(
			t,
			func() bool { return queued(w) == 2 },
			time.Second,
			time.Millisecond,
		)

		close(release)
		wg.Wait()
	}

	t.Run("delete then update", func(t *testing.T) {
		w := newTestWorld(t, createTestNode(id, 1, "test-user", "test-node"))

		var (
			updated types.NodeView
			ok      bool
		)

		batch(
			w,
			func() { w.DeleteNode(id) },
			func() { updated, ok = w.UpdateNode(id, func(n *types.Node) { n.Hostname = "late" }) },
		)

		assert.False(t, ok, "an update after the delete finds no node")
		assert.False(t, updated.Valid(), "and returns no view of it")

		_, found := w.snapshot().GetNode(id)
		assert.False(t, found, "an update never re-inserts a deleted node")
	})

	t.Run("update then delete", func(t *testing.T) {
		w := newTestWorld(t, createTestNode(id, 1, "test-user", "test-node"))

		var (
			updated types.NodeView
			ok      bool
		)

		batch(
			w,
			func() { updated, ok = w.UpdateNode(id, func(n *types.Node) { n.Hostname = "early" }) },
			func() { w.DeleteNode(id) },
		)

		// Results are the batch's committed state, where the node is gone.
		assert.False(t, ok)
		assert.False(t, updated.Valid())

		_, found := w.snapshot().GetNode(id)
		assert.False(t, found)
	})
}

// TestDoubleDeleteRunsTeardownOnce pins the delete's ownership rule: a second
// delete arriving for a node whose row another delete already dropped
// reports the node gone, and must not run the teardown (IP frees, deleted
// callbacks) a second time — a double free could hand out an IP that was
// already reallocated. The GC completes fully before the admin API's stale
// view reaches its delete, so the sequence is deterministic.
func TestDoubleDeleteRunsTeardownOnce(t *testing.T) {
	dbPath, s, id := persistTestSetup(t)
	_ = dbPath

	t.Cleanup(func() { _ = s.Close() })

	eph := registerEphemeralNode(t, s, "double-delete-target")

	deleted := make(chan types.NodeID, 4)

	s.OnNodeDeleted(func(id types.NodeID) { deleted <- id })

	// The admin API's view, read before any delete runs.
	stale, ok := s.GetNodeByID(eph.ID())
	require.True(t, ok)

	// The GC delete fully wins the race: row and world node gone,
	// teardown run.
	gone, err := s.DeleteEphemeralNode(eph.ID())
	require.NoError(t, err)
	require.True(t, gone)
	require.Len(t, deleted, 1, "the winning delete runs the teardown")

	// The admin delete arrives with its stale view. The row is already
	// gone, so it reports the node gone and must not run the teardown again.
	require.ErrorIs(
		t,
		s.DeleteNode(stale),
		ErrNodeNotInNodeStore,
		"an already-deleted row is the node gone",
	)
	require.Len(t, deleted, 1, "the teardown must run exactly once")
	require.Equal(t, eph.ID(), <-deleted)

	requireNodeGone(t, s, eph.ID())
	require.NotZero(t, s.Connect(id), "unrelated nodes are unaffected")
}

// TestDisconnectVanishedRowIsNotAnErrorLog pins the expected-race log level:
// a session tearing down inside its own node's delete window persists against
// a gone row, and the log must not read as a database fault.
func TestDisconnectVanishedRowIsNotAnErrorLog(t *testing.T) {
	dbPath, s, id := persistTestSetup(t)
	_ = dbPath

	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(id)
	require.True(t, ok)

	previousLogger, previousLevel := log.Logger, zerolog.GlobalLevel()

	t.Cleanup(func() {
		log.Logger = previousLogger

		zerolog.SetGlobalLevel(previousLevel)
	})

	var output bytes.Buffer

	log.Logger = zerolog.New(&output)

	zerolog.SetGlobalLevel(zerolog.DebugLevel)

	require.NotZero(t, s.Connect(id))

	// The delete's window: row gone, world node still present.
	require.NoError(t, s.db.DeleteNode(node.AsStruct()))

	require.NoError(t, s.Disconnect(id, 1))

	assert.NotContains(
		t,
		output.String(),
		"failed to update last seen",
		"the expected race must not read as a database fault",
	)
	assert.Contains(t, output.String(), "node vanished before last seen persist")
}

// stripIPv6 clears a node's IPv6 address in memory and in its row, leaving
// an address backfill a family to assign while a delete is in flight.
func stripIPv6(t *testing.T, s *State, id types.NodeID) {
	t.Helper()

	_, ok := s.world.UpdateNode(id, func(n *types.Node) { n.IPv6 = nil })
	require.True(t, ok)
	require.NoError(
		t,
		s.db.DB.Model(&types.Node{}).Where("id = ?", id).Update("ipv6", nil).Error,
	)
}

// TestDeleteFreesTheAddressesItsRecheckSaw pins the admin delete's teardown:
// the caller's view can go stale behind the row write's lock, and a backfill
// landing in between must not leave its address allocated forever.
func TestDeleteFreesTheAddressesItsRecheckSaw(t *testing.T) {
	dbPath, s, _ := persistTestSetup(t)
	_ = dbPath

	t.Cleanup(func() { _ = s.Close() })

	node := registerPersistedNode(t, s, "backfill-delete-target")

	// The admin API's view, read while the node has no IPv6.
	stripIPv6(t, s, node.ID())

	stale, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	require.False(t, stale.IPv6().Valid(), "precondition: the stale view has no IPv6")

	// A backfill assigns the node a fresh IPv6 after the view was read.
	_, err := s.BackfillNodeIPs()
	require.NoError(t, err)

	current, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	require.True(t, current.IPv6().Valid())

	// The precondition the teardown is about to prove it frees.
	used, err := s.ipAlloc.IsUsedForTest(current.IPv6().Get())
	require.NoError(t, err)
	require.True(t, used, "precondition: the backfilled address is in use")

	// The delete arrives with the stale view.
	require.NoError(t, s.DeleteNode(stale))

	// The teardown must free the addresses the delete's recheck saw, not
	// the stale view's: the backfilled IPv6 must be reusable.
	used, err = s.ipAlloc.IsUsedForTest(current.IPv6().Get())
	require.NoError(t, err)
	assert.False(t, used, "the backfilled address must be freed with the node")

	used, err = s.ipAlloc.IsUsedForTest(current.IPv4().Get())
	require.NoError(t, err)
	assert.False(t, used, "the unchanged address must be freed too")

	requireNodeGone(t, s, node.ID())
}

// TestEphemeralGCFreesTheAddressesItsRecheckSaw pins the GC delete's
// teardown: a backfill landing between the GC's lifetime decision and its
// row write must be freed with the node, not leaked until a restart.
func TestEphemeralGCFreesTheAddressesItsRecheckSaw(t *testing.T) {
	dbPath, s, _ := persistTestSetup(t)
	_ = dbPath

	t.Cleanup(func() { _ = s.Close() })

	eph := registerEphemeralNode(t, s, "backfill-gc-target")
	stripIPv6(t, s, eph.ID())

	// Hold the GC at its session-admission gate: the phase-1 candidate view
	// was read before the backfill, and the re-check is what must save it.
	// The release is a deferred once, so a failure at any later step still
	// unblocks the parked goroutine, which drains into its buffered channels
	// and exits instead of leaking with the lock held.
	release := sync.OnceFunc(s.admission.lock(eph.ID()))
	defer release()

	gcGone := make(chan bool, 1)
	gcErr := make(chan error, 1)

	go func() {
		gone, err := s.DeleteEphemeralNode(eph.ID())

		gcGone <- gone

		gcErr <- err
	}()

	require.Eventually(t, func() bool {
		return stackContains("(*State).DeleteEphemeralNode(", "[sync.Mutex.Lock")
	}, 5*time.Second, time.Millisecond, "the GC must park on session admission")

	// A backfill does not run with the admission lock that this test holds.
	backfilledErr := make(chan error, 1)

	go func() {
		_, err := s.BackfillNodeIPs()

		backfilledErr <- err
	}()

	require.NoError(t, <-backfilledErr)

	backfilled, ok := s.GetNodeByID(eph.ID())
	require.True(t, ok)
	require.True(t, backfilled.IPv6().Valid())

	// The precondition the teardown is about to prove it frees.
	used, err := s.ipAlloc.IsUsedForTest(backfilled.IPv6().Get())
	require.NoError(t, err)
	require.True(t, used, "precondition: the backfilled address is in use")

	release()
	require.NoError(t, <-gcErr, "the GC delete")
	require.True(t, <-gcGone, "the GC delete wins the row")

	used, err = s.ipAlloc.IsUsedForTest(backfilled.IPv6().Get())
	require.NoError(t, err)
	assert.False(t, used, "the teardown must free the address the re-check saw")

	requireNodeGone(t, s, eph.ID())
}

// TestBackfillBesideTheEndOfAUser: no node gets an address while its user is
// deleted, which frees only the addresses that it read.
func TestBackfillBesideTheEndOfAUser(t *testing.T) {
	s, err := NewState(t.Context(), postgresTestConfig(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("alice")
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	node, err := s.loginForTest(key.NewMachine().Public(), user)
	require.NoError(t, err)
	stripIPv6(t, s, node.ID())

	var once sync.Once

	var changes []string

	backfilled := make(chan error, 1)

	require.NoError(t, s.db.DB.Callback().Delete().Before("gorm:delete").
		Register("backfill_beside", func(*gorm.DB) {
			once.Do(func() {
				ended := make(chan struct{})

				go func() {
					var err error

					changes, err = s.BackfillNodeIPs()

					close(ended)

					backfilled <- err
				}()

				// It ends here only if nothing holds it back.
				select {
				case <-ended:
				case <-time.After(500 * time.Millisecond):
				}
			})
		}))

	_, err = s.DeleteUserIf(types.UserID(user.ID), true, false, "")
	require.NoError(t, err)
	require.NoError(t, <-backfilled)
	assert.Empty(t, changes)
}

// TestBackfillBesideADeletion: a backfill that finds the row of a node gone cannot give
// it an address, so it does not leave it among the nodes that all got one.
func TestBackfillBesideADeletion(t *testing.T) {
	s, alice, bob := loginState(t)

	leaves, err := s.loginForTest(key.NewMachine().Public(), alice)
	require.NoError(t, err)
	stays, err := s.loginForTest(key.NewMachine().Public(), bob)
	require.NoError(t, err)

	stripIPv6(t, s, leaves.ID())
	stripIPv6(t, s, stays.ID())
	require.NoError(t, s.deleteNodeRow(leaves))

	changes, err := s.BackfillNodeIPs()
	require.NoError(t, err)
	assert.Len(t, changes, 1)

	n, ok := s.GetNodeByID(stays.ID())
	require.True(t, ok)
	assert.True(t, n.IPv6().Valid())

	_, ok = s.GetNodeByID(leaves.ID())
	assert.False(t, ok, "served without the address")
	assert.False(t, s.ipAlloc.InUseForTesting(leaves.IPv4().Get()))
}

// TestDeleteFinishesADeadWinners: a delete that dropped the row and died before
// it removed the graph node is finished by a later one, which also frees the
// addresses. An admin's still answers that the node is gone: the winner can be
// alive, and says that it deleted.
func TestDeleteFinishesADeadWinners(t *testing.T) {
	_, s, _ := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	deleted := make(chan types.NodeID, 4)

	s.OnNodeDeleted(func(id types.NodeID) { deleted <- id })

	for name, tt := range map[string]struct {
		del  func(types.NodeView) error
		want error
	}{
		"admin": {
			del:  s.DeleteNode,
			want: ErrNodeNotInNodeStore,
		},
		"admin-if": {
			del:  func(n types.NodeView) error { return s.DeleteNodeIf(n.ID(), "") },
			want: ErrNodeNotInNodeStore,
		},
		"collector": {
			del: func(n types.NodeView) error { _, err := s.DeleteEphemeralNode(n.ID()); return err },
		},
	} {
		t.Run(name, func(t *testing.T) {
			node := registerEphemeralNode(t, s, "orphan-target")
			require.NoError(t, s.db.DeleteNode(node.AsStruct()))

			err := tt.del(node)
			if tt.want == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.want)
			}

			_, ok := s.GetNodeByID(node.ID())
			require.False(t, ok)
			require.Equal(t, node.ID(), <-deleted)

			used, err := s.ipAlloc.IsUsedForTest(node.IPv4().Get())
			require.NoError(t, err)
			require.False(t, used)

			// The winner goes on after all.
			require.False(t, s.removeNode(node.ID()))
			require.Empty(t, deleted, "the teardown runs once")
		})
	}
}

// TestFailedRowDeleteKeepsTheNode: a delete whose row write failed takes nothing
// out of memory.
func TestFailedRowDeleteKeepsTheNode(t *testing.T) {
	dbPath, s, _ := persistTestSetup(t)
	_ = dbPath

	t.Cleanup(func() { _ = s.Close() })

	eph := registerEphemeralNode(t, s, "outcome-error-target")

	require.NoError(
		t,
		s.db.DB.Callback().
			Delete().
			Before("gorm:delete").
			Register("fail_delete_outcome", func(tx *gorm.DB) {
				if tx.Statement.Table == "nodes" {
					_ = tx.AddError(sql.ErrConnDone)
				}
			}),
	)
	t.Cleanup(func() { _ = s.db.DB.Callback().Delete().Remove("fail_delete_outcome") })

	view, ok := s.GetNodeByID(eph.ID())
	require.True(t, ok)

	require.Error(t, s.DeleteNode(view))

	_, err := s.DeleteEphemeralNode(view.ID())
	require.Error(t, err)

	// The failed deletes leave the node alive on both paths, in memory and
	// in its row: a write that errored must not have dropped the row
	// either — the transaction rolls back.
	live, ok := s.GetNodeByID(eph.ID())
	require.True(t, ok)
	require.True(t, live.IsEphemeral())

	durable, err := s.db.GetNodeByID(eph.ID())
	require.NoError(t, err, "the row must survive a failed delete")
	require.True(t, durable.IsEphemeral())
}
