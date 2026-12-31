package state

import (
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/types/key"
)

// restart stops s and starts a server on its database.
func restart(t *testing.T, s *State) *State {
	t.Helper()

	require.NoError(t, s.Close())

	return startAgain(t, s)
}

// restartInTime is [restart] that holds the stop to its limit. How long the start takes
// is not the stop's.
func restartInTime(t *testing.T, s *State) *State {
	t.Helper()

	start := time.Now()

	require.NoError(t, s.Close())
	assert.Less(t, time.Since(start), lastStoreTimeout)

	return startAgain(t, s)
}

func startAgain(t *testing.T, s *State) *State {
	t.Helper()

	next, err := NewState(t.Context(), s.cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = next.Close() })

	return next
}

// TestStopStoresWhatIsServed: a change whose write was refused is there after a stop
// and a start, if the database takes it by then. After a crash, or if the database
// refuses it to the end, the old value is back, and the stop still ends soon.
func TestStopStoresWhatIsServed(t *testing.T) {
	for database, newState := range map[string]func(*testing.T) *State{
		"sqlite": func(t *testing.T) *State {
			t.Helper()

			return persistTestReopen(t, t.TempDir()+"/headscale.db")
		},
		"postgres": newPostgresStateForTest,
	} {
		for how, want := range map[string]string{
			"orderly":              "wanted",
			"crash":                "laptop",
			"refused":              "laptop",
			"refused for a moment": "wanted",
		} {
			t.Run(database+" "+how, func(t *testing.T) {
				s := newState(t)
				device := namedDevices(t, s, s.CreateUserForTest("alice"))
				node, err := device().login("laptop")
				require.NoError(t, err)

				var broken atomic.Bool

				onNodeWrite(t, s, func(tx *gorm.DB) {
					if broken.Load() {
						_ = tx.AddError(errInjectedNodeUpdate)
					}
				})
				broken.Store(true)

				_, err = s.RenameNode(node.ID(), "wanted")
				require.ErrorIs(t, err, errInjectedNodeUpdate)

				if how == "crash" {
					s.CrashForTest()
				}

				switch how {
				case "refused":
					s.storeLastFor = time.Second
				case "refused for a moment":
					time.AfterFunc(300*time.Millisecond, func() { broken.Store(false) })
				default:
					broken.Store(false)
				}

				next := restartInTime(t, s)

				var lost []types.NodeID
				if want != "wanted" {
					lost = []types.NodeID{node.ID()}
				}

				assert.Equal(t, lost, s.unstored())

				held, ok := next.GetNodeByID(node.ID())
				require.True(t, ok)
				assert.Equal(t, want, held.GivenName())
			})
		}
	}
}

// TestStopLearnsOfADoubtThatEndsInTime: the database answers about a device only some time
// into the stop. What its row lacks is stored then.
func TestStopLearnsOfADoubtThatEndsInTime(t *testing.T) {
	for database, newState := range map[string]func(*testing.T) *State{
		"sqlite": func(t *testing.T) *State {
			t.Helper()

			return persistTestReopen(t, t.TempDir()+"/headscale.db")
		},
		"postgres": newPostgresStateForTest,
	} {
		t.Run(database, func(t *testing.T) {
			s := newState(t)
			node, err := s.loginForTest(
				key.NewMachine().Public(),
				s.CreateUserForTest("alice"),
			)
			require.NoError(t, err)

			var away atomic.Bool

			away.Store(true)
			require.NoError(t, s.db.DB.Callback().Query().Before("*").
				Register("away", func(tx *gorm.DB) {
					if away.Load() {
						_ = tx.AddError(errAway)
					}
				}))

			s.doubt(
				device{machine: node.MachineKey()},
				func(d *deviceDoubt) { d.nodes[node.ID()] = nil },
			)

			_, ok := s.world.UpdateNode(
				node.ID(),
				expireAt(time.Now().Add(-time.Minute)),
			)
			require.True(t, ok)
			s.rowBehind(node.ID())

			time.AfterFunc(2*time.Second, func() { away.Store(false) })

			next := restart(t, s)
			assert.Empty(t, s.unstored())

			stored, ok := next.GetNodeByID(node.ID())
			require.True(t, ok)
			assert.True(t, stored.IsExpired(), "the stop lost the expire")
		})
	}
}

// TestHeldRowsKeepTheWaitShort: a device that is held for long does not have the rows that
// fall behind next wait for longer, unlike a database that is away.
func TestHeldRowsKeepTheWaitShort(t *testing.T) {
	for name, tt := range map[string]struct {
		err    error
		longer bool
	}{
		"held": {err: errRowLocked},
		"away": {err: errAway, longer: true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := &State{closing: t.Context(), stopping: t.Context()}
				start, tries := time.Now(), 0

				s.untilAnswered(func() error {
					tries++
					if tries == 10 {
						return nil
					}

					return fmt.Errorf("storing: %w", tt.err)
				}, func(*zerolog.Event) {})

				assert.Equal(t, tt.longer, time.Since(start) > 10*storeDelay)
			})
		})
	}
}

// TestStopStoresWhatADoubtPutOff: a report that its client was told is stored after the
// doubt of the device is, also if the server stops first.
func TestStopStoresWhatADoubtPutOff(t *testing.T) {
	d := newDoubtNode(t)
	s, node := d.State, d.node

	unlock := sync.OnceFunc(s.rows.lock(node.ID()))
	defer unlock()

	sent := make(chan error, 1)

	go func() { sent <- report(t, s, node, "wanted") }()

	require.Eventually(t, func() bool {
		held, ok := s.GetNodeByID(node.ID())

		return ok && held.Hostname() == "wanted"
	}, 5*time.Second, time.Millisecond)

	d.start(node.NodeKey())
	unlock()
	require.ErrorIs(t, <-sent, ErrStoredLater)

	stored, ok := restart(t, s).GetNodeByID(node.ID())
	require.True(t, ok)
	assert.Equal(t, "wanted", stored.Hostname())
}

// TestStopStoresBesideHungDoubts: devices whose doubt takes all the time of the stop,
// and what memory has of them, keep out nothing that is known of another.
func TestStopStoresBesideHungDoubts(t *testing.T) {
	d := newDoubtNode(t)
	d.storeLastFor = 2 * time.Second

	var held sync.WaitGroup

	release := make(chan struct{})

	for range 5 {
		hung, err := d.loginForTest(key.NewMachine().Public(), d.bob)
		require.NoError(t, err)

		locked := make(chan struct{})

		held.Go(func() {
			defer d.lockRegistration(hung.MachineKey())()

			close(locked)
			<-release
		})

		<-locked

		d.doubt(
			device{machine: hung.MachineKey()},
			func(doubt *deviceDoubt) { doubt.nodes[hung.ID()] = nil },
		)
		d.rowBehind(hung.ID())
	}

	// An administrator's expire that the database refused.
	known, err := d.loginForTest(key.NewMachine().Public(), d.bob)
	require.NoError(t, err)

	_, ok := d.world.UpdateNode(known.ID(), expireAt(time.Now().Add(-time.Minute)))
	require.True(t, ok)
	d.rowBehind(known.ID())

	next := restartInTime(t, d.State)

	close(release)
	held.Wait()
	<-d.learned()

	node, ok := next.GetNodeByID(known.ID())
	require.True(t, ok)
	assert.True(t, node.IsExpired(), "the stop lost the expire")
}

// TestStopStoresADeviceWhoseDoubtEnds: at the stop, the rows of a device are stored once
// its doubt has ended, though the doubt of another device takes all the time.
func TestStopStoresADeviceWhoseDoubtEnds(t *testing.T) {
	d := newDoubtNode(t)
	d.storeLastFor = 2 * time.Second

	// Only its lock keeps the learner of a device from an answer.
	unsure := func() (types.NodeView, func()) {
		node, err := d.loginForTest(key.NewMachine().Public(), d.bob)
		require.NoError(t, err)

		locked, release := make(chan struct{}), make(chan struct{})

		var held sync.WaitGroup

		held.Go(func() {
			defer d.lockRegistration(node.MachineKey())()

			close(locked)
			<-release
		})

		<-locked

		d.doubt(
			device{machine: node.MachineKey()},
			func(doubt *deviceDoubt) { doubt.nodes[node.ID()] = nil },
		)

		return node, sync.OnceFunc(func() {
			close(release)
			held.Wait()
		})
	}

	_, releaseHung := unsure()
	defer releaseHung()

	ends, release := unsure()
	defer release()

	_, ok := d.world.UpdateNode(ends.ID(), expireAt(time.Now().Add(-time.Minute)))
	require.True(t, ok)
	d.rowBehind(ends.ID())

	// After the pass over all rows with which the stop begins.
	time.AfterFunc(500*time.Millisecond, release)

	next := restart(t, d.State)

	releaseHung()
	<-d.learned()

	node, ok := next.GetNodeByID(ends.ID())
	require.True(t, ok)
	assert.True(t, node.IsExpired(), "the stop lost the expire")
}

// TestStopStoresBesideLockedRows: rows that a lost write keeps locked for longer than the
// stop takes keep out no other row, of whatever device. One that comes free in time is
// stored too.
func TestStopStoresBesideLockedRows(t *testing.T) {
	t.Parallel()

	type world struct {
		*State

		mine, other types.NodeView
		login       func() error
	}

	for name, tt := range map[string]struct {
		lose func(w world) error
		// locked says that the lost write has the row of other, and siblings that it has
		// those of the devices that joined with the key of other.
		locked, siblings, lands bool
	}{
		"deletion of a profile": {
			lose: func(w world) error { return w.DeleteNode(w.mine) },
		},
		"login of a profile": {
			lose: func(w world) error { return w.login() },
		},
		"decision": {
			lose: func(w world) error {
				_, err := w.SetNodeApproval(w.mine.ID(), "", false)

				return err
			},
			locked: true,
		},
		"decision that ends": {
			lose: func(w world) error {
				_, err := w.SetNodeApproval(w.mine.ID(), "", false)

				return err
			},
			locked: true,
			lands:  true,
		},
		"deletion of an auth key": {
			lose: func(w world) error {
				return w.DeletePreAuthKey(w.other.AuthKeyID().Get())
			},
			locked:   true,
			siblings: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, p, alice, bob := doubtfulState(t)
			machine := key.NewMachine().Public()
			authKey := alice.key(true)

			mine, err := alice.join(machine, authKey)
			require.NoError(t, err)

			theirs := bob.key(true)
			other, err := bob.join(machine, theirs)
			require.NoError(t, err)

			join := func(authKey func() string) []types.NodeID {
				ids := make([]types.NodeID, 0, 8)

				for range cap(ids) {
					n, err := bob.join(key.NewMachine().Public(), authKey())
					require.NoError(t, err)

					ids = append(ids, n.ID())
				}

				return ids
			}
			siblings := join(func() string { return theirs })
			free := join(func() string { return bob.key(true) })

			held := make(chan struct{})
			release := sync.OnceFunc(func() { close(held) })

			t.Cleanup(release)
			p.fault(commitFault{held: held})

			err = tt.lose(world{
				State: s, mine: mine, other: other,
				login: func() error {
					_, err := alice.join(machine, authKey)

					return err
				},
			})
			require.True(t, errorIsUnknown(err), "%v", err)

			// An administrator's expires that the database refused.
			for _, id := range slices.Concat(siblings, free, []types.NodeID{other.ID()}) {
				_, ok := s.world.UpdateNode(id, expireAt(time.Now().Add(-time.Minute)))
				require.True(t, ok)
				s.rowBehind(id)
			}

			if tt.lands {
				time.AfterFunc(2*time.Second, release)
			}

			next := restart(t, s)
			expired := func(id types.NodeID) bool {
				n, ok := next.GetNodeByID(id)
				require.True(t, ok)

				return n.IsExpired()
			}

			for _, id := range free {
				assert.True(t, expired(id), "the stop lost the expire of node %d", id)
			}

			for _, id := range siblings {
				assert.Equal(t, !tt.siblings, expired(id), "node %d", id)
			}

			assert.Equal(t, !tt.locked || tt.lands, expired(other.ID()))
		})
	}
}

// TestStopStoresBesideHungRequests: a request that outlived the drain and has a row or a
// device keeps out no other row.
func TestStopStoresBesideHungRequests(t *testing.T) {
	d := newDoubtNode(t)
	d.storeLastFor = 2 * time.Second

	node := func() types.NodeView {
		n, err := d.loginForTest(key.NewMachine().Public(), d.bob)
		require.NoError(t, err)

		return n
	}

	row, registration := node(), node()
	ids := append(make([]types.NodeID, 0, 10), row.ID(), registration.ID())

	for len(ids) < cap(ids) {
		ids = append(ids, node().ID())
	}

	release := make(chan struct{})

	var hung sync.WaitGroup

	for _, lock := range []func() func(){
		func() func() { return d.rows.lock(row.ID()) },
		func() func() { return d.lockRegistration(registration.MachineKey()) },
	} {
		locked := make(chan struct{})

		hung.Go(func() {
			defer lock()()

			close(locked)
			<-release
		})

		<-locked
	}

	for _, id := range ids {
		_, ok := d.world.UpdateNode(id, expireAt(time.Now().Add(-time.Minute)))
		require.True(t, ok)
		d.rowBehind(id)
	}

	next := restart(t, d.State)

	close(release)
	hung.Wait()
	<-d.learned()

	for _, id := range ids[1:] {
		stored, ok := next.GetNodeByID(id)
		require.True(t, ok)
		assert.True(t, stored.IsExpired(), "the stop lost the expire of node %d", id)
	}
}

// TestStoringPassesOverWhatIsHeld: a request that has the registration lock of a device,
// or the row of a node, does not keep the others from being stored, now or at the stop.
// Nor does the row that it had only for a moment stay behind, though a learner hangs.
func TestStoringPassesOverWhatIsHeld(t *testing.T) {
	for database, newState := range map[string]func(*testing.T) *State{
		"sqlite": func(t *testing.T) *State {
			t.Helper()

			return persistTestReopen(t, t.TempDir()+"/headscale.db")
		},
		"postgres": newPostgresStateForTest,
	} {
		for name, stops := range map[string]bool{"now": false, "at the stop": true} {
			t.Run(database+" "+name, func(t *testing.T) {
				s := newState(t)
				s.storeLastFor = 2 * time.Second

				bob := s.CreateUserForTest("bob")

				node := func() types.NodeView {
					n, err := s.loginForTest(key.NewMachine().Public(), bob)
					require.NoError(t, err)

					return n
				}

				expired := make([]types.NodeID, 0, 9)
				expire := func(n types.NodeView) {
					_, ok := s.world.UpdateNode(
						n.ID(),
						expireAt(time.Now().Add(-time.Minute)),
					)
					require.True(t, ok)
					s.rowBehind(n.ID())

					expired = append(expired, n.ID())
				}

				hung, moment := node(), node()

				release := heldBy(t, func() func() {
					return s.lockRegistration(hung.MachineKey())
				})
				defer release()

				if stops {
					// Its learner hangs, and is no reason not to come back.
					s.doubt(
						device{machine: hung.MachineKey()},
						func(d *deviceDoubt) { d.nodes[hung.ID()] = nil },
					)

					give := heldBy(t, func() func() { return s.rows.lock(moment.ID()) })
					defer give()

					expire(moment)
					time.AfterFunc(storeDelay+500*time.Millisecond, give)
				} else {
					// Not one of those that have to be stored.
					s.rowBehind(hung.ID())
				}

				for len(expired) < cap(expired)-1 {
					expire(node())
				}

				stored := func(id types.NodeID) bool {
					row, err := s.db.GetNodeByID(id)
					require.NoError(t, err)

					return row.IsExpired()
				}

				if !stops {
					for _, id := range expired {
						assert.Eventually(
							t,
							func() bool { return stored(id) },
							5*time.Second,
							10*time.Millisecond,
						)
					}

					return
				}

				// Under way before the stop.
				<-time.After(storeDelay + 300*time.Millisecond)

				next := restart(t, s)

				for _, id := range expired {
					n, ok := next.GetNodeByID(id)
					require.True(t, ok)
					assert.True(
						t,
						n.IsExpired(),
						"the stop lost the expire of node %d",
						id,
					)
				}

				release()
				<-s.learned()
			})
		}
	}
}

// heldBy has another goroutine take lock, and returns what ends that.
func heldBy(t *testing.T, lock func() func()) func() {
	t.Helper()

	locked, release := make(chan struct{}), make(chan struct{})

	var held sync.WaitGroup

	held.Go(func() {
		defer lock()()

		close(locked)
		<-release
	})
	<-locked

	return sync.OnceFunc(func() {
		close(release)
		held.Wait()
	})
}

// breakDatabaseLock has the connection break that holds the lock of s's database.
func breakDatabaseLock(t *testing.T, s *State) {
	t.Helper()

	require.NoError(t, s.db.DB.Exec(
		"SELECT pg_terminate_backend(pid, 5000) FROM pg_locks "+
			"WHERE locktype = 'advisory' AND pid <> pg_backend_pid()",
	).Error)
}

// TestStopStoresNothingUnderAnotherServer: once another server has the database, what
// this one still lacks there is the past.
func TestStopStoresNothingUnderAnotherServer(t *testing.T) {
	s := newPostgresStateForTest(t)
	node, err := namedDevices(t, s, s.CreateUserForTest("alice"))().login("laptop")
	require.NoError(t, err)

	var broken atomic.Bool

	failRenames(t, s, &broken)
	broken.Store(true)

	_, err = s.RenameNode(node.ID(), "wanted")
	require.ErrorIs(t, err, errInjectedNodeUpdate)

	breakDatabaseLock(t, s)

	next, err := NewState(t.Context(), s.cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = next.Close() })

	broken.Store(false)
	require.NoError(t, s.Close())

	row, err := next.db.GetNodeByID(node.ID())
	require.NoError(t, err)
	assert.Equal(t, "laptop", row.GivenName)
}

// TestLearnerStoresNothingUnderAnotherServer: as above, for a server that goes on.
func TestLearnerStoresNothingUnderAnotherServer(t *testing.T) {
	for name, write := range map[string]func(s *State, dev device) error{
		"rows": func(s *State, _ device) error { return s.tryStoreRows() },
		"decision": func(s *State, dev device) error {
			s.doubts.Store(dev, &deviceDoubt{decided: true})

			return s.tryLearn(dev)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newPostgresStateForTest(t)
			node, err := namedDevices(
				t,
				s,
				s.CreateUserForTest("alice"),
			)().login("laptop")
			require.NoError(t, err)

			s.CrashForTest()
			s.world.update(func(nodes *nodeEdit) {
				nodes.update(node.ID(), func(n *types.Node) {
					n.GivenName, n.Approved = "older", !n.Approved
				})
			})
			s.rowBehind(node.ID())
			// The learners' statements end with the State, which has to go on here.
			s.closing = t.Context()

			breakDatabaseLock(t, s)

			next, err := NewState(t.Context(), s.cfg)
			require.NoError(t, err)

			require.ErrorIs(
				t,
				write(s, deviceOf(node.MachineKey(), node.ID())),
				db.ErrDatabaseInUse,
			)

			row, err := next.db.GetNodeByID(node.ID())
			require.NoError(t, err)
			assert.Equal(t, node.GivenName(), row.GivenName)
			assert.Equal(t, node.Approved(), row.Approved)

			// The lock is free again.
			require.NoError(t, next.Close())
			require.NoError(t, write(s, deviceOf(node.MachineKey(), node.ID())))
		})
	}
}

// TestHungLockSessionHoldsUpNobodyElse: the session with the database lock can hang while
// all others work. Who asks it before a decision is stored holds up only that device.
func TestHungLockSessionHoldsUpNobodyElse(t *testing.T) {
	for name, ask := range map[string]func(s *State, d namedDevice) error{
		"login": func(_ *State, d namedDevice) error {
			_, err := d.login("laptop")

			return err
		},
		"learner": func(s *State, d namedDevice) error {
			return s.tryLearn(device{machine: d.machine})
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newPostgresStateForTest(t)
			devices := namedDevices(t, s, s.CreateUserForTest("alice"))
			one, other := devices(), devices()

			for _, d := range []namedDevice{one, other} {
				_, err := d.login("laptop")
				require.NoError(t, err)
			}

			// No learner: only ask ends it.
			s.doubts.Store(device{machine: one.machine}, &deviceDoubt{decided: true})

			var pid int

			require.NoError(t, s.db.DB.Raw(
				"SELECT pid FROM pg_locks WHERE locktype = 'advisory'",
			).Scan(&pid).Error)
			require.NoError(t, syscall.Kill(pid, syscall.SIGSTOP))

			goOn := sync.OnceValue(
				func() error { return syscall.Kill(pid, syscall.SIGCONT) },
			)
			defer func() { _ = goOn() }()

			asked, others := make(chan error, 1), make(chan error, 2)

			go func() { asked <- ask(s, one) }()

			require.Eventually(t, func() bool {
				return stackContains("(*HSDatabase).HoldLock(", "(*State).")
			}, 5*time.Second, time.Millisecond)

			go func() {
				_, err := s.ReloadPolicy()
				others <- err
			}()
			go func() {
				_, err := other.login("laptop")
				others <- err
			}()

			for range 2 {
				select {
				case err := <-others:
					require.NoError(t, err)
				case <-time.After(5 * time.Second):
					require.Fail(t, "others wait for the session with the lock")
				}
			}

			require.Empty(t, asked)
			require.NoError(t, goOn())
			require.NoError(t, <-asked)
			assert.Zero(t, s.doubts.Size())
		})
	}
}

// TestStopGivesTheLockUpThoughItsSessionIsSlow: the time of the stop ends while a learner
// asks the session with the database lock. The next server starts at once, and one session
// that never answers does not hold up the stop for long.
func TestStopGivesTheLockUpThoughItsSessionIsSlow(t *testing.T) {
	for name, answers := range map[string]bool{"slow": true, "hangs": false} {
		t.Run(name, func(t *testing.T) {
			s := newPostgresStateForTest(t)
			s.storeLastFor = 100 * time.Millisecond

			node, err := namedDevices(
				t,
				s,
				s.CreateUserForTest("alice"),
			)().login("laptop")
			require.NoError(t, err)

			var (
				broken atomic.Bool
				pid    int
			)

			failRenames(t, s, &broken)
			broken.Store(true)

			require.NoError(t, s.db.DB.Raw(
				"SELECT pid FROM pg_locks WHERE locktype = 'advisory'",
			).Scan(&pid).Error)
			require.NoError(t, syscall.Kill(pid, syscall.SIGSTOP))

			goOn := sync.OnceValue(
				func() error { return syscall.Kill(pid, syscall.SIGCONT) },
			)
			defer func() { _ = goOn() }()

			_, err = s.RenameNode(node.ID(), "wanted")
			require.ErrorIs(t, err, errInjectedNodeUpdate)

			closed := make(chan error, 1)

			go func() { closed <- s.Close() }()

			if !answers {
				select {
				case err := <-closed:
					require.NoError(t, err)
				case <-time.After(4 * time.Second):
					require.Fail(t, "the stop waits for a session that hangs")
				}

				return
			}

			select {
			case err := <-closed:
				require.NoError(t, err)
				require.Fail(t, "the stop left the lock to a session that still works")
			case <-time.After(500 * time.Millisecond):
			}

			require.NoError(t, goOn())
			require.NoError(t, <-closed)

			next, err := NewState(t.Context(), s.cfg)
			require.NoError(t, err)
			require.NoError(t, next.Close())
		})
	}
}

// TestExpiryBesideARefusedColumn: the database refuses something else of the row for good.
// What an administrator decides is stored all the same.
func TestExpiryBesideARefusedColumn(t *testing.T) {
	s := newPostgresStateForTest(t)
	node, err := namedDevices(t, s, s.CreateUserForTest("alice"))().login("laptop")
	require.NoError(t, err)
	require.Error(t, report(t, s, node, "lap\x00top"))

	past := time.Now().Add(-time.Minute)
	_, err = s.SetNodeExpiry(node.ID(), &past)
	require.NoError(t, err)

	_, err = s.SetNodeApproval(node.ID(), "", false)
	require.NoError(t, err)

	row, err := s.db.GetNodeByID(node.ID())
	require.NoError(t, err)
	assert.True(t, row.IsExpired())
	assert.False(t, row.Approved)
	assert.True(t, s.isBehind(node.ID()))
}

// TestExpiryOffBesideARefusedColumn: a login that waits and is refused leaves the switch of
// the administrator as strong as if none waited.
func TestExpiryOffBesideARefusedColumn(t *testing.T) {
	s := newPostgresStateForTest(t)
	node, err := namedDevices(t, s, s.CreateUserForTest("alice"))().login("laptop")
	require.NoError(t, err)
	require.Error(t, report(t, s, node, "lap\x00top"))

	past := time.Now().Add(-time.Minute)
	_, err = s.SetNodeExpiry(node.ID(), &past)
	require.NoError(t, err)

	waiting := openLink(t, s, node.MachineKey(), node.NodeKey(), "tag:nobody")

	got, err := s.SetNodeKeyExpiryDisabled(node.ID(), true)
	require.NoError(t, err)

	row, err := s.db.GetNodeByID(node.ID())
	require.NoError(t, err)

	held, _ := s.GetNodeByID(node.ID())

	for where, n := range map[string]types.NodeView{
		"answer": got, "memory": held, "row": row.View(),
	} {
		assert.True(t, n.KeyExpiryDisabled(), where)
		assert.Equal(t, node.NodeKey(), n.NodeKey(), where)
	}

	assert.True(t, s.isBehind(node.ID()))
	assert.NotEmpty(t, waiting.req.Refusal())
	assert.False(t, waiting.req.IsFinished())
}

// TestLaterWriteStoresWhatAFailedOneLeft: whichever write of a node comes after one that
// failed, its answer says that the row has both.
func TestLaterWriteStoresWhatAFailedOneLeft(t *testing.T) {
	expiry := time.Now().Add(time.Hour)

	for name, write := range map[string]func(t *testing.T, s *State, d namedDevice, node types.NodeView) error{
		"expiry": func(_ *testing.T, s *State, _ namedDevice, node types.NodeView) error {
			_, err := s.SetNodeExpiry(node.ID(), &expiry)

			return err
		},
		"key expiry off": func(_ *testing.T, s *State, _ namedDevice, node types.NodeView) error {
			_, err := s.SetNodeKeyExpiryDisabled(node.ID(), true)

			return err
		},
		"approval": func(_ *testing.T, s *State, _ namedDevice, node types.NodeView) error {
			_, err := s.SetNodeApproval(node.ID(), "", false)

			return err
		},
		"same approval": func(_ *testing.T, s *State, _ namedDevice, node types.NodeView) error {
			_, err := s.SetNodeApproval(node.ID(), "", node.Approved())

			return err
		},
		"routes": func(_ *testing.T, s *State, _ namedDevice, node types.NodeView) error {
			_, err := s.SetApprovedRoutes(node.ID(), nil)

			return err
		},
		"same name": func(_ *testing.T, s *State, _ namedDevice, node types.NodeView) error {
			_, err := s.RenameNode(node.ID(), "wanted")

			return err
		},
		"control address": func(_ *testing.T, s *State, _ namedDevice, node types.NodeView) error {
			return s.SetLastControlAddress(node.ID(), netip.MustParseAddr("192.0.2.1"))
		},
		"report": func(t *testing.T, s *State, _ namedDevice, node types.NodeView) error {
			t.Helper()

			return report(t, s, node, "laptop")
		},
		"start of the client": func(_ *testing.T, s *State, d namedDevice, node types.NodeView) error {
			_, err := d.loginAs(node.NodeKey(), "laptop")

			return err
		},
		"login": func(_ *testing.T, _ *State, d namedDevice, _ types.NodeView) error {
			_, err := d.login("laptop")

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, alice, bob := loginState(t)
			device := namedDevices(t, s, alice)()
			node, err := device.login("laptop")
			require.NoError(t, err)

			// Nobody but the write stores it.
			s.CrashForTest()
			s.world.update(func(nodes *nodeEdit) {
				nodes.update(node.ID(), func(n *types.Node) {
					n.GivenName, n.CreatedByUserID = "wanted", &bob.ID
				})
			})
			s.rowBehind(node.ID())

			require.NoError(t, write(t, s, device, node))

			row, err := s.db.GetNodeByID(node.ID())
			require.NoError(t, err)

			held, ok := s.GetNodeByID(node.ID())
			require.True(t, ok)
			assert.Equal(t, "wanted", row.GivenName)
			assert.Equal(t, held.CreatedByUserID().Get(), *row.CreatedByUserID)
		})
	}
}
