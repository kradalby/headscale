package state

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// restart stops s and starts a server on its database.
func restart(t *testing.T, s *State) *State {
	t.Helper()

	require.NoError(t, s.Close())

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
			"orderly": "wanted",
			"crash":   "laptop",
			"refused": "laptop",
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

				if how != "refused" {
					broken.Store(false)
				}

				start := time.Now()
				next := restart(t, s)

				assert.Less(t, time.Since(start), lastStoreTimeout)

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
		"rows":     func(s *State, _ device) error { return s.tryStoreRows() },
		"decision": (*State).storeDecision,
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
