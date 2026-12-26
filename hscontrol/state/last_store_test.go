package state

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

	require.NoError(t, s.db.DB.Exec(
		"SELECT pg_terminate_backend(pid, 5000) FROM pg_locks "+
			"WHERE locktype = 'advisory' AND pid <> pg_backend_pid()",
	).Error)

	next, err := NewState(t.Context(), s.cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = next.Close() })

	broken.Store(false)
	require.NoError(t, s.Close())

	row, err := next.db.GetNodeByID(node.ID())
	require.NoError(t, err)
	assert.Equal(t, "laptop", row.GivenName)
}
