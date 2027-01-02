package state

import (
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
)

func TestGuardedNodeEditRefusalDoesNotPublish(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	before := s.Snapshot()
	node, ok := before.GetNode(id)
	require.True(t, ok)

	rowUpdates := countNodeRowUpdates(t, s)
	ran := false

	_, err := s.editNodeIf(id, "stale", true, func(_ *nodeEdit, _ *types.Node) error {
		ran = true

		return nil
	})
	require.ErrorIs(t, err, ErrNodeRevisionChanged)
	require.False(t, ran)

	_, err = s.editNodeIf(
		id,
		node.Revision(),
		true,
		func(_ *nodeEdit, n *types.Node) error {
			n.GivenName = "refused"

			return ErrGivenNameTaken
		},
	)
	require.ErrorIs(t, err, ErrGivenNameTaken)

	after := s.Snapshot()
	require.Equal(t, before.Rev(), after.Rev())

	now, ok := after.GetNode(id)
	require.True(t, ok)
	require.Equal(t, node.Revision(), now.Revision())
	require.Zero(t, rowUpdates.Load())
}

// A guarded edit can stage a node that a subsequent write in the same commit
// removes. The API must report the committed outcome before trying to persist it.
func TestGuardedNodeEditDeletedInSameCommit(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	node, ok := s.GetNodeByID(id)
	require.True(t, ok)

	rowUpdates := countNodeRowUpdates(t, s)
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })

	var wg sync.WaitGroup

	t.Cleanup(func() {
		unblock()
		wg.Wait()
	})

	wg.Go(func() {
		s.world.update(func(*nodeEdit) {
			close(entered)
			<-release
		})
	})
	<-entered

	var (
		edited  types.NodeView
		editErr error
	)

	wg.Go(func() {
		edited, editErr = s.PatchNode(
			id,
			node.Revision(),
			NodePatch{Name: new("candidate-name")},
		)
	})

	waitForQueue := func(n int) {
		t.Helper()
		require.Eventually(t, func() bool {
			s.world.writeMu.Lock()
			defer s.world.writeMu.Unlock()

			return len(s.world.writes) == n
		}, 5*time.Second, time.Millisecond)
	}
	waitForQueue(1)
	wg.Go(func() { s.world.DeleteNode(id) })
	waitForQueue(2)
	unblock()
	wg.Wait()

	require.ErrorIs(t, editErr, ErrNodeNotInNodeStore)
	require.False(t, edited.Valid())

	_, ok = s.GetNodeByID(id)
	require.False(t, ok)
	require.Zero(t, rowUpdates.Load())
}
