package state

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// Fixing a colliding label needs a row lock. Reauthentication can hold a row
// while it waits on the node key, so the claim must end at publication.
func TestFreshNodeClaimEndsBeforeNameRepair(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	first, ok := s.GetNodeByID(id)
	require.True(t, ok)

	name := first.GivenName()
	_, err := s.world.SetGivenName(id, "elsewhere")
	require.NoError(t, err)

	nodeKey := key.NewNode().Public()
	inserted, repairing := false, false
	s.nodeInserted = func() {
		inserted = true

		// The name is taken once the row has it.
		_, err := s.world.SetGivenName(id, name)
		require.NoError(t, err)

		_, claimed := s.claimLocks.Load(nodeKey)
		assert.True(t, claimed, "SQL insert still precedes graph publication")

		_, published := s.Snapshot().GetNodeByNodeKey(nodeKey)
		assert.False(t, published)
	}

	db := s.DB().DB
	err = db.Callback().
		Update().
		Before("gorm:update").
		Register("test:repair_name_claim", func(tx *gorm.DB) {
			if tx.Statement.Table != "nodes" {
				return
			}

			repairing = true

			published, ok := s.Snapshot().GetNodeByNodeKey(nodeKey)
			if assert.True(t, ok) {
				assert.NotEqual(t, first.GivenName(), published.GivenName())
			}

			_, claimed := s.claimLocks.Load(nodeKey)
			assert.False(
				t,
				claimed,
				"the name's row write must not hold the node-key claim",
			)
		})
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Callback().Update().Remove("test:repair_name_claim") })

	params := newNodeParams{
		User:       *first.User().AsStruct(),
		NodeKey:    nodeKey,
		MachineKey: key.NewMachine().Public(),
		Hostname:   first.GivenName(),
		Hostinfo:   &tailcfg.Hostinfo{Hostname: first.GivenName()},
	}
	_, err = s.createAndSaveNewNode(params)
	require.NoError(t, err)
	require.True(t, inserted)
	require.True(t, repairing)

	params.MachineKey = key.NewMachine().Public()
	_, err = s.createAndSaveNewNode(params)
	require.ErrorIs(t, err, ErrNodeKeyInUse)

	_, claimed := s.claimLocks.Load(nodeKey)
	require.False(t, claimed, "refused registration must release its claim")
}
