package state

import (
	"sync/atomic"
	"testing"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestRestartWhileTheUserOfItsKeyIsDeleted: a deletion whose COMMIT got no answer is stored
// after a restart of a tagged node read its auth key. The node needs no key to restart.
func TestRestartWhileTheUserOfItsKeyIsDeleted(t *testing.T) {
	s, alice, _ := loginState(t)
	mk, nk := key.NewMachine().Public(), key.NewNode().Public()

	pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	start := func() (types.NodeView, error) {
		return s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  nk,
				Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
			},
			mk,
		)
	}

	node, err := start()
	require.NoError(t, err)
	_, err = s.SetNodeTags(node.ID(), []string{"tag:alice"})
	require.NoError(t, err)

	var users atomic.Int32

	require.NoError(t, s.db.DB.Callback().Query().After("gorm:query").Register(
		"user deleted",
		func(tx *gorm.DB) {
			// The key and its user are read.
			if tx.Statement.Table != "users" || users.Add(1) != 1 {
				return
			}

			assert.NoError(t, s.db.Write(func(tx *gorm.DB) error {
				c, err := db.LockUserContents(tx, types.UserID(alice.ID))
				if err != nil {
					return err
				}

				return db.DestroyUserContents(tx, c)
			}))
		},
	))

	_, err = start()
	require.NoError(t, err, "with the key gone before, it starts")
}
