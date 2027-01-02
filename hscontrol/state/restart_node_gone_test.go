package state

import (
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestRestartOfADeletedNodeLogsIn: a node deleted between the choice of a restart and
// its write leaves a login with the key the client sent, whole: it takes the owner of
// the key, claims it and publishes its user, as a login after the delete does.
func TestRestartOfADeletedNodeLogsIn(t *testing.T) {
	for name, sibling := range map[string]bool{"a new node": false, "another node of the machine": true} {
		t.Run(name, func(t *testing.T) {
			s, alice, bob := loginState(t)
			mk, nk := key.NewMachine().Public(), key.NewNode().Public()

			start := func(user *types.User, nodeKey key.NodePublic) (types.NodeView, *types.PreAuthKey, error) {
				pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
				require.NoError(t, err)

				node, err := s.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
						NodeKey:  nodeKey,
						Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
					},
					mk,
				)

				stored, readErr := s.GetPreAuthKey(pak.Key)
				require.NoError(t, readErr)

				return node, stored, err
			}

			gone, _, err := start(bob, nk)
			require.NoError(t, err)

			var other types.NodeView

			if sibling {
				other, _, err = start(alice, key.NewNode().Public())
				require.NoError(t, err)
				require.NotEqual(t, gone.ID(), other.ID())

				_, err = s.SetNodeTags(other.ID(), []string{"tag:alice"})
				require.NoError(t, err)
			}

			_, unused, err := start(alice, nk)
			require.NoError(t, err)
			require.False(t, unused.Used, "a restart claims no key")

			// A delete takes the row first; the restart still finds the node.
			require.NoError(t, s.deleteNodeRow(gone))
			changeUserUnseen(t, s, types.UserID(alice.ID))

			node, claimed, err := start(alice, nk)
			require.NoError(t, err)

			_, ok := s.GetNodeByID(gone.ID())
			assert.False(t, ok, "the deleted node is back")

			if sibling {
				assert.Equal(t, other.ID(), node.ID())
			} else {
				assert.NotEqual(t, gone.ID(), node.ID())
			}

			row, err := s.db.GetNodeByID(node.ID())
			require.NoError(t, err)

			for _, n := range []types.NodeView{node, row.View()} {
				assert.Equal(t, nk, n.NodeKey())
				assert.Empty(t, n.Tags().AsSlice())
				assert.Equal(t, types.UserID(alice.ID), n.TypedUserID())
				assert.Equal(t, "device", n.Hostname())
				assert.Equal(t, claimed.ID, n.AuthKeyID().Get())
			}

			assert.True(t, claimed.Used, "a login claims its key")

			node, ok = s.GetNodeByID(node.ID())
			require.True(t, ok)
			assert.Equal(t, "unseen", node.User().DisplayName())

			for _, u := range s.Snapshot().Users() {
				if u.ID == alice.ID {
					assert.Equal(
						t,
						"unseen",
						u.DisplayName,
						"the users are not refreshed",
					)
				}
			}
		})
	}
}
