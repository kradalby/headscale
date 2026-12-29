package hscontrol

import (
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestRestartOfADeletedNodeIsAnswered: a client whose node is deleted while it restarts
// is told that it is logged in as the user of its key.
func TestRestartOfADeletedNodeIsAnswered(t *testing.T) {
	for name, sibling := range map[string]bool{"a new node": false, "another node of the machine": true} {
		t.Run(name, func(t *testing.T) {
			app := createTestApp(t)
			alice := app.state.CreateUserForTest("alice")
			bob := app.state.CreateUserForTest("bob")
			require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())

			_, err := app.state.SetPolicy([]byte(`{"tagOwners": {"tag:a": ["alice@"]}}`))
			require.NoError(t, err)

			mk, nk := key.NewMachine().Public(), key.NewNode().Public()

			start := func(user *types.User, nodeKey key.NodePublic) *tailcfg.RegisterResponse {
				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					false,
					false,
					nil,
					nil,
				)
				require.NoError(t, err)

				resp, err := app.handleRegister(
					t.Context(),
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
						NodeKey:  nodeKey,
						Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
					},
					mk,
				)
				require.NoError(t, err)

				return resp
			}

			start(bob, nk)
			gone, ok := app.state.GetNodeByNodeKey(nk)
			require.True(t, ok)

			if sibling {
				other := key.NewNode().Public()
				start(alice, other)

				node, ok := app.state.GetNodeByNodeKey(other)
				require.True(t, ok)

				_, err = app.state.SetNodeTags(node.ID(), []string{"tag:a"})
				require.NoError(t, err)
			}

			// A delete takes the row first; the restart still finds the node.
			require.NoError(
				t,
				app.state.DB().DB.Delete(&types.Node{}, gone.ID()).Error,
			)

			resp := start(alice, nk)
			assert.True(t, resp.MachineAuthorized)
			assert.False(t, resp.NodeKeyExpired)
			assert.Empty(t, resp.AuthURL)
			assert.Empty(t, resp.Error)
			assert.Equal(t, alice.TailscaleUser().ID, resp.User.ID)

			node, ok := app.state.GetNodeByNodeKey(nk)
			require.True(t, ok)
			assert.Equal(t, types.UserID(alice.ID), node.TypedUserID())
		})
	}
}
