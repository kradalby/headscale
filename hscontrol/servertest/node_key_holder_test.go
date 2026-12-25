package servertest_test

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

// TestStreamEndsWithItsNodeKey: bob logs in on alice's device, whose client polls for
// her node and keeps its node key. That stream ends at once, without the time a node
// has to come back, and the client's next one is of bob's node.
func TestStreamEndsWithItsNodeKey(t *testing.T) {
	t.Parallel()

	srv := servertest.NewServer(t)
	alice, bob := srv.CreateUser(t, "alice"), srv.CreateUser(t, "bob")
	client := servertest.NewClient(t, srv, "laptop", servertest.WithUser(alice))
	id := findNodeID(t, srv, "laptop")

	alices, ok := srv.State().GetNodeByID(id)
	require.True(t, ok)
	require.True(t, alices.IsOnline().Get())

	authID := types.MustAuthID()
	require.NoError(t, srv.State().SetAuthCacheEntry(
		authID,
		types.NewRegisterAuthRequest(&types.RegistrationData{
			MachineKey: alices.MachineKey(),
			NodeKey:    alices.NodeKey(),
			Hostname:   "laptop",
			Hostinfo:   &tailcfg.Hostinfo{Hostname: "laptop"},
		}),
	))

	bobs, err := srv.State().HandleNodeFromAuthPath(
		authID,
		types.UserID(bob.ID),
		nil,
		util.RegisterMethodCLI,
	)
	require.NoError(t, err)
	require.NotEqual(t, id, bobs.ID())

	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		node, ok := srv.State().GetNodeByID(id)
		if assert.True(c, ok) {
			assert.False(c, node.IsOnline().Get(), "nobody polls for alice's node")
		}

		assert.False(c, client.Polling())
	}, 5*time.Second, 10*time.Millisecond)

	client.Reconnect(t)
	client.WaitForPeers(t, 0, 5*time.Second)

	node, ok := srv.State().GetNodeByID(bobs.ID())
	require.True(t, ok)
	assert.True(t, node.IsOnline().Get())
	assert.Equal(t, bobs.ID().NodeID(), client.Netmap().SelfNode.ID())

	node, ok = srv.State().GetNodeByID(id)
	require.True(t, ok)
	assert.False(t, node.IsOnline().Get())
}
