package servertest_test

import (
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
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

// TestStreamEndsWithATakenNodeKey: as above, and before alice's stream has its next
// update no node has its key any more. A login of her own node ends no stream, whoever
// takes the old key then: on Tailscale the stream goes on for the device it was opened
// for, and says that the device has a new key.
func TestStreamEndsWithATakenNodeKey(t *testing.T) {
	type logins struct {
		srv    *servertest.TestServer
		alices types.NodeView
		login  func(user string, nodeKey key.NodePublic) types.NodeView
	}

	for _, tt := range []struct {
		name string
		do   func(*testing.T, logins)
		ends bool
		held bool
	}{
		{
			name: "holder deleted",
			do: func(t *testing.T, l logins) {
				t.Helper()

				bobs := l.login("bob", l.alices.NodeKey())
				require.NoError(t, l.srv.State().DeleteNode(bobs))
			},
			ends: true,
		},
		{
			name: "holder logged in again",
			do: func(t *testing.T, l logins) {
				t.Helper()

				bobs := l.login("bob", l.alices.NodeKey())
				again := l.login("bob", key.NewNode().Public())
				require.Equal(t, bobs.ID(), again.ID())
			},
			ends: true,
		},
		{
			name: "own login, then given to another node",
			do: func(t *testing.T, l logins) {
				t.Helper()

				l.login("alice", key.NewNode().Public())
				time.Sleep(time.Minute) //nolint:forbidigo // the bubble's clock
				l.login("bob", l.alices.NodeKey())
			},
			held: true,
		},
		{
			name: "own login, then holder deleted",
			do: func(t *testing.T, l logins) {
				t.Helper()

				l.login("alice", key.NewNode().Public())
				time.Sleep(time.Minute) //nolint:forbidigo // the bubble's clock

				bobs := l.login("bob", l.alices.NodeKey())
				require.NoError(t, l.srv.State().DeleteNode(bobs))
			},
		},
		{
			name: "own login",
			do: func(t *testing.T, l logins) {
				t.Helper()

				again := l.login("alice", key.NewNode().Public())
				require.Equal(t, l.alices.ID(), again.ID())
			},
		},
	} {
		for _, apart := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, users apart %t", tt.name, apart), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					srv := servertest.NewServer(
						t,
						servertest.ForSynctest(),
						servertest.WithBatchDelay(time.Second),
					)

					users := map[string]*types.User{}
					for _, name := range []string{"alice", "bob"} {
						users[name] = srv.CreateUser(t, name)
					}

					// A commit about bob's node alone reaches no stream of alice then.
					if apart {
						_, err := srv.State().SetPolicy([]byte(`{"acls": [{
						"action": "accept", "src": ["alice@"], "dst": ["alice@:*"],
					}]}`))
						require.NoError(t, err)
					}

					alice := servertest.WithUser(users["alice"])
					client := servertest.NewClient(t, srv, "laptop", alice)
					id := findNodeID(t, srv, "laptop")

					alices, ok := srv.State().GetNodeByID(id)
					require.True(t, ok)

					// An update now, so that the next one waits.
					time.Sleep(time.Minute) //nolint:forbidigo // the bubble's clock
					servertest.NewClient(t, srv, "other", alice)
					synctest.Wait()

					tt.do(t, logins{srv: srv, alices: alices, login: func(
						user string,
						nodeKey key.NodePublic,
					) types.NodeView {
						authID := types.MustAuthID()
						require.NoError(t, srv.State().SetAuthCacheEntry(
							authID,
							types.NewRegisterAuthRequest(&types.RegistrationData{
								MachineKey: alices.MachineKey(),
								NodeKey:    nodeKey,
								Hostname:   "laptop",
								Hostinfo:   &tailcfg.Hostinfo{Hostname: "laptop"},
							}),
						))

						nv, err := srv.State().HandleNodeFromAuthPath(
							authID,
							types.UserID(users[user].ID),
							nil,
							util.RegisterMethodCLI,
						)
						require.NoError(t, err)

						return nv
					}})

					time.Sleep(time.Minute) //nolint:forbidigo // the bubble's clock
					synctest.Wait()

					_, ok = srv.State().GetNodeByNodeKey(alices.NodeKey())
					require.Equal(t, tt.held, ok, "whether a node has the node key")
					assert.Equal(t, !tt.ends, client.Polling())

					node, ok := srv.State().GetNodeByID(id)
					require.True(t, ok)
					assert.Equal(t, !tt.ends, node.IsOnline().Get())

					if tt.ends {
						return
					}

					servertest.NewClient(t, srv, "later", alice)
					synctest.Wait()

					self := client.Netmap().SelfNode
					assert.Equal(t, id.NodeID(), self.ID())
					assert.Equal(t, node.NodeKey(), self.Key())

					_, ok = client.PeerByName("later")
					assert.True(t, ok, "an update after it")
				})
			})
		}
	}
}

// TestReportForTagsBesideALogin: a client asks for other tags while bob's login, which
// takes its node key, is being stored. It is told that no node has the key, and alice's
// node stays hers; its next report is of bob's node, which gets the tags.
func TestReportForTagsBesideALogin(t *testing.T) {
	t.Parallel()

	srv := servertest.NewServer(t)
	alice, bob := srv.CreateUser(t, "alice"), srv.CreateUser(t, "bob")

	_, err := srv.State().SetPolicy(
		[]byte(`{"tagOwners": {"tag:a": ["alice@", "bob@"]}}`),
	)
	require.NoError(t, err)

	client := servertest.NewClient(t, srv, "laptop", servertest.WithUser(alice))
	id := findNodeID(t, srv, "laptop")
	alices, ok := srv.State().GetNodeByID(id)
	require.True(t, ok)

	client.Direct().SetHostinfo(&tailcfg.Hostinfo{
		Hostname:     "laptop",
		BackendLogID: "laptop",
		RequestTags:  []string{"tag:a"},
	})

	var once sync.Once

	said := make(chan error, 1)
	report := func(tx *gorm.DB) {
		if tx.Statement.Table != "nodes" {
			return
		}

		once.Do(func() {
			go func() { said <- client.Direct().SendUpdate(t.Context()) }()

			// It waits for the login, so nothing says that it came: give it time to
			// make the node tagged where it does not.
			assert.Never(t, func() bool {
				nv, _ := srv.State().GetNodeByID(id)

				return nv.IsTagged()
			}, 300*time.Millisecond, time.Millisecond, "the node that loses its key")
		})
	}

	callbacks := srv.State().DB().DB.Callback()
	require.NoError(
		t,
		callbacks.Create().Before("gorm:create").Register("test:report", report),
	)
	require.NoError(
		t,
		callbacks.Update().Before("gorm:update").Register("test:report", report),
	)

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
	require.ErrorContains(t, <-said, "404")

	alices, ok = srv.State().GetNodeByID(id)
	require.True(t, ok)
	assert.Equal(t, alice.ID, alices.UserID().Get())
	assert.False(t, alices.IsTagged())

	require.NoError(t, client.Direct().SendUpdate(t.Context()))

	bobs, ok = srv.State().GetNodeByID(bobs.ID())
	require.True(t, ok)
	assert.Equal(t, []string{"tag:a"}, bobs.Tags().AsSlice())
}
