package state

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// openPolicy lets every node reach every other.
const openPolicy = `{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`

// TestStartPartsSharedNodeKeys: of two nodes that an older version let have one node
// key, one keeps it: the machine that had it first, and of its nodes the one that
// logged in last. The other has a key of its own from then on, and does not get the
// old one back when the holder is deleted, nor by another start.
func TestStartPartsSharedNodeKeys(t *testing.T) {
	for _, tc := range []struct {
		name        string
		sameMachine bool
		// olderLast: the older node is the one that logged in last.
		olderLast, olderHolds bool
	}{
		{name: "one machine, older last", sameMachine: true, olderLast: true, olderHolds: true},
		{name: "one machine, newer last", sameMachine: true},
		{name: "copy last", olderHolds: true},
		{name: "copy first", olderLast: true, olderHolds: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")

			s, err := NewState(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			nodes := make([]types.NodeView, 0, 3)

			for _, name := range []string{"carol", "alice", "bob"} {
				user := s.CreateUserForTest(name)
				pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
				require.NoError(t, err)

				nv, err := registerWithKey(s, pak.Key)
				require.NoError(t, err)

				nodes = append(nodes, nv)
			}

			observer, older, newer := nodes[0], nodes[1], nodes[2]
			nodeKey := older.NodeKey()

			machine := newer.MachineKey()
			if tc.sameMachine {
				machine = older.MachineKey()
			}

			now := time.Now().UTC()
			olderLogin, newerLogin := now.Add(-time.Hour), now

			if tc.olderLast {
				olderLogin, newerLogin = newerLogin, olderLogin
			}

			// Seen in the other order, as with an old session that ends late.
			row := func(id types.NodeID, mk key.MachinePublic, login, seen time.Time) {
				t.Helper()

				require.NoError(t, s.db.DB.Exec(
					"UPDATE nodes SET node_key = ?, machine_key = ?, updated_at = ?, last_seen = ? WHERE id = ?",
					nodeKey.String(),
					mk.String(),
					login,
					seen,
					id,
				).Error)
			}
			row(older.ID(), older.MachineKey(), olderLogin, newerLogin)
			row(newer.ID(), machine, newerLogin, olderLogin)

			restart := func() {
				t.Helper()
				require.NoError(t, s.Close())

				s, err = NewState(t.Context(), cfg)
				require.NoError(t, err)
				_, err = s.SetPolicy([]byte(openPolicy))
				require.NoError(t, err)
			}
			restart()

			holder, other := newer.ID(), older.ID()
			if tc.olderHolds {
				holder, other = other, holder
			}

			got, ok := s.GetNodeByNodeKey(nodeKey)
			require.True(t, ok)
			assert.Equal(t, holder, got.ID())
			assert.ElementsMatch(
				t,
				[]types.NodeID{older.ID(), newer.ID()},
				s.Snapshot().ListPeerIDs(observer.ID()),
			)

			loser, ok := s.GetNodeByID(other)
			require.True(t, ok)
			assert.NotEqual(t, nodeKey, loser.NodeKey())

			stored, err := s.db.GetNodeByID(other)
			require.NoError(t, err)
			assert.Equal(t, loser.NodeKey(), stored.NodeKey)

			require.NoError(t, s.DeleteNode(got))

			for range 2 {
				_, ok = s.GetNodeByNodeKey(nodeKey)
				assert.False(t, ok, "nobody has the key of the deleted node")
				restart()
			}
		})
	}
}

// TestNodesWithoutANodeKeyShareNone: they are not given one.
func TestNodesWithoutANodeKeyShareNone(t *testing.T) {
	nodes := types.Nodes{{ID: 1}, {ID: 2}}
	require.NoError(t, partSharedNodeKeys(nil, nodes))
	assert.True(t, nodes[0].NodeKey.IsZero())
	assert.True(t, nodes[1].NodeKey.IsZero())
}

// TestLoginTakesTheNodeKey: alice and bob log in on one device, through the browser,
// and its client keeps its node key. Whoever logged in last has the key, also when the
// node had it before, and also after a restart. The other node has a key that no client
// has, and stays a peer. An auth key under a live node key is a restart of its node and
// takes nothing. The key of a deleted node goes to nobody.
func TestLoginTakesTheNodeKey(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)

	alice, bob := s.CreateUserForTest("alice"), s.CreateUserForTest("bob")
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	_, err = s.SetPolicy(
		[]byte(openPolicy),
	)
	require.NoError(t, err)

	newKey := func(user *types.User) string {
		pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		return pak.Key
	}

	observer, err := registerWithKey(s, newKey(bob))
	require.NoError(t, err)

	nodeKey, machine := key.NewNode().Public(), key.NewMachine().Public()

	login := func(user *types.User) types.NodeID {
		nv, err := browserLogin(t, s, user, machine, nodeKey)
		require.NoError(t, err)

		return nv.ID()
	}

	holds := func(id types.NodeID, when string) {
		t.Helper()

		holder, ok := s.GetNodeByNodeKey(nodeKey)
		require.True(t, ok)
		assert.Equal(
			t,
			id,
			holder.ID(),
			when,
		)

		for _, node := range s.GetNodesByMachineKey(machine) {
			row, err := s.db.GetNodeByID(node.ID())
			require.NoError(t, err)
			assert.Equal(t, node.NodeKey(), row.NodeKey, when)
			assert.Equal(t, node.ID() == id, node.NodeKey() == nodeKey, when)
			assert.Contains(t, s.Snapshot().ListPeerIDs(observer.ID()), node.ID(), when)
		}
	}

	restart := func() {
		require.NoError(t, s.Close())

		s, err = NewState(t.Context(), cfg)
		require.NoError(t, err)
	}

	t.Cleanup(func() { _ = s.Close() })

	alices := login(alice)
	bobs := login(bob)
	require.NotEqual(t, alices, bobs)
	holds(bobs, "bob logged in")

	epochs := map[types.NodeID]uint64{}
	for _, id := range []types.NodeID{alices, bobs} {
		epochs[id] = s.Connect(id)
	}

	require.NoError(t, s.Disconnect(alices, epochs[alices]))

	assert.Equal(t, alices, login(alice))
	holds(alices, "alice logged in again")

	require.NoError(t, s.Disconnect(bobs, epochs[bobs]))
	holds(alices, "bob's stream ended")

	restart()
	holds(alices, "after a restart")

	assert.Equal(t, bobs, login(bob))
	holds(bobs, "the other node logged in")

	restart()
	holds(bobs, "after a second restart")

	node, err := s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: newKey(alice)},
			NodeKey:  nodeKey,
			Hostinfo: &tailcfg.Hostinfo{Hostname: "laptop"},
		},
		machine,
	)
	require.NoError(t, err)
	assert.Equal(t, bobs, node.ID())
	holds(bobs, "alice's auth key")

	require.NoError(t, s.DeleteNode(node))

	for range 2 {
		_, ok := s.GetNodeByNodeKey(nodeKey)
		assert.False(t, ok, "alice's node does not speak for bob's client")
		restart()
	}
}

// browserLogin logs user in on machine under nodeKey, as a browser login does.
func browserLogin(
	t *testing.T,
	s *State,
	user *types.User,
	machine key.MachinePublic,
	nodeKey key.NodePublic,
) (types.NodeView, error) {
	t.Helper()

	id := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(
		id,
		types.NewRegisterAuthRequest(&types.RegistrationData{
			MachineKey: machine,
			NodeKey:    nodeKey,
			Hostname:   "laptop",
			Hostinfo:   &tailcfg.Hostinfo{Hostname: "laptop"},
		}),
	))

	return s.HandleNodeFromAuthPath(id, types.UserID(user.ID), nil, "oidc")
}

// TestTakenNodeKeyIsStoredWithItsLogin: the login that takes a node key stores also that
// the other node lost it, so that no moment is left at which a deletion of the node that
// has it now, and a restart, give the client the other user's node. A write of the other
// node as memory still has it does not give the key back.
func TestTakenNodeKeyIsStoredWithItsLogin(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	alice, bob := s.CreateUserForTest("alice"), s.CreateUserForTest("bob")
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	machine, nodeKey := key.NewMachine().Public(), key.NewNode().Public()

	alices, err := browserLogin(t, s, alice, machine, nodeKey)
	require.NoError(t, err)

	row := func() key.NodePublic {
		stored, err := s.db.GetNodeByID(alices.ID())
		require.NoError(t, err)

		return stored.NodeKey
	}

	var stored key.NodePublic

	// Bob's row is there and memory does not have him yet.
	s.nodeInserted = func() {
		held, ok := s.GetNodeByNodeKey(nodeKey)
		require.True(t, ok)
		require.Equal(t, alices.ID(), held.ID())

		stored = row()
		assert.NotEqual(t, nodeKey, stored)

		require.NoError(
			t,
			s.db.DB.Select(nodeUpdateColumns).Updates(held.AsStruct()).Error,
		)
		assert.Equal(t, stored, row(), "after a write of alice's node as memory has it")
	}

	bobs, err := browserLogin(t, s, bob, machine, nodeKey)
	require.NoError(t, err)

	node, ok := s.GetNodeByID(alices.ID())
	require.True(t, ok)
	assert.Equal(t, stored, node.NodeKey(), "memory has the key of the row")

	require.NoError(t, s.DeleteNode(bobs))
	require.NoError(t, s.Close())

	s, err = NewState(t.Context(), cfg)
	require.NoError(t, err)

	_, ok = s.GetNodeByNodeKey(nodeKey)
	assert.False(t, ok, "alice's node does not speak for bob's client")
}

// TestLostLoginKeepsATakenNodeKey: as [TestTakenNodeKeyIsStoredWithItsLogin], where
// nobody answered whether the login was stored. Once that is known, the node that took
// the key can be deleted at once.
func TestLostLoginKeepsATakenNodeKey(t *testing.T) {
	t.Parallel()

	s, p, cfg := lostCommitState(t, nil)
	s = withoutCommitStatus(t, s, cfg)
	s.beforeLearn = func() { <-s.stopping.Done() }

	alice, bob := s.CreateUserForTest("alice"), s.CreateUserForTest("bobby")
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	machine, nodeKey := key.NewMachine().Public(), key.NewNode().Public()

	alices, err := browserLogin(t, s, alice, machine, nodeKey)
	require.NoError(t, err)

	p.fault(commitFault{})

	_, err = browserLogin(t, s, bob, machine, nodeKey)
	require.True(t, errorIsUnknown(err), "%v", err)
	require.NoError(t, s.tryLearn(device{machine: machine}))

	bobs, ok := s.GetNodeByNodeKey(nodeKey)
	require.True(t, ok)
	require.NotEqual(t, alices.ID(), bobs.ID())

	lost, ok := s.GetNodeByID(alices.ID())
	require.True(t, ok)

	require.NoError(t, s.DeleteNode(bobs))
	require.NoError(t, s.Close())

	s, err = NewState(t.Context(), cfg)
	require.NoError(t, err)

	defer s.Close()

	_, ok = s.GetNodeByNodeKey(nodeKey)
	assert.False(t, ok, "alice's node does not speak for bob's client")

	node, ok := s.GetNodeByID(alices.ID())
	require.True(t, ok)
	assert.Equal(t, lost.NodeKey(), node.NodeKey())
}

// TestLostLoginTakesTheNodeKeyIfStored: nobody answered whether bob's login on alice's
// device was stored. Her node keeps its node key until that is known, and loses it only
// if it was.
func TestLostLoginTakesTheNodeKeyIfStored(t *testing.T) {
	t.Parallel()

	for _, stored := range []bool{true, false} {
		t.Run(fmt.Sprintf("stored=%t", stored), func(t *testing.T) {
			t.Parallel()

			s, p, alice, bob := doubtfulState(t)
			machine, nodeKey := key.NewMachine().Public(), key.NewNode().Public()

			alices, err := browserLogin(t, s, alice.user, machine, nodeKey)
			require.NoError(t, err)

			holds := func() types.NodeID {
				holder, ok := s.GetNodeByNodeKey(nodeKey)
				require.True(t, ok)

				return holder.ID()
			}

			p.fault(commitFault{drop: !stored})

			_, err = browserLogin(t, s, bob.user, machine, nodeKey)
			require.True(t, errorIsUnknown(err), "%v", err)
			assert.Equal(t, alices.ID(), holds(), "not known yet")

			require.NoError(t, s.tryLearn(device{machine: machine}))
			assert.Equal(t, stored, alices.ID() != holds())

			node, ok := s.GetNodeByID(alices.ID())
			require.True(t, ok)

			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				row, err := s.db.GetNodeByID(alices.ID())
				if assert.NoError(c, err) {
					assert.Equal(c, node.NodeKey(), row.NodeKey)
					assert.WithinDuration(
						c,
						alices.AsStruct().UpdatedAt,
						row.UpdatedAt,
						time.Millisecond,
						"only its own login sets when a node logged in last",
					)
				}
			}, 5*time.Second, 10*time.Millisecond)
		})
	}
}

// TestAskForTagsUnderATakenNodeKey: a login of another user takes the node key that a
// client uses, and the client asks for other tags while the login writes its row. The
// node that loses the key keeps its user, and the client is told to ask again.
func TestAskForTagsUnderATakenNodeKey(t *testing.T) {
	for _, known := range []bool{false, true} {
		t.Run(fmt.Sprintf("the user has a node there %t", known), func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")
			s, err := NewState(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			alice, bob := s.CreateUserForTest("alice"), s.CreateUserForTest("bob")
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			_, err = s.SetPolicy([]byte(`{"tagOwners":{"tag:a":["alice@","bob@"]}}`))
			require.NoError(t, err)

			machine, nodeKey := key.NewMachine().Public(), key.NewNode().Public()

			loser, err := browserLogin(t, s, alice, machine, nodeKey)
			require.NoError(t, err)

			if known {
				_, err = browserLogin(t, s, bob, machine, key.NewNode().Public())
				require.NoError(t, err)
			}

			var once sync.Once

			asked := make(chan error, 1)

			onNodeWrite(t, s, func(*gorm.DB) {
				once.Do(func() {
					go func() {
						asked <- s.UpdateNodeFromMapRequest(
							t.Context(),
							loser.ID(),
							tailcfg.MapRequest{
								NodeKey: nodeKey,
								Hostinfo: &tailcfg.Hostinfo{
									Hostname:    "laptop",
									RequestTags: []string{"tag:a"},
								},
							},
						)
					}()

					waitParked(t, "[sync.Mutex.Lock", "UpdateNodeFromMapRequest")
				})
			})

			winner, err := browserLogin(t, s, bob, machine, nodeKey)
			require.NoError(t, err)
			require.ErrorIs(t, <-asked, ErrNodeKeyChanged)
			require.NotEqual(t, loser.ID(), winner.ID())

			for range 2 {
				for id, user := range map[types.NodeID]uint{
					loser.ID(): alice.ID, winner.ID(): bob.ID,
				} {
					node, ok := s.GetNodeByID(id)
					require.True(t, ok)
					assert.False(t, node.IsTagged())
					assert.Equal(t, user, node.UserID().Get())
					assert.Equal(t, id == winner.ID(), node.NodeKey() == nodeKey)
				}

				require.NoError(t, s.Close())

				s, err = NewState(t.Context(), cfg)
				require.NoError(t, err)
			}
		})
	}
}
