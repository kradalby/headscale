package state

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestSharedNodeKeyHasOneHolder: two nodes that an older version let take one
// node key. The machine that had it first keeps it from a copy; of one
// machine's nodes the one seen last holds it and peers see it alone. A later
// sighting moves nothing, and a holder that goes hands the key on.
func TestSharedNodeKeyHasOneHolder(t *testing.T) {
	for _, tc := range []struct {
		name        string
		sameMachine bool
		// olderSeen: the older node is the one seen last.
		olderSeen, olderHolds bool
		// holderRotates: the holder takes another key instead of being deleted.
		holderRotates bool
	}{
		{name: "one machine, older seen last", sameMachine: true, olderSeen: true, olderHolds: true},
		{name: "one machine, newer seen last", sameMachine: true},
		{name: "one machine, holder takes another key", sameMachine: true, holderRotates: true},
		{name: "copy seen last", olderHolds: true},
		{name: "copy seen first", olderSeen: true, olderHolds: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")

			s, err := NewState(t.Context(), cfg)
			require.NoError(t, err)

			users := []*types.User{
				s.CreateUserForTest("carol"),
				s.CreateUserForTest("alice"),
				s.CreateUserForTest("bob"),
			}

			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			_, err = s.SetPolicy(
				[]byte(`{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`),
			)
			require.NoError(t, err)

			nodes := make([]types.NodeView, 0, len(users))

			for _, u := range users {
				pak, err := s.CreatePreAuthKey(u.TypedID(), true, false, nil, nil)
				require.NoError(t, err)

				nv, err := registerWithKey(s, pak.Key)
				require.NoError(t, err)

				nodes = append(nodes, nv)
			}

			observer, older, newer := nodes[0], nodes[1], nodes[2]

			machine := newer.MachineKey()
			if tc.sameMachine {
				machine = older.MachineKey()
			}

			now := time.Now().UTC()
			olderSeen, newerSeen := now.Add(-time.Hour), now

			if tc.olderSeen {
				olderSeen, newerSeen = newerSeen, olderSeen
			}

			require.NoError(t, s.db.DB.Exec(
				"UPDATE nodes SET last_seen = ? WHERE id = ?",
				olderSeen,
				older.ID(),
			).Error)
			require.NoError(t, s.db.DB.Exec(
				"UPDATE nodes SET node_key = ?, machine_key = ?, last_seen = ? WHERE id = ?",
				older.NodeKey().String(),
				machine.String(),
				newerSeen,
				newer.ID(),
			).Error)
			require.NoError(t, s.Close())

			s, err = NewState(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			holder, other := newer.ID(), older.ID()
			if tc.olderHolds {
				holder, other = other, holder
			}

			peers := []types.NodeID{older.ID(), newer.ID()}
			if tc.sameMachine {
				peers = []types.NodeID{holder}
			}

			check := func(when string) {
				t.Helper()

				got, ok := s.GetNodeByNodeKey(older.NodeKey())
				require.True(t, ok, when)
				assert.Equal(t, holder, got.ID(), when)

				assert.Equal(t, peers, s.Snapshot().ListPeerIDs(observer.ID()), when)
			}

			check("at start")

			s.world.UpdateNode(other, func(n *types.Node) {
				n.LastSeen = new(now.Add(time.Hour))
			})
			check("after a sighting of the other")

			member := func(id types.NodeID) bool {
				snap := s.Snapshot()
				_, ok := snap.s.Get(s.world.members).m.Get(id)

				return ok
			}

			assert.True(t, member(holder))
			assert.Equal(t, !tc.sameMachine, member(other))

			if tc.holderRotates {
				s.world.UpdateNode(holder, func(n *types.Node) {
					n.NodeKey = key.NewNode().Public()
				})

				peers = []types.NodeID{older.ID(), newer.ID()}
			} else {
				gone, _ := s.GetNodeByID(holder)
				require.NoError(t, s.DeleteNode(gone))

				peers = []types.NodeID{other}
			}

			holder = other

			check("after the holder let go")
			assert.True(t, member(other))
		})
	}
}

// TestNodesWithoutANodeKeyShareNone: they do not hide each other.
func TestNodesWithoutANodeKeyShareNone(t *testing.T) {
	machine := key.NewMachine().Public()
	nodes := map[types.NodeID]*types.Node{
		1: {ID: 1, MachineKey: machine},
		2: {ID: 2, MachineKey: machine},
	}

	orderSharedNodeKeys(nodes)
	assert.Zero(t, nodes[1].KeyOrder)
	assert.Empty(t, (&nodeIndex{}).onNodeKey(key.NodePublic{}))
}

// TestLoginTakesTheNodeKey: alice and bob log in on one device, through the browser,
// and its client keeps its node key. Whoever logged in last holds the key, also when
// the node had it before, and also after a restart: the others are hidden. An auth key
// under a live node key is a restart of the holder and takes nothing.
func TestLoginTakesTheNodeKey(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.db")

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)

	alice, bob := s.CreateUserForTest("alice"), s.CreateUserForTest("bob")
	require.NoError(t, s.UpdatePolicyManagerUsersForTest())

	_, err = s.SetPolicy(
		[]byte(`{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}`),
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

		nv, err := s.HandleNodeFromAuthPath(
			id,
			types.UserID(user.ID),
			nil,
			util.RegisterMethodCLI,
		)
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
		assert.Equal(
			t,
			[]types.NodeID{id},
			s.Snapshot().ListPeerIDs(observer.ID()),
			when,
		)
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

	// Offline, as one whose session ended, a node keeps the time peers see.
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

	// The double is of the database now.
	assert.Equal(t, bobs, login(bob))
	holds(bobs, "the hidden node logged in")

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
}
