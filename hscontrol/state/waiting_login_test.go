package state

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// link is a browser login that a client opened and waits on.
type link struct {
	id      types.AuthID
	req     *types.AuthRequest
	nodeKey key.NodePublic
}

// openLink has machine wait on a browser login that is to replace the node key old.
func openLink(
	t *testing.T,
	s *State,
	machine key.MachinePublic,
	old key.NodePublic,
) link {
	t.Helper()

	l := link{id: types.MustAuthID(), nodeKey: key.NewNode().Public()}
	l.req = types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: machine,
		NodeKey:    l.nodeKey,
		OldNodeKey: old,
		Hostname:   "login",
		Hostinfo:   &tailcfg.Hostinfo{Hostname: "login"},
	})
	require.NoError(t, s.SetAuthCacheEntry(l.id, l.req))

	return l
}

// waitingLoginNode is a node of alice, whose key expired unless live.
func waitingLoginNode(t *testing.T, live bool) (*State, types.NodeView, *types.User) {
	t.Helper()

	s, alice, bob := loginState(t)

	node, err := s.loginForTest(key.NewMachine().Public(), alice)
	require.NoError(t, err)

	expiry := time.Now().Add(time.Hour)
	if !live {
		expiry = time.Now().Add(-time.Hour)
	}

	node, err = s.ExpireNodeAt(node.ID(), expiry)
	require.NoError(t, err)

	return s, node, bob
}

// expiryOffWrites are the ways to turn key expiry off.
var expiryOffWrites = map[string]func(*State, types.NodeID) (types.NodeView, error){
	"switch": func(s *State, id types.NodeID) (types.NodeView, error) {
		return s.SetNodeKeyExpiryDisabled(id, true)
	},
	"patch": func(s *State, id types.NodeID) (types.NodeView, error) {
		return s.PatchNode(id, "", NodePatch{NeverExpires: true})
	},
}

// TestExpiryOffFinishesTheWaitingLogin: key expiry that is turned off on an expired node
// accepts the login that its client waits on, and nothing else of the node changes.
func TestExpiryOffFinishesTheWaitingLogin(t *testing.T) {
	for name, write := range expiryOffWrites {
		t.Run(name, func(t *testing.T) {
			s, node, _ := waitingLoginNode(t, false)
			earlier := openLink(t, s, node.MachineKey(), node.NodeKey())
			later := openLink(t, s, node.MachineKey(), node.NodeKey())
			another := openLink(t, s, node.MachineKey(), key.NewNode().Public())
			unnamed := openLink(t, s, node.MachineKey(), key.NodePublic{})

			got, err := write(s, node.ID())
			require.NoError(t, err)
			require.True(t, later.req.IsFinished())
			require.False(t, earlier.req.IsFinished())
			require.False(t, another.req.IsFinished())
			require.False(t, unnamed.req.IsFinished())

			verdict := later.req.Verdict()
			require.True(t, verdict.Accept())
			assert.Equal(t, node.ID(), verdict.Node.ID())
			assert.Equal(t, later.nodeKey, got.NodeKey())

			want := node.AsStruct()
			want.NodeKey, want.Expiry, want.KeyExpiryDisabled = later.nodeKey, nil, true

			row, err := s.db.GetNodeByID(node.ID())
			require.NoError(t, err)

			held, ok := s.GetNodeByID(node.ID())
			require.True(t, ok)

			for where, n := range map[string]types.NodeView{
				"memory": held, "row": row.View(),
			} {
				assert.False(t, n.IsExpired(), where)
				assert.Equal(t, want.NodeKey, n.NodeKey(), where)
				assert.False(t, n.Expiry().Valid(), where)
				assert.True(t, n.KeyExpiryDisabled(), where)
				assert.Equal(t, want.GivenName, n.GivenName(), where)
				assert.Equal(t, want.Hostname, n.Hostname(), where)
				assert.Equal(t, *want.UserID, n.UserID().Get(), where)
				assert.Equal(t, *want.CreatedByUserID, n.CreatedByUserID().Get(), where)
				assert.Equal(t, want.RegisterMethod, n.RegisterMethod(), where)
				assert.Equal(t, want.IPs(), n.IPs(), where)
			}
		})
	}
}

// TestExpiryOffLeavesOtherLogins: a login that may be another person's or machine's, or
// is of a node that needs none, waits on, and the write turns the switch alone.
func TestExpiryOffLeavesOtherLogins(t *testing.T) {
	for name, tt := range map[string]struct {
		live, tagged bool
		open         func(*testing.T, *State, types.NodeView) link
	}{
		"names no key": {
			open: func(t *testing.T, s *State, n types.NodeView) link {
				t.Helper()

				return openLink(t, s, n.MachineKey(), key.NodePublic{})
			},
		},
		"names another key": {
			open: func(t *testing.T, s *State, n types.NodeView) link {
				t.Helper()

				return openLink(t, s, n.MachineKey(), key.NewNode().Public())
			},
		},
		"another machine": {
			open: func(t *testing.T, s *State, n types.NodeView) link {
				t.Helper()

				return openLink(t, s, key.NewMachine().Public(), n.NodeKey())
			},
		},
		"not expired": {
			live: true,
		},
		"tagged": {
			tagged: true,
		},
	} {
		for by, write := range expiryOffWrites {
			t.Run(name+", "+by, func(t *testing.T) {
				s, node, _ := waitingLoginNode(t, tt.live)

				if tt.tagged {
					var err error

					node, err = s.SetNodeTags(node.ID(), []string{"tag:alice"})
					require.NoError(t, err)
				}

				if tt.open == nil {
					tt.open = func(t *testing.T, s *State, n types.NodeView) link {
						t.Helper()

						return openLink(t, s, n.MachineKey(), n.NodeKey())
					}
				}

				waiting := tt.open(t, s, node)

				got, err := write(s, node.ID())
				require.NoError(t, err)
				assert.False(t, waiting.req.IsFinished())
				assert.True(t, got.KeyExpiryDisabled())
				assert.Equal(t, node.NodeKey(), got.NodeKey())
				assert.Equal(t, node.Expiry(), got.Expiry())
				assert.Equal(t, node.Tags().AsSlice(), got.Tags().AsSlice())
			})
		}
	}
}

// TestExpiryOffLeavesAKeyInUse: a node of another user on the same machine keeps the node
// key that a login gave it, though a link for the expired node names that key too.
func TestExpiryOffLeavesAKeyInUse(t *testing.T) {
	for _, meanwhile := range []bool{false, true} {
		s, node, bob := waitingLoginNode(t, false)
		waiting := openLink(t, s, node.MachineKey(), node.NodeKey())

		join := func() types.NodeView {
			id := types.MustAuthID()
			require.NoError(t, s.SetAuthCacheEntry(
				id,
				types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: node.MachineKey(),
					NodeKey:    waiting.nodeKey,
					Hostname:   "other",
					Hostinfo:   &tailcfg.Hostinfo{Hostname: "other"},
				}),
			))

			other, err := s.HandleNodeFromAuthPath(
				id,
				types.UserID(bob.ID),
				nil,
				util.RegisterMethodOIDC,
			)
			require.NoError(t, err)

			return other
		}

		var other types.NodeView

		if meanwhile {
			met, written := make(chan struct{}), make(chan error, 1)

			waiting.req.SetWaitHookForTesting(func() { close(met) })

			claimed, err := waiting.req.ClaimWait(t.Context())
			require.NoError(t, err)
			require.True(t, claimed)

			go func() {
				_, err := s.SetNodeKeyExpiryDisabled(node.ID(), true)
				written <- err
			}()

			meet(t, met)

			other = join()

			waiting.req.Release()
			require.NoError(t, <-written)
		} else {
			other = join()

			_, err := s.SetNodeKeyExpiryDisabled(node.ID(), true)
			require.NoError(t, err)
		}

		require.NotEqual(t, node.ID(), other.ID())
		assert.False(t, waiting.req.IsFinished())

		held, _ := s.GetNodeByID(node.ID())
		assert.True(t, held.KeyExpiryDisabled())
		assert.Equal(t, node.NodeKey(), held.NodeKey())

		holder, ok := s.GetNodeByNodeKey(waiting.nodeKey)
		require.True(t, ok)
		assert.Equal(t, other.ID(), holder.ID())
		assert.Equal(t, bob.ID, holder.UserID().Get())
	}
}

// TestExpiryOffIsRefusedWhole: a write that is refused finishes no login and changes
// nothing. The next one does.
func TestExpiryOffIsRefusedWhole(t *testing.T) {
	s, node, bob := waitingLoginNode(t, false)
	other, err := s.loginForTest(key.NewMachine().Public(), bob)
	require.NoError(t, err)

	waiting := openLink(t, s, node.MachineKey(), node.NodeKey())
	failNodeWrite(t, s)

	off := func(revision string, name *string) error {
		_, err := s.PatchNode(
			node.ID(),
			revision,
			NodePatch{NeverExpires: true, Name: name},
		)

		return err
	}

	require.ErrorIs(t, off("", nil), errInjectedNodeUpdate)
	require.ErrorIs(t, off("stale", nil), ErrNodeRevisionChanged)
	require.ErrorIs(t, off("", new(other.GivenName())), ErrNodeNameNotUnique)

	held, _ := s.GetNodeByID(node.ID())
	require.Equal(t, node.AsStruct(), held.AsStruct())
	require.False(t, waiting.req.IsFinished())

	require.NoError(t, off(node.Revision(), new("renamed")))
	require.True(t, waiting.req.IsFinished())

	held, _ = s.GetNodeByID(node.ID())
	require.Equal(t, "renamed", held.GivenName())
	require.Equal(t, waiting.nodeKey, held.NodeKey())

	row, err := s.db.GetNodeByID(node.ID())
	require.NoError(t, err)
	require.Equal(t, "renamed", row.GivenName)
	require.Equal(t, waiting.nodeKey, row.NodeKey)
}

// TestExpiryOffBesideThePerson: of a write and a person who answers the login at the same
// time, one finishes it, and the write turns the switch either way.
func TestExpiryOffBesideThePerson(t *testing.T) {
	for _, personFirst := range []bool{true, false} {
		s, node, bob := waitingLoginNode(t, false)
		waiting := openLink(t, s, node.MachineKey(), node.NodeKey())

		written := make(chan error, 1)
		write := func() {
			_, err := s.SetNodeKeyExpiryDisabled(node.ID(), true)
			written <- err
		}
		person := func() error {
			_, err := s.HandleNodeFromAuthPath(
				waiting.id,
				types.UserID(node.UserID().Get()),
				nil,
				util.RegisterMethodOIDC,
			)

			return err
		}

		if personFirst {
			met := make(chan struct{})

			waiting.req.SetWaitHookForTesting(func() { close(met) })
			s.SetAuthRequestClaimedHookForTesting(func() {
				go write()

				meet(t, met)
			})
			require.NoError(t, person())
			require.NoError(t, <-written)
		} else {
			met, answered := make(chan struct{}), make(chan error, 1)

			waiting.req.SetWaitHookForTesting(func() { close(met) })
			onNodeUpdate(t, s, func() {
				go func() { answered <- person() }()

				meet(t, met)
			})
			write()
			require.NoError(t, <-written)
			require.ErrorIs(t, <-answered, db.ErrNodeNotFoundRegistrationCache)
		}

		held, _ := s.GetNodeByID(node.ID())
		assert.Equal(t, waiting.nodeKey, held.NodeKey())
		assert.True(t, held.KeyExpiryDisabled())
		assert.False(t, held.IsExpired())
		assert.Equal(t, node.UserID().Get(), held.UserID().Get())

		// Another machine of another user is not held up.
		_, err := s.loginForTest(key.NewMachine().Public(), bob)
		require.NoError(t, err)
	}
}

// meet waits until one who answers the login finds it held by the other.
func meet(t *testing.T, met <-chan struct{}) {
	t.Helper()

	select {
	case <-met:
	case <-time.After(5 * time.Second):
		t.Error("nobody waited for who had the login")
	}
}

// onNodeUpdate runs do once, before the next update of a node.
func onNodeUpdate(t *testing.T, s *State, do func()) {
	t.Helper()

	ran := false

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register(t.Name()+" once", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" && !ran {
				ran = true

				do()
			}
		}))
}

// TestExpiryOffLosesItsCommit: the login is finished once, with the switch, though the
// COMMIT got no answer: nobody sees half of it.
func TestExpiryOffLosesItsCommit(t *testing.T) {
	t.Parallel()

	for _, drop := range []bool{false, true} {
		s, p, cfg := lostCommitState(t, nil)
		s = withoutCommitStatus(t, s, cfg)
		alice := s.CreateUserForTest("alice")

		require.NoError(t, s.UpdatePolicyManagerUsersForTest())

		node, err := s.loginForTest(key.NewMachine().Public(), alice)
		require.NoError(t, err)
		node, err = s.ExpireNodeAt(node.ID(), time.Now().Add(-time.Hour))
		require.NoError(t, err)

		waiting := openLink(t, s, node.MachineKey(), node.NodeKey())

		p.fault(commitFault{drop: drop})

		_, err = s.SetNodeKeyExpiryDisabled(node.ID(), true)
		require.True(t, errorIsUnknown(err), "%v", err)
		s.WaitLearnedForTest()

		held, _ := s.GetNodeByID(node.ID())
		assert.Equal(t, !drop, held.KeyExpiryDisabled())
		assert.Equal(t, !drop, held.NodeKey() == waiting.nodeKey)
		assert.Equal(t, drop, held.IsExpired())
		// Its client is let in, or a person can still answer the login.
		assert.Equal(t, !drop, waiting.req.IsFinished())

		row, err := s.db.GetNodeByID(node.ID())
		require.NoError(t, err)
		assert.Equal(t, row.NodeKey, held.NodeKey())
		assert.Equal(t, row.KeyExpiryDisabled, held.KeyExpiryDisabled())
	}
}
