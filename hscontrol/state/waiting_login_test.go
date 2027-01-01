package state

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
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

// openLink has machine wait on a browser login that is to replace the node key old and
// asks for tags.
func openLink(
	t *testing.T,
	s *State,
	machine key.MachinePublic,
	old key.NodePublic,
	tags ...string,
) link {
	t.Helper()

	l := link{id: types.MustAuthID(), nodeKey: key.NewNode().Public()}
	l.req = types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: machine,
		NodeKey:    l.nodeKey,
		OldNodeKey: old,
		Hostname:   "again",
		Hostinfo:   &tailcfg.Hostinfo{Hostname: "again", RequestTags: tags},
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
// accepts the login that its client waits on, which brings its hostname, and nothing else
// of the node changes.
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
			want.Hostname, want.GivenName = "again", "again"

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

// TestExpiryOffGivesTheTagsOfTheLogin: a login that expiry off finishes gives the node its
// tags, as one that the user of the node finished.
func TestExpiryOffGivesTheTagsOfTheLogin(t *testing.T) {
	routes := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}

	for database, newState := range map[string]func(*testing.T) *State{
		"sqlite": func(t *testing.T) *State {
			t.Helper()

			return persistTestReopen(t, t.TempDir()+"/headscale.db")
		},
		"postgres": newPostgresStateForTest,
	} {
		for by, write := range expiryOffWrites {
			t.Run(database+", "+by, func(t *testing.T) {
				s := newState(t)
				alice := s.CreateUserForTest("alice")
				require.NoError(t, s.UpdatePolicyManagerUsersForTest())

				_, err := s.SetPolicy([]byte(`{
					"tagOwners": {"tag:a": ["alice@"], "tag:b": ["alice@"]},
					"autoApprovers": {"routes": {"10.0.0.0/8": ["tag:a"]}}
				}`))
				require.NoError(t, err)

				node, err := s.loginForTest(key.NewMachine().Public(), alice)
				require.NoError(t, err)
				announce(t, s, node.ID(), routes...)
				_, err = s.ExpireNodeAt(node.ID(), time.Now().Add(-time.Hour))
				require.NoError(t, err)

				waiting := openLink(
					t,
					s,
					node.MachineKey(),
					node.NodeKey(),
					"tag:b",
					"tag:a",
				)

				got, err := write(s, node.ID())
				require.NoError(t, err)
				require.True(t, waiting.req.IsFinished())
				assert.True(t, waiting.req.Verdict().Node.IsTagged())

				row, err := s.db.GetNodeByID(node.ID())
				require.NoError(t, err)

				held, _ := s.GetNodeByID(node.ID())

				for where, n := range map[string]types.NodeView{
					"answer": got, "memory": held, "row": row.View(),
				} {
					assert.Equal(t, []string{"tag:a", "tag:b"}, n.Tags().AsSlice(), where)
					assert.False(t, n.UserID().Valid(), where)
					assert.Equal(t, alice.ID, n.CreatedByUserID().Get(), where)
					assert.Equal(t, waiting.nodeKey, n.NodeKey(), where)
					assert.True(t, n.KeyExpiryDisabled(), where)
					assert.False(t, n.Expiry().Valid(), where)
					assert.Equal(t, []string{"tag:b", "tag:a"}, n.RequestTags(), where)
					assert.Equal(t, routes, n.ApprovedRoutes().AsSlice(), where)
				}
			})
		}
	}
}

// TestExpiryOffRefusesTheTagsOfTheLogin: if the user of the node may not give each tag that
// the login asks for, only the switch turns. Its client is told, an older login waits on,
// and a person can still answer the refused one.
func TestExpiryOffRefusesTheTagsOfTheLogin(t *testing.T) {
	for by, write := range expiryOffWrites {
		t.Run(by, func(t *testing.T) {
			s, node, bob := waitingLoginNode(t, false)
			asked := []string{"tag:alice", "tag:bob", "tag:nobody"}
			older := openLink(t, s, node.MachineKey(), node.NodeKey())
			newer := openLink(t, s, node.MachineKey(), node.NodeKey(), asked...)

			// A write that is refused itself tells nobody.
			_, err := s.PatchNode(node.ID(), "stale", NodePatch{NeverExpires: true})
			require.ErrorIs(t, err, ErrNodeRevisionChanged)

			other, err := s.loginForTest(key.NewMachine().Public(), bob)
			require.NoError(t, err)
			_, err = s.PatchNode(
				node.ID(),
				"",
				NodePatch{NeverExpires: true, Name: new(other.GivenName())},
			)
			require.ErrorIs(t, err, ErrNodeNameNotUnique)
			require.Empty(t, newer.req.Refusal())

			parked := newer.req.Park()

			_, err = write(s, node.ID())
			require.NoError(t, err)

			row, err := s.db.GetNodeByID(node.ID())
			require.NoError(t, err)

			held, _ := s.GetNodeByID(node.ID())

			for where, n := range map[string]types.NodeView{
				"memory": held, "row": row.View(),
			} {
				assert.True(t, n.KeyExpiryDisabled(), where)
				assert.Equal(t, node.NodeKey(), n.NodeKey(), where)
				assert.True(t, node.Expiry().Get().Equal(n.Expiry().Get()), where)
				assert.False(t, n.IsTagged(), where)
				assert.Equal(t, node.UserID().Get(), n.UserID().Get(), where)
				assert.Empty(t, n.RequestTags(), where)
			}

			select {
			case <-parked:
			default:
				t.Error("the client that waits is not woken")
			}

			assert.Equal(
				t,
				"requested tags [tag:bob tag:nobody] are invalid or not permitted",
				newer.req.Refusal(),
			)
			assert.False(t, newer.req.IsFinished())
			assert.False(t, older.req.IsFinished())
			require.Empty(t, older.req.Refusal())

			person := func() (types.NodeView, error) {
				return s.HandleNodeFromAuthPath(
					newer.id,
					types.UserID(node.UserID().Get()),
					nil,
					util.RegisterMethodOIDC,
				)
			}

			_, err = person()
			require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted)

			_, err = s.SetPolicy([]byte(`{"tagOwners": {
				"tag:alice": ["alice@"], "tag:bob": ["alice@"], "tag:nobody": ["alice@"]
			}}`))
			require.NoError(t, err)

			got, err := person()
			require.NoError(t, err)
			assert.Equal(t, node.ID(), got.ID())
			assert.True(t, got.IsTagged())
			assert.True(t, newer.req.IsFinished())
		})
	}
}

// TestExpiryOffEndsARefusedAsk: the login asks for no tags, so the tags that its client was
// refused before count no more, as after any login.
func TestExpiryOffEndsARefusedAsk(t *testing.T) {
	s, node, _ := waitingLoginNode(t, true)

	require.NoError(t, s.UpdateNodeFromMapRequest(
		t.Context(),
		node.ID(),
		tailcfg.MapRequest{
			NodeKey: node.NodeKey(),
			Hostinfo: &tailcfg.Hostinfo{
				Hostname:    node.Hostname(),
				RequestTags: []string{"tag:bob"},
			},
		},
	))

	node, _ = s.GetNodeByID(node.ID())
	require.True(t, node.AskRefused())
	require.True(t, node.IsExpired())

	openLink(t, s, node.MachineKey(), node.NodeKey())

	got, err := s.SetNodeKeyExpiryDisabled(node.ID(), true)
	require.NoError(t, err)
	assert.NotEqual(t, node.NodeKey(), got.NodeKey())
	assert.False(t, got.AskRefused())
	assert.Empty(t, got.RequestTags())

	row, err := s.db.GetNodeByID(node.ID())
	require.NoError(t, err)
	assert.False(t, row.AskRefused)
	assert.Empty(t, row.RequestTags())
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
		older := openLink(t, s, node.MachineKey(), node.NodeKey())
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
		assert.False(t, older.req.IsFinished())

		held, _ := s.GetNodeByID(node.ID())
		assert.True(t, held.KeyExpiryDisabled())
		assert.Equal(t, node.NodeKey(), held.NodeKey())

		holder, ok := s.GetNodeByNodeKey(waiting.nodeKey)
		require.True(t, ok)
		assert.Equal(t, other.ID(), holder.ID())
		assert.Equal(t, bob.ID, holder.UserID().Get())

		_, err := s.HandleNodeFromAuthPath(
			waiting.id,
			types.UserID(bob.ID),
			nil,
			util.RegisterMethodOIDC,
		)
		require.NoError(t, err, "a person can still answer it")
	}
}

// TestExpiryOffAsAnotherIsLetIn: another user answers the newer of two links. Between the
// moment that their node is served and the answer to the link, key expiry goes off: it
// finishes the older link, as after the answer.
func TestExpiryOffAsAnotherIsLetIn(t *testing.T) {
	for name, write := range expiryOffWrites {
		t.Run(name, func(t *testing.T) {
			s, node, bob := waitingLoginNode(t, false)
			older := openLink(t, s, node.MachineKey(), node.NodeKey())
			newer := openLink(t, s, node.MachineKey(), node.NodeKey())

			var stopped, answered atomic.Bool

			met, written := make(chan struct{}), make(chan struct{})

			var writeErr error

			newer.req.SetWaitHookForTesting(func() { close(met) })
			t.Cleanup(util.SetYield(func(at string) {
				if at != "unlock" || stopped.Load() {
					return
				}

				// After takeOver the node is served. The owners are free next, and
				// then comes the answer.
				stack := string(debug.Stack())
				if !strings.Contains(stack, "registerAuthRequest(") ||
					strings.Contains(stack, "takeOver(") {
					return
				}

				_, served := s.GetNodeByNodeKey(newer.nodeKey)
				if !served || stopped.Swap(true) {
					return
				}

				go func() {
					defer close(written)

					_, writeErr = write(s, node.ID())
				}()

				select {
				case <-met:
				case <-written:
				case <-time.After(5 * time.Second):
				}

				answered.Store(newer.req.IsFinished())
			}))

			other, err := s.HandleNodeFromAuthPath(
				newer.id,
				types.UserID(bob.ID),
				nil,
				util.RegisterMethodOIDC,
			)
			require.NoError(t, err)
			require.True(t, stopped.Load())
			require.False(t, answered.Load(), "the write came before the answer")

			<-written
			require.NoError(t, writeErr)

			assert.NotEqual(t, node.ID(), other.ID())
			assert.Equal(t, newer.nodeKey, other.NodeKey())

			held, _ := s.GetNodeByID(node.ID())
			assert.True(t, held.KeyExpiryDisabled())
			assert.Equal(t, older.nodeKey, held.NodeKey())
			require.True(t, older.req.IsFinished())
			assert.Equal(t, node.ID(), older.req.Verdict().Node.ID())
		})
	}
}

// TestExpiryOffIsRefusedWhole: a write that is refused finishes no login and changes
// nothing. The next one does.
func TestExpiryOffIsRefusedWhole(t *testing.T) {
	s, node, bob := waitingLoginNode(t, false)
	other, err := s.loginForTest(key.NewMachine().Public(), bob)
	require.NoError(t, err)

	waiting := openLink(t, s, node.MachineKey(), node.NodeKey())

	off := func(revision string, name *string) error {
		_, err := s.PatchNode(
			node.ID(),
			revision,
			NodePatch{NeverExpires: true, Name: name},
		)

		return err
	}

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

// TestExpiryOffIsAnsweredByTheSwitch: the answer to an administrator is that of the switch
// alone. Whichever of the two writes fails, a person can still answer the login.
func TestExpiryOffIsAnsweredByTheSwitch(t *testing.T) {
	for by, write := range expiryOffWrites {
		for _, loginFails := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, login fails=%t", by, loginFails), func(t *testing.T) {
				s, node, _ := waitingLoginNode(t, false)
				waiting := openLink(t, s, node.MachineKey(), node.NodeKey())

				if loginFails {
					s.SetAuthRequestClaimedHookForTesting(func() { failNodeWrite(t, s) })
				} else {
					failNodeWrite(t, s)
				}

				_, err := write(s, node.ID())
				if loginFails {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, errInjectedNodeUpdate)
				}

				s.SetAuthRequestClaimedHookForTesting(nil)
				require.False(t, waiting.req.IsFinished())
				require.Empty(t, waiting.req.Refusal())

				held, _ := s.GetNodeByID(node.ID())
				assert.True(t, held.KeyExpiryDisabled())
				assert.Equal(t, node.NodeKey(), held.NodeKey())

				_, err = s.HandleNodeFromAuthPath(
					waiting.id,
					types.UserID(node.UserID().Get()),
					nil,
					util.RegisterMethodOIDC,
				)
				require.NoError(t, err)
			})
		}
	}
}

// TestExpiryOffTakesTheNodeOfALogin: the login that expiry off finishes takes the node that
// a login of the user takes, the lowest of the machine that they may. Of the node that
// was written, only the switch turns.
func TestExpiryOffTakesTheNodeOfALogin(t *testing.T) {
	const day = 24 * time.Hour

	for name, tt := range map[string]struct {
		// first is the tag of bob's older node, or empty.
		first string
		// targetOff is that its key expiry is off already.
		targetOff bool
		asked     []string
		moves     bool
	}{
		"her tag, asks for tags":      {first: "tag:alice", asked: []string{"tag:alice"}, moves: true},
		"her tag, asks for none":      {first: "tag:alice", moves: true},
		"her tag, its switch is off":  {first: "tag:alice", targetOff: true, moves: true},
		"a tag that she may not give": {first: "tag:bob"},
		"another user's":              {},
	} {
		for _, by := range []string{"switch", "patch", "switch, postgres"} {
			t.Run(name+", "+by, func(t *testing.T) {
				write := expiryOffWrites[strings.TrimSuffix(by, ", postgres")]
				s, alice, bob := loginState(t)

				if strings.HasSuffix(by, ", postgres") {
					s = newPostgresStateForTest(t)
					alice, bob = s.CreateUserForTest("alice"), s.CreateUserForTest("bob")
					require.NoError(t, s.UpdatePolicyManagerUsersForTest())

					_, err := s.SetPolicy([]byte(loginPolicy))
					require.NoError(t, err)
				}

				s.cfg.Node.Expiry = 180 * day

				machine := key.NewMachine().Public()
				first, err := s.loginForTest(machine, bob)
				require.NoError(t, err)
				node, err := s.loginForTest(machine, alice)
				require.NoError(t, err)
				require.Less(t, first.ID(), node.ID())

				if tt.first != "" {
					_, err = s.SetNodeTags(first.ID(), []string{tt.first})
					require.NoError(t, err)
				}

				for _, id := range []types.NodeID{first.ID(), node.ID()} {
					_, err = s.ExpireNodeAt(id, time.Now().Add(-time.Hour))
					require.NoError(t, err)
				}

				if tt.targetOff {
					_, err = s.SetNodeKeyExpiryDisabled(first.ID(), true)
					require.NoError(t, err)
				}

				first, _ = s.GetNodeByID(first.ID())
				node, _ = s.GetNodeByID(node.ID())
				waiting := openLink(t, s, machine, node.NodeKey(), tt.asked...)

				got, err := write(s, node.ID())
				require.NoError(t, err)
				assert.Equal(t, node.ID(), got.ID())
				assert.True(t, got.KeyExpiryDisabled())
				require.True(t, waiting.req.IsFinished())
				require.Len(t, s.GetNodesByMachineKey(machine), 2)

				target, other := node, first
				if tt.moves {
					target, other = first, node
				}

				assert.Equal(t, target.ID(), waiting.req.Verdict().Node.ID())

				again := restart(t, s)

				for where, state := range map[string]*State{"memory": s, "row": again} {
					n, _ := state.GetNodeByID(target.ID())
					assert.Equal(t, waiting.nodeKey, n.NodeKey(), where)
					assert.Equal(t, "again", n.Hostname(), where)
					assert.Equal(t, tt.asked, n.Tags().AsSlice(), where)
					assert.Equal(t, alice.ID, n.CreatedByUserID().Get(), where)
					assert.False(t, n.IsExpired(), where)

					dated := tt.moves && !tt.targetOff
					assert.Equal(t, dated, n.Expiry().Valid(), where)

					if dated {
						assert.Greater(t, time.Until(n.Expiry().Get()), 179*day, where)
					}

					off := !dated || tt.asked != nil
					assert.Equal(t, off, n.KeyExpiryDisabled(), where)

					n, _ = state.GetNodeByID(other.ID())
					assert.Equal(t, other.NodeKey(), n.NodeKey(), where)
					assert.Equal(t, other.Hostname(), n.Hostname(), where)
					assert.Equal(t, other.UserID(), n.UserID(), where)
					assert.Equal(t, other.Tags().AsSlice(), n.Tags().AsSlice(), where)
					assert.True(t, other.Expiry().Get().Equal(n.Expiry().Get()), where)
					assert.Equal(t, tt.moves, n.KeyExpiryDisabled(), where)
				}
			})
		}
	}
}

// TestExpiryOffBetweenItsWrites: the switch is stored before the login begins, so a stop
// there loses only the login. What someone else does with the node there stays, and the
// login waits on for a person.
func TestExpiryOffBetweenItsWrites(t *testing.T) {
	for name, tt := range map[string]struct {
		do func(*State, types.NodeView) error
		// left is how many nodes the machine has then.
		left int
	}{
		"tags": {
			do: func(s *State, n types.NodeView) error {
				_, err := s.SetNodeTags(n.ID(), []string{"tag:alice"})

				return err
			},
			left: 1,
		},
		"expiry on": {
			do: func(s *State, n types.NodeView) error {
				_, err := s.SetNodeKeyExpiryDisabled(n.ID(), false)

				return err
			},
			left: 1,
		},
		"logged in again": {
			do: func(s *State, n types.NodeView) error {
				user, err := s.GetUserByID(types.UserID(n.UserID().Get()))
				if err != nil {
					return err
				}

				_, err = s.loginForTest(n.MachineKey(), user)

				return err
			},
			left: 1,
		},
		"deleted": {
			do: func(s *State, n types.NodeView) error {
				return s.DeleteNode(n)
			},
		},
	} {
		for by, write := range expiryOffWrites {
			t.Run(name+", "+by, func(t *testing.T) {
				s, node, _ := waitingLoginNode(t, false)
				waiting := openLink(t, s, node.MachineKey(), node.NodeKey())

				var did types.NodeView

				s.SetAuthRequestClaimedHookForTesting(func() {
					// A login in between claims its own.
					s.SetAuthRequestClaimedHookForTesting(nil)

					row, err := s.db.GetNodeByID(node.ID())
					require.NoError(t, err)
					assert.True(t, row.KeyExpiryDisabled)
					assert.Equal(t, node.NodeKey(), row.NodeKey)

					require.NoError(t, tt.do(s, node))

					did, _ = s.GetNodeByID(node.ID())
				})

				_, err := write(s, node.ID())
				require.NoError(t, err)
				assert.False(t, waiting.req.IsFinished())
				require.Len(t, s.GetNodesByMachineKey(node.MachineKey()), tt.left)

				if tt.left > 0 {
					held, _ := s.GetNodeByID(node.ID())
					assert.Equal(t, did.AsStruct(), held.AsStruct())
				}
			})
		}
	}
}

// TestExpiryOffApprovesNoDevice: a login that expiry off finishes is not one that an
// administrator looked at, however the node joined.
func TestExpiryOffApprovesNoDevice(t *testing.T) {
	for by, write := range expiryOffWrites {
		t.Run(by, func(t *testing.T) {
			s, alice, _ := loginState(t)
			id := types.MustAuthID()
			machine := key.NewMachine().Public()

			require.NoError(t, s.SetAuthCacheEntry(
				id,
				types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: machine,
					NodeKey:    key.NewNode().Public(),
					Hostname:   "login",
				}),
			))

			node, err := s.HandleNodeFromAuthPath(
				id,
				types.UserID(alice.ID),
				nil,
				util.RegisterMethodCLI,
			)
			require.NoError(t, err)

			s.SetDeviceApprovalForTesting(true)

			_, err = s.SetNodeApproval(node.ID(), "", false)
			require.NoError(t, err)
			_, err = s.ExpireNodeAt(node.ID(), time.Now().Add(-time.Hour))
			require.NoError(t, err)

			waiting := openLink(t, s, machine, node.NodeKey())

			_, err = write(s, node.ID())
			require.NoError(t, err)
			require.True(t, waiting.req.IsFinished())

			held, _ := s.GetNodeByID(node.ID())
			assert.Equal(t, waiting.nodeKey, held.NodeKey())
			assert.False(t, held.Approved())

			row, err := s.db.GetNodeByID(node.ID())
			require.NoError(t, err)
			assert.False(t, row.Approved)
		})
	}
}

// TestExpiryOffBesideTheExpiry: the expiry of another request is stored after expiry off
// looked for the login and before it has the row. Expiry off finishes the login as if the
// node had been expired before, unless the node is then one whose login it leaves.
func TestExpiryOffBesideTheExpiry(t *testing.T) {
	for name, tt := range map[string]struct {
		also     func(*types.Node)
		finishes bool
	}{
		"expired": {
			also:     func(*types.Node) {},
			finishes: true,
		},
		"expired and tagged": {also: func(n *types.Node) {
			n.Tags, n.UserID, n.User = []string{"tag:alice"}, nil, nil
		}},
		"expired under another node key": {also: func(n *types.Node) {
			n.NodeKey = key.NewNode().Public()
		}},
	} {
		for by, write := range expiryOffWrites {
			t.Run(name+", "+by, func(t *testing.T) {
				s, node, _ := waitingLoginNode(t, true)
				waiting := openLink(t, s, node.MachineKey(), node.NodeKey())
				unlock := s.rows.lock(node.ID())
				written := make(chan error, 1)

				go func() {
					_, err := write(s, node.ID())
					written <- err
				}()

				require.Eventually(t, func() bool {
					s.rows.mu.Lock()
					defer s.rows.mu.Unlock()

					return s.rows.nodes[node.ID()].refs == 2
				}, 5*time.Second, time.Millisecond, "expiry off does not wait for the row")

				expire := expireAt(time.Now().Add(-time.Hour))
				_, err := s.updateNodeExpiryLocked(node.ID(), func(n *types.Node) {
					expire(n)
					tt.also(n)
				})
				require.NoError(t, err)
				unlock()
				require.NoError(t, <-written)

				held, _ := s.GetNodeByID(node.ID())
				assert.True(t, held.KeyExpiryDisabled())
				require.Equal(t, tt.finishes, waiting.req.IsFinished())
				assert.Equal(t, tt.finishes, held.NodeKey() == waiting.nodeKey)

				if !tt.finishes {
					_, err = s.HandleNodeFromAuthPath(
						waiting.id,
						types.UserID(node.UserID().Get()),
						nil,
						util.RegisterMethodOIDC,
					)
					require.NoError(t, err, "a person can still answer it")
				}
			})
		}
	}
}

// TestExpiryOffBesideThePerson: of a write and a person who answers the login at the same
// time, one finishes it, and the write turns the switch either way. Of a node that is not
// expired that one is always the person, who at most waits for the write.
func TestExpiryOffBesideThePerson(t *testing.T) {
	for _, live := range []bool{false, true} {
		for _, personFirst := range []bool{true, false} {
			for by, write := range expiryOffWrites {
				name := fmt.Sprintf("live=%t, person first=%t, %s", live, personFirst, by)
				t.Run(name, func(t *testing.T) {
					expiryOffBesideThePerson(t, live, personFirst, write)
				})
			}
		}
	}
}

func expiryOffBesideThePerson(
	t *testing.T,
	live, personFirst bool,
	off func(*State, types.NodeID) (types.NodeView, error),
) {
	t.Helper()

	s, node, bob := waitingLoginNode(t, live)
	waiting := openLink(t, s, node.MachineKey(), node.NodeKey())

	written := make(chan error, 1)
	write := func() {
		_, err := off(s, node.ID())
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

	met := make(chan struct{})

	waiting.req.SetWaitHookForTesting(func() { close(met) })

	if personFirst {
		s.SetAuthRequestClaimedHookForTesting(func() {
			go write()

			meet(t, met)
		})
		require.NoError(t, person())
		require.NoError(t, <-written)
	} else {
		answered := make(chan error, 1)

		onNodeUpdate(t, s, func() {
			go func() { answered <- person() }()

			meet(t, met)
		})
		write()
		require.NoError(t, <-written)

		if live {
			require.NoError(t, <-answered)
		} else {
			require.ErrorIs(t, <-answered, db.ErrNodeNotFoundRegistrationCache)
		}
	}

	require.True(t, waiting.req.IsFinished())
	require.True(t, waiting.req.Verdict().Accept())

	held, _ := s.GetNodeByID(node.ID())
	assert.Equal(t, waiting.nodeKey, held.NodeKey())
	assert.True(t, held.KeyExpiryDisabled())
	assert.False(t, held.IsExpired())
	assert.Equal(t, node.UserID().Get(), held.UserID().Get())

	// Another machine of another user is not held up.
	_, err := s.loginForTest(key.NewMachine().Public(), bob)
	require.NoError(t, err)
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

// TestExpiryOffJudgesTheRoutesOfTheLogin: key expiry off that finishes a waiting login has
// the policy of that moment judge the routes, as any login does, and alone it judges none.
func TestExpiryOffJudgesTheRoutesOfTheLogin(t *testing.T) {
	gone := netip.MustParsePrefix("10.1.0.0/24")
	beforeExpiry := netip.MustParsePrefix("10.2.0.0/24")
	whileWaiting := netip.MustParsePrefix("10.3.0.0/24")
	byAdmin := netip.MustParsePrefix("10.4.0.0/24")

	finishes := map[string]func(*State, types.NodeView, *types.User) error{
		"another login": func(s *State, n types.NodeView, user *types.User) error {
			_, err := s.loginForTest(n.MachineKey(), user)

			return err
		},
	}
	for name, write := range expiryOffWrites {
		finishes[name] = func(s *State, n types.NodeView, _ *types.User) error {
			_, err := write(s, n.ID())

			return err
		}
	}

	for database, newState := range map[string]func(*testing.T) *State{
		"sqlite": func(t *testing.T) *State {
			t.Helper()

			return persistTestReopen(t, t.TempDir()+"/headscale.db")
		},
		"postgres": newPostgresStateForTest,
	} {
		for name, finish := range finishes {
			for _, waits := range []bool{true, false} {
				if !waits && name == "another login" {
					continue
				}

				t.Run(
					fmt.Sprintf("%s %s waits=%t", database, name, waits),
					func(t *testing.T) {
						s := newState(t)
						alice := s.CreateUserForTest("alice")
						require.NoError(t, s.UpdatePolicyManagerUsersForTest())

						approve := func(routes ...netip.Prefix) {
							approvers := map[string][]string{}
							for _, route := range routes {
								approvers[route.String()] = []string{"alice@"}
							}

							pol, err := json.Marshal(map[string]any{
								"autoApprovers": map[string]any{"routes": approvers},
							})
							require.NoError(t, err)
							_, err = s.SetPolicy(pol)
							require.NoError(t, err)
						}

						node, err := s.loginForTest(key.NewMachine().Public(), alice)
						require.NoError(t, err)

						approve(gone)
						announce(t, s, node.ID(), byAdmin)
						_, err = s.SetApprovedRoutes(node.ID(), []netip.Prefix{byAdmin})
						require.NoError(t, err)
						announce(
							t,
							s,
							node.ID(),
							gone,
							beforeExpiry,
							whileWaiting,
							byAdmin,
						)

						approve(beforeExpiry)

						node, err = s.ExpireNodeAt(node.ID(), time.Now().Add(-time.Hour))
						require.NoError(t, err)

						if waits {
							openLink(t, s, node.MachineKey(), node.NodeKey())
						}

						approve(beforeExpiry, whileWaiting)
						require.NoError(t, finish(s, node, alice))

						auto := []netip.Prefix{gone}
						if waits {
							auto = []netip.Prefix{beforeExpiry, whileWaiting}
						}

						held, ok := s.GetNodeByID(node.ID())
						require.True(t, ok)

						stored, ok := restart(t, s).GetNodeByID(node.ID())
						require.True(t, ok)

						for where, n := range map[string]types.NodeView{
							"memory": held, "row": stored,
						} {
							assert.ElementsMatch(
								t,
								append(slices.Clone(auto), byAdmin),
								n.ApprovedRoutes().AsSlice(),
								where,
							)
							assert.ElementsMatch(
								t,
								auto,
								n.AutoApprovedRoutes().AsSlice(),
								where,
							)
						}
					},
				)
			}
		}
	}
}

// TestExpiryOffLosesItsCommit: the COMMIT of the login gets no answer. The switch is on its
// own, and the client is let in once the database says that it has the login.
func TestExpiryOffLosesItsCommit(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct{ drop, tagged bool }{
		{}, {drop: true}, {tagged: true}, {drop: true, tagged: true},
	} {
		drop := tt.drop
		s, p, cfg := lostCommitState(t, nil)
		s = withoutCommitStatus(t, s, cfg)
		alice := s.CreateUserForTest("alice")

		require.NoError(t, s.UpdatePolicyManagerUsersForTest())

		node, err := s.loginForTest(key.NewMachine().Public(), alice)
		require.NoError(t, err)

		// The policy approves the route only since: the login enables it.
		announce(t, s, node.ID(), netip.MustParsePrefix("10.0.0.0/24"))
		_, err = s.SetPolicy([]byte(
			`{
				"tagOwners": {"tag:a": ["alice@"]},
				"autoApprovers": {"routes": {"10.0.0.0/8": ["alice@", "tag:a"]}}
			}`,
		))
		require.NoError(t, err)

		node, err = s.ExpireNodeAt(node.ID(), time.Now().Add(-time.Hour))
		require.NoError(t, err)

		var tags []string
		if tt.tagged {
			tags = []string{"tag:a"}
		}

		waiting := openLink(t, s, node.MachineKey(), node.NodeKey(), tags...)

		s.SetAuthRequestClaimedHookForTesting(func() { p.fault(commitFault{drop: drop}) })

		_, err = s.SetNodeKeyExpiryDisabled(node.ID(), true)
		require.NoError(t, err)
		require.True(t, p.happened())
		s.WaitLearnedForTest()

		held, _ := s.GetNodeByID(node.ID())
		assert.True(t, held.KeyExpiryDisabled())
		assert.Equal(t, !drop, held.NodeKey() == waiting.nodeKey)
		assert.Equal(t, !drop, held.ApprovedRoutes().Len() == 1)
		assert.Equal(t, !drop && tt.tagged, held.IsTagged())
		assert.Equal(t, held.IsTagged(), !held.UserID().Valid())
		// Its client is let in, or a person can still answer the login.
		assert.Equal(t, !drop, waiting.req.IsFinished())

		row, err := s.db.GetNodeByID(node.ID())
		require.NoError(t, err)
		assert.Equal(t, row.NodeKey, held.NodeKey())
		assert.Equal(t, row.IsTagged(), held.IsTagged())
		assert.Equal(t, row.KeyExpiryDisabled, held.KeyExpiryDisabled())
		assert.True(t, sameApprovals(held, row))
	}
}
