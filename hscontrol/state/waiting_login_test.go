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

		// The policy approves the route only since: the login enables it.
		announce(t, s, node.ID(), netip.MustParsePrefix("10.0.0.0/24"))
		_, err = s.SetPolicy([]byte(
			`{"autoApprovers": {"routes": {"10.0.0.0/8": ["alice@"]}}}`,
		))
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
		assert.Equal(t, !drop, held.ApprovedRoutes().Len() == 1)
		// Its client is let in, or a person can still answer the login.
		assert.Equal(t, !drop, waiting.req.IsFinished())

		row, err := s.db.GetNodeByID(node.ID())
		require.NoError(t, err)
		assert.Equal(t, row.NodeKey, held.NodeKey())
		assert.Equal(t, row.KeyExpiryDisabled, held.KeyExpiryDisabled())
		assert.True(t, sameApprovals(held, row))
	}
}
