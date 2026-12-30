package state

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestNodeExpiryIsHeldAsStored: whatever writes a node's expiry, memory and the row
// have one time, cut to the microsecond, so a restart moves nothing. An expiry of now
// is over at once, and a client may ask for the time it was shown.
func TestNodeExpiryIsHeldAsStored(t *testing.T) {
	for name, open := range map[string]func(*testing.T) *State{
		"sqlite": func(t *testing.T) *State {
			t.Helper()

			_, s, _ := persistTestSetup(t)

			return s
		},
		"postgres": newPostgresStateForTest,
	} {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			s.cfg.Node.Expiry = time.Hour

			user := s.CreateUserForTest("expiry-user")

			// The last nanosecond of a microsecond, which PostgreSQL rounds up.
			later := time.Now().Truncate(time.Second).Add(2*time.Hour - 1)
			machine, nodeKey := key.NewMachine().Public(), key.NewNode().Public()

			login := func(given, asked *time.Time) types.NodeView {
				t.Helper()

				id := types.MustAuthID()
				nodeKey = key.NewNode().Public()

				require.NoError(t, s.SetAuthCacheEntry(
					id,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: machine,
						NodeKey:    nodeKey,
						Hostname:   "micro",
						Hostinfo:   &tailcfg.Hostinfo{Hostname: "micro"},
						Expiry:     asked,
					}),
				))

				node, err := s.HandleNodeFromAuthPath(
					id,
					types.UserID(user.ID),
					given,
					util.RegisterMethodOIDC,
				)
				require.NoError(t, err)

				return node
			}

			held := func(what string, id types.NodeID) time.Time {
				t.Helper()

				node, ok := s.GetNodeByID(id)
				require.True(t, ok)

				at := node.Expiry().Get()
				require.Zero(t, at.Nanosecond()%int(time.Microsecond), "%s: %s", what, at)

				row, err := s.db.GetNodeByID(id)
				require.NoError(t, err)
				require.True(
					t,
					at.Equal(*row.Expiry),
					"%s: %s, row %s",
					what,
					at,
					row.Expiry,
				)

				return at
			}

			id := login(nil, nil).ID()
			held("the configured default, a new node", id)

			login(nil, nil)
			held("the configured default, a login again", id)

			login(&later, nil)
			held("a token's", id)

			_, err := s.SetNodeExpiry(id, &later)
			require.NoError(t, err)

			shown := held("an administrator's", id)
			require.Equal(t, later.UTC().Truncate(time.Microsecond), shown)

			for _, asked := range []time.Time{shown, later} {
				_, err = s.BringNodeExpiryForward(machine, nodeKey, asked)
				require.NoError(t, err)
				require.Equal(t, shown, held("the time it has", id))
			}

			_, err = s.BringNodeExpiryForward(
				machine,
				nodeKey,
				shown.Add(time.Microsecond),
			)
			require.ErrorIs(t, err, ErrExpiryExtension)

			_, err = s.BringNodeExpiryForward(machine, nodeKey, later.Add(-time.Minute))
			require.NoError(t, err)
			require.True(t, held("a client's", id).Before(shown))

			over := func(what string, expire func(now time.Time) (types.NodeView, error)) {
				t.Helper()

				node, err := expire(time.Now())
				require.NoError(t, err)
				require.True(t, node.IsExpired(), what)
				held(what, id)
			}

			over("expired by v2", func(now time.Time) (types.NodeView, error) {
				return s.SetNodeExpiry(id, &now)
			})
			login(nil, nil)
			over("expired by v1", func(now time.Time) (types.NodeView, error) {
				return s.ExpireNodeAt(id, now)
			})

			node := login(nil, nil)

			over("a logout", func(now time.Time) (types.NodeView, error) {
				return s.LogoutNode(node, &now)
			})
		})
	}
}

// TestStartCutsAnOldExpiry: a row in SQLite can have the nanoseconds an older version
// stored, which no answer shows.
func TestStartCutsAnOldExpiry(t *testing.T) {
	path, s, id := persistTestSetup(t)
	later := time.Now().Truncate(time.Second).Add(time.Hour - 1)

	require.NoError(t, s.db.NodeSetExpiry(id, &later))
	require.NoError(t, s.Close())

	node, ok := persistTestReopen(t, path).GetNodeByID(id)
	require.True(t, ok)
	require.Equal(t, later.UTC().Truncate(time.Microsecond), node.Expiry().Get())
}
