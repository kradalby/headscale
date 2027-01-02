package state

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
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

// TestLogoutSettlesALostLogin: once the database is back, a logout and an
// expiry that a client asks for find out by themselves how a lost login of the
// device ended. The official client forgets its key also when a logout fails,
// and sends no second one.
func TestLogoutSettlesALostLogin(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name               string
		stored             bool
		ephemeral, expired bool
		ask                bool
	}{
		{name: "logout"},
		{name: "logout, the login is stored", stored: true},
		{name: "logout, ephemeral", ephemeral: true},
		{name: "logout, ephemeral, the login is stored", ephemeral: true, stored: true},
		{name: "logout, expired", expired: true},
		{name: "an expiry asked for", ask: true},
		{name: "an expiry asked for, the login is stored", ask: true, stored: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			s, p, _ := lostCommitState(t, nil)

			learn := make(chan struct{})
			s.beforeLearn = func() { <-learn }

			t.Cleanup(func() { close(learn) })

			l := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			machine := key.NewMachine().Public()
			before, err := l.join(
				machine,
				l.keyFrom(db.NewPreAuthKey{Reusable: true, Ephemeral: tt.ephemeral}),
			)
			require.NoError(t, err)

			if tt.expired {
				before, err = s.SetNodeExpiry(
					before.ID(),
					new(time.Now().Add(-time.Hour)),
				)
				require.NoError(t, err)
			}

			again := l.key(true)

			p.fault(commitFault{down: true, drop: !tt.stored})

			_, err = l.join(machine, again)
			require.True(t, errorIsUnknown(err), "%v", err)

			later := time.Now().Add(time.Hour).Truncate(time.Second)
			request := func() error {
				if tt.ask {
					_, err := s.BringNodeExpiryForward(machine, before.NodeKey(), later)

					return err
				}

				_, err := s.LogoutNode(before, new(time.Now()))

				return err
			}

			require.ErrorIs(t, request(), ErrDeviceUnsure, "the database is away")

			p.reach(true)

			err = againIfUnreached(t, s, request)
			node, ok := s.GetNodeByID(before.ID())

			if tt.stored {
				require.ErrorIs(t, err, ErrNodeKeyNotCurrent)
				require.True(t, ok)
				assert.NotEqual(t, before.NodeKey(), node.NodeKey(), "the login stands")
				assert.False(t, node.IsExpired())

				return
			}

			require.NoError(t, err)
			require.Equal(t, !tt.ephemeral, ok)

			if ok {
				assert.Equal(t, !tt.ask, node.IsExpired())
				assert.Equal(t, tt.ask, later.Equal(node.Expiry().Get()))
			}
		})
	}
}

// TestAskedExpiryWaitsForLogin: an expiry that a client asks for while another
// user logs in under its node key goes to the node that has the key after that.
func TestAskedExpiryWaitsForLogin(t *testing.T) {
	s, alice, bob := loginState(t)
	machine, nodeKey := key.NewMachine().Public(), key.NewNode().Public()

	login := func(user *types.User) (types.NodeView, error) {
		authID := types.MustAuthID()

		err := s.SetAuthCacheEntry(
			authID,
			types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: machine,
				NodeKey:    nodeKey,
				Hostname:   "device",
				Hostinfo:   &tailcfg.Hostinfo{Hostname: "device"},
			}),
		)
		if err != nil {
			return types.NodeView{}, err
		}

		return s.HandleNodeFromAuthPath(
			authID,
			types.UserID(user.ID),
			nil,
			util.RegisterMethodOIDC,
		)
	}

	old, err := login(alice)
	require.NoError(t, err)

	later := time.Now().Add(time.Hour).Truncate(time.Second)
	asked := make(chan error, 1)

	// The login is stored, and memory lacks it.
	s.SetNodeInsertedHookForTesting(func() {
		go func() {
			_, err := s.BringNodeExpiryForward(machine, nodeKey, later)
			asked <- err
		}()

		assert.Never(
			t,
			func() bool { return len(asked) > 0 },
			50*time.Millisecond,
			time.Millisecond,
		)
	})

	holder, err := login(bob)
	require.NoError(t, err)
	require.NotEqual(t, old.ID(), holder.ID())
	require.NoError(t, <-asked)

	holder, ok := s.GetNodeByID(holder.ID())
	require.True(t, ok)
	assert.True(t, later.Equal(holder.Expiry().Get()), "%v", holder.Expiry())
}

// TestLogoutWaitsForALostLogin: PostgreSQL keeps the transaction of a login whose
// connection broke for some seconds, with the row locked. A logout meanwhile asks
// again until it knows how the login ended, and holds up nobody.
func TestLogoutWaitsForALostLogin(t *testing.T) {
	t.Parallel()

	for _, stored := range []bool{false, true} {
		name := "login not stored"
		if stored {
			name = "login stored"
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, err := NewState(t.Context(), postgresTestConfig(t))
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			// Only the logout asks.
			s.beforeLearn = func() { <-s.stopping.Done() }

			l := lostCommitLogins{t: t, s: s, user: s.CreateUserForTest("alice")}
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			machine := key.NewMachine().Public()
			before, err := l.join(machine, l.key(true))
			require.NoError(t, err)

			candidate := before.AsStruct()
			candidate.NodeKey = key.NewNode().Public()

			login := s.db.DB.Begin()
			defer login.Rollback()

			require.NoError(t, login.Model(&types.Node{}).
				Where("id = ?", before.ID()).
				Update("node_key", candidate.NodeKey.String()).Error)
			s.deviceWriteEnded(
				machine,
				before.ID(),
				&lostLogin{prior: before.AsStruct(), candidate: candidate},
				db.ErrCommitUnknown,
			)

			loggedOut := make(chan error, 1)

			go func() {
				_, err := s.LogoutClient(t.Context(), before, new(time.Now()))
				loggedOut <- err
			}()

			require.Eventually(t, func() bool {
				return len(loggedOut) > 0 ||
					stackContains("(*State).LogoutClient(", "[select")
			}, 5*time.Second, time.Millisecond)

			inTime(t, "another login of the device", func() error {
				_, err := l.join(machine, l.key(true))
				if !errors.Is(err, ErrDeviceUnsure) {
					return fmt.Errorf("it is in doubt too: %w", err)
				}

				return nil
			})
			inTime(t, "a login of another device", func() error {
				_, err := l.join(key.NewMachine().Public(), l.key(true))

				return err
			})
			inTime(t, "a policy write", func() error {
				_, err := s.SetPolicy([]byte(`{}`))

				return err
			})

			require.Empty(t, loggedOut, "the logout still waits")

			if stored {
				require.NoError(t, login.Commit().Error)
				require.ErrorIs(t, <-loggedOut, ErrNodeKeyNotCurrent)
			} else {
				require.NoError(t, login.Rollback().Error)
				require.NoError(t, <-loggedOut)
			}

			row, err := s.db.GetNodeByID(before.ID())
			require.NoError(t, err)
			assert.Equal(t, !stored, row.IsExpired())
		})
	}
}

// TestLogoutStopsWaiting: a logout that the database does not answer ends with its
// client, or after a while.
func TestLogoutStopsWaiting(t *testing.T) {
	for name, tt := range map[string]struct{ client, want time.Duration }{
		"the client goes":  {client: 2500 * time.Millisecond, want: 2500 * time.Millisecond},
		"the client stays": {client: time.Hour, want: logoutWait - logoutInterval},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := newDoubtNode(t)
				d.start(key.NewNode().Public())
				require.NoError(t, d.db.DB.Callback().Query().Before("gorm:query").
					Register("test:away", func(tx *gorm.DB) {
						_ = tx.AddError(errInjectedNodeUpdate)
					}))

				ctx, cancel := context.WithTimeout(t.Context(), tt.client)
				defer cancel()

				started := time.Now()
				_, err := d.LogoutClient(ctx, d.node, new(time.Now()))
				require.ErrorIs(t, err, ErrDeviceUnsure)
				assert.InDelta(t, tt.want, time.Since(started), float64(logoutInterval))
			})
		})
	}
}
