package state

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

			err = request()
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
