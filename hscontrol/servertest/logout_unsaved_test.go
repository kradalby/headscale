package servertest

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestALogoutThatWasAnsweredIsStored: an expired node logs out. The database can have
// refused the row of its expiry, which memory has all the same: a logout that is
// answered well after it must be stored, or the next start lets the old node key in
// again.
func TestALogoutThatWasAnsweredIsStored(t *testing.T) {
	for _, tt := range []struct {
		name string
		// expiryRefused, logoutRefused: the database refuses the row at that time.
		expiryRefused, logoutRefused bool
		wantWrites                   bool
	}{
		{
			name:          "row is behind",
			expiryRefused: true,
			wantWrites:    true,
		},
		{
			name:          "row is behind and refused again",
			expiryRefused: true,
			logoutRefused: true,
			wantWrites:    true,
		},
		{name: "row is stored"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var (
				refuses atomic.Bool
				writes  atomic.Int64
			)

			srv := NewServer(t, OnBoot(func(tb testing.TB, s *state.State) {
				tb.Helper()
				require.NoError(tb, statemodel.Points(s, func(point string) error {
					if point != "update nodes" {
						return nil
					}

					writes.Add(1)

					if refuses.Load() {
						return errWriteFails
					}

					return nil
				}, nil))
			}))
			user := srv.CreateUser(t, "alice")
			c := NewClient(
				t,
				srv,
				"a",
				WithAuthKey(srv.CreatePreAuthKey(t, types.UserID(user.ID))),
				// Its stream ends otherwise, which stores the row.
				WithoutPoll(),
			)
			id := srv.State().ListNodes().At(0).ID()

			refuses.Store(tt.expiryRefused)

			_, err := srv.State().ExpireNodeAt(id, time.Now().Add(-time.Hour))
			require.Equal(t, tt.expiryRefused, err != nil, "%v", err)

			refuses.Store(tt.logoutRefused)
			writes.Store(0)

			err = c.LogoutAndDisconnect(t.Context())
			require.Equal(t, tt.logoutRefused, err != nil, "%v", err)
			assert.Equal(t, tt.wantWrites, writes.Load() > 0, "writes of the logout")

			if tt.logoutRefused {
				return
			}

			srv.State().CrashForTest()
			srv.Restart(t)

			n, ok := srv.State().GetNodeByID(id)
			require.True(
				t,
				ok,
			)
			require.True(
				t,
				n.IsExpired(),
				"a logout that was answered is gone after the start",
			)
		})
	}
}
