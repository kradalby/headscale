package servertest

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
)

var errReadFails = errors.New("the database fails the read")

// TestBackfillThatIsNotReadBack: the backfill stores an address and cannot read the rows
// then. Memory has what the rows have all the same.
func TestBackfillThatIsNotReadBack(t *testing.T) {
	var armed, stored atomic.Bool

	srv := NewServer(t, OnBoot(func(tb testing.TB, s *state.State) {
		tb.Helper()
		require.NoError(tb, statemodel.Points(s, func(point string) error {
			switch {
			case armed.Load() && point == "committed":
				stored.Store(true)
			case stored.Load() && strings.HasPrefix(point, "query "):
				return errReadFails
			}

			return nil
		}, nil))
	}))
	user := srv.CreateUser(t, "alice")
	NewClient(
		t,
		srv,
		"a",
		WithAuthKey(srv.CreatePreAuthKey(t, types.UserID(user.ID))),
	).Disconnect(t)

	v6 := srv.cfg.Prefixes.V6
	srv.RestartWith(t, func(c *types.Config) { c.Prefixes.V6 = nil })

	_, err := srv.State().BackfillNodeIPs()
	require.NoError(t, err)
	srv.RestartWith(t, func(c *types.Config) { c.Prefixes.V6 = v6 })

	armed.Store(true)

	_, err = srv.State().BackfillNodeIPs()
	t.Logf("the backfill answers: %v", err)
	armed.Store(false)
	stored.Store(false)

	rows, err := srv.State().DB().ListNodes()
	require.NoError(t, err)
	require.Len(t, rows, 1)

	require.Equal(t, rows[0].IPs(), srv.State().ListNodes().At(0).IPs())
}
