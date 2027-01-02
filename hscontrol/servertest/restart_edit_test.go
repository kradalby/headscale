package servertest

import (
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
)

// TestARestartKeepsWhatItsEditWrites: the server stores its last changes as it stops,
// the whole row of a node, and what a test writes for the next start comes after.
func TestARestartKeepsWhatItsEditWrites(t *testing.T) {
	srv := NewServer(t)
	user := srv.CreateUser(t, "alice")
	NewClient(
		t,
		srv,
		"a",
		WithAuthKey(srv.CreatePreAuthKey(t, types.UserID(user.ID))),
	).WaitForPeers(t, 0, fdHang)

	const written = "2001-02-03 04:05:06+00:00"

	srv.RestartWith(t, func(*types.Config) {
		(&frontDoor{srv: srv}).writesDown(
			"the last contact of a node",
			"UPDATE nodes SET host_info = NULL, last_seen = ?",
			written,
		)
	})

	n := srv.State().ListNodes().At(0)
	require.False(t, n.Hostinfo().Valid())
	require.Equal(t, 2001, n.LastSeen().Get().Year())
}
