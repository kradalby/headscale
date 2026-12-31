package pgtest

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestStartKnowsItsServer: a server lets any password in, so one that another test
// started on the port of ours must be told apart by more than a login.
func TestStartKnowsItsServer(t *testing.T) {
	t.Parallel()

	srv := New(t)

	ours, err := url.Parse(srv.DefaultDatabase())
	require.NoError(t, err)
	require.NoError(t, checkOurs(t.Context(), ours.String()))

	other := *ours
	other.User = url.UserPassword(ours.User.Username(), "of another server")
	require.ErrorIs(t, checkOurs(t.Context(), other.String()), errNotOurs)
}
