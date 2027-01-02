package servertest

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/control/controlclient"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
	"tailscale.com/types/persist"
)

// TestStoredUserReachesClients: the new name of a user is stored, by a rename or by the
// claims of a login, and a later step fails. Clients get the name with no other change.
func TestStoredUserReachesClients(t *testing.T) {
	const (
		usersRead = "the users cannot be read"
		nodeWrite = "the node of the login cannot be written"
	)

	for _, tt := range []struct {
		name, fault string
		login       bool
	}{
		{name: "rename, " + usersRead, fault: usersRead},
		{name: "claims, " + usersRead, fault: usersRead, login: true},
		{name: "claims, " + nodeWrite, fault: nodeWrite, login: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var armed, stored, failed atomic.Bool

			idp := NewMockIDP()
			t.Cleanup(idp.Close)

			srv := NewServer(
				t,
				WithOIDC(idp),
				OnBoot(func(tb testing.TB, s *state.State) {
					tb.Helper()
					require.NoError(tb, statemodel.Points(s, func(point string) error {
						if !armed.Load() {
							return nil
						}

						fails := false

						switch {
						case point == "committed":
							stored.Store(true)
						case tt.fault == usersRead:
							fails = stored.Load() && point == "query users"
						case tt.fault == nodeWrite:
							fails = strings.HasSuffix(point, " nodes") &&
								!strings.HasPrefix(point, "query ")
						}

						if fails {
							failed.Store(true)

							return errReadFails
						}

						return nil
					}, nil))
				}),
			)

			user := &types.User{Name: "carol"}

			if tt.login {
				claims := types.OIDCClaims{Iss: idp.URL, Sub: "carol"}
				user.Provider = "oidc"
				user.ProviderIdentifier.String = claims.Identifier()
				user.ProviderIdentifier.Valid = true
			}

			user, err := srv.State().CreateUser(*user)
			require.NoError(t, err)

			bob := srv.CreateUser(t, "bob")
			own := NewClient(t, srv, "own", WithUser(user))
			peer := NewClient(t, srv, "peer", WithUser(bob))

			own.WaitForPeers(t, 1, fdHang)
			peer.WaitForPeers(t, 1, fdHang)
			armed.Store(true)

			if tt.login {
				idp.SetClaims(map[string]any{
					"sub": "carol", "preferred_username": "carola",
				})

				err = loginWithClaims(t, srv, idp)
				require.Error(t, err)
			} else {
				_, err = srv.State().RenameUser(types.UserID(user.ID), "carola")
			}

			t.Logf("the change answers: %v", err)
			require.True(t, stored.Load())
			require.True(t, failed.Load())

			// The faults go on: the name cannot come by a later read.
			for _, c := range []*TestClient{own, peer} {
				c.WaitForCondition(
					t,
					"the new name",
					20*time.Second,
					func(nm *netmap.NetworkMap) bool {
						p, ok := nm.UserProfiles[user.TailscaleUserProfile().ID]

						return ok && p.LoginName() == "carola"
					},
				)
			}
		})
	}
}

// loginWithClaims logs a new device in through idp.
func loginWithClaims(t *testing.T, srv *TestServer, idp *MockIDP) error {
	t.Helper()

	hi := &tailcfg.Hostinfo{BackendLogID: "servertest-new", Hostname: "new"}
	tc, err := idleClient(
		t,
		srv,
		"new",
		&TestClient{machineKey: key.NewMachine(), discoKey: key.NewDisco().Public()},
		persist.Persist{},
		hi,
	)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	return tc.login(
		ctx,
		persist.Persist{},
		"",
		controlclient.LoginInteractive,
		hi,
		func(authID string) error { return DriveOIDCLogin(t, srv, idp, authID) },
		false,
	)
}
