package hscontrol

import (
	"path"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestFollowupOfALoginThatExpiryOffRefuses: a client waits on a login that asks for tags its
// user may not give, and an admin turns key expiry off. The client is told why it is not
// let in each time it asks, until a person answers the login.
func TestFollowupOfALoginThatExpiryOffRefuses(t *testing.T) {
	app := createTestApp(t)
	alice := app.state.CreateUserForTest("alice")
	require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())

	machine, oldKey := key.NewMachine().Public(), key.NewNode().Public()

	pak, err := app.state.CreatePreAuthKey(alice.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	node, err := app.state.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  oldKey,
			Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
		},
		machine,
	)
	require.NoError(t, err)

	_, err = app.state.ExpireNodeAt(node.ID(), time.Now().Add(-time.Hour))
	require.NoError(t, err)

	req := tailcfg.RegisterRequest{
		NodeKey:    key.NewNode().Public(),
		OldNodeKey: oldKey,
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "device",
			RequestTags: []string{"tag:a"},
		},
	}

	opened, err := app.handleRegister(t.Context(), req, machine)
	require.NoError(t, err)
	require.NotEmpty(t, opened.AuthURL)

	req.Followup = opened.AuthURL
	refused := &tailcfg.RegisterResponse{
		Error: "requested tags [tag:a] are invalid or not permitted",
	}

	authID, err := types.AuthIDFromString(path.Base(opened.AuthURL))
	require.NoError(t, err)

	type answer struct {
		resp *tailcfg.RegisterResponse
		err  error
	}

	waits := make(chan answer, 1)

	go func() {
		labelFollowup(t.Name())

		resp, err := app.handleRegister(t.Context(), req, machine)
		waits <- answer{resp, err}
	}()

	waitFollowupsParked(t, 1)

	_, err = app.state.SetNodeKeyExpiryDisabled(node.ID(), true)
	require.NoError(t, err)

	got := <-waits
	require.NoError(t, got.err)
	assert.Equal(t, refused, got.resp)

	again, err := app.handleRegister(t.Context(), req, machine)
	require.NoError(t, err)
	assert.Equal(t, refused, again)

	_, err = app.state.SetPolicy([]byte(`{"tagOwners": {"tag:a": ["alice@"]}}`))
	require.NoError(t, err)

	_, err = app.state.HandleNodeFromAuthPath(
		authID,
		types.UserID(alice.ID),
		nil,
		util.RegisterMethodOIDC,
	)
	require.NoError(t, err)

	in, err := app.handleRegister(t.Context(), req, machine)
	require.NoError(t, err)
	assert.Empty(t, in.Error)
	assert.True(t, in.MachineAuthorized)
	assert.Equal(t, types.TaggedDevices.View().TailscaleUser(), in.User)
}
