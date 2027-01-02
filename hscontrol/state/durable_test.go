package state_test

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// A user delete that commits is served, though the user list read after it
// fails (DECISIONS.md, "What is durable is served").
func TestDeletedUserGoneWhenTheUserListFails(t *testing.T) {
	s, err := state.NewState(
		context.Background(),
		dbConfig(filepath.Join(t.TempDir(), "headscale.db"), true),
	)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = s.Close() })

	u, err := s.CreateUser(types.User{Name: "alice"})
	if err != nil {
		t.Fatal(err)
	}

	deleted := false

	err = statemodel.Points(s, func(point string) error {
		switch {
		case strings.HasPrefix(point, "delete users"):
			deleted = true
		case deleted && point == "query users":
			deleted = false

			return errInjected
		}

		return nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	err = s.DeleteUser(types.UserID(u.ID))
	t.Logf("delete: %v", err)

	stored, err := s.ListAllUsers()
	if err != nil {
		t.Fatal(err)
	}

	if len(stored) != 0 {
		t.Fatalf("the delete did not commit: %v", stored)
	}

	if slices.ContainsFunc(
		s.Snapshot().Users(),
		func(v types.User) bool { return v.ID == u.ID },
	) {
		t.Errorf("the deleted user is still served")
	}
}

// A users list read after a user's delete committed, and before the delete forgot
// the user, leaves the user's tagged key one whose maker is gone. A key that never had
// one is the operator's, and the operator's next login would take the node.
func TestUsersReadDuringAUserDeleteKeepsWhoMadeAKey(t *testing.T) {
	s, err := state.NewState(
		t.Context(),
		dbConfig(filepath.Join(t.TempDir(), "headscale.db"), true),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	_, err = s.SetPolicy([]byte(`{"tagOwners":{"tag:a":[]}}`))
	require.NoError(t, err)

	alice, err := s.CreateUser(types.User{Name: "alice"})
	require.NoError(t, err)

	machine := key.NewMachine().Public()
	login := func(maker *types.UserID) types.NodeView {
		made, err := s.CreatePreAuthKey(maker, true, false, nil, []string{"tag:a"})
		require.NoError(t, err)

		node, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				NodeKey:  key.NewNode().Public(),
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: made.Key},
				Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
			},
			machine,
		)
		require.NoError(t, err)

		return node
	}

	hers := login(alice.TypedID())

	deleted := false

	require.NoError(t, statemodel.Points(s, func(point string) error {
		switch {
		case strings.HasPrefix(point, "delete users"):
			deleted = true
		case deleted && point == "committed":
			deleted = false

			return s.UpdatePolicyManagerUsersForTest()
		}

		return nil
	}, nil))

	require.NoError(t, s.DeleteUser(types.UserID(alice.ID)))

	require.NotEqual(t, hers.ID(), login(nil).ID(), "the operator took her node")

	left, ok := s.GetNodeByID(hers.ID())
	require.True(t, ok)
	require.Equal(
		t,
		hers.NodeKey(),
		left.NodeKey(),
	)
	require.Equal(
		t,
		types.MakerGone,
		left.AuthKey().CreatedByUserID().GetOr(alice.ID),
	)
}
