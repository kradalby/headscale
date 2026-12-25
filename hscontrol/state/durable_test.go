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
