package state

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// TestJoinWritesNoUser: a node that joins names its user, and does not store
// it again.
func TestJoinWritesNoUser(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		user := s.CreateUserForTest("alice")
		pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		var inserts []string

		require.NoError(t, s.db.DB.Callback().Create().After("gorm:create").
			Register("test:inserts", func(tx *gorm.DB) {
				inserts = append(inserts, tx.Statement.Table)
			}))

		node, err := registerWithKey(s, pak.Key)
		require.NoError(t, err)
		require.Equal(t, []string{"nodes"}, inserts)

		row, err := s.db.GetNodeByID(node.ID())
		require.NoError(t, err)
		require.Equal(t, user.ID, *row.UserID)
		require.Equal(t, user.Name, row.User.Name)
	})
}
