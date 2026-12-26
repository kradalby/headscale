package state

import (
	"slices"
	"testing"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/types/key"
)

// TestLostLoginKeepsItsKey: a login with a new auth key was stored without an
// answer, and the key the node had before is deleted before the server reads the
// row. Memory has the login's key then, as the row does, and the device's next
// login with that key takes its node and makes no second one.
func TestLostLoginKeepsItsKey(t *testing.T) {
	t.Parallel()

	for _, deleted := range []bool{false, true} {
		name := "the old key stays"
		if deleted {
			name = "the old key is deleted"
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, p, l, _ := doubtfulState(t)

			operatorKey := func() string {
				_, pak, err := s.CreateAuthKeyIf(
					db.NewPreAuthKey{Reusable: true, Tags: []string{"tag:a"}},
					func(TagPolicy) error { return nil },
				)
				require.NoError(t, err)

				return pak.Key
			}

			machine := key.NewMachine().Public()
			before, err := l.join(machine, operatorKey())
			require.NoError(t, err)

			replacement := operatorKey()

			p.fault(commitFault{})

			_, err = l.join(machine, replacement)

			require.True(t, p.happened())
			require.True(t, errorIsUnknown(err), "%v", err)

			if deleted {
				require.NoError(t, s.DeletePreAuthKey(before.AuthKeyID().Get()))
			}

			require.NoError(t, s.tryLearn(device{machine: machine}))

			row, err := s.db.GetNodeByID(before.ID())
			require.NoError(t, err)
			require.NotNil(t, row.AuthKeyID)

			held, ok := s.GetNodeByID(before.ID())
			require.True(t, ok)
			assert.Equal(t, *row.AuthKeyID, held.AuthKeyID().Get(), "the key in memory")

			again, err := l.join(machine, replacement)
			require.NoError(t, err)
			assert.Equal(t, before.ID(), again.ID(), "the next login makes a second node")
		})
	}
}

// TestSettledDeviceHasTheKeyOfItsRow: whatever happened to the keys between a
// login and the end of its doubt, memory has the key of the row, also after the
// next login.
func TestSettledDeviceHasTheKeyOfItsRow(t *testing.T) {
	type authKey struct {
		*types.PreAuthKey

		secret string
	}

	type doubted struct {
		doubtNode

		older, newer authKey
	}

	deleteKey := func(which func(doubted) authKey) func(*testing.T, doubted) {
		return func(t *testing.T, d doubted) {
			t.Helper()
			require.NoError(t, d.DeletePreAuthKey(which(d).ID))
		}
	}
	older := deleteKey(func(d doubted) authKey { return d.older })
	newer := deleteKey(func(d doubted) authKey { return d.newer })
	userOf := func(which func(doubted) authKey) func(*testing.T, doubted) {
		return func(t *testing.T, d doubted) {
			t.Helper()

			_, err := d.DeleteUserIf(types.UserID(which(d).User.ID), false, false, "")
			require.NoError(t, err)

			_, err = d.db.GetPreAuthKeyByID(which(d).ID)
			require.ErrorIs(t, err, gorm.ErrRecordNotFound)
		}
	}

	for _, tt := range []struct {
		name string
		// unstored has the login's COMMIT end in no write at all.
		unstored bool
		// owned has the keys belong to users, who take them along.
		owned   bool
		between []func(*testing.T, doubted)
	}{
		{name: "nothing"},
		{
			name:    "old key deleted",
			between: []func(*testing.T, doubted){older},
		},
		{
			name:    "new key deleted",
			between: []func(*testing.T, doubted){newer},
		},
		{
			name:    "both deleted, old first",
			between: []func(*testing.T, doubted){older, newer},
		},
		{
			name:    "both deleted, new first",
			between: []func(*testing.T, doubted){newer, older},
		},
		{
			name:  "user of the old key deleted",
			owned: true,
			between: []func(*testing.T, doubted){
				userOf(func(d doubted) authKey { return d.older }),
			},
		},
		{
			name:  "user of the new key deleted",
			owned: true,
			between: []func(*testing.T, doubted){
				userOf(func(d doubted) authKey { return d.newer }),
			},
		},
		{
			name:     "not stored",
			unstored: true,
		},
		{
			name:     "not stored, old key deleted",
			unstored: true,
			between:  []func(*testing.T, doubted){older},
		},
		{
			name:     "not stored, new key deleted",
			unstored: true,
			between:  []func(*testing.T, doubted){newer},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, _, _ := loginState(t)
			s.beforeLearn = func() { <-s.closing.Done() }

			newKey := func(user string, tags ...string) authKey {
				owner := s.CreateUserForTest(user)
				_, made, err := s.CreateAuthKeyIf(
					db.NewPreAuthKey{
						User:     owner.TypedID(),
						Reusable: true,
						Tags:     tags,
					},
					func(TagPolicy) error { return nil },
				)
				require.NoError(t, err)

				pak, err := s.GetPreAuthKey(made.Key)
				require.NoError(t, err)

				return authKey{PreAuthKey: pak, secret: made.Key}
			}

			tags := []string{"tag:member"}
			if tt.owned {
				tags = nil
			}

			d := doubted{older: newKey("older", tags...), newer: newKey("newer", tags...)}
			machine := key.NewMachine().Public()
			l := lostCommitLogins{t: t, s: s}

			node, err := l.join(machine, d.older.secret)
			require.NoError(t, err)

			if tt.owned {
				node, err = s.SetNodeTags(node.ID(), []string{"tag:member"})
				require.NoError(t, err)
			}

			d.doubtNode = doubtNode{
				State: s,
				node:  node,
				dev:   device{machine: machine},
			}

			prior := node.AsStruct()
			candidate := prior.Clone()
			candidate.NodeKey = key.NewNode().Public()
			candidate.AuthKeyID = &d.newer.ID
			candidate.AuthKey = d.newer.AsCredential()

			if !tt.unstored {
				_, err = db.Write(s.db.DB, func(tx *gorm.DB) (struct{}, error) {
					return struct{}{}, writeLoginRow(
						tx,
						append(slices.Clone(nodeUpdateColumns), "AuthKeyID"),
						prior,
						candidate,
					)
				})
				require.NoError(t, err)
			}

			d.deviceWriteEnded(
				machine,
				prior.ID,
				&lostLogin{prior: prior, candidate: candidate},
				db.ErrCommitUnknown,
			)

			for _, do := range tt.between {
				do(t, d)
			}

			alike := func(when string) {
				row, err := s.db.GetNodeByID(prior.ID)
				require.NoError(t, err)

				held, ok := s.GetNodeByID(prior.ID)
				require.True(t, ok)
				assert.Equal(t, row.AuthKeyID, held.AsStruct().AuthKeyID, when)
				assert.Equal(t, row.AuthKey != nil, held.AuthKey().Valid(), when)
				assert.Equal(t, row.NodeKey, held.NodeKey(), when)
			}

			require.NoError(t, s.tryLearn(d.dev))
			alike("as the doubt ended")

			_, err = l.join(machine, newKey("later", "tag:member").secret)
			require.NoError(t, err)
			alike("after the next login")
		})
	}
}

// TestPostgresLoginNamesAMissingKey: only the constraint of the auth key says
// that the key is gone.
func TestPostgresLoginNamesAMissingKey(t *testing.T) {
	s := newPostgresStateForTest(t)

	write := func(n types.Node) error {
		_, err := s.writeLogin(
			nil,
			&types.Node{},
			func(tx *gorm.DB) ([]types.NodeID, error) {
				return nil, tx.Create(&n).Error
			},
		)
		require.ErrorIs(t, err, gorm.ErrForeignKeyViolated)

		return err
	}

	err := write(types.Node{AuthKeyID: new(uint64(99))})
	require.ErrorIs(t, err, db.ErrPreAuthKeyNotFound)

	err = write(types.Node{UserID: new(uint(99))})
	require.NotErrorIs(t, err, db.ErrPreAuthKeyNotFound)
}
