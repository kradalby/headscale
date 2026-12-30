package state

import (
	"slices"
	"sync"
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
			s.beforeLearn = func() { <-s.stopping.Done() }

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
			candidate.AuthKey = d.newer.JoinKey()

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

// TestLoginOfAUserWhoGoes: the COMMIT of a user's deletion lost its answer and lands
// while a login of that user runs. The login is refused as it is after the deletion, at
// its next try if it met a node of the user.
func TestLoginOfAUserWhoGoes(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		known, tagged, browser bool
		want                   error
	}{
		"with a key":                {want: db.ErrPreAuthKeyNotFound},
		"with a key, a known one":   {known: true, want: db.ErrPreAuthKeyNotFound},
		"with a key, a tagged one":  {known: true, tagged: true, want: db.ErrPreAuthKeyNotFound},
		"in a browser":              {browser: true, want: db.ErrUserNotFound},
		"in a browser, a known one": {known: true, browser: true, want: db.ErrUserNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s, p, l, _ := doubtfulState(t)

			machine, authKey := key.NewMachine().Public(), l.key(true)
			if tt.known {
				node, err := l.join(machine, authKey)
				require.NoError(t, err)

				if tt.tagged {
					_, _, err = s.UpdatePolicy(
						[]byte(`{"tagOwners": {"tag:a": ["alice@"]}}`),
					)
					require.NoError(t, err)

					_, err = s.SetNodeTags(node.ID(), []string{"tag:a"})
					require.NoError(t, err)
				}
			}

			login := func() error {
				if tt.browser {
					return l.browser(machine)
				}

				_, err := l.join(machine, authKey)

				return err
			}

			lands := make(chan struct{})
			land := sync.OnceFunc(func() { close(lands) })
			t.Cleanup(land)
			p.fault(commitFault{lands: lands})

			_, err := s.DeleteUserIf(types.UserID(l.user.ID), true, false, "")

			require.True(t, p.happened())
			require.True(t, errorIsUnknown(err), "%v", err)

			// The login has read its key and its user by the time it writes a node.
			const hook = "test:deletion-lands"

			atNode := func(tx *gorm.DB) {
				if tx.Statement.Table == "nodes" {
					land()
				}
			}
			callbacks := s.db.DB.Callback()
			require.NoError(
				t,
				callbacks.Create().Before("gorm:create").Register(hook, atNode),
			)
			require.NoError(
				t,
				callbacks.Update().Before("gorm:update").Register(hook, atNode),
			)

			err = login()
			if tt.known && !tt.tagged {
				// The node leaves with the user's others, once the server knows.
				require.ErrorIs(t, err, ErrDeviceUnsure)
				land()
				s.WaitLearnedForTest()

				err = login()
			}

			require.ErrorIs(t, err, tt.want)

			select {
			case <-lands:
			default:
				t.Fatal("the login was refused before it wrote a node")
			}

			_, err = s.db.GetUserByID(types.UserID(l.user.ID))
			require.ErrorIs(t, err, db.ErrUserNotFound)

			if tt.tagged {
				nodes, err := s.db.ListNodes()
				require.NoError(t, err)
				require.Len(t, nodes, 1)
				require.True(t, nodes[0].IsTagged(), "it stays as it was")
			}
		})
	}
}

// TestPostgresLoginNamesWhatIsMissing: the constraint of a refused write says what is
// gone.
func TestPostgresLoginNamesWhatIsMissing(t *testing.T) {
	s := newPostgresStateForTest(t)

	for _, tt := range []struct {
		node types.Node
		want error
	}{
		{node: types.Node{AuthKeyID: new(uint64(99))}, want: db.ErrPreAuthKeyNotFound},
		{node: types.Node{UserID: new(uint(99))}, want: db.ErrUserNotFound},
	} {
		_, err := s.writeLogin(
			nil,
			&types.Node{},
			func(tx *gorm.DB) (bool, error) {
				return false, tx.Create(&tt.node).Error
			},
		)
		require.ErrorIs(t, err, gorm.ErrForeignKeyViolated)
		require.ErrorIs(t, err, tt.want)
	}
}
