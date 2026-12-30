package hscontrol

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestRestartOfADeletedNodeIsAnswered: a client whose node is deleted while it restarts
// is told that it is logged in as the user of its key.
func TestRestartOfADeletedNodeIsAnswered(t *testing.T) {
	for name, sibling := range map[string]bool{"a new node": false, "another node of the machine": true} {
		t.Run(name, func(t *testing.T) {
			app := createTestApp(t)
			alice := app.state.CreateUserForTest("alice")
			bob := app.state.CreateUserForTest("bob")
			require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())

			_, err := app.state.SetPolicy([]byte(`{"tagOwners": {"tag:a": ["alice@"]}}`))
			require.NoError(t, err)

			mk, nk := key.NewMachine().Public(), key.NewNode().Public()

			start := func(user *types.User, nodeKey key.NodePublic) *tailcfg.RegisterResponse {
				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					false,
					false,
					nil,
					nil,
				)
				require.NoError(t, err)

				resp, err := app.handleRegister(
					t.Context(),
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
						NodeKey:  nodeKey,
						Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
					},
					mk,
				)
				require.NoError(t, err)

				return resp
			}

			start(bob, nk)
			gone, ok := app.state.GetNodeByNodeKey(nk)
			require.True(t, ok)

			if sibling {
				other := key.NewNode().Public()
				start(alice, other)

				node, ok := app.state.GetNodeByNodeKey(other)
				require.True(t, ok)

				_, err = app.state.SetNodeTags(node.ID(), []string{"tag:a"})
				require.NoError(t, err)
			}

			// A delete takes the row first; the restart still finds the node.
			require.NoError(
				t,
				app.state.DB().DB.Delete(&types.Node{}, gone.ID()).Error,
			)

			resp := start(alice, nk)
			assert.True(t, resp.MachineAuthorized)
			assert.False(t, resp.NodeKeyExpired)
			assert.Empty(t, resp.AuthURL)
			assert.Empty(t, resp.Error)
			assert.Equal(t, alice.TailscaleUser().ID, resp.User.ID)

			node, ok := app.state.GetNodeByNodeKey(nk)
			require.True(t, ok)
			assert.Equal(t, types.UserID(alice.ID), node.TypedUserID())
		})
	}
}

// commitStop is the pool of a database that calls committed after each COMMIT, before
// who asked for it knows that it is stored.
type commitStop struct {
	gorm.ConnPool

	committed func()
}

func (p *commitStop) BeginTx(
	ctx context.Context,
	opts *sql.TxOptions,
) (gorm.ConnPool, error) {
	beginner, ok := p.ConnPool.(gorm.TxBeginner)
	if !ok {
		return nil, gorm.ErrInvalidTransaction
	}

	tx, err := beginner.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}

	return &stoppedTx{Tx: tx, committed: p.committed}, nil
}

type stoppedTx struct {
	gorm.Tx

	committed func()
}

func (tx *stoppedTx) Commit() error {
	err := tx.Tx.Commit()
	if err == nil {
		tx.committed()
	}

	return err
}

// TestLogoutOfANodeThatLeavesWithItsUser: the deletion of a user is stored, and memory
// still has the nodes. Their clients are answered as those of nodes that are gone.
func TestLogoutOfANodeThatLeavesWithItsUser(t *testing.T) {
	for database, options := range map[string][]func(*types.Config){
		"sqlite":   nil,
		"postgres": {onPostgres(t)},
	} {
		for name, expiry := range map[string]time.Time{
			"logout":              time.Unix(123, 0),
			"an expiry asked for": time.Now().Add(time.Hour),
		} {
			t.Run(database+", "+name, func(t *testing.T) {
				app := createTestApp(t, options...)
				user := app.state.CreateUserForTest("alice")
				machine, nodeKey := key.NewMachine().Public(), key.NewNode().Public()

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					false,
					false,
					nil,
					nil,
				)
				require.NoError(t, err)

				_, err = app.handleRegister(
					t.Context(),
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
						NodeKey:  nodeKey,
						Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
					},
					machine,
				)
				require.NoError(t, err)

				orm := app.state.DB().DB
				pool := orm.ConnPool
				stored, learn := make(chan struct{}), make(chan struct{})
				stop := &commitStop{ConnPool: pool, committed: func() {
					close(stored)
					<-learn
				}}
				orm.ConnPool, orm.Statement.ConnPool = stop, stop

				deleted := make(chan error, 1)

				go func() {
					_, err := app.state.DeleteUserIf(*user.TypedID(), true, false, "")
					deleted <- err
				}()

				<-stored

				orm.ConnPool, orm.Statement.ConnPool = pool, pool
				_, served := app.state.GetNodeByNodeKey(nodeKey)

				resp, err := app.handleRegister(
					t.Context(),
					tailcfg.RegisterRequest{NodeKey: nodeKey, Expiry: expiry},
					machine,
				)

				close(learn)
				require.NoError(t, <-deleted)

				require.True(t, served)
				require.NoError(t, err)
				assert.Equal(t, &tailcfg.RegisterResponse{NodeKeyExpired: true}, resp)
				assert.Zero(t, app.state.ListNodes().Len())
			})
		}
	}
}
