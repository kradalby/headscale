package servertest_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

// TestAskedExpiry: what a client asks for with `tailscale debug set-expire` is
// stored as on Tailscale SaaS, also when the request carries the auth key the
// client joined with.
func TestAskedExpiry(t *testing.T) {
	const refusal = "http 403: can't extend key expiry"

	for _, tt := range []struct {
		name    string
		tags    []string
		admin   bool // turns key expiry off
		restart bool // the client no longer holds its auth key
	}{
		{name: "user"},
		{name: "user-restarted", restart: true},
		{name: "user-expiry-off", admin: true},
		{name: "user-expiry-off-restarted", admin: true, restart: true},
		{name: "tagged", tags: []string{"tag:asked"}},
		{name: "tagged-restarted", tags: []string{"tag:asked"}, restart: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := servertest.NewServer(t, servertest.WithNodeExpiry(24*time.Hour))
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			t.Cleanup(cancel)

			client := servertest.NewClient(
				t,
				srv,
				"asker",
				servertest.WithUser(srv.CreateUser(t, "asker")),
				servertest.WithTags(tt.tags...),
			)
			id := findNodeID(t, srv, "asker")
			off := tt.admin || len(tt.tags) > 0

			if tt.admin {
				_, err := srv.State().SetNodeKeyExpiryDisabled(id, true)
				require.NoError(t, err)
			}

			if tt.restart {
				require.NoError(t, client.Restart(ctx, &tailcfg.Hostinfo{
					BackendLogID: "servertest-asker",
					Hostname:     "asker",
				}))
			}

			node := func() types.NodeView {
				n, ok := srv.State().GetNodeByID(id)
				require.True(t, ok)

				return n
			}
			key := node().NodeKey()

			soon := time.Now().Add(time.Hour).Truncate(time.Second)
			require.NoError(t, client.SetExpirySooner(ctx, soon))
			assert.True(t, soon.Equal(node().Expiry().Get()), "an earlier time is stored")

			later := soon.Add(48 * time.Hour)
			err := client.SetExpirySooner(ctx, later)

			assert.Equal(t, off, node().KeyExpiryDisabled())
			assert.Equal(t, key, node().NodeKey(), "to ask is no login")

			if !off {
				require.ErrorContains(t, err, refusal)
				assert.True(t, soon.Equal(node().Expiry().Get()), "the time stays")

				return
			}

			require.NoError(t, err)
			assert.True(t, later.Equal(node().Expiry().Get()), "any time is stored")

			short := time.Now().Add(time.Second)
			require.NoError(t, client.SetExpirySooner(ctx, short))
			require.Eventually(
				t,
				func() bool { return time.Now().After(short) },
				5*time.Second,
				10*time.Millisecond,
			)
			assert.False(t, node().IsExpired(), "key expiry is off")

			_, err = srv.State().SetNodeKeyExpiryDisabled(id, false)
			require.NoError(t, err)
			assert.True(t, node().IsExpired(), "the time counts once expiry is on")
		})
	}
}

// TestAskedExpiryAsStored: the client asks for the very time that is stored, as a server
// on PostgreSQL that started again has it: to the microsecond. It is taken.
func TestAskedExpiryAsStored(t *testing.T) {
	for name, restart := range map[string]bool{"auth-key": false, "restarted": true} {
		t.Run(name, func(t *testing.T) {
			srv := servertest.NewServer(t, servertest.WithNodeExpiry(24*time.Hour))
			client := servertest.NewClient(
				t,
				srv,
				"asker",
				servertest.WithUser(srv.CreateUser(t, "asker")),
			)
			id := findNodeID(t, srv, "asker")

			if restart {
				require.NoError(t, client.Restart(t.Context(), &tailcfg.Hostinfo{
					BackendLogID: "servertest-asker",
					Hostname:     "asker",
				}))
			}

			stored := time.Now().Add(time.Hour).Truncate(time.Second).Add(123456789)
			require.NoError(
				t,
				client.SetExpirySooner(t.Context(), stored),
			)
			require.NoError(
				t,
				client.SetExpirySooner(t.Context(), stored.Truncate(time.Microsecond)),
			)
			require.NoError(
				t,
				client.SetExpirySooner(t.Context(), stored),
			)
			require.ErrorContains(
				t,
				client.SetExpirySooner(t.Context(), stored.Add(time.Microsecond)),
				"can't extend key expiry",
			)

			node, ok := srv.State().GetNodeByID(id)
			require.True(t, ok)
			assert.True(
				t,
				stored.Truncate(time.Microsecond).
					Equal(node.Expiry().Get().Truncate(time.Microsecond)),
			)
		})
	}
}

// TestAskedExpiryWithLogin: once the node key has ended, the client that asks
// logs in with its auth key, and the time is the new node key's.
func TestAskedExpiryWithLogin(t *testing.T) {
	srv := servertest.NewServer(t, servertest.WithNodeExpiry(24*time.Hour))
	client := servertest.NewClient(
		t,
		srv,
		"asker",
		servertest.WithUser(srv.CreateUser(t, "asker")),
	)
	id := findNodeID(t, srv, "asker")

	before, ok := srv.State().GetNodeByID(id)
	require.True(t, ok)

	_, err := srv.State().SetNodeExpiry(id, new(time.Now()))
	require.NoError(t, err)

	asked := time.Now().Add(time.Hour).Truncate(time.Second)
	require.NoError(t, client.SetExpirySooner(t.Context(), asked))

	after, ok := srv.State().GetNodeByID(id)
	require.True(t, ok)
	assert.NotEqual(t, before.NodeKey(), after.NodeKey())
	assert.True(t, asked.Equal(after.Expiry().Get()))
}

// TestAskedExpiryThatIsOver: a time that is over when a client asks for it is a logout,
// though its expiry is off: an ephemeral node is deleted, any other's key ends.
func TestAskedExpiryThatIsOver(t *testing.T) {
	for _, ephemeral := range []bool{false, true} {
		t.Run(fmt.Sprintf("ephemeral %t", ephemeral), func(t *testing.T) {
			srv := servertest.NewServer(t, servertest.WithNodeExpiry(24*time.Hour))
			opts := []servertest.ClientOption{
				servertest.WithUser(srv.CreateUser(t, "asker")),
			}

			if ephemeral {
				opts = append(opts, servertest.WithEphemeral())
			}

			client := servertest.NewClient(t, srv, "asker", opts...)
			id := findNodeID(t, srv, "asker")

			_, err := srv.State().SetNodeKeyExpiryDisabled(id, true)
			require.NoError(t, err)

			// It still has its auth key, with which it does not log in again.
			err = client.SetExpirySooner(t.Context(), time.Now().Add(-time.Minute))
			require.ErrorContains(t, err, "server says NodeKeyExpired")

			node, ok := srv.State().GetNodeByID(id)
			require.Equal(t, ephemeral, !ok)

			if ok {
				assert.True(t, node.IsExpired())
			}
		})
	}
}
