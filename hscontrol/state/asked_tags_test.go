package state

import (
	"fmt"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestTagsAskedAwake: a client that asks for other tags than last under its live node
// key gets them if the owner of its node may give each, else its key expires, as
// recorded from Tailscale (node-tags-ask, -changed, -kept and -tagged).
func TestTagsAskedAwake(t *testing.T) {
	const policy = `{"tagOwners": {
		"tag:client":   ["alice@"],
		"tag:prod":     ["alice@"],
		"tag:foreign":  ["bob@"],
		"tag:second":   ["alice@"],
		"tag:tagowned": ["tag:second"],
		"tag:self":     ["tag:self", "alice@"],
		"tag:bytagged": ["autogroup:tagged"]
	}}`

	type tags = []string

	for _, tt := range []struct {
		name string
		// has is asked at the login, admin set after it.
		has, admin tags
		asks       tags
		want       tags
		expired    bool
	}{
		{
			name: "user, own",
			asks: tags{"tag:client"},
			want: tags{"tag:client"},
		},
		{
			name: "user, own twice",
			asks: tags{"tag:prod", "tag:client", "tag:prod"},
			want: tags{"tag:client", "tag:prod"},
		},
		{
			name:    "user, foreign",
			asks:    tags{"tag:foreign"},
			expired: true,
		},
		{
			name:    "user, one foreign",
			asks:    tags{"tag:client", "tag:foreign"},
			expired: true,
		},
		{
			name:    "user, of a tag",
			asks:    tags{"tag:tagowned"},
			expired: true,
		},
		{
			name:    "user, unknown",
			asks:    tags{"tag:none"},
			expired: true,
		},
		{
			name: "same",
			has:  tags{"tag:client", "tag:prod"},
			asks: tags{"tag:prod", "tag:client"},
			want: tags{"tag:client", "tag:prod"},
		},
		{
			name:  "same after an admin",
			has:   tags{"tag:client"},
			admin: tags{"tag:prod"},
			asks:  tags{"tag:client"},
			want:  tags{"tag:prod"},
		},
		{
			name:  "what an admin set",
			has:   tags{"tag:client"},
			admin: tags{"tag:prod"},
			asks:  tags{"tag:prod"},
			want:  tags{"tag:prod"},
		},
		{
			name:    "none",
			has:     tags{"tag:client"},
			want:    tags{"tag:client"},
			expired: true,
		},
		{
			name:    "fewer",
			has:     tags{"tag:client", "tag:prod"},
			asks:    tags{"tag:prod"},
			want:    tags{"tag:client", "tag:prod"},
			expired: true,
		},
		{
			name:    "of the former user",
			has:     tags{"tag:client"},
			asks:    tags{"tag:prod"},
			want:    tags{"tag:client"},
			expired: true,
		},
		{
			name: "owned by the tag",
			has:  tags{"tag:second"},
			asks: tags{"tag:tagowned"},
			want: tags{"tag:tagowned"},
		},
		{
			name:    "kept and owned",
			has:     tags{"tag:second"},
			asks:    tags{"tag:second", "tag:tagowned"},
			want:    tags{"tag:second"},
			expired: true,
		},
		{
			name:  "only owned",
			has:   tags{"tag:second"},
			admin: tags{"tag:second", "tag:tagowned"},
			asks:  tags{"tag:tagowned"},
			want:  tags{"tag:tagowned"},
		},
		{
			name: "owns itself",
			has:  tags{"tag:self", "tag:client"},
			asks: tags{"tag:self"},
			want: tags{"tag:self"},
		},
		{
			name: "owned by every tag",
			has:  tags{"tag:prod"},
			asks: tags{"tag:bytagged"},
			want: tags{"tag:bytagged"},
		},
		{
			name:    "owned by every tag, and the present one",
			has:     tags{"tag:prod"},
			asks:    tags{"tag:prod", "tag:bytagged"},
			want:    tags{"tag:prod"},
			expired: true,
		},
		{
			name:  "only the one owned by every tag",
			has:   tags{"tag:prod"},
			admin: tags{"tag:prod", "tag:bytagged"},
			asks:  tags{"tag:bytagged"},
			want:  tags{"tag:bytagged"},
		},
		{
			name:    "user, owned by every tag",
			asks:    tags{"tag:bytagged"},
			expired: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, alice, _ := loginState(t)
			_, err := s.SetPolicy([]byte(policy))
			require.NoError(t, err)

			node, err := s.loginForTest(key.NewMachine().Public(), alice, tt.has...)
			require.NoError(t, err)

			expiry := time.Now().Add(time.Hour).UTC()
			node, err = s.SetNodeExpiry(node.ID(), &expiry)
			require.NoError(t, err)

			if tt.admin != nil {
				_, err = s.SetNodeTags(node.ID(), tt.admin)
				require.NoError(t, err)
			}

			ask := func() types.NodeView {
				t.Helper()

				hi := node.Hostinfo().AsStruct()
				hi.RequestTags = tt.asks
				require.NoError(t, s.UpdateNodeFromMapRequest(
					t.Context(),
					node.ID(),
					tailcfg.MapRequest{NodeKey: node.NodeKey(), Hostinfo: hi},
				))

				got, ok := s.GetNodeByID(node.ID())
				require.True(t, ok)

				return got
			}

			got := ask()
			assert.ElementsMatch(t, tt.want, got.Tags().AsSlice())
			assert.Equal(t, node.NodeKey(), got.NodeKey())
			assert.Equal(t, tt.expired, got.IsExpired())
			assert.Equal(t, len(tt.want) == 0, got.UserID().Valid())

			if tt.expired {
				assert.False(t, got.KeyExpiryDisabled())
				assert.WithinDuration(
					t,
					time.Now().Add(-24*time.Hour),
					got.Expiry().Get(),
					time.Minute,
				)
			} else {
				assert.Equal(t, node.KeyExpiryDisabled(), got.KeyExpiryDisabled())
				assert.Equal(t, expiry, got.Expiry().Get())
			}

			row, err := s.db.GetNodeByID(node.ID())
			require.NoError(t, err)
			assert.ElementsMatch(t, tt.want, row.Tags)
			assert.Equal(t, tt.expired, row.IsExpired())
			assert.ElementsMatch(t, tt.asks, row.Hostinfo.RequestTags)
			require.NotNil(t, row.CreatedByUserID)
			assert.Equal(t, alice.ID, *row.CreatedByUserID)

			// The same again does nothing, also once an admin ended the expiry.
			_, err = s.SetNodeExpiry(node.ID(), &expiry)
			require.NoError(t, err)

			again := ask()
			assert.False(t, again.IsExpired())
			assert.ElementsMatch(t, tt.want, again.Tags().AsSlice())
		})
	}
}

// TestUpgradeAsksForNoTags: a node whose row has no Hostinfo has not asked before.
func TestUpgradeAsksForNoTags(t *testing.T) {
	s, alice, _ := loginState(t)

	node, err := s.loginForTest(key.NewMachine().Public(), alice)
	require.NoError(t, err)

	_, ok := s.world.UpdateNode(node.ID(), func(n *types.Node) { n.Hostinfo = nil })
	require.True(t, ok)

	require.NoError(t, s.UpdateNodeFromMapRequest(
		t.Context(),
		node.ID(),
		tailcfg.MapRequest{
			NodeKey: node.NodeKey(),
			Hostinfo: &tailcfg.Hostinfo{
				Hostname:    "login",
				RequestTags: []string{"tag:none"},
			},
		},
	))

	got, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.False(t, got.IsExpired())
	assert.False(t, got.IsTagged())
}

// TestAskedTagsTakenBack: a device without tags that asks for none any more stays as it
// is, as recorded from Tailscale (node-tags-ask-back, node-tags-ask-back-member).
func TestAskedTagsTakenBack(t *testing.T) {
	for _, off := range []bool{false, true} {
		t.Run(fmt.Sprintf("expiry off %t", off), func(t *testing.T) {
			s, alice, _ := loginState(t)
			node, err := s.loginForTest(key.NewMachine().Public(), alice)
			require.NoError(t, err)

			ask := func(tags ...string) types.NodeView {
				t.Helper()

				hi := node.Hostinfo().AsStruct()
				hi.RequestTags = tags
				require.NoError(t, s.UpdateNodeFromMapRequest(
					t.Context(),
					node.ID(),
					tailcfg.MapRequest{NodeKey: node.NodeKey(), Hostinfo: hi},
				))

				got, ok := s.GetNodeByID(node.ID())
				require.True(t, ok)

				return got
			}

			expired := ask("tag:none")
			require.True(t, expired.IsExpired())

			if off {
				_, err = s.SetNodeKeyExpiryDisabled(node.ID(), true)
				require.NoError(t, err)
			}

			got := ask()
			assert.Equal(t, !off, got.IsExpired())
			assert.Equal(t, off, got.KeyExpiryDisabled())
			assert.Equal(t, expired.Expiry().Get(), got.Expiry().Get())
			assert.False(t, got.IsTagged())
			assert.Empty(t, got.RequestTags())
		})
	}
}
