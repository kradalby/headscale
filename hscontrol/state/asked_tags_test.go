package state

import (
	"fmt"
	"sync"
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

			expiry := types.StoredExpiry(time.Now().Add(time.Hour))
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
				assert.Zero(t, got.Expiry().Get().Nanosecond()%int(time.Microsecond))
			} else {
				assert.Equal(t, node.KeyExpiryDisabled(), got.KeyExpiryDisabled())
				assert.Equal(t, expiry, got.Expiry().Get())
			}

			row, err := s.db.GetNodeByID(node.ID())
			require.NoError(t, err)
			assert.ElementsMatch(t, tt.want, row.Tags)
			assert.Equal(t, tt.expired, row.IsExpired())
			assert.ElementsMatch(t, tt.asks, row.Hostinfo.RequestTags)
			// Only a user's device can be nobody's: a tagged one keeps its tags.
			refused := tt.expired && len(tt.want) == 0
			assert.Equal(t, refused, got.AskRefused())
			assert.Equal(t, refused, row.AskRefused)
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

// TestStoredAskDecidesWhatIsNew: a node without stored host information, which a start
// can discard, asked for nothing before, also when its client starts again first. A
// request that an older version stored unanswered is not new.
func TestStoredAskDecidesWhatIsNew(t *testing.T) {
	refused := []string{"tag:none"}

	for _, tt := range []struct {
		name    string
		stored  *tailcfg.Hostinfo
		wakes   bool
		expired bool
	}{
		{
			name:    "nothing stored",
			expired: true,
		},
		{
			name:    "nothing stored, starts again",
			wakes:   true,
			expired: true,
		},
		{
			name:   "stored by an older version",
			stored: &tailcfg.Hostinfo{Hostname: "h0", RequestTags: refused},
		},
		{
			name:   "stored by an older version, starts again",
			stored: &tailcfg.Hostinfo{Hostname: "h0", RequestTags: refused},
			wakes:  true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, alice, _ := loginState(t)

			pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			d := registerForPAKRereg(t, s, pak)
			d.regReq.Hostinfo.RequestTags = refused

			_, ok := s.world.UpdateNode(
				d.node.ID(),
				func(n *types.Node) { n.Hostinfo = tt.stored },
			)
			require.True(t, ok)

			if tt.wakes {
				_, err = s.HandleNodeFromPreAuthKey(d.regReq, d.machineKey)
				require.NoError(t, err)
			}

			require.NoError(t, s.UpdateNodeFromMapRequest(
				t.Context(),
				d.node.ID(),
				tailcfg.MapRequest{
					NodeKey:  d.regReq.NodeKey,
					Hostinfo: d.regReq.Hostinfo,
				},
			))

			got, ok := s.GetNodeByID(d.node.ID())
			require.True(t, ok)
			assert.Equal(t, tt.expired, got.IsExpired())
			assert.False(t, got.IsTagged())
		})
	}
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

// TestRefusedAskSticks: a user's device whose client asks for a refused tag stays
// refused until it asks for something else, logs in anew or is tagged by an admin, as
// recorded from Tailscale (node-filter-ask, node-policy-ask-login).
func TestRefusedAskSticks(t *testing.T) {
	const (
		refuses = `{"tagOwners": {"tag:prod": ["bob@"], "tag:own": ["alice@"]}}`
		allows  = `{"tagOwners": {"tag:prod": ["alice@"], "tag:own": ["alice@"]}}`
	)

	type device struct {
		pakReregCase

		cfg *types.Config
	}

	ask := func(t *testing.T, d *device, tags ...string) {
		t.Helper()

		hi := d.regReq.Hostinfo.Clone()
		hi.RequestTags = tags
		require.NoError(t, d.s.UpdateNodeFromMapRequest(
			t.Context(),
			d.node.ID(),
			tailcfg.MapRequest{NodeKey: d.regReq.NodeKey, Hostinfo: hi},
		))
	}
	login := func(t *testing.T, d *device, tags ...string) {
		t.Helper()

		req := d.regReq
		req.Hostinfo = req.Hostinfo.Clone()
		req.Hostinfo.RequestTags = tags
		_, err := d.s.HandleNodeFromPreAuthKey(req, d.machineKey)
		require.NoError(t, err)
	}
	policy := func(t *testing.T, d *device, text string) {
		t.Helper()

		_, err := d.s.SetPolicy([]byte(text))
		require.NoError(t, err)
	}

	for _, tt := range []struct {
		name    string
		after   func(t *testing.T, d *device)
		refused bool
		tags    []string
		expired bool
	}{
		{
			name:    "nothing",
			after:   func(*testing.T, *device) {},
			refused: true,
			expired: true,
		},
		{
			name: "a policy that allows it",
			after: func(t *testing.T, d *device) {
				t.Helper()
				policy(t, d, allows)
			},
			refused: true,
			expired: true,
		},
		{
			name: "a restart",
			after: func(t *testing.T, d *device) {
				t.Helper()
				require.NoError(t, d.s.Close())

				var err error

				d.s, err = NewState(t.Context(), d.cfg)
				require.NoError(t, err)
			},
			refused: true,
			expired: true,
		},
		{
			name: "a wake-up, allowed by now",
			after: func(t *testing.T, d *device) {
				t.Helper()
				policy(t, d, allows)
				_, err := d.s.SetNodeKeyExpiryDisabled(d.node.ID(), true)
				require.NoError(t, err)
				login(t, d, "tag:prod")
				ask(t, d, "tag:prod")
			},
			refused: true,
		},
		{
			name:    "expiry off",
			refused: true,
			after: func(t *testing.T, d *device) {
				t.Helper()

				_, err := d.s.SetNodeKeyExpiryDisabled(d.node.ID(), true)
				require.NoError(t, err)
			},
		},
		{
			name: "the ask dropped",
			after: func(t *testing.T, d *device) {
				t.Helper()
				ask(t, d)
			},
			expired: true,
		},
		{
			name: "the ask made again, allowed by now",
			after: func(t *testing.T, d *device) {
				t.Helper()
				ask(t, d)
				policy(t, d, allows)
				ask(t, d, "tag:prod")
			},
			tags:    []string{"tag:prod"},
			expired: true,
		},
		{
			name: "another refused ask",
			after: func(t *testing.T, d *device) {
				t.Helper()
				ask(t, d, "tag:none")
			},
			refused: true,
			expired: true,
		},
		{
			name: "an allowed ask",
			after: func(t *testing.T, d *device) {
				t.Helper()
				ask(t, d, "tag:own")
			},
			tags:    []string{"tag:own"},
			expired: true,
		},
		{
			name: "a login that asks for none",
			after: func(t *testing.T, d *device) {
				t.Helper()

				d.regReq.NodeKey = key.NewNode().Public()
				login(t, d)
			},
		},
		{
			name: "a login, allowed by now",
			after: func(t *testing.T, d *device) {
				t.Helper()
				policy(t, d, allows)

				d.regReq.NodeKey = key.NewNode().Public()
				login(t, d, "tag:prod")
			},
			tags: []string{"tag:prod"},
		},
		{
			name: "tags of an admin",
			after: func(t *testing.T, d *device) {
				t.Helper()

				_, err := d.s.SetNodeTags(d.node.ID(), []string{"tag:own"})
				require.NoError(t, err)
			},
			tags:    []string{"tag:own"},
			expired: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")
			s, err := NewState(t.Context(), cfg)
			require.NoError(t, err)

			alice := s.CreateUserForTest("alice")
			s.CreateUserForTest("bob")
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())

			pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			d := &device{pakReregCase: registerForPAKRereg(t, s, pak), cfg: cfg}
			defer func() { _ = d.s.Close() }()

			policy(t, d, refuses)
			ask(t, d, "tag:prod")

			got, ok := d.s.GetNodeByID(d.node.ID())
			require.True(t, ok)
			require.True(t, got.AskRefused())
			require.True(t, got.UserID().Valid(), "it stays its user's")

			tt.after(t, d)

			got, ok = d.s.GetNodeByID(d.node.ID())
			require.True(t, ok)
			assert.Equal(t, tt.refused, got.AskRefused())
			assert.ElementsMatch(t, tt.tags, got.Tags().AsSlice())
			assert.Equal(t, tt.expired, got.IsExpired())

			row, err := d.s.db.GetNodeByID(d.node.ID())
			require.NoError(t, err)
			assert.Equal(t, tt.refused, row.AskRefused)
		})
	}
}

// TestRefusedAskEndsApprovalsOfItsMoment: an SSH check that is approved after the report
// is judged and before memory has the answer does not outlive the refusal.
func TestRefusedAskEndsApprovalsOfItsMoment(t *testing.T) {
	s, alice, _ := loginState(t)

	src, err := s.loginForTest(key.NewMachine().Public(), alice)
	require.NoError(t, err)

	dst, err := s.loginForTest(key.NewMachine().Public(), alice)
	require.NoError(t, err)

	check, _ := s.SSHCheck(src.ID(), dst.ID(), "root")

	hi := src.Hostinfo().AsStruct()
	hi.RequestTags = []string{"tag:none"}

	var (
		writes   sync.WaitGroup
		held     = make(chan struct{})
		release  = make(chan struct{})
		accepted bool
		reported error
	)

	// waiting returns once n writes wait for the one that is held.
	waiting := func(n int) {
		require.Eventually(t, func() bool {
			s.world.writeMu.Lock()
			defer s.world.writeMu.Unlock()

			return len(s.world.writes) == n
		}, 10*time.Second, time.Millisecond)
	}

	writes.Go(func() {
		s.world.update(func(*nodeEdit) {
			close(held)
			<-release
		})
	})
	<-held

	writes.Go(func() {
		reported = s.UpdateNodeFromMapRequest(
			t.Context(),
			src.ID(),
			tailcfg.MapRequest{NodeKey: src.NodeKey(), Hostinfo: hi},
		)
	})
	waiting(1)

	// One commit has both, in this order.
	writes.Go(func() {
		s.world.update(func(*nodeEdit) {
			accepted = s.AcceptSSHCheck(check.AuthRequest().SSHCheckBinding())
		})
	})
	waiting(2)
	close(release)
	writes.Wait()

	require.NoError(t, reported)
	require.True(t, accepted, "approved for the node as memory still had it")

	node, ok := s.GetNodeByID(src.ID())
	require.True(t, ok)
	require.True(t, node.IsExpired())

	// The record itself, which also a login of the node would bring back.
	s.sshCheckMu.RLock()
	defer s.sshCheckMu.RUnlock()

	assert.Empty(t, s.sshCheckAuth)
}
