package mapper

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/netmap"
)

func TestMapSessionOverlapLimitConcurrent(t *testing.T) {
	h := NewHub()
	defer h.Close()

	const attempts = 64

	var (
		stops atomic.Int32
		wg    sync.WaitGroup
	)
	for range attempts {
		wg.Go(func() { require.NotNil(t, h.Join(1, func() { stops.Add(1) })) })
	}

	wg.Wait()
	require.Equal(t, maxConcurrentMapSessionsPerNode, h.Connected()[1])
	require.EqualValues(t, attempts-maxConcurrentMapSessionsPerNode, stops.Load())
}

func TestEvictedSessionLeavesPeerTrackingAlone(t *testing.T) {
	cfg, s, ids := streamTestState(t, ownUserOnly)

	h := NewHub()
	defer h.Close()

	stopped := make(chan struct{})
	oldSession := h.Join(ids[0], func() { close(stopped) })
	old := NewStream(cfg, h, ids[0], capVer)
	old.Attach(oldSession)
	stale, err := old.Initial(s.Snapshot())
	require.NoError(t, err)
	require.False(t, mentions(stale, ids[2]))

	_, err = s.SetPolicy(
		[]byte(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`),
	)
	require.NoError(t, err)

	for range maxConcurrentMapSessionsPerNode {
		sess := h.Join(ids[0], func() {})
		newer := NewStream(cfg, h, ids[0], capVer)
		newer.Attach(sess)
		full, err := newer.Initial(s.Snapshot())
		require.NoError(t, err)
		require.True(t, mentions(full, ids[2]))
		newer.Delivered()
	}

	select {
	case <-stopped:
	default:
		t.Fatal("oldest session was not stopped")
	}

	old.Delivered()
	require.Contains(t, h.lastPeers(ids[0]), ids[2])
	require.True(
		t,
		h.Leave(oldSession),
		"releasing an evicted session leaves surviving streams connected",
	)
	require.Equal(t, maxConcurrentMapSessionsPerNode, h.Connected()[ids[0]])
}

func TestOlderInitialMapLeavesNewerStreamsPeers(t *testing.T) {
	for _, oldConstructedFirst := range []bool{true, false} {
		name := "old snapshot rendered after newer history"
		if oldConstructedFirst {
			name = "old initial write parked before newer delivery"
		}

		t.Run(name, func(t *testing.T) {
			cfg, s, ids := streamTestState(t, ownUserOnly)

			h := NewHub()
			defer h.Close()

			snap := s.Snapshot()
			old := NewStream(cfg, h, ids[0], capVer)
			old.Attach(h.Join(ids[0], func() {}))

			var (
				stale []*tailcfg.MapResponse
				err   error
			)

			written := make(chan []*tailcfg.MapResponse)
			finished := make(chan struct{})

			if oldConstructedFirst {
				stale, err = old.Initial(snap)
				require.NoError(t, err)

				go func() { written <- stale; old.Delivered(); close(finished) }()
			}

			_, err = s.SetPolicy(
				[]byte(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`),
			)
			require.NoError(t, err)

			newer := NewStream(cfg, h, ids[0], capVer)
			newer.Attach(h.Join(ids[0], func() {}))
			fresh, err := newer.Initial(s.Snapshot())
			require.NoError(t, err)
			require.True(t, mentions(fresh, ids[2]))
			newer.Delivered()

			if oldConstructedFirst {
				stale = <-written

				<-finished
			} else {
				stale, err = old.Initial(snap)
				require.NoError(t, err)
				old.Delivered()
			}

			if oldConstructedFirst {
				require.False(t, mentions(stale, ids[2]))
			} else {
				require.True(
					t,
					mentions(stale, ids[2]),
					"obsolete initial snapshot refreshes consistently with newer history",
				)
			}

			for _, resp := range stale {
				require.NotContains(t, resp.PeersRemoved, ids[2].NodeID())
			}

			require.Contains(
				t,
				h.lastPeers(ids[0]),
				ids[2],
				"late old delivery must not roll shared history back",
			)

			update, err := old.Update(s.Snapshot())
			require.NoError(t, err)

			if oldConstructedFirst {
				require.True(
					t,
					mentions(update, ids[2]),
					"older stream catches up to the newer peer set",
				)
			} else {
				require.Empty(t, update)
			}

			old.Delivered()

			quiet, err := newer.Update(s.Snapshot())
			require.NoError(t, err)
			require.Empty(
				t,
				quiet,
				"old stream completion must not subtract newer stream peers",
			)
		})
	}
}

// TestRedeliveredRevisionClearsHistoryAttempts pins the promise
// hubCore.setLastPeers makes: only an older render is refused, so a
// delivery of the revision the hub already holds confirms it. A reconnect's
// first map shares that recorded view, and the unconfirmed views a failed
// write leaves behind are gone once one delivery lands — otherwise every
// first map would merge them again, for nothing, and a node that keeps
// reconnecting folds them into its history until the hub's bound evicts
// other nodes'.
func TestRedeliveredRevisionClearsHistoryAttempts(t *testing.T) {
	cfg, s, ids := streamTestState(t, ownUserOnly)

	h := NewHub()
	defer h.Close()

	history := func() sentView {
		t.Helper()

		h.mu.Lock()
		defer h.mu.Unlock()

		return h.core.sentPeers[ids[0]]
	}

	first := NewStream(cfg, h, ids[0], capVer)
	first.Attach(h.Join(ids[0], func() {}))

	snap := s.Snapshot()
	_, err := first.Initial(snap)
	require.NoError(t, err)
	first.Delivered()

	view := history()
	require.Equal(
		t,
		snap.Rev(),
		view.rev,
		"test sanity: the render is the node's history",
	)
	require.Equal(
		t,
		[]types.NodeID{ids[0], ids[1]},
		view.ids,
		"test sanity: the delivered view is recorded",
	)
	require.Empty(
		t,
		view.attempts,
		"a delivery of the revision the hub holds confirms it",
	)

	// A second session of the node first-maps the same revision: it shares
	// the recorded view rather than merging anything into it.
	second := NewStream(cfg, h, ids[0], capVer)
	second.Attach(h.Join(ids[0], func() {}))

	_, previous := h.firstMap(ids[0], second.sess, snap)
	require.Equal(t, view.ids, previous, "a reconnect shares the recorded view")

	_, err = second.Initial(snap)
	require.NoError(t, err)
	second.Delivered()

	require.Empty(
		t,
		history().attempts,
		"a redelivered revision clears the attempts the next reconnect would merge",
	)
}

func TestNodeDeletedWhileChangesPending(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")

	h := NewHub()
	defer h.Close()

	h.Watch(s)

	stopped := make(chan struct{})
	sess := h.Join(ids[0], func() { close(stopped) })
	st := NewStream(cfg, h, ids[0], capVer)
	st.Attach(sess)
	_, err := st.Initial(s.Snapshot())
	require.NoError(t, err)
	_, err = s.RenameNode(ids[1], "pending")
	require.NoError(t, err)
	require.NoError(t, s.DeleteNode(mustNode(t, s, ids[0])))

	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("deleted node's parked stream was not stopped")
	}

	out, err := st.Update(s.Snapshot())
	require.ErrorIs(t, err, ErrNodeGone)
	require.Nil(t, out)
	st.Delivered()
	require.False(
		t,
		h.HasPeerHistoryForTest(ids[0]),
		"late completion cannot resurrect deleted peer history",
	)
}

func TestDeleteWhileInitialMapInFlight(t *testing.T) {
	for _, policyChange := range []bool{true, false} {
		name := "removal_only"
		if policyChange {
			name = "with_policy_change"
		}

		t.Run(name, func(t *testing.T) {
			cfg, s, ids := streamTestState(t, "")

			h := NewHub()
			defer h.Close()

			st := NewStream(cfg, h, ids[0], capVer)
			st.Attach(h.Join(ids[0], func() {}))
			initial, err := st.Initial(s.Snapshot())
			require.NoError(t, err)
			require.Contains(t, peerSet(initial[0]), ids[2].NodeID())
			// The initial has rendered, but its delivery cannot finish until
			// the receiver below accepts it after the peer is deleted.
			written := make(chan []*tailcfg.MapResponse)
			finished := make(chan struct{})

			go func() {
				written <- initial

				st.Delivered()
				close(finished)
			}()

			require.NoError(t, s.DeleteNode(mustNode(t, s, ids[2])))

			if policyChange {
				before := s.Snapshot().PolicyRev()
				_, err = s.SetPolicy([]byte(ownUserOnly))
				require.NoError(t, err)
				require.NotEqual(t, before, s.Snapshot().PolicyRev())
			}

			old := <-written

			<-finished
			require.NotNil(t, old[0].Node, "first delivered frame is the old initial")
			require.Contains(
				t,
				peerSet(old[0]),
				ids[2].NodeID(),
				"old initial predates peer deletion",
			)

			out, err := st.Update(s.Snapshot())
			require.NoError(t, err)
			require.NotEmpty(t, out)
			require.Equal(
				t,
				[]tailcfg.NodeID{ids[2].NodeID()},
				out[0].PeersRemoved,
				"same session must explicitly remove the peer exposed by the blocked initial",
			)

			client := newModelClient(old[0])
			for _, response := range out {
				client.apply(response)
			}

			require.NotContains(t, client.peers, ids[2].NodeID())
		})
	}

	// Deleting self independently stops the stream and discards its history.
	cfg, s, ids := streamTestState(t, "")

	h := NewHub()
	defer h.Close()

	st := NewStream(cfg, h, ids[0], capVer)
	st.Attach(h.Join(ids[0], func() {}))
	_, err := st.Initial(s.Snapshot())
	require.NoError(t, err)
	require.NoError(t, s.DeleteNode(mustNode(t, s, ids[0])))
	h.forget(ids[0])
	st.Delivered()
	require.False(t, h.HasPeerHistoryForTest(ids[0]))

	out, err := st.Update(s.Snapshot())
	require.ErrorIs(t, err, ErrNodeGone)
	require.Empty(t, out)
}

func TestSelfSentOnlyWhenChanged(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")
	st := NewStream(cfg, NewHub(), ids[0], capVer)
	_, err := st.Initial(s.Snapshot())
	require.NoError(t, err)
	s.Connect(ids[1])
	out, err := st.Update(s.Snapshot())
	require.NoError(t, err)
	require.NotEmpty(t, out)

	for _, resp := range out {
		require.Nil(t, resp.Node, "unchanged self is stripped from peer updates")
	}

	_, err = s.RenameNode(ids[0], "self-renamed")
	require.NoError(t, err)
	out, err = st.Update(s.Snapshot())
	require.NoError(t, err)
	require.Len(t, out, 1)
	require.Equal(t, "self-renamed.headscale.test.", out[0].Node.Name)
	out, err = st.Update(s.Snapshot())
	require.NoError(t, err)
	require.Empty(t, out)

	_, err = s.RenameNode(ids[0], "self-renamed-again")
	require.NoError(t, err)

	newer := NewStream(cfg, st.hub, ids[0], capVer)
	first, err := newer.Initial(s.Snapshot())
	require.NoError(t, err)
	require.Equal(t, "self-renamed-again.headscale.test.", first[0].Node.Name)
	newer.Delivered()

	olderUpdate, err := st.Update(s.Snapshot())
	require.NoError(t, err)
	require.Len(t, olderUpdate, 1)
	require.NotNil(t, olderUpdate[0].Node, "older stream still holds the first rename")
	require.Equal(t, first[0].Node.Name, olderUpdate[0].Node.Name)

	newerUpdate, err := newer.Update(s.Snapshot())
	require.NoError(t, err)
	require.Empty(t, newerUpdate, "new stream already holds the second rename")
}

func TestSSHPolicyEmptyOnWire(t *testing.T) {
	const withSSH = `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}],"ssh":[{"action":"accept","src":["u1@"],"dst":["autogroup:self"],"users":["root"]}]}`

	for _, revoke := range []bool{false, true} {
		name := "no ssh rules"

		policy := ""
		if revoke {
			name, policy = "rules revoked", withSSH
		}

		t.Run(name, func(t *testing.T) {
			cfg, s, ids := streamTestState(t, policy)
			st := NewStream(cfg, NewHub(), ids[0], capVer)
			out, err := st.Initial(s.Snapshot())
			require.NoError(t, err)

			if revoke {
				require.NotEmpty(t, out[0].SSHPolicy.Rules)
				st.Delivered()

				_, err = s.SetPolicy(
					[]byte(
						`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}],"ssh":[]}`,
					),
				)
				require.NoError(t, err)
				out, err = st.Update(s.Snapshot())
				require.NoError(t, err)
			}

			require.Len(t, out, 1)
			require.NotNil(t, out[0].SSHPolicy)
			require.NotNil(t, out[0].SSHPolicy.Rules)
			wire, err := Marshal(out[0])
			require.NoError(t, err)
			require.Contains(t, string(wire), `"SSHPolicy":{"rules":[]}`)

			fresh, err := NewStream(cfg, NewHub(), ids[0], capVer).Initial(s.Snapshot())
			require.NoError(t, err)
			wire, err = Marshal(fresh[0])
			require.NoError(t, err)
			require.Contains(t, string(wire), `"SSHPolicy":{"rules":[]}`)
		})
	}
}

// TestSSHPolicySentOnlyWhenChanged pins that updates drop an SSHPolicy the
// client already holds, since any non-nil SSHPolicy forces a full client
// netmap rebuild, while initial maps and real changes still carry it.
// https://github.com/juanfont/headscale/issues/3508
func TestSSHPolicySentOnlyWhenChanged(t *testing.T) {
	// port varies the filter, so acl-only steps send a frame whose
	// SSHPolicy must still be dropped.
	policy := func(sshUser, port string) string {
		ssh := ""
		if sshUser != "" {
			ssh = fmt.Sprintf(
				`, "ssh": [{
				"action": "accept",
				"src":    ["autogroup:member"],
				"dst":    ["autogroup:self"],
				"users":  [%q]
			}]`,
				sshUser,
			)
		}

		return fmt.Sprintf(
			`{
			"acls": [{"action": "accept", "src": ["*"], "dst": ["*:%s"]}]%s
		}`,
			port,
			ssh,
		)
	}

	cfg, s, ids := streamTestState(t, policy("root", "*"))
	hub := NewHub()
	st := NewStream(cfg, hub, ids[0], capVer)
	initial, err := st.Initial(s.Snapshot())
	require.NoError(t, err)
	require.NotNil(t, initial[0].SSHPolicy)
	require.NotEmpty(t, initial[0].SSHPolicy.Rules)

	s.Connect(ids[1])
	out, err := st.Update(s.Snapshot())
	require.NoError(t, err)
	require.NotEmpty(t, out, "a peer coming online reaches the viewer")

	for _, resp := range out {
		require.Nil(t, resp.SSHPolicy, "a peer change must not resend SSHPolicy")
	}

	steps := []struct {
		name     string
		policy   string // empty: no policy change
		wantSent bool
		wantSSH  bool
	}{
		{"nothing changed", "", false, false},
		{"acl-only change", policy("root", "22"), false, false},
		{"ssh users changed", policy("alice", "22"), true, true},
		{"ssh removed", policy("", "22"), true, false},
		{"acl-only change without ssh", policy("", "80"), false, false},
	}

	for _, step := range steps {
		if step.policy != "" {
			_, err := s.SetPolicy([]byte(step.policy))
			require.NoError(t, err)
		}

		out, err := st.Update(s.Snapshot())
		require.NoError(t, err)

		if !step.wantSent {
			if step.policy != "" {
				require.NotEmpty(
					t,
					out,
					"%s: the filter change must reach the viewer",
					step.name,
				)
			}

			for _, frame := range out {
				assert.NotNil(
					t,
					frame.PacketFilters,
					"%s: frame must carry the new filter",
					step.name,
				)
				assert.Nil(
					t,
					frame.SSHPolicy,
					"%s: unchanged SSHPolicy must be dropped",
					step.name,
				)

				_, delta := netmap.MutationsFromMapResponse(frame, time.Now())
				assert.True(t, delta, "%s: frame must apply as a delta", step.name)
			}

			continue
		}

		require.Len(t, out, 1, step.name)
		require.NotNil(
			t,
			out[0].SSHPolicy,
			"%s: changed SSHPolicy must be sent",
			step.name,
		)
		assert.Equal(t, step.wantSSH, len(out[0].SSHPolicy.Rules) > 0, step.name)
	}

	// A new stream gets the policy in its initial map; afterwards both
	// streams hold it and drop it from the next policy update.
	st2 := NewStream(cfg, hub, ids[0], capVer)
	initial2, err := st2.Initial(s.Snapshot())
	require.NoError(t, err)
	require.NotNil(t, initial2[0].SSHPolicy, "every initial map must carry SSHPolicy")

	_, err = s.SetPolicy([]byte(policy("", "443")))
	require.NoError(t, err)

	for i, stream := range []*Stream{st, st2} {
		out, err := stream.Update(s.Snapshot())
		require.NoError(t, err)
		require.NotEmpty(t, out, "stream %d: the filter change must reach it", i)

		for _, frame := range out {
			assert.Nil(t, frame.SSHPolicy, "stream %d already holds the policy", i)
		}
	}
}

// TestInvisiblePeerChangeSendsNoFrame pins that a change to a peer hidden
// from the viewer produces no frame for it, while the same change still
// reaches a viewer that sees the peer, and content that does not depend on
// seeing the peer still reaches everyone.
func TestInvisiblePeerChangeSendsNoFrame(t *testing.T) {
	cfg, s, ids := streamTestState(t, ownUserOnly)
	hub := NewHub()

	// sender and sibling share a user; other belongs to the second user, so
	// it cannot see either.
	sender, sibling, other := ids[0], ids[1], ids[2]

	siblingSt := NewStream(cfg, hub, sibling, capVer)
	otherSt := NewStream(cfg, hub, other, capVer)

	for _, st := range []*Stream{siblingSt, otherSt} {
		initial, err := st.Initial(s.Snapshot())
		require.NoError(t, err)
		require.NotNil(t, initial[0].Node)
		st.Delivered()
	}

	update := func(st *Stream) []*tailcfg.MapResponse {
		t.Helper()

		out, err := st.Update(s.Snapshot())
		require.NoError(t, err)
		st.Delivered()

		return out
	}

	peerChanges := []struct {
		name    string
		write   func()
		carries func(*tailcfg.MapResponse) bool
	}{
		{
			"changed",
			func() {
				_, err := s.RenameNode(sender, "sender-renamed")
				require.NoError(t, err)
			},
			func(r *tailcfg.MapResponse) bool {
				return len(r.PeersChanged) == 1 &&
					r.PeersChanged[0].ID == sender.NodeID() &&
					len(r.PeersChangedPatch) == 0
			},
		},
		{
			"patched",
			func() {
				require.NotZero(t, s.Connect(sender))
			},
			func(r *tailcfg.MapResponse) bool {
				return len(r.PeersChangedPatch) == 1 &&
					r.PeersChangedPatch[0].NodeID == sender.NodeID() &&
					len(r.PeersChanged) == 0
			},
		},
	}

	for _, tt := range peerChanges {
		tt.write()

		assert.Empty(t, update(otherSt), "%s: other cannot see sender", tt.name)

		out := update(siblingSt)
		if assert.Len(t, out, 1, "%s: sibling sees sender", tt.name) {
			assert.True(
				t,
				tt.carries(out[0]),
				"%s: sibling must get the peer: %+v",
				tt.name,
				out[0],
			)
		}
	}

	// A policy change reaches other even though it sees no peer.
	_, err := s.SetPolicy(
		[]byte(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`),
	)
	require.NoError(t, err)

	out := update(otherSt)
	require.NotEmpty(t, out, "policy")
	assert.NotNil(t, out[0].PacketFilters, "policy")
	assert.True(t, mentions(out, sender), "the wider policy shows other the sender")

	// Taking the sender away again reaches other as a removal.
	_, err = s.SetPolicy([]byte(ownUserOnly))
	require.NoError(t, err)

	var removed []tailcfg.NodeID
	for _, r := range update(otherSt) {
		removed = append(removed, r.PeersRemoved...)
	}

	assert.Contains(t, removed, sender.NodeID(), "removal")

	_, err = s.RenameNode(other, "renamed")
	require.NoError(t, err)

	out = update(otherSt)
	require.NotEmpty(t, out, "self")
	assert.NotNil(t, out[0].Node, "self")

	assert.NotNil(
		t,
		otherSt.Ping(&tailcfg.PingRequest{URL: "https://ping.test"})[0].PingRequest,
		"ping",
	)
}

func TestConnectDisconnectOrdinaryNodeNoRuntimeRecompute(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")
	st := NewStream(cfg, NewHub(), ids[0], capVer)
	_, err := st.Initial(s.Snapshot())
	require.NoError(t, err)

	var gen uint64

	for _, online := range []bool{true, false} {
		before := s.Snapshot()
		if online {
			gen = s.Connect(ids[1])
			require.NotZero(t, gen)
		} else {
			require.NoError(t, s.Disconnect(ids[1], gen))
		}

		after := s.Snapshot()
		all, wake := Route(before, after, after.Since(before))
		require.False(
			t,
			all,
			"ordinary connectivity must not fan out to unrelated sessions",
		)
		require.Contains(t, wake, ids[0])

		out, err := st.Update(after)
		require.NoError(t, err)
		require.Len(t, out, 1)
		require.Len(t, out[0].PeersChangedPatch, 1)
		patch := out[0].PeersChangedPatch[0]
		require.Equal(t, ids[1].NodeID(), patch.NodeID)
		require.Equal(t, online, *patch.Online)

		if !online {
			require.NotNil(t, patch.LastSeen)
		}

		require.Nil(t, out[0].Node)
		require.Nil(t, out[0].SSHPolicy)
		require.Nil(t, out[0].PacketFilters)
		require.Nil(t, out[0].DNSConfig)
		require.Empty(t, out[0].Peers)
		require.Empty(t, out[0].PeersChanged)
	}
}

func TestConnectDisconnectRelayTargetTriggersRecompute(t *testing.T) {
	cfg, s, ids := streamTestState(
		t,
		`{"grants":[{"src":["*"],"dst":["u1@"],"ip":["*"],"app":{"tailscale.com/cap/relay":[{}]}}]}`,
	)
	st := NewStream(cfg, NewHub(), ids[2], capVer)
	_, err := st.Initial(s.Snapshot())
	require.NoError(t, err)

	var gen uint64

	for _, online := range []bool{true, false} {
		before := s.Snapshot()
		if online {
			gen = s.Connect(ids[0])
		} else {
			require.NoError(t, s.Disconnect(ids[0], gen))
		}

		after := s.Snapshot()
		all, wake := Route(before, after, after.Since(before))
		_, woke := wake[ids[2]]
		require.True(t, all || woke, "relay change must reach its viewer")

		out, err := st.Update(after)
		require.NoError(t, err)
		require.NotEmpty(t, out)

		peer, ok := st.sent.peer(ids[0].NodeID())
		require.True(t, ok)
		require.NotNil(t, peer.Online)
		require.Equal(
			t,
			online,
			*peer.Online,
			"clients revoke PeerRelay allocation when their relay goes offline",
		)
		require.True(
			t,
			mentions(out, ids[0]),
			"the online/offline state must reach the client",
		)
	}
}

func TestConnectDisconnectSubnetRouterForcesRecompute(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")
	route := netip.MustParsePrefix("10.0.0.0/24")
	require.NoError(
		t,
		s.UpdateNodeFromMapRequest(
			t.Context(),
			ids[1],
			tailcfg.MapRequest{
				NodeKey:  mustNode(t, s, ids[1]).NodeKey(),
				Hostinfo: &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}},
			},
		),
	)
	_, err := s.SetApprovedRoutes(ids[1], []netip.Prefix{route})
	require.NoError(t, err)

	st := NewStream(cfg, NewHub(), ids[0], capVer)
	_, err = st.Initial(s.Snapshot())
	require.NoError(t, err)

	var gen uint64

	for _, online := range []bool{true, false} {
		before := s.Snapshot()
		if online {
			gen = s.Connect(ids[1])
		} else {
			require.NoError(t, s.Disconnect(ids[1], gen))
		}

		after := s.Snapshot()
		all, wake := Route(before, after, after.Since(before))
		_, woke := wake[ids[0]]
		require.True(t, all || woke)

		out, err := st.Update(after)
		require.NoError(t, err)
		require.Len(t, out, 1, "one response carries route transition and online state")
		require.Nil(t, out[0].DNSConfig)
		require.Nil(t, out[0].DERPMap)
		require.Nil(t, out[0].Node)
		require.Nil(t, out[0].Debug)
		require.Empty(t, out[0].Peers)

		peer, ok := st.sent.peer(ids[1].NodeID())
		require.True(t, ok)
		require.Equal(t, online, *peer.Online)
		require.Contains(
			t,
			peer.AllowedIPs,
			route,
			"a sole offline approved router remains the fallback",
		)
	}
}

func TestReconnectWhileOnlineAnnouncesNothing(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")
	route := netip.MustParsePrefix("10.0.0.0/24")
	require.NoError(
		t,
		s.UpdateNodeFromMapRequest(
			t.Context(),
			ids[1],
			tailcfg.MapRequest{
				NodeKey:  mustNode(t, s, ids[1]).NodeKey(),
				Hostinfo: &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}},
			},
		),
	)
	_, err := s.SetApprovedRoutes(ids[1], []netip.Prefix{route})
	require.NoError(t, err)

	st := NewStream(cfg, NewHub(), ids[0], capVer)
	_, err = st.Initial(s.Snapshot())
	require.NoError(t, err)

	check := func(online bool, changed bool) {
		t.Helper()

		out, err := st.Update(s.Snapshot())
		require.NoError(t, err)

		if !changed {
			require.Empty(t, out)
			return
		}

		require.Len(t, out, 1)

		peer, ok := st.sent.peer(ids[1].NodeID())
		require.True(t, ok)
		require.Equal(t, online, *peer.Online)
		require.Contains(
			t,
			peer.AllowedIPs,
			route,
			"a sole offline approved router remains the fallback",
		)
		require.Nil(t, out[0].DNSConfig)
		require.Nil(t, out[0].Node)
		require.Nil(t, out[0].DERPMap)
	}
	first := s.Connect(ids[1])
	require.NotZero(t, first)
	check(true, true)

	second := s.Connect(ids[1])
	require.NotZero(t, second)
	check(true, false)
	require.NoError(t, s.Disconnect(ids[1], first))
	check(true, false)
	require.NoError(t, s.Disconnect(ids[1], second))
	check(false, true)
	s.Connect(ids[1])
	check(true, true)
}

// requirePeerWireShape is shared by the wire normalization regression cases.
func requirePeerWireShape(t *testing.T, p *tailcfg.Node) {
	t.Helper()
	require.True(t, p.Machine.IsZero())
	require.False(t, p.MachineAuthorized)

	if !p.Hostinfo.Valid() {
		return
	}

	require.Empty(t, p.Hostinfo.RoutableIPs().AsSlice())
	require.False(t, p.Hostinfo.NetInfo().Valid())
	require.False(t, p.Hostinfo.Location().Valid())
}

func TestStreamWireEntriesMatchMain(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")
	hi := &tailcfg.Hostinfo{
		Hostname:    "node",
		OS:          "linux",
		DeviceModel: "private",
		IPNVersion:  "private",
		RoutableIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		RequestTags: []string{"tag:x"},
		Services: []tailcfg.Service{
			{Proto: tailcfg.PeerAPI4, Port: 1},
			{Proto: tailcfg.PeerAPIDNS, Port: 2},
		},
		SSH_HostKeys: []string{"", "key"},
		NetInfo:      &tailcfg.NetInfo{PreferredDERP: 1},
	}
	require.NoError(
		t,
		s.UpdateNodeFromMapRequest(
			t.Context(),
			ids[1],
			tailcfg.MapRequest{
				NodeKey:   mustNode(t, s, ids[1]).NodeKey(),
				Hostinfo:  hi,
				Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1234")},
			},
		),
	)
	s.Connect(ids[1])
	st := NewStream(cfg, NewHub(), ids[0], capVer)
	out, err := st.Initial(s.Snapshot())
	require.NoError(t, err)

	self := out[0].Node
	require.True(t, self.Machine.IsZero())
	require.True(t, self.MachineAuthorized)
	require.False(t, self.Expired)
	require.Zero(t, self.Cap)
	require.Nil(t, self.Online)
	require.Nil(t, self.LastSeen)

	for _, p := range out[0].Peers {
		requirePeerWireShape(t, p)
	}

	peer, _ := st.sent.peer(ids[1].NodeID())
	require.Len(t, peer.Hostinfo.Services().AsSlice(), 1)
	require.Equal(t, []string{"", "key"}, peer.Hostinfo.SSH_HostKeys().AsSlice())

	past := time.Now().Add(-time.Hour)
	_, err = s.SetNodeExpiry(ids[1], &past)
	require.NoError(t, err)
	out, err = st.Update(s.Snapshot())
	require.NoError(t, err)
	require.NotEmpty(t, out)

	peer, _ = st.sent.peer(ids[1].NodeID())
	require.True(t, peer.Expired)
	require.True(t, *peer.Online)
	require.Nil(t, peer.LastSeen)
	require.Empty(t, peer.Endpoints)
	require.Zero(t, peer.HomeDERP)
}

func TestTaggedSelfIdentityIsIsolated(t *testing.T) {
	cfg, s, ids := streamTestState(
		t,
		`{"tagOwners":{"tag:x":["u1@"]},"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`,
	)
	for _, id := range ids[:2] {
		_, err := s.SetNodeTags(id, []string{"tag:x"})
		require.NoError(t, err)
	}

	st := NewStream(cfg, NewHub(), ids[0], capVer)
	out, err := st.Initial(s.Snapshot())
	require.NoError(t, err)

	self := out[0].Node
	require.Equal(t, taggedSelfUserID(ids[0]), self.User)
	require.NotContains(t, self.CapMap, nodecap.Admin)

	for _, p := range out[0].Peers {
		require.NotEqual(t, self.User, p.User)
	}

	profile, ok := st.sent.profile(self.User)
	require.True(t, ok)
	require.Equal(t, "n1.headscale.test", profile.LoginName)
	require.Equal(t, "n1", profile.DisplayName)

	_, err = s.RenameNode(ids[0], "tagged-renamed")
	require.NoError(t, err)
	_, err = st.Update(s.Snapshot())
	require.NoError(t, err)

	profile, ok = st.sent.profile(self.User)
	require.True(t, ok)
	require.Equal(t, "tagged-renamed.headscale.test", profile.LoginName)
	require.Equal(t, "tagged-renamed", profile.DisplayName)
}

func TestStreamViewerDisableIPv4Toggle(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")
	route := netip.MustParsePrefix("10.0.0.0/24")
	require.NoError(
		t,
		s.UpdateNodeFromMapRequest(
			t.Context(),
			ids[1],
			tailcfg.MapRequest{
				NodeKey:  mustNode(t, s, ids[1]).NodeKey(),
				Hostinfo: &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}},
			},
		),
	)
	_, err := s.SetApprovedRoutes(ids[1], []netip.Prefix{route})
	require.NoError(t, err)
	s.Connect(ids[1])

	h := NewHub()
	st := NewStream(cfg, h, ids[0], capVer)
	other := NewStream(cfg, h, ids[2], capVer)
	_, err = st.Initial(s.Snapshot())
	require.NoError(t, err)
	_, err = other.Initial(s.Snapshot())
	require.NoError(t, err)

	for _, disabled := range []bool{true, false} {
		policy := `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`
		if disabled {
			policy = `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}],"nodeAttrs":[{"target":["100.64.0.1"],"attr":["disable-ipv4"]}]}`
		}

		_, err = s.SetPolicy([]byte(policy))
		require.NoError(t, err)
		out, err := st.Update(s.Snapshot())
		require.NoError(t, err)
		require.NotEmpty(t, out)

		_, err = other.Update(s.Snapshot())
		require.NoError(t, err)

		for _, id := range ids[1:] {
			peer, ok := st.sent.peer(id.NodeID())
			require.True(t, ok)

			has4 := slices.ContainsFunc(
				peer.Addresses,
				func(p netip.Prefix) bool { return p.Addr().Is4() },
			)
			require.Equal(t, !disabled, has4)

			for _, p := range peer.Addresses {
				require.Contains(t, peer.AllowedIPs, p)
			}
		}

		router, _ := st.sent.peer(ids[1].NodeID())
		require.Contains(t, router.AllowedIPs, route)

		shared, _ := other.sent.peer(ids[1].NodeID())
		require.True(
			t,
			slices.ContainsFunc(
				shared.Addresses,
				func(p netip.Prefix) bool { return p.Addr().Is4() },
			),
			"viewer overlay must not mutate shared peer",
		)
	}
}

func TestOlderInitialPreservesRemovalAfterNewerFailedAttempt(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")

	h := NewHub()
	defer h.Close()

	original := NewStream(cfg, h, ids[0], preNetmapRemovalsVer)
	full, err := original.Initial(s.Snapshot())
	require.NoError(t, err)

	client := newModelClient(full[0])

	original.Delivered()
	require.Contains(t, client.deltaPeers, ids[1].NodeID())
	require.NoError(t, s.DeleteNode(mustNode(t, s, ids[1])))
	olderSnapshot := s.Snapshot()
	_, err = s.RenameNode(ids[2], "unrelated-newer-commit")
	require.NoError(t, err)

	newerSnapshot := s.Snapshot()
	require.Greater(t, newerSnapshot.Rev(), olderSnapshot.Rev())

	failed := NewStream(cfg, h, ids[0], preNetmapRemovalsVer)
	attempted, err := failed.Initial(newerSnapshot)
	require.NoError(t, err)
	require.Len(t, attempted, 2)
	require.Equal(t, []tailcfg.NodeID{ids[1].NodeID()}, attempted[1].PeersRemoved)
	client.apply(attempted[0]) // The socket fails before the removal, without Delivered.
	require.Contains(t, client.deltaPeers, ids[1].NodeID())
	older := NewStream(cfg, h, ids[0], preNetmapRemovalsVer)
	retry, err := older.Initial(olderSnapshot)
	require.NoError(t, err)
	require.Len(
		t,
		retry,
		2,
		"newer failed attempt cannot discard confirmed removal history",
	)
	require.Equal(t, []tailcfg.NodeID{ids[1].NodeID()}, retry[1].PeersRemoved)

	for _, resp := range retry {
		client.apply(resp)
	}

	older.Delivered()
	require.NotContains(t, client.deltaPeers, ids[1].NodeID())

	update, err := older.Update(newerSnapshot)
	require.NoError(t, err)

	for _, resp := range update {
		client.apply(resp)
	}

	fresh, err := NewStream(
		cfg,
		NewHub(),
		ids[0],
		preNetmapRemovalsVer,
	).Initial(newerSnapshot)
	require.NoError(t, err)
	require.Equal(t, peerSet(fresh[0]), client.deltaPeers)
	require.Empty(t, client.sameAs(newModelClient(fresh[0])))
}

func TestHubBelongsToOneWorldAcrossReconstruction(t *testing.T) {
	cfg, original, ids := streamTestState(t, "")

	oldHub := NewHub()
	defer oldHub.Close()

	for i := range 8 {
		_, err := original.RenameNode(ids[0], fmt.Sprintf("older-world-%d", i))
		require.NoError(t, err)
	}

	oldHub.Watch(original)
	oldHub.Watch(original) // Repeated attachment cannot start duplicate watchers.
	oldHub.mu.Lock()
	observed := oldHub.latest
	oldHub.mu.Unlock()
	require.True(t, observed.SameWorld(original.Snapshot()))
	require.Equal(
		t,
		original.Snapshot().Rev(),
		observed.Rev(),
		"Watch must observe its initial snapshot before any event",
	)
	_, err := NewStream(cfg, oldHub, ids[0], capVer).Initial(original.Snapshot())
	require.NoError(t, err)
	reloadedCfg, reloaded, reloadedIDs := streamTestState(t, "")
	require.Greater(
		t,
		observed.Rev(),
		reloaded.Snapshot().Rev(),
		"reconstructed world's local revision starts lower",
	)
	require.PanicsWithValue(t, hubWorldMismatch, func() { oldHub.Watch(reloaded) })
	require.PanicsWithValue(
		t,
		hubWorldMismatch,
		func() { _, _ = NewStream(reloadedCfg, oldHub, reloadedIDs[0], capVer).Initial(reloaded.Snapshot()) },
	)
	require.PanicsWithValue(
		t,
		hubWorldMismatch,
		func() { oldHub.observe(reloaded.Snapshot()) },
	)

	freshHub := NewHub()
	defer freshHub.Close()

	freshHub.Watch(reloaded)
	out, err := NewStream(
		reloadedCfg,
		freshHub,
		reloadedIDs[0],
		capVer,
	).Initial(reloaded.Snapshot())
	require.NoError(t, err)
	require.Equal(t, "n1.headscale.test.", out[0].Node.Name)
	require.Equal(t, mustNode(t, reloaded, reloadedIDs[0]).NodeKey(), out[0].Node.Key)
}

func TestScale1000AllToAllGraphMaps(t *testing.T) {
	const count = 1000

	s, streams := scalingTailnet(t, count, "allow-all")
	for _, st := range streams {
		peers := 0

		for id := range st.sent.allPeers() {
			require.NotEqual(t, st.nodeID.NodeID(), id)

			peers++
		}

		require.Equal(
			t,
			count-1,
			peers,
			"every initial graph map contains every other node",
		)
	}

	target := streams[count/2].nodeID
	before := s.Snapshot()
	require.NotZero(t, s.Connect(target))
	after := s.Snapshot()
	all, wake := Route(before, after, after.Since(before))
	require.True(
		t,
		all || len(wake) == count,
		"online update must reach every viewer in this class",
	)

	for _, st := range streams {
		out, err := st.Update(after)
		require.NoError(t, err)

		if st.nodeID == target {
			require.Empty(t, out, "self online metadata is omitted")
			continue
		}

		require.Len(t, out, 1)
		require.Len(t, out[0].PeersChangedPatch, 1)
		require.Equal(t, target.NodeID(), out[0].PeersChangedPatch[0].NodeID)
		require.True(t, *out[0].PeersChangedPatch[0].Online)
		require.Nil(t, out[0].Node)
		require.Nil(t, out[0].DNSConfig)
	}
}

// stopAtTB is the test object of a setup that [stopEach] stops: it keeps
// the cleanups to run them itself as the test's end would, and records each
// failure the setup reports.
type stopAtTB struct {
	testing.TB

	cleanups []func()
	failure  []string
}

func (s *stopAtTB) Helper()          {}
func (s *stopAtTB) Cleanup(f func()) { s.cleanups = append(s.cleanups, f) }

func (s *stopAtTB) Errorf(format string, args ...any) {
	s.failure = append(s.failure, fmt.Sprintf(format, args...))
}

func (s *stopAtTB) Fatalf(format string, args ...any) {
	s.Errorf(format, args...)
	runtime.Goexit()
}

func (s *stopAtTB) FailNow() {
	if len(s.failure) == 0 {
		s.failure = append(s.failure, "FailNow")
	}

	runtime.Goexit()
}

// errSetupNeverDone: the setup made more parts than [stopMarks].
var errSetupNeverDone = errors.New("the setup did not finish")

// stopMarks bounds the walk if setup cannot finish.
const stopMarks = 50

// stopEach runs setup once stopped just before each part it makes, and once
// in full. The stop comes from the making of a part, not from where the
// setup registers a close, so a close registered late leaves its part open
// at the next stop. After each run it runs the registered cleanups; a
// failure the setup reported ends the walk with its own message, and
// otherwise nothing started by the setup may still be running.
func stopEach(t *testing.T, setup func(tb testing.TB, before func(part string))) error {
	t.Helper()

	for n := 1; n <= stopMarks; n++ {
		tb := &stopAtTB{TB: t}

		var (
			gid      string
			parts    int
			finished bool
			done     = make(chan struct{})
		)

		go func() {
			defer close(done)

			buf := make([]byte, 64)
			gid = strings.Fields(string(buf[:runtime.Stack(buf, false)]))[1]

			setup(tb, func(string) {
				parts++
				if parts == n {
					runtime.Goexit()
				}
			})

			finished = true
		}()

		<-done

		for _, f := range slices.Backward(tb.cleanups) {
			f()
		}

		if len(tb.failure) > 0 {
			//nolint:err113
			return fmt.Errorf("the setup failed: %s", strings.Join(tb.failure, "; "))
		}

		left := func() []string {
			var buf strings.Builder

			require.NoError(t, pprof.Lookup("goroutine").WriteTo(&buf, 2))

			var left []string

			for g := range strings.SplitSeq(buf.String(), "\n\n") {
				if strings.Contains(g, " in goroutine "+gid+"\n") {
					left = append(left, g)
				}
			}

			return left
		}

		if !assert.Eventually(
			t,
			func() bool { return len(left()) == 0 },
			5*time.Second,
			10*time.Millisecond,
			"stopped before part %d: still running: %v",
			n,
			left(),
		) {
			return nil
		}

		if finished {
			return nil
		}
	}

	return fmt.Errorf("%w within %d parts", errSetupNeverDone, stopMarks)
}

func TestStreamFixtureStoppedHalfWay(t *testing.T) {
	made := map[string]bool{}

	require.NoError(t, stopEach(t, func(tb testing.TB, before func(string)) {
		tb.Helper()
		streamTestStateAt(tb, ownUserOnly, func(part string) {
			made[part] = true
			before(part)
		})
	}))
	require.Equal(
		t,
		map[string]bool{"database": true, "populate": true, "state": true, "world": true},
		made,
	)
}

// TestStopEachReportsTheSetup: a setup that fails for a reason of its own,
// once or every time, fatally or not, ends the walk at once with that
// reason, after the cleanups it registered have run; one that never
// finishes ends it at the bound.
func TestStopEachReportsTheSetup(t *testing.T) {
	// openDB opens a database, at a path that is a directory when fail says
	// so for this open, so SQLite really refuses it.
	var opens int

	openDB := func(tb testing.TB, fail func(open int) bool) error {
		tb.Helper()

		opens++

		path := tb.TempDir()
		if !fail(opens) {
			path += "/headscale.db"
		}

		database, err := db.NewHeadscaleDatabaseShared(t.Context(), &types.Config{
			Database: types.DatabaseConfig{
				Type:   types.DatabaseSqlite,
				Sqlite: types.SqliteConfig{Path: path, WriteAheadLog: true},
			},
		})
		if err != nil {
			return err
		}

		tb.Cleanup(func() { _ = database.Close() })

		return nil
	}

	for _, tt := range []struct {
		name  string
		fails func(open int) bool
		check func(tb testing.TB, err error)
		want  string
	}{
		{
			name:  "the first open fails",
			fails: func(open int) bool { return open == 1 },
			check: func(tb testing.TB, err error) {
				tb.Helper()

				if err != nil {
					tb.Fatalf("setting up database: %s", err)
				}
			},
			want: "the setup failed: setting up database: unable to open database file",
		},
		{
			name:  "every open fails",
			fails: func(int) bool { return true },
			check: func(tb testing.TB, err error) {
				tb.Helper()

				if err != nil {
					tb.Fatalf("setting up database: %s", err)
				}
			},
			want: "the setup failed: setting up database: unable to open database file",
		},
		{
			name:  "a require fails",
			fails: func(int) bool { return true },
			check: func(tb testing.TB, err error) {
				tb.Helper()

				require.NoError(tb, err, "opening the database")
			},
			want: "opening the database",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var registered, cleaned int

			opens = 0

			err := stopEach(t, func(tb testing.TB, before func(string)) {
				tb.Helper()

				registered++

				tb.Cleanup(func() { cleaned++ })
				before("database")
				tt.check(tb, openDB(tb, tt.fails))
			})
			require.ErrorContains(t, err, tt.want)
			assert.Equal(
				t,
				registered,
				cleaned,
				"every run's cleanups ran, the failed one's too",
			)
		})
	}

	t.Run("a check that fails, then a stop", func(t *testing.T) {
		var cleaned int

		err := stopEach(t, func(tb testing.TB, before func(string)) {
			tb.Helper()

			tb.Cleanup(func() { cleaned++ })
			tb.Errorf("a check that failed")
			before("state")
		})
		require.EqualError(t, err, "the setup failed: a check that failed")
		assert.Equal(t, 1, cleaned, "one run, and its cleanup ran")
	})

	t.Run("a setup that never finishes", func(t *testing.T) {
		err := stopEach(t, func(tb testing.TB, before func(string)) {
			tb.Helper()

			for {
				before("part")
			}
		})
		require.ErrorIs(t, err, errSetupNeverDone)
	})
}
