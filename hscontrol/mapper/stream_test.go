package mapper

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
)

const capVer = tailcfg.CurrentCapabilityVersion

// streamTestState returns a State with users u1, u2 and nodes n1, n1b
// (u1) and n2 (u2), under policy (allow-all when empty).
func streamTestState(
	tb pbtT,
	policy string,
	configure ...func(*types.Config),
) (*types.Config, *state.State, [3]types.NodeID) {
	tb.Helper()
	return streamTestStateAt(tb, policy, func(string) {}, configure...)
}

func streamTestStateAt(
	tb pbtT,
	policy string,
	before func(string),
	configure ...func(*types.Config),
) (*types.Config, *state.State, [3]types.NodeID) {
	tb.Helper()

	p4 := netip.MustParsePrefix("100.64.0.0/10")
	p6 := netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	cfg := &types.Config{
		Database: types.DatabaseConfig{
			Type: types.DatabaseSqlite,
			Sqlite: types.SqliteConfig{
				Path:          streamTestDir(tb) + "/h.db",
				WriteAheadLog: true,
			},
		},

		ServerURL: "https://headscale.test",
		Policy: types.PolicyConfig{
			Mode: types.PolicyModeDB,
		},
		Prefixes: types.PrefixesConfig{
			V4:         &p4,
			V6:         &p6,
			Allocation: types.IPAllocationStrategySequential,
		},
		DNSConfig: types.DNSConfig{BaseDomain: "headscale.test"},
	}

	for _, f := range configure {
		f(cfg)
	}

	before("database")

	database, err := db.NewHeadscaleDatabase(tb.Context(), cfg)
	require.NoError(tb, err)
	tb.Cleanup(func() { _ = database.Close() })

	before("populate")

	u1 := database.CreateUserForTest("u1")
	u2 := database.CreateUserForTest("u2")
	n1 := database.CreateRegisteredNodeForTest(u1, "n1")
	n1b := database.CreateRegisteredNodeForTest(u1, "n1b")
	n2 := database.CreateRegisteredNodeForTest(u2, "n2")
	require.NoError(tb, database.Close())

	before("state")

	s, err := state.NewState(tb.Context(), cfg)
	require.NoError(tb, err)
	tb.Cleanup(func() { _ = s.Close() })

	before("world")
	s.SetDERPMap(&tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{999: {RegionID: 999}},
	})

	if policy != "" {
		_, err = s.SetPolicy([]byte(policy))
		require.NoError(tb, err)
	}

	return cfg, s, [3]types.NodeID{n1.ID, n1b.ID, n2.ID}
}

func streamTestDir(tb pbtT) string {
	tb.Helper()

	if t, ok := tb.(testing.TB); ok {
		return t.TempDir()
	}

	// Rapid cleans up each generated case, including a replay during shrinking.
	dir, err := os.MkdirTemp(os.Getenv("GOTMPDIR"), "headscale-mapper-")
	require.NoError(tb, err)
	tb.Cleanup(func() {
		err := os.RemoveAll(dir) //nolint:gosec // MkdirTemp created this directory.
		require.NoError(tb, err)
	})

	return dir
}

const ownUserOnly = `{"acls":[
	{"action":"accept","src":["u1@"],"dst":["u1@:*"]},
	{"action":"accept","src":["u2@"],"dst":["u2@:*"]}
]}`

func peerSet(resp *tailcfg.MapResponse) map[tailcfg.NodeID]bool {
	out := make(map[tailcfg.NodeID]bool)
	for _, p := range resp.Peers {
		out[p.ID] = true
	}

	return out
}

// mentions reports whether any response names peer id.
func mentions(resps []*tailcfg.MapResponse, id types.NodeID) bool {
	for _, r := range resps {
		for _, p := range r.Peers {
			if p.ID == id.NodeID() {
				return true
			}
		}

		for _, p := range r.PeersChanged {
			if p.ID == id.NodeID() {
				return true
			}
		}

		for _, p := range r.PeersChangedPatch {
			if p.NodeID == id.NodeID() {
				return true
			}
		}

		for _, p := range r.PeersRemoved {
			if p == id.NodeID() {
				return true
			}
		}
	}

	return false
}

func TestStreamInitialIsFullAndThenQuiet(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")

	st := NewStream(cfg, NewHub(), ids[0], capVer)

	initial, err := st.Initial(s.Snapshot())
	require.NoError(t, err)
	require.Len(t, initial, 1)

	full := initial[0]
	require.NotNil(t, full.Node)
	assert.NotNil(t, full.SSHPolicy, "a full map always carries an SSH policy")
	assert.NotNil(t, full.DERPMap)
	assert.Equal(
		t,
		map[tailcfg.NodeID]bool{ids[1].NodeID(): true, ids[2].NodeID(): true},
		peerSet(full),
	)

	again, err := st.Update(s.Snapshot())
	require.NoError(t, err)
	assert.Empty(t, again, "nothing changed")
}

func TestStreamPeerChangesAreDeltas(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")

	st := NewStream(cfg, NewHub(), ids[0], capVer)
	_, err := st.Initial(s.Snapshot())
	require.NoError(t, err)

	gen := s.Connect(ids[1])
	require.NotZero(t, gen)

	resps, err := st.Update(s.Snapshot())
	require.NoError(t, err)
	require.Len(t, resps, 1)
	require.Len(t, resps[0].PeersChangedPatch, 1, "coming online is a patch")
	assert.Equal(t, ids[1].NodeID(), resps[0].PeersChangedPatch[0].NodeID)
	assert.Nil(t, resps[0].Node, "the viewer itself did not change")

	require.NoError(t, s.DeleteNode(mustNode(t, s, ids[1])))

	resps, err = st.Update(s.Snapshot())
	require.NoError(t, err)
	require.Len(t, resps, 1)
	assert.Equal(t, []tailcfg.NodeID{ids[1].NodeID()}, resps[0].PeersRemoved)
}

func TestStreamNeverMentionsInvisiblePeers(t *testing.T) {
	cfg, s, ids := streamTestState(t, ownUserOnly)

	st := NewStream(cfg, NewHub(), ids[0], capVer)
	initial, err := st.Initial(s.Snapshot())
	require.NoError(t, err)
	assert.False(t, mentions(initial, ids[2]), "n2 is another user's node")

	_ = s.Connect(ids[2])
	_ = s.Connect(ids[1])
	_, err = s.RenameNode(ids[2], "renamed")
	require.NoError(t, err)

	resps, err := st.Update(s.Snapshot())
	require.NoError(t, err)
	assert.False(t, mentions(resps, ids[2]), "changes to an invisible node must not leak")
	assert.True(t, mentions(resps, ids[1]), "changes to a visible node are delivered")
}

// TestStreamConvergesOnFreshMap applies the deltas a long-lived stream
// sends and checks they arrive at what a new stream is sent.
func TestStreamConvergesOnFreshMap(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")

	long := NewStream(cfg, NewHub(), ids[0], capVer)
	initial, err := long.Initial(s.Snapshot())
	require.NoError(t, err)

	client := newModelClient(initial[0])

	steps := []func(){
		func() { _ = s.Connect(ids[1]) },
		func() { _, _ = s.RenameNode(ids[2], "n2-renamed") },
		func() { _, _ = s.RenameNode(ids[0], "n1-renamed") },
		func() {
			expiry := time.Now().Add(-time.Minute)
			_, _ = s.SetNodeExpiry(ids[1], &expiry)
		},
		func() { _, _ = s.SetPolicy([]byte(ownUserOnly)) },
		func() { _, _ = s.SetPolicy([]byte(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`)) },
		func() { require.NoError(t, s.DeleteNode(mustNode(t, s, ids[2]))) },
	}

	for i, step := range steps {
		step()

		resps, err := long.Update(s.Snapshot())
		require.NoError(t, err)

		for _, r := range resps {
			client.apply(r)
		}

		fresh, err := NewStream(cfg, NewHub(), ids[0], capVer).Initial(s.Snapshot())
		require.NoError(t, err)

		require.Empty(t, client.sameAs(newModelClient(fresh[0])), "step %d", i)
	}
}

func TestStreamReconnectAnnouncesMissedRemoval(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")
	hub := NewHub()

	first := NewStream(cfg, hub, ids[0], capVer)
	_, err := first.Initial(s.Snapshot())
	require.NoError(t, err)
	first.Delivered()

	// n1 is offline while n1b is deleted.
	require.NoError(t, s.DeleteNode(mustNode(t, s, ids[1])))

	resps, err := NewStream(cfg, hub, ids[0], capVer).Initial(s.Snapshot())
	require.NoError(t, err)
	require.Len(t, resps, 2, "full map, then the removal it missed")
	assert.Equal(t, []tailcfg.NodeID{ids[1].NodeID()}, resps[1].PeersRemoved)
	assert.NotNil(t, resps[1].ControlTime, "every response carries a control time")
}

// TestStreamRemovalSurvivesFailedWrite deletes a peer and loses the frames
// announcing it, first the initial map's and then an update's: the next
// session must still send the removal, since the client never got it.
func TestStreamRemovalSurvivesFailedWrite(t *testing.T) {
	removed := func(resps []*tailcfg.MapResponse) []tailcfg.NodeID {
		var out []tailcfg.NodeID
		for _, r := range resps {
			out = append(out, r.PeersRemoved...)
		}

		return out
	}

	t.Run("initial map lost", func(t *testing.T) {
		cfg, s, ids := streamTestState(t, "")
		hub := NewHub()

		first := NewStream(cfg, hub, ids[0], capVer)
		_, err := first.Initial(s.Snapshot())
		require.NoError(t, err)
		first.Delivered()

		require.NoError(t, s.DeleteNode(mustNode(t, s, ids[1])))

		// This session's frames, the removal among them, never arrive.
		resps, err := NewStream(cfg, hub, ids[0], capVer).Initial(s.Snapshot())
		require.NoError(t, err)
		require.Equal(t, []tailcfg.NodeID{ids[1].NodeID()}, removed(resps))

		resps, err = NewStream(cfg, hub, ids[0], capVer).Initial(s.Snapshot())
		require.NoError(t, err)
		assert.Equal(
			t,
			[]tailcfg.NodeID{ids[1].NodeID()},
			removed(resps),
			"the removal was never delivered",
		)
	})

	t.Run("update lost", func(t *testing.T) {
		cfg, s, ids := streamTestState(t, "")
		hub := NewHub()

		st := NewStream(cfg, hub, ids[0], capVer)
		_, err := st.Initial(s.Snapshot())
		require.NoError(t, err)
		st.Delivered()

		require.NoError(t, s.DeleteNode(mustNode(t, s, ids[1])))

		// The update carrying the removal fails to write; the session ends.
		resps, err := st.Update(s.Snapshot())
		require.NoError(t, err)
		require.Equal(t, []tailcfg.NodeID{ids[1].NodeID()}, removed(resps))

		for _, r := range resps {
			assert.NotNil(t, r.ControlTime, "every response carries a control time")
		}

		resps, err = NewStream(cfg, hub, ids[0], capVer).Initial(s.Snapshot())
		require.NoError(t, err)
		assert.Equal(
			t,
			[]tailcfg.NodeID{ids[1].NodeID()},
			removed(resps),
			"the removal was never delivered",
		)
	})
}

func TestStreamEndsWhenNodeDeleted(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")

	st := NewStream(cfg, NewHub(), ids[0], capVer)
	_, err := st.Initial(s.Snapshot())
	require.NoError(t, err)

	require.NoError(t, s.DeleteNode(mustNode(t, s, ids[0])))

	_, err = st.Update(s.Snapshot())
	require.ErrorIs(t, err, ErrNodeGone)
}

func mustNode(tb pbtT, s *state.State, id types.NodeID) types.NodeView {
	tb.Helper()

	nv, ok := s.GetNodeByID(id)
	require.True(tb, ok)

	return nv
}

// modelClient applies map responses the way a client does, for the
// fields these tests compare.
type modelClient struct {
	self     *tailcfg.Node
	peers    map[tailcfg.NodeID]*tailcfg.Node
	chunks   policyv2.FilterChunks
	filter   []tailcfg.FilterRule
	ssh      *tailcfg.SSHPolicy
	dns      *tailcfg.DNSConfig
	derp     *tailcfg.DERPMap
	profiles map[tailcfg.UserID]tailcfg.UserProfile

	// seen holds every user the client was ever shown as an owner, of
	// itself or a peer: the only users whose profiles it may hold.
	seen map[tailcfg.UserID]bool

	// deltaPeers is the peer set of a consumer that learns removals only
	// from PeersRemoved: a peer dropped without one stays here.
	deltaPeers map[tailcfg.NodeID]bool
}

func newModelClient(full *tailcfg.MapResponse) *modelClient {
	c := &modelClient{
		peers:    make(map[tailcfg.NodeID]*tailcfg.Node),
		profiles: make(map[tailcfg.UserID]tailcfg.UserProfile),
		seen:     make(map[tailcfg.UserID]bool),

		deltaPeers: make(map[tailcfg.NodeID]bool),
	}
	c.apply(full)

	return c
}

func (c *modelClient) apply(r *tailcfg.MapResponse) {
	if r.Node != nil {
		if len(r.Node.Tags) > 0 {
			c.seen[tailcfg.UserID(types.TaggedDevicesUserID)] = true
		}

		c.self = r.Node.Clone()
	}

	if r.SSHPolicy != nil {
		c.ssh = r.SSHPolicy
	}

	if r.DNSConfig != nil {
		c.dns = r.DNSConfig
	}

	if r.DERPMap != nil {
		c.derp = r.DERPMap
	}

	// Clients keep every profile they were sent; the protocol has no
	// removal.
	for _, p := range r.UserProfiles {
		c.profiles[p.ID] = p
	}

	for _, p := range slices.Concat(r.Peers, r.PeersChanged) {
		c.deltaPeers[p.ID] = true
	}

	for _, id := range r.PeersRemoved {
		delete(c.deltaPeers, id)
	}

	// A full map's peer list, even an empty one, replaces the client's.
	if r.Peers != nil {
		c.peers = make(map[tailcfg.NodeID]*tailcfg.Node)
		for _, p := range r.Peers {
			c.peers[p.ID] = p.Clone()
		}
	}

	for _, p := range r.PeersChanged {
		c.peers[p.ID] = p.Clone()
	}

	for _, id := range r.PeersRemoved {
		delete(c.peers, id)
	}

	defer func() {
		if c.self != nil {
			c.seen[c.self.User] = true
		}

		for _, p := range c.peers {
			c.seen[p.User] = true
		}
	}()

	for _, pc := range r.PeersChangedPatch {
		p := c.peers[pc.NodeID]
		if p == nil {
			continue
		}

		if pc.DERPRegion != 0 {
			p.HomeDERP = pc.DERPRegion
		}

		if pc.Endpoints != nil {
			p.Endpoints = pc.Endpoints
		}

		if pc.Key != nil {
			p.Key = *pc.Key
		}

		if pc.DiscoKey != nil {
			p.DiscoKey = *pc.DiscoKey
		}

		if pc.Online != nil {
			p.Online = new(*pc.Online)
			// The client keeps a LastSeen the patch cannot clear; compare
			// what it acts on.
			if *pc.Online {
				p.LastSeen = nil
			}
		}

		if pc.LastSeen != nil {
			p.LastSeen = new(*pc.LastSeen)
		}

		if pc.KeyExpiry != nil {
			p.KeyExpiry = *pc.KeyExpiry
		}

		if pc.CapMap != nil {
			p.CapMap = pc.CapMap
			// Node.Clone canonicalizes empty cap payload slices just as full maps do.
			p.CapMap = p.Clone().CapMap
		}
	}

	// The filter is what the client assembles from the chunks it holds,
	// whichever way they came: "base" in address mode, named chunks in
	// capability mode.
	if r.PacketFilter != nil || r.PacketFilters != nil {
		c.chunks = c.chunks.ApplyResponse(r)
		c.filter = c.chunks.Rules()
	}
}

// sameAs reports how c differs from fresh, a client that only saw a new
// session's full map, or "" when it does not. Profiles may be a superset.
func (c *modelClient) sameAs(fresh *modelClient) string {
	switch {
	case !reflect.DeepEqual(fresh.self, c.self):
		return "self"
	case !reflect.DeepEqual(fresh.peers, c.peers):
		have, err := json.Marshal(c.peers)
		if err != nil {
			return fmt.Sprintf("peers: encoding current client: %v", err)
		}

		want, err := json.Marshal(fresh.peers)
		if err != nil {
			return fmt.Sprintf("peers: encoding fresh client: %v", err)
		}

		return fmt.Sprintf("peers: have %s, want %s", have, want)
	case !reflect.DeepEqual(fresh.filter, c.filter):
		return "filter"
	case !fresh.chunks.Equal(c.chunks):
		return fmt.Sprintf(
			"filter chunks: have %v, want %v",
			c.chunks.Names(),
			fresh.chunks.Names(),
		)
	case !reflect.DeepEqual(fresh.ssh, c.ssh):
		return "ssh"
	case !reflect.DeepEqual(fresh.dns, c.dns):
		return "dns"
	case !reflect.DeepEqual(fresh.derp, c.derp):
		return "derp"
	}

	for id, p := range fresh.profiles {
		if have, ok := c.profiles[id]; !ok || !reflect.DeepEqual(have, p) {
			return fmt.Sprintf("profile %d", id)
		}
	}

	return ""
}

func TestStreamViaRouteFailover(t *testing.T) {
	for _, failure := range []string{"offline", "unhealthy", "coalesced"} {
		t.Run(failure, func(t *testing.T) {
			cfg, s, ids := streamTestState(t, `{
				"tagOwners":{"tag:via":["u1@"]},
				"grants":[{"src":["u2@"],"dst":["10.0.0.0/24"],"ip":["*"],"via":["tag:via"]}]
			}`)
			route := netip.MustParsePrefix("10.0.0.0/24")
			outside := s.DB().
				CreateRegisteredNodeForTest(s.DB().CreateUserForTest("outside"), "outside")
			s.PutNodeInStoreForTest(*outside)

			epochs := map[types.NodeID]uint64{}

			for _, id := range []types.NodeID{outside.ID, ids[0], ids[1]} {
				if id != outside.ID {
					_, err := s.SetNodeTags(id, []string{"tag:via"})
					require.NoError(t, err)
				}

				n := mustNode(t, s, id).AsStruct()
				n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
				s.PutNodeInStoreForTest(*n)
				_, err := s.SetApprovedRoutes(id, []netip.Prefix{route})
				require.NoError(t, err)

				epochs[id] = s.Connect(id)
			}

			before := s.Snapshot()
			primary, ok := before.PrimaryRouteFor(route)
			require.True(t, ok)
			require.Equal(
				t,
				outside.ID,
				primary,
				"global election must not choose either via router",
			)

			st := NewStream(cfg, NewHub(), ids[2], capVer)
			initial, err := st.Initial(before)
			require.NoError(t, err)

			client := newModelClient(initial[0])

			st.Delivered()

			check := func(want types.NodeID) {
				t.Helper()

				for _, id := range []types.NodeID{outside.ID, ids[0], ids[1]} {
					peer := client.peers[id.NodeID()]
					if id == want {
						require.NotNil(t, peer)
						require.Contains(t, peer.AllowedIPs, route)
						require.Contains(t, peer.PrimaryRoutes, route)
					} else if peer != nil {
						require.NotContains(t, peer.AllowedIPs, route)
						require.NotContains(t, peer.PrimaryRoutes, route)
					}
				}
			}
			check(ids[0])

			if failure == "unhealthy" {
				_ = s.SetNodeHealth(ids[0], false)
			} else {
				require.NoError(t, s.Disconnect(ids[0], epochs[ids[0]]))

				if failure == "coalesced" {
					epochs[ids[0]] = s.Connect(ids[0])
				}
			}

			after := s.Snapshot()
			require.Equal(t, before.PolicyRev(), after.PolicyRev())
			require.Equal(t, before.PeersRev(), after.PeersRev())
			require.Equal(t, before.PrimaryRoutes(), after.PrimaryRoutes())
			all, wake := Route(before, after, after.Since(before))
			require.True(
				t,
				all || slices.Contains(slices.Collect(maps.Keys(wake)), ids[2]),
				"via failover must wake its viewer",
			)

			update := func() {
				responses, err := st.Update(s.Snapshot())
				require.NoError(t, err)

				for _, response := range responses {
					client.apply(response)
				}

				st.Delivered()

				fresh, err := NewStream(
					cfg,
					NewHub(),
					ids[2],
					capVer,
				).Initial(s.Snapshot())
				require.NoError(t, err)
				require.Empty(t, client.sameAs(newModelClient(fresh[0])))
			}
			update()
			check(ids[1])

			switch failure {
			case "unhealthy":
				_ = s.SetNodeHealth(ids[0], true)
			case "offline":
				epochs[ids[0]] = s.Connect(ids[0])
			}

			update()

			if failure == "unhealthy" {
				// Main 4342883bd: a retained older session takes its route back.
				check(ids[0])
			} else {
				// A reconnected router has a newer session and stays standby.
				check(ids[1])
			}

			require.NoError(t, s.Disconnect(ids[0], epochs[ids[0]]))
			require.NoError(t, s.Disconnect(ids[1], epochs[ids[1]]))
			update()
			// Main pure VIA fallback uses the lowest approved candidate, independently of global incumbent fallback.
			check(ids[0])

			for _, id := range ids[:2] {
				_, err := s.SetApprovedRoutes(id, nil)
				require.NoError(t, err)
			}

			update()
			check(0) // Removing approvals still removes routes from every viewer.

			old, err := NewStream(cfg, NewHub(), ids[2], capVer).Initial(before)
			require.NoError(t, err)

			client = newModelClient(old[0])

			check(ids[0])
		})
	}
}

func TestFrameClassification(t *testing.T) {
	at := time.Now()
	for _, tc := range []struct {
		name     string
		classify func(*tailcfg.MapResponse) bool
		response tailcfg.MapResponse
		payload  string
	}{
		{"patch", patchOnly, tailcfg.MapResponse{ControlTime: &at, PeersChangedPatch: []*tailcfg.PeerChange{{NodeID: 1}}}, "PeersChangedPatch"},
		{"derp", derpOnly, tailcfg.MapResponse{ControlTime: &at, DERPMap: &tailcfg.DERPMap{}}, "DERPMap"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.True(t, tc.classify(&tc.response))

			missingTime := tc.response
			missingTime.ControlTime = nil
			require.False(t, tc.classify(&missingTime))

			zeroTime := time.Time{}
			withZeroTime := tc.response
			withZeroTime.ControlTime = &zeroTime
			require.True(
				t,
				tc.classify(&withZeroTime),
				"a present zero time is still a control time",
			)

			// Discover every field so dependency additions cannot silently bypass classification.
			typ := reflect.TypeFor[tailcfg.MapResponse]()
			for i := range typ.NumField() {
				field := typ.Field(i)
				if field.Name == tc.payload || field.Name == "ControlTime" {
					continue
				}

				t.Run(field.Name, func(t *testing.T) {
					response := tc.response

					value := reflect.ValueOf(&response).Elem().Field(i)
					//nolint:exhaustive // Fail new field kinds until a nonzero test value is added.
					switch value.Kind() {
					case reflect.Slice:
						value.Set(reflect.MakeSlice(value.Type(), 0, 0))
						require.False(
							t,
							tc.classify(&response),
							"nonnil empty slice is an extra field",
						)
						value.Set(reflect.MakeSlice(value.Type(), 1, 1))
					case reflect.Map:
						value.Set(reflect.MakeMap(value.Type()))
						require.False(
							t,
							tc.classify(&response),
							"nonnil empty map is an extra field",
						)
						value.SetMapIndex(
							reflect.Zero(value.Type().Key()),
							reflect.Zero(value.Type().Elem()),
						)
					case reflect.Pointer:
						value.Set(reflect.New(value.Type().Elem()))
					case reflect.String:
						value.SetString("set")
					case reflect.Bool:
						value.SetBool(true)
					case reflect.Int64:
						value.SetInt(1)
					default:
						t.Fatalf(
							"add a nonzero test value for %s (%s)",
							field.Name,
							field.Type,
						)
					}

					before := response
					require.False(
						t,
						tc.classify(&response),
						"extra field must prevent sharing",
					)
					require.Equal(
						t,
						before,
						response,
						"classification must not mutate the response",
					)
				})
			}
		})
	}

	for _, patches := range [][]*tailcfg.PeerChange{nil, {}, {{}, {}}} {
		require.False(
			t,
			patchOnly(&tailcfg.MapResponse{ControlTime: &at, PeersChangedPatch: patches}),
		)
	}

	require.True(
		t,
		patchOnly(
			&tailcfg.MapResponse{
				ControlTime:       &at,
				PeersChangedPatch: []*tailcfg.PeerChange{nil},
			},
		),
	)
	require.False(t, derpOnly(&tailcfg.MapResponse{ControlTime: &at}))
}

func TestFrameClassificationAllocs(t *testing.T) {
	at := time.Now()
	patch := &tailcfg.MapResponse{
		ControlTime:       &at,
		PeersChangedPatch: []*tailcfg.PeerChange{{NodeID: 1}},
	}
	derp := &tailcfg.MapResponse{ControlTime: &at, DERPMap: &tailcfg.DERPMap{}}
	allocs := testing.AllocsPerRun(100, func() {
		if !patchOnly(patch) || !derpOnly(derp) {
			t.Fatal("single patch and DERP frames must be shareable")
		}
	})
	require.Zero(t, allocs, "classification must not allocate per viewer")
}

func TestFrameSharingKeepsCommitTimes(t *testing.T) {
	at := time.Now()
	for name, response := range map[string]tailcfg.MapResponse{
		"patch": {ControlTime: &at, PeersChangedPatch: []*tailcfg.PeerChange{{NodeID: 1}}},
		"derp":  {ControlTime: &at, DERPMap: &tailcfg.DERPMap{}},
	} {
		t.Run(name, func(t *testing.T) {
			var cache frameCache

			first := response
			require.Same(t, &first, cache.share(&first))

			equalTime := at
			same := response
			same.ControlTime = &equalTime
			require.Same(t, &first, cache.share(&same))

			later := at.Add(time.Second)
			newer := response
			newer.ControlTime = &later
			require.Same(t, &newer, cache.share(&newer))
			require.Same(
				t,
				&same,
				cache.share(&same),
				"older commits cannot reuse a newer frame",
			)
			require.Len(t, cache.frames, 1)
			require.Len(t, cache.byResp, 1)
		})
	}
}

func BenchmarkFrameClassification(b *testing.B) {
	at := time.Now()
	for name, response := range map[string]*tailcfg.MapResponse{
		"patch":        {ControlTime: &at, PeersChangedPatch: []*tailcfg.PeerChange{{NodeID: 1}}},
		"derp":         {ControlTime: &at, DERPMap: &tailcfg.DERPMap{}},
		"mixed":        {ControlTime: &at, PeersChangedPatch: []*tailcfg.PeerChange{{NodeID: 1}}, DERPMap: &tailcfg.DERPMap{}},
		"empty-filter": {ControlTime: &at, PeersChangedPatch: []*tailcfg.PeerChange{{NodeID: 1}}, PacketFilters: map[string][]tailcfg.FilterRule{}},
		"no-time":      {PeersChangedPatch: []*tailcfg.PeerChange{{NodeID: 1}}},
		"two-patches":  {ControlTime: &at, PeersChangedPatch: []*tailcfg.PeerChange{{NodeID: 1}, {NodeID: 2}}},
	} {
		for classifier, classify := range map[string]func(*tailcfg.MapResponse) bool{"patchOnly": patchOnly, "derpOnly": derpOnly} {
			b.Run(classifier+"/"+name, func(b *testing.B) {
				b.ReportAllocs()

				for b.Loop() {
					classify(response)
				}
			})
		}
	}
}

// TestFramePatchesKeepOnlyTheLatestCommit churns one peer's endpoints: the
// shared patches must hold only the latest commit's, not one per write,
// each pinning two superseded renders.
func TestFramePatchesKeepOnlyTheLatestCommit(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")
	hub := NewHub()
	streams := make([]*Stream, 0, 2)

	for _, id := range ids[:2] {
		st := NewStream(cfg, hub, id, capVer)
		_, err := st.Initial(s.Snapshot())
		require.NoError(t, err)

		streams = append(streams, st)
	}

	moving := mustNode(t, s, ids[2]).AsStruct()

	for i := range uint16(50) {
		moving.Endpoints = []netip.AddrPort{
			netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), i+1),
		}
		s.PutNodeInStoreForTest(*moving)

		var shared *tailcfg.MapResponse

		for _, st := range streams {
			resps, err := st.Update(s.Snapshot())
			require.NoError(t, err)
			require.Len(t, resps, 1)
			require.Len(
				t,
				resps[0].PeersChangedPatch,
				1,
				"test sanity: an endpoint write is a patch",
			)

			if shared == nil {
				shared = resps[0]
			}

			require.Same(t, shared, resps[0], "viewers of one commit share its patch")
		}

		hub.frames.mu.Lock()
		held := len(hub.frames.patches)
		hub.frames.mu.Unlock()
		require.LessOrEqual(
			t,
			held,
			1,
			"write %d: patches of superseded commits are kept",
			i,
		)
	}
}

// TestRouteWakesViewersOfAnOfflineNodeThatExpires lets an offline node's
// key expire by the clock: the expiry tick must wake its viewers, since
// Expired is rendered from the time and no field of the node changes.
func TestRouteWakesViewersOfAnOfflineNodeThatExpires(t *testing.T) {
	_, s, ids := streamTestState(
		t,
		`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`,
	)
	node, viewer := ids[0], ids[1]

	lastCheck := time.Now()
	expiry := lastCheck.Add(50 * time.Millisecond)

	_, err := s.SetNodeExpiry(node, &expiry)
	require.NoError(t, err)

	before := s.Snapshot()

	require.Eventually(t, func() bool { return mustNode(t, s, node).IsExpired() },
		time.Second, time.Millisecond)

	_, found := s.ExpireExpiredNodes(lastCheck)
	require.True(t, found, "test sanity: the tick finds the expired node")

	after := s.Snapshot()

	all, wake := Route(before, after, after.Since(before))
	require.False(t, all)
	assert.Contains(t, wake, viewer, "a viewer must learn the node expired")
}

func TestStreamWritesOnlyVisibleKeyExpiry(t *testing.T) {
	cfg, s, ids := streamTestState(t, "")
	target, viewer := ids[0], ids[1]
	stream := NewStream(cfg, NewHub(), viewer, capVer)
	before := s.Snapshot()
	first, err := stream.Initial(before)
	require.NoError(t, err)

	client := newModelClient(first[0])
	require.Contains(t, client.peers, target.NodeID())
	stream.Delivered()

	check := func(want time.Time, changed bool) {
		t.Helper()

		after := s.Snapshot()
		all, wake := Route(before, after, after.Since(before))
		require.False(t, all)

		_, woke := wake[viewer]
		assert.Equal(t, changed, woke)

		frames, err := stream.Update(after)
		require.NoError(t, err)
		assert.Equal(t, changed, len(frames) != 0)

		for _, frame := range frames {
			client.apply(frame)
		}

		assert.True(t, client.peers[target.NodeID()].KeyExpiry.Equal(want))
		stream.Delivered()

		before = after
	}

	expiry := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	_, err = s.ExpireNodeAt(target, expiry)
	require.NoError(t, err)
	check(expiry, true)

	_, err = s.SetNodeKeyExpiryDisabled(target, true)
	require.NoError(t, err)
	check(time.Time{}, true)

	expiry = expiry.Add(time.Hour)
	_, err = s.SetNodeExpiry(target, &expiry)
	require.NoError(t, err)
	check(time.Time{}, false)

	row, err := s.DB().GetNodeByID(target)
	require.NoError(t, err)
	require.NotNil(t, row.Expiry)
	assert.True(t, row.Expiry.Equal(expiry))

	_, err = s.SetNodeKeyExpiryDisabled(target, false)
	require.NoError(t, err)
	check(expiry, true)
}

// A retained snapshot must keep its records and certificate eligibility even
// when rendered for the first time after a reload, including a record removal.
func TestStreamDNSUsesSnapshot(t *testing.T) {
	initial := []tailcfg.DNSRecord{
		{Name: "service.headscale.test", Type: "A", Value: "100.64.0.99"},
	}
	cfg, s, ids := streamTestState(t, "", func(cfg *types.Config) {
		cfg.DNSConfig.Certificates.Enabled = true
		cfg.DNSConfig.ExtraRecords = initial
	})
	node := mustNode(t, s, ids[0])
	domain, err := node.GetFQDN(cfg.DNSConfig.BaseDomain)
	require.NoError(t, err)

	domain = strings.TrimSuffix(domain, ".")

	before := s.Snapshot()
	records := []tailcfg.DNSRecord{
		{Name: strings.ToUpper(domain), Type: "A", Value: "100.64.0.99"},
	}
	s.SetExtraRecords(records)
	during := s.Snapshot()
	// The publisher retains ownership of its input, not of the stored records.
	records[0].Name = "unrelated.headscale.test"

	s.SetExtraRecords(nil)
	after := s.Snapshot()

	for _, tt := range []struct {
		name    string
		snap    *state.Snapshot
		records []tailcfg.DNSRecord
		cert    bool
	}{
		{"initial", before, initial, true},
		{"collision", during, []tailcfg.DNSRecord{{Name: domain, Type: "A", Value: "100.64.0.99"}}, false},
		{"removed", after, nil, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := NewStream(cfg, NewHub(), ids[0], capVer)
			out, err := st.Initial(tt.snap)
			require.NoError(t, err)
			require.Len(t, out, 1)
			require.NotNil(t, out[0].DNSConfig)
			assert.Equal(t, tt.records, out[0].DNSConfig.ExtraRecords)
			_, https := out[0].Node.CapMap[nodecap.HTTPS]
			assert.Equal(t, tt.cert, https)

			if tt.cert {
				assert.Equal(t, []string{domain}, out[0].DNSConfig.CertDomains)
			} else {
				assert.Empty(t, out[0].DNSConfig.CertDomains)
			}
		})
	}
}

// dnsBenchTailnet builds a tailnet of n nodes under one user with DNS
// certificates enabled — the shape the DNS snapshot benchmark needs at
// sizes streamTestState does not reach.
func dnsBenchTailnet(
	tb testing.TB,
	n int,
	records []tailcfg.DNSRecord,
) (*types.Config, *state.State, types.NodeID) {
	tb.Helper()

	p4 := netip.MustParsePrefix("100.64.0.0/10")
	p6 := netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	cfg := &types.Config{
		Database: types.DatabaseConfig{
			Type:   types.DatabaseSqlite,
			Sqlite: types.SqliteConfig{Path: tb.TempDir() + "/h.db", WriteAheadLog: true},
		},

		ServerURL: "https://headscale.test",
		DNSConfig: types.DNSConfig{
			Certificates: types.CertificatesConfig{Enabled: true},
			BaseDomain:   "headscale.test",
			ExtraRecords: records,
		},

		Policy: types.PolicyConfig{
			Mode: types.PolicyModeDB,
		},
		Prefixes: types.PrefixesConfig{V4: &p4, V6: &p6},
	}

	database, err := db.NewHeadscaleDatabase(tb.Context(), cfg)
	require.NoError(tb, err)
	tb.Cleanup(func() { _ = database.Close() })

	u1 := database.CreateUserForTest("u1")

	first := database.CreateRegisteredNodeForTest(u1, "n1").ID
	for i := 1; i < n; i++ {
		database.CreateRegisteredNodeForTest(u1, fmt.Sprintf("n%d", i+1))
	}

	require.NoError(tb, database.Close())

	s, err := state.NewState(tb.Context(), cfg)
	require.NoError(tb, err)
	tb.Cleanup(func() { _ = s.Close() })

	s.SetDERPMap(&tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{999: {RegionID: 999}},
	})

	// The benchmark is meaningless if policy wiring ever regressed to
	// deny-by-default: the measured netmaps would be silently empty.
	out, err := NewStream(cfg, NewHub(), first, capVer).Initial(s.Snapshot())
	require.NoError(tb, err)
	require.NotEmpty(tb, out[0].Peers)

	return cfg, s, first
}

// profileIDs returns the users m holds a profile for, sorted.
func profileIDs(m *profileMap) []tailcfg.UserID {
	return slices.Sorted(maps.Keys(maps.Collect(m.All())))
}

// logSink is where the package's tests log. A test that reads the hub's
// lines taps it: swapping the global logger would race with the hub's
// watcher, which logs from its own goroutine.
var logSink = &tapWriter{}

func TestMain(m *testing.M) {
	log.Logger = zerolog.New(logSink).With().Timestamp().Logger()

	m.Run()
}

// tapWriter writes to stderr, or to the writer a test taps it with.
type tapWriter struct {
	mu  sync.Mutex
	tap io.Writer
}

func (w *tapWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.tap != nil {
		return w.tap.Write(p)
	}

	return os.Stderr.Write(p)
}
