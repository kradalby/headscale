// This file implements data-driven via+HA compatibility tests using
// golden data captured from Tailscale SaaS (v37-v46, v64, v65, v109). These scenarios
// exercise the interaction between via grant steering and HA primary
// route election with varying combinations of shared/unique via tags,
// regular grants, and multiple HA pairs. TestViaGrantHAFailoverCompat replays
// one such route through failover, step by step.
//
// Test data source: ../policy/v2/testdata/grant_results/via-grant-v{37..46,64,65,109}.hujson
// and testdata/steps/via-ha-failover.hujson, loaded by name.
// Source format:    github.com/juanfont/headscale/hscontrol/types/testcapture

package servertest_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/mapper"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/control/controlclient"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
	"tailscale.com/types/persist"
)

// viaHACompatTests lists golden captures that exercise via+HA interactions.
var viaHACompatTests = []struct {
	id   string
	desc string
}{
	{"via-grant-v37", "crossed same prefix, different via tags"},
	{"via-grant-v38", "HA baseline, no via grants"},
	{"via-grant-v39", "crossed via same prefix, different HA members"},
	{"via-grant-v40", "one client via, one client regular"},
	{"via-grant-v41", "via HA pair + non-via router same prefix"},
	{"via-grant-v42", "crossed via+regular across two HA pairs"},
	{"via-grant-v43", "partial via, partial HA, cross pairs"},
	{"via-grant-v44", "four-way HA, mixed via steering"},
	{"via-grant-v45", "via+regular overlap, 4-way HA"},
	{"via-grant-v46", "kitchen sink: mixed via+regular+HA"},
	{"via-grant-v64", "port-limited ACL to a via prefix, non-via global primary"},
	{"via-grant-v65", "via tag whose only node advertises nothing"},
	{"via-grant-v109", "two via grants, different tags, one prefix, one viewer"},
}

// TestViaGrantHACompat loads golden captures from Tailscale SaaS that
// test via grant steering combined with HA primary route election.
// Each capture uses an inline topology with 4-6 nodes (instead of the
// shared 15-node grant topology used by [TestViaGrantMapCompat]).
func TestViaGrantHACompat(t *testing.T) {
	t.Parallel()

	for _, tc := range viaHACompatTests {
		t.Run(tc.id, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(
				"..",
				"policy",
				"v2",
				"testdata",
				"grant_results",
				tc.id+".hujson",
			)

			c, err := testcapture.Read(path)
			require.NoError(t, err, "failed to read %s", path)

			if c.Error {
				t.Skipf("test %s is an error case", tc.id)

				return
			}

			runViaHACompat(t, c)
		})
	}
}

func runViaHACompat(t *testing.T, c *testcapture.Capture) {
	t.Helper()

	srv := servertest.NewServer(t)
	tagUser := srv.CreateUser(t, "tag-user")
	createCaptureUsers(t, srv)

	policyJSON := convertCapturePolicy(t, c)

	changed, err := srv.State().SetPolicy(policyJSON)
	require.NoError(t, err, "failed to set policy")

	if changed {
		_, err := srv.State().ReloadPolicy()
		require.NoError(t, err)
	}

	var delayed *delayedInitialPoll
	if c.TestID == "via-grant-v38" {
		delayed = &delayedInitialPoll{
			TB:       t,
			captured: make(chan struct{}),
			release:  make(chan struct{}),
		}
		defer delayed.unblock()
	}

	// Create nodes in SaaS node ID order so headscale assigns
	// sequential DB IDs in the same relative order.
	clients := map[string]*servertest.TestClient{}
	order := captureNodeOrder(t, c)

	for _, name := range order {
		topoNode, exists := c.Topology.Nodes[name]
		if !exists || len(topoNode.Tags) == 0 {
			continue
		}

		if _, inCaptures := c.Captures[name]; !inCaptures {
			continue
		}

		var clientTB testing.TB = t
		if delayed != nil && name == "ha-b2" {
			clientTB = delayed
		}

		options := []servertest.ClientOption{
			servertest.WithUser(tagUser),
			servertest.WithTags(topoNode.Tags...),
		}
		if clientTB == delayed {
			options = append(options, servertest.WithoutInitialMapWait())
		}

		clients[name] = servertest.NewClient(clientTB, srv, name, options...)
		if clientTB == delayed {
			select {
			case <-delayed.captured:
				require.Nil(
					t,
					clients[name].Netmap(),
					"the deliberately gated first map has not arrived",
				)
			case <-time.After(5 * time.Second):
				t.Fatal("initial poll did not capture Hostinfo")
			}
		}
	}

	require.NotEmpty(t, clients, "no relevant nodes created")

	// Advertise and approve routes in SaaS node ID order.
	for _, name := range order {
		cl, ok := clients[name]
		if !ok {
			continue
		}

		topoNode := c.Topology.Nodes[name]

		var routes []netip.Prefix
		for _, r := range topoNode.RoutableIPs {
			routes = append(routes, netip.MustParsePrefix(r))
		}

		if len(routes) == 0 {
			continue
		}

		cl.Direct().SetHostinfo(&tailcfg.Hostinfo{
			BackendLogID: "servertest-" + name,
			Hostname:     name,
			RoutableIPs:  routes,
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		require.NoError(
			t,
			cl.Direct().SendUpdate(ctx),
			"route advertisement for %s should succeed",
			name,
		)

		cancel()

		var approved []netip.Prefix
		for _, r := range topoNode.ApprovedRoutes {
			approved = append(approved, netip.MustParsePrefix(r))
		}

		nodeID := findNodeID(t, srv, name)

		_, err := srv.State().SetApprovedRoutes(nodeID, approved)
		require.NoError(t, err)
	}

	if delayed != nil {
		// Deliver the old streaming request only after the explicit route
		// updates completed, as concurrent Auto map/update routines can do.
		delayed.unblock()
	}

	// Wait for peers.
	for viewerName, cl := range clients {
		capture := c.Captures[viewerName]
		if capture.Netmap == nil {
			continue
		}

		expected := 0

		for _, peer := range capture.Netmap.Peers {
			peerName := extractHostname(peer.Name())
			if _, isOurs := clients[peerName]; isOurs {
				expected++
			}
		}

		if expected > 0 {
			cl.WaitForPeers(t, expected, 30*time.Second)
		}
	}

	// Ensure all nodes have an initial [netmap.NetworkMap].
	for name, cl := range clients {
		cl.WaitForCondition(t, name+" initial netmap", 15*time.Second,
			func(nm *netmap.NetworkMap) bool {
				return nm != nil
			})
	}

	saasAddrs := saasAddrsByNode(c, clients)

	if delayed != nil {
		snap := srv.State().Snapshot()
		node, ok := snap.GetNode(findNodeID(t, srv, "ha-b2"))
		require.True(t, ok)

		route := netip.MustParsePrefix("10.55.0.0/16")
		require.Equal(t, []netip.Prefix{route}, node.AnnouncedRoutes().AsSlice())
		require.Equal(t, []netip.Prefix{route}, node.ApprovedRoutes().AsSlice())

		// A fresh hub rules out cached renders hiding an overwritten input.
		fresh, err := mapper.NewStream(srv.State().DebugConfig(), mapper.NewHub(), node.ID(), tailcfg.CurrentCapabilityVersion).
			Initial(snap)
		require.NoError(t, err)
		require.Len(t, fresh, 1)
		require.Len(t, policyv2.FilterChunks{}.ApplyResponse(fresh[0]).Rules(), 2)
		primary := findNodeID(t, srv, "ha-b1").NodeID()
		found := false

		for _, peer := range fresh[0].Peers {
			if peer.ID == primary {
				found = true

				require.Contains(t, peer.AllowedIPs, route)
				require.Equal(t, []netip.Prefix{route}, peer.PrimaryRoutes)
			}
		}

		require.True(t, found, "HA primary must remain visible")
	}

	// Compare each viewer's [tailcfg.MapResponse] against golden [netmap.NetworkMap].
	// Route approvals reach clients asynchronously, so the peer-count wait
	// above says nothing about routes, primaries or filters: retry the
	// whole comparison until the viewer's netmap has caught up.
	for viewerName, cl := range clients {
		capture := c.Captures[viewerName]
		if capture.Netmap == nil {
			continue
		}

		t.Run(viewerName, func(t *testing.T) {
			requireNetmapHolds(t, func(tt require.TestingT) {
				compareCaptureNetmap(
					tt,
					cl,
					capture,
					clients,
					saasAddrs,
					c.TestID+"/"+viewerName,
				)
			})
		})
	}
}

// viaHAFailoverSkipReasons lists checks where headscale differs from SaaS,
// keyed <test_id>/<step>/<viewer>/<check>. A listed check that matches
// fails, so a fix must delete its entry.
var viaHAFailoverSkipReasons = map[string]string{}

// viaHAFailoverViewers are the clients whose views are compared: one reaches
// the route only through the via group, the other through the global
// election. The routers' own views are stored, not compared; route-cost owns
// them.
var viaHAFailoverViewers = []string{"client-a", "client-b"}

// TestViaGrantHAFailoverCompat replays one route served by a non-via router
// and a via group of two through crashes and returns, the whole via group
// down, key expiry and restore (an expired router re-advertising included),
// approval loss, withdraw, re-advertise and delete. After each step it
// compares, per viewer, which routers carry the route and which peers it
// sees.
func TestViaGrantHAFailoverCompat(t *testing.T) {
	t.Parallel()

	t.Run("via-ha-failover", func(t *testing.T) {
		t.Parallel()

		runViaHAFailoverCompat(t, "via-ha-failover")
	})
}

func runViaHAFailoverCompat(t *testing.T, id string) {
	t.Helper()

	c := readStepCapture(t, id)
	r := newStepReplay(t, c)
	evaluated := map[string]bool{}

	for _, step := range c.Steps {
		require.Equal(
			t,
			"observed",
			step.Result,
			"%s: the replay follows every step",
			step.Name,
		)

		// The probe let each action land before the next, and which router
		// wins depends on that order.
		for _, a := range step.Actions {
			one := step
			one.Actions = []testcapture.Action{a}
			require.Empty(t, r.apply(t, one), "%s: every login succeeds", step.Name)
			r.waitSession(t, step.Name, a)
		}

		checks := make([]stepCheck, 0, 2*len(viaHAFailoverViewers))

		for _, viewer := range viaHAFailoverViewers {
			saas := step.Captures[viewer].Netmap
			require.NotNil(t, saas, "%s: no capture of %s", step.Name, viewer)

			cl := r.clients[viewer]
			checks = append(
				checks,
				stepCheck{
					viewer + "/route-owner",
					routeOwners(saas, r.saasAlias),
					func() string {
						return routeOwners(cl.Netmap(), r.hsAlias)
					},
				},
				stepCheck{
					viewer + "/peers",
					peerAliases(saas, r.saasAlias),
					func() string {
						return peerAliases(cl.Netmap(), r.hsAlias)
					},
				},
			)
		}

		prefix := id + "/" + step.Name + "/"

		t.Run(step.Name, func(t *testing.T) {
			holdChecks(t, viaHAFailoverSkipReasons, prefix, checks, evaluated)
		})
	}

	for k := range viaHAFailoverSkipReasons {
		if strings.HasPrefix(k, id+"/") && !evaluated[k] {
			t.Errorf("skip entry %q names no check", k)
		}
	}
}

// routeOwners says, per subnet route among the peers in nm that alias
// names, which of them carry it in AllowedIPs and which in PrimaryRoutes.
func routeOwners(
	nm *netmap.NetworkMap,
	alias func(tailcfg.NodeID) (string, bool),
) string {
	if nm == nil {
		return "no netmap"
	}

	allowed, primary := map[string][]string{}, map[string][]string{}

	for _, p := range nm.Peers {
		name, ok := alias(p.ID())
		if !ok {
			continue
		}

		for _, pfx := range p.AllowedIPs().All() {
			if !isTailscaleIP(pfx) {
				allowed[pfx.String()] = append(allowed[pfx.String()], name)
			}
		}

		for _, pfx := range p.PrimaryRoutes().All() {
			primary[pfx.String()] = append(primary[pfx.String()], name)
		}
	}

	routes := slices.Collect(maps.Keys(allowed))
	for pfx := range primary {
		if _, ok := allowed[pfx]; !ok {
			routes = append(routes, pfx)
		}
	}

	if len(routes) == 0 {
		return "none"
	}

	slices.Sort(routes)

	out := make([]string, 0, len(routes))
	for _, pfx := range routes {
		out = append(
			out,
			fmt.Sprintf(
				"%s allowed %s primary %s",
				pfx,
				sortedStrings(allowed[pfx]),
				sortedStrings(primary[pfx]),
			),
		)
	}

	return strings.Join(out, "; ")
}

// compareCaptureNetmap compares headscale's [tailcfg.MapResponse] against a
// [testcapture.Node]'s [netmap.NetworkMap] data. Same logic as [compareNetmap] but
// reads from typed [testcapture] fields instead of goldenFile strings.
// It takes [require.TestingT] so it can run inside [requireNetmapHolds].
func compareCaptureNetmap(
	t require.TestingT,
	viewer *servertest.TestClient,
	want testcapture.Node,
	clients map[string]*servertest.TestClient,
	saasAddrs map[netip.Addr]string,
	key string,
) {
	if h, ok := t.(interface{ Helper() }); ok {
		h.Helper()
	}

	nm := viewer.Netmap()
	require.NotNil(t, nm, "viewer has no netmap")

	// Build peer summaries from golden data.
	wantPeers := map[string]capturePeerSummary{}

	for _, peer := range want.Netmap.Peers {
		peerName := extractHostname(peer.Name())
		if _, isOurs := clients[peerName]; !isOurs {
			continue
		}

		var (
			tsIPs         []netip.Prefix
			routePrefixes []string
		)

		for i := range peer.AllowedIPs().Len() {
			pfx := peer.AllowedIPs().At(i)
			if isTailscaleIP(pfx) {
				tsIPs = append(tsIPs, pfx)
			} else {
				routePrefixes = append(routePrefixes, pfx.String())
			}
		}

		slices.Sort(routePrefixes)

		var primaryRoutes []string

		for i := range peer.PrimaryRoutes().Len() {
			primaryRoutes = append(primaryRoutes, peer.PrimaryRoutes().At(i).String())
		}

		slices.Sort(primaryRoutes)

		wantPeers[peerName] = capturePeerSummary{
			TailscaleIPs:  tsIPs,
			RoutePrefixes: routePrefixes,
			PrimaryRoutes: primaryRoutes,
		}
	}

	// Build peer summaries from headscale [tailcfg.MapResponse].
	gotPeers := map[string]capturePeerSummary{}

	for _, peer := range nm.Peers {
		peerName := extractHostname(peer.Name())
		if _, isOurs := clients[peerName]; !isOurs {
			continue
		}

		var (
			tsIPs         []netip.Prefix
			routePrefixes []string
		)

		for i := range peer.AllowedIPs().Len() {
			pfx := peer.AllowedIPs().At(i)
			if isTailscaleIP(pfx) {
				tsIPs = append(tsIPs, pfx)
			} else {
				routePrefixes = append(routePrefixes, pfx.String())
			}
		}

		slices.Sort(routePrefixes)

		var primaryRoutes []string

		for i := range peer.PrimaryRoutes().Len() {
			primaryRoutes = append(primaryRoutes, peer.PrimaryRoutes().At(i).String())
		}

		slices.Sort(primaryRoutes)

		gotPeers[peerName] = capturePeerSummary{
			TailscaleIPs:  tsIPs,
			RoutePrefixes: routePrefixes,
			PrimaryRoutes: primaryRoutes,
		}
	}

	// Compare peer visibility.
	for name, wantPeer := range wantPeers {
		gotPeer, visible := gotPeers[name]
		if !visible {
			t.Errorf(
				"peer %s: visible in SaaS, missing in headscale (routes=%v)",
				name,
				wantPeer.RoutePrefixes,
			)

			continue
		}

		assert.Equalf(
			t,
			wantPeer.RoutePrefixes,
			gotPeer.RoutePrefixes,
			"peer %s: route prefixes in AllowedIPs mismatch",
			name,
		)

		assert.Lenf(
			t,
			gotPeer.TailscaleIPs,
			len(wantPeer.TailscaleIPs),
			"peer %s: Tailscale IP count mismatch",
			name,
		)

		assert.ElementsMatchf(
			t,
			wantPeer.PrimaryRoutes,
			gotPeer.PrimaryRoutes,
			"peer %s: PrimaryRoutes mismatch",
			name,
		)
	}

	// Check for extra peers.
	for name := range gotPeers {
		if _, expected := wantPeers[name]; !expected {
			t.Errorf("peer %s: visible in headscale but NOT in SaaS", name)
		}
	}

	// The triples below drop multiplicity; the count keeps it.
	if len(want.PacketFilterRules) > 0 {
		gotLen := nm.PacketFilterRules.Len()
		assert.Equalf(
			t,
			len(want.PacketFilterRules),
			gotLen,
			"PacketFilter rule count mismatch (SaaS=%d, headscale=%d)",
			len(want.PacketFilterRules),
			gotLen,
		)
	}

	// By address: the policy layer compares wire form, which differs when
	// SaaS lists contiguous addresses one by one.
	comparePacketFilter(
		t,
		nm,
		want,
		clients,
		saasAddrs,
		key+"/packet-filter",
		viaCompatSkipReasons,
	)

	compareUserProfiles(t, nm, want.Netmap, clients)
}

type capturePeerSummary struct {
	TailscaleIPs  []netip.Prefix
	RoutePrefixes []string
	PrimaryRoutes []string
}

// delayedInitialPoll gates Direct.sendMapRequest after it captures Hostinfo
// and releases its mutex, so a newer non-streaming update can finish first.
type delayedInitialPoll struct {
	testing.TB

	captured    chan struct{}
	release     chan struct{}
	captureOnce sync.Once
	releaseOnce sync.Once
}

func (d *delayedInitialPoll) Logf(format string, args ...any) {
	// The client renders its lines before logging them.
	if strings.HasPrefix(fmt.Sprintf(format, args...), "[v1] PollNetMap: stream=true") {
		d.captureOnce.Do(func() {
			close(d.captured)
			<-d.release
		})
	}

	d.TB.Logf(format, args...)
}

func (d *delayedInitialPoll) unblock() {
	d.releaseOnce.Do(func() { close(d.release) })
}

// captureNodeOrder returns node names from a [testcapture.Capture]
// sorted by SaaS node creation time, for deterministic DB ID assignment.
// SaaS elects HA primaries by registration order (first registered wins),
// which correlates with Created timestamp, not with the random snowflake
// node ID.
func captureNodeOrder(t *testing.T, c *testcapture.Capture) []string {
	t.Helper()

	type entry struct {
		name    string
		created time.Time
	}

	var entries []entry

	for name, node := range c.Captures {
		if node.Netmap == nil {
			continue
		}

		created := node.Netmap.SelfNode.Created()
		if created.IsZero() {
			continue
		}

		entries = append(entries, entry{name: name, created: created})
	}

	require.NotEmpty(t, entries, "no captures with SelfNode.Created found")

	slices.SortFunc(entries, func(a, b entry) int {
		return a.created.Compare(b.created)
	})

	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.name
	}

	return names
}

// captureUserNames maps the SaaS emails in capture policies to the user
// names capture topologies give their user-owned nodes.
var captureUserNames = map[string]string{
	"odin@example.com":  "odin",
	"thor@example.org":  "thor",
	"freya@example.com": "freya",
}

// createCaptureUsers creates a headscale user for each capture identity,
// keyed by name.
func createCaptureUsers(t *testing.T, srv *servertest.TestServer) map[string]*types.User {
	t.Helper()

	users := make(map[string]*types.User, len(captureUserNames))
	for _, name := range captureUserNames {
		users[name] = srv.CreateUser(t, name)
	}

	return users
}

// convertCapturePolicy converts a [testcapture.Capture]'s policy for headscale;
// see [convertPolicyEmails].
func convertCapturePolicy(t *testing.T, c *testcapture.Capture) []byte {
	t.Helper()

	return convertPolicyEmails(t, c.TestID, c.Input.FullPolicy)
}

// convertPolicyEmails replaces each SaaS email in policy with the "<name>@"
// form that resolves to the users [createCaptureUsers] creates. Fails the
// test if the policy names a user but none of the known SaaS emails: that
// would mean the capture was regenerated with a new identity and
// captureUserNames needs updating.
func convertPolicyEmails(t *testing.T, testID, policy string) []byte {
	t.Helper()

	s := policy

	substituted := false

	for email, name := range captureUserNames {
		if strings.Contains(s, email) {
			substituted = true
			s = strings.ReplaceAll(s, email, name+"@")
		}
	}

	require.True(
		t,
		substituted || !strings.Contains(s, "@"),
		"%s: no known SaaS email found in policy; update captureUserNames",
		testID,
	)

	return []byte(s)
}

// readStepCapture loads a multi-step capture by name from testdata/steps.
// Step files are read by name, never globbed, so a consumer cannot pick up
// another family's file by accident.
func readStepCapture(t *testing.T, id string) *testcapture.Capture {
	t.Helper()

	c, err := testcapture.Read(filepath.Join("testdata", "steps", id+".hujson"))
	require.NoError(t, err)
	require.NotEmpty(t, c.Steps, "%s: not a step capture", id)

	return c
}

// requireSkipCaptures fails on a skip entry that is not
// <id>/<step>/.../<check> for one of ids, the captures the map's consumers
// replay. Each consumer checks only the entries under its own capture, so
// such an entry would never go stale.
func requireSkipCaptures(t *testing.T, skips map[string]string, ids ...string) {
	t.Helper()

	for k := range skips {
		id, rest, _ := strings.Cut(k, "/")
		assert.True(
			t,
			slices.Contains(ids, id) && strings.Contains(rest, "/"),
			"skip entry %q names no replayed capture and step",
			k,
		)
	}
}

// stepReplay drives a step capture's actions against headscale: policy
// pushes, key mints and revokes, joins, relogins, profile switches,
// restarts, kills, shutdowns, route announcements, logouts, retires and admin
// calls, the last through the v2 API with the bodies SaaS received. Nothing
// is seeded from the capture's end state.
type stepReplay struct {
	c        *testcapture.Capture
	srv      *servertest.TestServer
	admin    *types.User
	users    map[string]*types.User
	apiKey   string
	http     *http.Client
	keys     map[string]string
	clients  map[string]*servertest.TestClient
	hostinfo map[string]*tailcfg.Hostinfo

	// keyIDs, keyTags and keyUsers describe each minted key by label.
	keyIDs   map[string]uint64
	keyTags  map[string][]string
	keyUsers map[string]*types.User

	// oauthIDs and oauthSecrets are the OAuth clients by label, tokens their
	// access tokens and userKeys the API keys of users other than the admin.
	oauthIDs, oauthSecrets, tokens, userKeys map[string]string

	// unmade are the keys SaaS made and headscale refused, as listed.
	unmade map[string]bool

	// answered are the entries of [answerDiffers] the replay reached.
	answered map[string]bool

	// profiles are the login profiles of each client.
	profiles map[string]*clientProfiles

	// keyExpires holds each minted key's SaaS expiry until the replay has
	// expired it; see [stepReplay.expireDueKeys].
	keyExpires map[string]time.Time

	// made holds the ID of every node each machine made, first made first, so
	// a label keeps its device and a deleted one can still be addressed.
	made map[string][]string

	// twins are the clients on a copy of another's state.
	twins map[string]bool

	// refused is why the server refused the last report of a client, where
	// clients share one state.
	refused map[string]error

	// asked is the last expiry a client asked for, askedCut by how much the
	// replay shortened each client's request.
	asked    time.Time
	askedCut map[string]time.Duration

	// expirySet is when each machine's last action that can set an expiry ran.
	expirySet map[string]time.Time

	// waits passes the recorded waits in full, for a replay on a fake clock.
	waits bool

	// clocked runs every action as long after the first step as the recording
	// has it, for a replay on a fake clock, so what expires does so where it did
	// there. started is the time of that step here.
	clocked bool
	started time.Time

	// acting is the node of the action that runs.
	acting atomic.Value

	// stopped are the clients that are down.
	stopped map[string]bool
	// memState lists the nodes whose tailscaled ran with --state=mem:.
	memState map[string]bool

	// runsOn are the restarts, by step and node, that headscale accepts where
	// Tailscale asks for a login.
	runsOn map[string]bool

	// awaitsLogin are the nodes whose restart ended at an auth URL.
	awaitsLogin map[string]bool

	// cutOff are the nodes cut off from the server after a refused login: they send
	// nothing until they ask for a login again.
	cutOff map[string]bool

	// paths, when set, gives each joining client a home DERP and an
	// endpoint, as a running tailscaled reports them.
	paths bool

	// deltaUpdates, when set, joins every client [servertest.WithDeltaUpdates],
	// so it records removals of peers it never held.
	deltaUpdates bool

	// readAPI, when set, replays reads too and keeps headscale's answer to
	// each admin exchange in answers, by action index, instead of failing on
	// a status that differs from SaaS's.
	readAPI bool
	answers map[int]apiAnswer

	// interactive, when set, picks the joins and logins replayed as a login
	// approved by the key's user instead of with the key.
	interactive func(step testcapture.Step, a testcapture.Action) bool
}

// answerDiffers lists, by reason, the requests of a replay that headscale
// answers otherwise than SaaS, and its answer: a status, or whether it accepted
// an asked expiry.
var answerDiffers = map[string]map[string]string{
	noRoles: {
		"node-filter-ask/fa-member POST /users/{user:thor}/role":            "404",
		"node-peers-ask/fd-member POST /users/{user:thor}/role":             "404",
		"node-policy-ask-login/fc-member POST /users/{user:thor}/role":      "404",
		"node-policy-ask-same-key/fe-member POST /users/{user:thor}/role":   "404",
		"node-policy-ask/fb-member POST /users/{user:thor}/role":            "404",
		"node-tags-ask-back-member/tbm-member POST /users/{user:thor}/role": "404",
		"tag-claim/tc-member POST /users/{user:thor}/role":                  "404",
		"tag-gone/tg-member POST /users/{user:thor}/role":                   "404",
		"reauth-wake-tags/wt-member POST /users/{user:thor}/role":           "404",
		"tag-member/tm-member POST /users/{user:thor}/role":                 "404",
		"tag-owner-chain/thor-member POST /users/{user:thor}/role":          "404",
		"tag-tagged/tt-member POST /users/{user:thor}/role":                 "404",
	},
	memberMints: {
		"tag-owner-chain/thor-mint-base POST /tailnet/-/keys":  "200",
		"tag-owner-chain/thor-mint-cyc2 POST /tailnet/-/keys":  "200",
		"tag-owner-chain/thor-mint-dtop POST /tailnet/-/keys":  "200",
		"tag-owner-chain/thor-mint-gmid POST /tailnet/-/keys":  "200",
		"tag-owner-chain/thor-mint-mid POST /tailnet/-/keys":   "200",
		"tag-owner-chain/thor-mint-mixed POST /tailnet/-/keys": "200",
		"tag-owner-chain/thor-mint-other POST /tailnet/-/keys": "200",
		"tag-owner-chain/thor-mint-top POST /tailnet/-/keys":   "200",
	},
	noDNSWrites: {
		"expiry/A-retire POST /tailnet/-/dns/nameservers": "404",
		"expiry/A7-dns POST /tailnet/-/dns/nameservers":   "404",
		"expiry/setup POST /tailnet/-/dns/nameservers":    "404",
		"expiry/setup POST /tailnet/-/dns/preferences":    "404",
	},
	noAddressWrites: {
		"node-name-owner/no-held-address POST /device/{device:no-held}/ip": "404",
	},
	noSettingsWrites: {
		"draw-1005/draw-1005-04-approval-on PATCH /tailnet/-/settings":  "501",
		"draw-1005/draw-1005-08-approval-off PATCH /tailnet/-/settings": "501",
		"draw-1005/draw-1005-09-approval-on PATCH /tailnet/-/settings":  "501",
		"draw-1015/draw-1015-05-approval-on PATCH /tailnet/-/settings":  "501",
		"node-approval/ap-on PATCH /tailnet/-/settings":                 "501",
	},
}

const (
	noRoles = "NO_ROLES: headscale's users have no roles, so its API has no call to " +
		"set one"
	memberMints = "MEMBER_MINTS: SaaS lets a member's API key mint no tagged key; " +
		"headscale has no roles, so any user's does"
	noDNSWrites = "NO_DNS_WRITES: headscale takes DNS from its configuration, not from " +
		"its API"
	noAddressWrites  = "NO_ADDRESS_WRITES: headscale has no API to give a device another address"
	noSettingsWrites = "NO_SETTINGS_WRITES: headscale takes the settings from its " +
		"configuration, not from its API"
	extendRefused = "EXTEND_REFUSED: with the key expiry switched off, or on a tagged " +
		"device, SaaS lets a client ask for a later expiry; headscale refuses " +
		"it"
)

func newStepReplay(
	t *testing.T,
	c *testcapture.Capture,
	opts ...servertest.ServerOption,
) *stepReplay {
	t.Helper()

	srv := servertest.NewServer(t, opts...)
	users := createCaptureUsers(t, srv)

	// SaaS keys and admin calls act as the tailnet's admin.
	admin, ok := users[captureUserNames[c.Tailnet]]
	require.True(t, ok, "%s: tailnet %q is not a capture user", c.TestID, c.Tailnet)

	return &stepReplay{
		c:      c,
		srv:    srv,
		admin:  admin,
		users:  users,
		apiKey: srv.CreateAPIKey(t, admin),
		http: &http.Client{
			Transport: &http.Transport{DialContext: srv.MemNet().Dial},
		},
		keys:     map[string]string{},
		clients:  map[string]*servertest.TestClient{},
		hostinfo: map[string]*tailcfg.Hostinfo{},
		keyIDs:   map[string]uint64{},
		keyTags:  map[string][]string{},
		keyUsers: map[string]*types.User{},
		oauthIDs: map[string]string{},
		tokens:   map[string]string{},
		userKeys: map[string]string{},
		answered: map[string]bool{},
		unmade:   map[string]bool{},
		askedCut: map[string]time.Duration{},

		expirySet: map[string]time.Time{},
		profiles:  map[string]*clientProfiles{},
		stopped:   map[string]bool{},

		oauthSecrets: map[string]string{},

		keyExpires: map[string]time.Time{},
		made:       map[string][]string{},
		memState:   memStateNodes[c.TestID],

		twins:       map[string]bool{},
		refused:     map[string]error{},
		awaitsLogin: map[string]bool{},
		cutOff:      map[string]bool{},
		runsOn:      map[string]bool{},
	}
}

// memStateNodes lists, per capture, the nodes the probe ran with
// --state=mem:, which a join action does not record.
var memStateNodes = map[string]map[string]bool{
	"ephemeral-lifecycle": {"mem": true, "mem-kill": true},
}

// apiAnswer is headscale's answer to one replayed admin exchange.
type apiAnswer struct {
	status int
	body   []byte
}

// apply runs the step's actions in order and returns the logins headscale
// refused, by node. Reads are what consumers compare, so they are skipped
// unless readAPI is set.
//
//nolint:gocyclo // one case for each kind of action
func (r *stepReplay) apply(t *testing.T, step testcapture.Step) map[string]error {
	t.Helper()

	limit := 30 * time.Second
	if r.clocked {
		limit = time.Hour
	}

	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()

	refused := map[string]error{}

	r.awaitRecorded(step.At)
	r.expireDueKeys(t, step.At)

	if r.readAPI {
		r.answers = map[int]apiAnswer{}
	}

	for alias, asked := range step.Register {
		r.cutOff[alias] = r.cutOff[alias] && len(asked) == 0
	}

	for i, a := range step.Actions {
		// A bubble's clock stands still while the server works: what the action
		// before ended "now" is past only once it moves.
		<-time.After(time.Millisecond)
		r.awaitRecorded(step.At.Add(time.Duration(a.OffsetMS) * time.Millisecond))

		switch a.Kind {
		case "join", "relogin", "login", "switch_profile":
			r.awaitsLogin[a.Node], r.stopped[a.Node] = false, false
		}

		r.acting.Store(a.Node)

		if node, ok := setsExpiry(a); ok {
			r.expirySet[node], r.askedCut[node] = time.Now(), 0
		}

		switch a.Kind {
		case "policy":
			require.Equal(
				t,
				http.StatusOK,
				a.Status,
				"%s: replay of a refused policy",
				step.Name,
			)

			// HuJSON bodies are stored as a JSON string.
			policy := string(a.Body)
			if strings.HasPrefix(policy, `"`) {
				require.NoError(t, json.Unmarshal(a.Body, &policy))
			}

			r.setPolicy(t, step.Name, policy)

		case "api":
			r.api(t, step.Name, i, a)

		case "join":
			var approve func(string) error
			if r.interactive != nil && r.interactive(step, a) {
				approve = r.approver(ctx, t, a.Key)
			}

			err := r.join(t, step, a, approve)
			if err != nil {
				refused[a.Node] = err
			}

		case "twin", "moved":
			from, state := a.Args[0], servertest.WithStateOf
			if a.Kind == "moved" {
				state = servertest.WithLoginOf
			}

			r.twins[a.Node] = a.Kind == "twin"
			hi := r.hostinfo[from].Clone()
			r.hostinfo[a.Node] = hi

			cl, err := servertest.TryNewClient(
				t,
				r.srv,
				a.Node,
				servertest.WithUser(r.admin),
				servertest.WithHostinfo(hi.Clone()),
				state(r.clients[from]),
			)
			r.clients[a.Node] = cl
			r.awaitsLogin[a.Node] = err != nil

			if a.Kind == "moved" && err != nil {
				refused[a.Node] = err
			} else if err != nil {
				require.ErrorContains(t, err, unexpectedAuthURL, step.Name)
			}

		case "relogin", "restart":
			r.keepLogin(a.Node)

			if a.Kind == "restart" && a.Key == "" {
				r.restart(ctx, t, step, i)

				continue
			}

			err := r.relogin(ctx, t, step, a)
			if err != nil {
				refused[a.Node] = err
			}

			r.remember(a.Node)

		case "switch_profile":
			cl := r.clients[a.Node]

			switch strings.Join(a.Args, " ") {
			case "new":
				ps := r.keepLogin(a.Node)
				ps.left, ps.current, ps.fresh = ps.current, &clientProfile{}, true

				r.hostinfo[a.Node] = r.hostinfo[a.Node].Clone()
				r.hostinfo[a.Node].RoutableIPs = nil
			case "back":
				ps := r.keepLogin(a.Node)
				same := ps.left == ps.current

				if r.clocked {
					require.Equal(
						t,
						len(step.Register[a.Node]) == 0,
						same,
						"%s: the client had nothing to switch to",
						step.Name,
					)
				}

				if same {
					continue
				}

				ps.left, ps.current, ps.fresh = ps.current, ps.left, false
				login := ps.current.login
				r.hostinfo[a.Node] = ps.current.info

				err := cl.Login(
					ctx,
					login,
					"",
					controlclient.LoginDefault,
					r.hostinfo[a.Node].Clone(),
					nil,
				)
				if err != nil {
					refused[a.Node] = err
					r.awaitsLogin[a.Node] = strings.Contains(
						err.Error(),
						unexpectedAuthURL,
					)
				}
			default:
				t.Fatalf("%s: no replay for switch_profile %q", step.Name, a.Args)
			}

		case "login":
			// A login on a new profile: the machine key stays, the login
			// starts empty.
			hi := r.hostinfo[a.Node]
			hi.Hostname = a.Hostname
			hi.RequestTags = requestTags(a, nil)
			hi = hi.Clone()

			cl := r.clients[a.Node]

			var err error
			if r.interactive != nil && r.interactive(step, a) {
				err = cl.Login(
					ctx,
					persist.Persist{},
					"",
					controlclient.LoginInteractive,
					hi,
					r.approver(ctx, t, a.Key),
				)
			} else {
				// No key: the login ends at an auth URL.
				if a.Key != "" {
					require.Contains(
						t,
						r.keys,
						a.Key,
						"%s: login with unknown key",
						step.Name,
					)
				}

				err = cl.Login(
					ctx,
					persist.Persist{},
					r.keys[a.Key],
					controlclient.LoginDefault,
					hi,
					nil,
				)
			}

			if err != nil {
				refused[a.Node] = err
			}

			r.remember(a.Node)

		case "start", "kill", "shutdown", "logout", "advertise", "set_hostname",
			"break_tcp_conns", "rotate_disco_key", "cli", "disconnect_control", "down", "up", "set_tags":
			r.daemon(ctx, t, step.Name, a)

		case "retire":
			// SaaS stops the daemon and deletes its devices.
			r.clients[a.Node].Disconnect(t)

			if r.twins[a.Node] {
				// The device is that of the client it copies.
				break
			}

			for _, nv := range r.machineNodes(a.Node) {
				require.NoError(
					t,
					r.srv.State().DeleteNode(nv),
					"%s: retire %s",
					step.Name,
					a.Node,
				)
			}

		case "token":
			r.token(t, step.Name, a)

		case "device-order":
			// How the recorded numbers compare: see [stepReplay.recordedIDs].

		case "wait", "barrier":
			// SaaS settle time, and the probe's wait for SaaS to show the
			// step's outcome; consumers hold their checks instead. Only a wait
			// for an asked expiry is real, or for an ephemeral device to be
			// removed: what follows needs it passed.
			d, err := time.ParseDuration(strings.Join(a.Args, ""))
			if err == nil && (r.waits || r.clocked) {
				<-time.After(d)
			} else if err == nil &&
				d > time.Minute && time.Until(r.asked) < time.Minute {
				<-time.After(time.Until(r.asked) + time.Second)
			}

		default:
			t.Fatalf("%s: no replay for action %q", step.Name, a.Kind)
		}
	}

	r.settleProfiles(step)

	return refused
}

// recordedIDs gives every new device the ID it has in the recording. Of several
// devices a login may take both servers choose the one with the lowest ID, and
// Tailscale's are random.
func (r *stepReplay) recordedIDs(t *testing.T) {
	t.Helper()

	made := map[string]int{}

	err := r.srv.State().DB().DB.Callback().Create().Before("gorm:create").
		Register("servertest:recorded_id", func(tx *gorm.DB) {
			node, ok := tx.Statement.Dest.(*types.Node)
			if !ok || node.ID != 0 {
				return
			}

			label, _ := r.acting.Load().(string)
			made[label]++

			if n := made[label]; n > 1 {
				label = fmt.Sprintf("%s#%d", label, n)
			}

			node.ID = types.NodeID(r.c.NodeIDs[label]) //nolint:gosec // never negative
		})
	require.NoError(t, err)
}

// awaitRecorded waits, in a clocked replay, for the time here that at was in the
// recording.
func (r *stepReplay) awaitRecorded(at time.Time) {
	if !r.clocked {
		return
	}

	if r.started.IsZero() {
		r.started = time.Now()
	}

	<-time.After(time.Until(r.started.Add(at.Sub(r.c.Steps[0].At))))
}

// comesBack holds that a client that starts again did, or, where the clock
// tells what expired meanwhile, that it must log in: without a key, or with one
// that SaaS refused too.
func (r *stepReplay) comesBack(
	t *testing.T,
	stepName string,
	a testcapture.Action,
	err error,
) {
	t.Helper()

	r.stopped[a.Node] = false

	i := slices.IndexFunc(r.c.Steps, func(s testcapture.Step) bool {
		return s.Name == stepName
	})

	// The clock tells nothing here, so Tailscale's client must log in too.
	if !r.clocked && a.Kind == "start" && r.asksLogin(r.c.Steps[i], a.Node) {
		require.ErrorContains(t, err, unexpectedAuthURL, stepName)

		r.awaitsLogin[a.Node] = true

		return
	}

	if r.clocked && err != nil {
		if strings.Contains(err.Error(), unexpectedAuthURL) ||
			keyRefusal(err.Error()) &&
				keyRefusal(refusalWords(r.c.Steps[i].Register[a.Node])) {
			r.awaitsLogin[a.Node] = true

			return
		}
	}

	require.NoError(t, err, "%s: %s", stepName, a.Kind)
}

// setsExpiry gives the machine whose device a can give another expiry.
func setsExpiry(a testcapture.Action) (string, bool) {
	switch a.Kind {
	case "join", "relogin", "login", "logout", "shutdown", "cli":
		return a.Node, true
	case "restart":
		return a.Node, a.Key != ""
	case "api":
		rest, ok := strings.CutPrefix(a.Path, "/device/{device:")
		label, _, _ := strings.Cut(rest, "}")
		node, _, _ := strings.Cut(label, "#")

		return node, ok && a.Method == http.MethodPost
	}

	return "", false
}

// join replays a join, the step's action a, as an interactive login approve
// completes when it is set, and returns the error of a join headscale
// refused.
func (r *stepReplay) join(
	t *testing.T,
	step testcapture.Step,
	a testcapture.Action,
	approve func(string) error,
) error {
	t.Helper()

	// The probe joins with its routes, as `tailscale up
	// --advertise-routes` does. An update sent after the join can
	// be overtaken by the stream's first request, which has none.
	hi := &tailcfg.Hostinfo{
		BackendLogID: "servertest-" + a.Node,
		Hostname:     a.Hostname,
		RequestTags:  requestTags(a, nil),
	}
	if len(a.Routes) > 0 {
		hi.RoutableIPs = prefixes(t, a.Routes)
	}

	r.hostinfo[a.Node] = hi

	opts := []servertest.ClientOption{servertest.WithUser(r.admin)}
	if r.memState[a.Node] {
		opts = append(opts, servertest.WithLoginFlags(controlclient.LoginEphemeral))
	}

	if r.deltaUpdates {
		opts = append(opts, servertest.WithDeltaUpdates())
	}

	if r.paths {
		hi.NetInfo = &tailcfg.NetInfo{PreferredDERP: 1}

		opts = append(opts, servertest.WithEndpoints(tailcfg.Endpoint{
			//nolint:gosec // a handful of clients
			Addr: netip.AddrPortFrom(
				netip.MustParseAddr("192.0.2.1"),
				uint16(41641+len(r.clients)),
			),
			Type: tailcfg.EndpointExplicitConf,
		}))
	}

	opts = append(opts, servertest.WithHostinfo(hi.Clone()))

	if approve != nil {
		opts = append(opts, servertest.WithInteractiveLogin(approve))
	} else {
		require.Contains(t, r.keys, a.Key, "%s: join with unknown key", step.Name)
		opts = append(opts, servertest.WithAuthKey(r.keys[a.Key]))
	}

	cl, err := servertest.TryNewClient(t, r.srv, a.Node, opts...)
	r.clients[a.Node] = cl

	if err != nil {
		return err
	}

	r.remember(a.Node)

	return nil
}

// relogin replays a login on a node's current login: `tailscale up`, or a
// restart of a tsnet program, which hands TS_AUTHKEY to its backend on
// every start.
func (r *stepReplay) relogin(
	ctx context.Context,
	t *testing.T,
	step testcapture.Step,
	a testcapture.Action,
) error {
	t.Helper()

	cl := r.clients[a.Node]

	if a.Kind == "restart" {
		require.Contains(t, r.keys, a.Key, "%s: restart with unknown key", step.Name)

		r.hostinfo[a.Node].RequestTags = requestTags(a, r.hostinfo[a.Node].RequestTags)

		return cl.RestartWithKey(ctx, r.keys[a.Key], r.hostinfo[a.Node].Clone())
	}

	// The probe restates hostname, routes and tags on every login: no tags
	// recorded is none asked for.
	hi := r.hostinfo[a.Node].Clone()
	hi.Hostname = a.Hostname
	hi.RoutableIPs = prefixes(t, a.Routes)
	hi.RequestTags = requestTags(a, nil)
	r.hostinfo[a.Node] = hi

	if r.interactive != nil && r.interactive(step, a) {
		return cl.Login(
			ctx,
			cl.Persist(),
			"",
			controlclient.LoginInteractive,
			hi.Clone(),
			r.approver(ctx, t, a.Key),
		)
	}

	// No key: `tailscale up --advertise-tags` on a running node.
	if a.Key != "" {
		require.Contains(t, r.keys, a.Key, "%s: relogin with unknown key", step.Name)
	}

	return cl.Relogin(ctx, r.keys[a.Key], a.Force, hi.Clone())
}

// restart replays the step's action i, a daemon's restart without a key.
func (r *stepReplay) restart(
	ctx context.Context,
	t *testing.T,
	step testcapture.Step,
	i int,
) {
	t.Helper()

	a := step.Actions[i]
	again := slices.ContainsFunc(
		step.Actions[i+1:],
		func(b testcapture.Action) bool { return b.Node == a.Node },
	)

	// The state is the step's last, so of a login after this one too, or of a
	// restart that asked for tags the node may not have.
	if !again && r.asksLogin(step, a.Node) {
		r.restartLoggedOut(ctx, t, step.Name, a.Node)

		return
	}

	// Refused, the client asks again until it is stopped.
	if !again && stillAsks(step) && registerOutcome(step.Register[a.Node]) == "refused" {
		require.Error(t, r.startAgain(ctx, a.Node), step.Name)

		r.awaitsLogin[a.Node] = true

		return
	}

	r.daemon(ctx, t, step.Name, a)

	// Tailscale had answered the restart before the step's next login; a
	// login at once would cancel its stream.
	if again {
		cl := r.clients[a.Node]

		require.Eventually(
			t,
			func() bool { return cl.Netmap() != nil },
			10*time.Second,
			10*time.Millisecond,
			"%s: no map after the restart",
			step.Name,
		)
	}
}

// asksLogin reports whether headscale must ask a client that comes back in step to
// log in, as Tailscale did.
func (r *stepReplay) asksLogin(step testcapture.Step, node string) bool {
	return !r.runsOn[step.Name+"/"+node] &&
		step.Captures[node].BackendState == "NeedsLogin" &&
		registerOutcome(step.Register[node]) != "accepted"
}

// silentUp reports whether node, brought up in the named step, asked the server for
// nothing, as it still needs a login or was cut off.
func (r *stepReplay) silentUp(stepName, node string) bool {
	i := slices.IndexFunc(r.c.Steps, func(s testcapture.Step) bool {
		return s.Name == stepName
	})
	step := r.c.Steps[i]

	return len(step.Register[node]) == 0 &&
		(step.Captures[node].BackendState == "NeedsLogin" || r.cutOff[node])
}

// unexpectedAuthURL starts the error of a [servertest.TestClient] login that
// ended at an auth URL nobody opens.
const unexpectedAuthURL = "unexpected auth URL"

// restartLoggedOut restarts an expired or deleted node: its daemon comes back
// to an auth URL and reports nothing until someone logs it in.
func (r *stepReplay) restartLoggedOut(
	ctx context.Context,
	t *testing.T,
	stepName, alias string,
) {
	t.Helper()

	require.ErrorContains(t, r.startAgain(ctx, alias), unexpectedAuthURL, stepName)

	r.awaitsLogin[alias] = true
}

// daemon replays what a node's tailscaled or its CLI did.
func (r *stepReplay) daemon(
	ctx context.Context,
	t *testing.T,
	stepName string,
	a testcapture.Action,
) {
	t.Helper()

	cl := r.clients[a.Node]
	args := strings.Join(a.Args, " ")
	answer := func(refused bool) string {
		if refused {
			return "refused"
		}

		return "accepted"
	}

	switch {
	case a.Kind == "restart" || a.Kind == "start":
		// start follows a kill: the daemon comes back on its state.
		r.comesBack(t, stepName, a, r.startAgain(ctx, a.Node))

	case a.Kind == "kill", a.Kind == "disconnect_control",
		a.Kind == "shutdown" && !r.memState[a.Node]:
		// disconnect_control stops a refused login's retries; the next login
		// starts a new control client, as every replayed login does.
		cl.Disconnect(t)

		r.cutOff[a.Node] = a.Kind == "disconnect_control"

	case a.Kind == "shutdown", a.Kind == "logout", a.Kind == "cli" && args == "logout":
		// tailscaled logs out on shutdown only with in-memory state.
		err := cl.LogoutAndDisconnect(ctx)
		r.sameAnswer(
			t,
			stepName,
			a,
			answer(a.Exit != nil && *a.Exit != 0),
			answer(err != nil),
			fmt.Append(nil, err),
		)

	case a.Kind == "advertise":
		r.announce(ctx, t, a.Node, a.Routes)

	case a.Kind == "set_hostname":
		r.hostinfo[a.Node].Hostname = a.Hostname
		r.sendHostinfo(ctx, t, a.Node)

	case a.Kind == "set_tags":
		r.hostinfo[a.Node].RequestTags = requestTags(a, nil)
		r.sendHostinfo(ctx, t, a.Node)

	case args == "set --ssh":
		r.hostinfo[a.Node].SSH_HostKeys = []string{"ssh-ed25519 replay"}
		r.sendHostinfo(ctx, t, a.Node)

	case a.Kind == "break_tcp_conns":
		// The client polls again under the same key.
		require.NoError(t, cl.RestartPoll(ctx), "%s: reconnect", stepName)

	case a.Kind == "rotate_disco_key":
		require.NoError(t, cl.RotateDisco(ctx), "%s: disco rotation", stepName)

	case strings.HasPrefix(args, "debug set-expire --in="):
		d, err := time.ParseDuration(strings.TrimPrefix(args, "debug set-expire --in="))
		require.NoError(t, err, "%s: set-expire duration", stepName)

		// shortcut: the replay asks for at most setExpireLifetime, so the
		// wait that follows need not be real; a check of the exact expiry
		// would need the full duration.
		if d < time.Hour && !r.clocked {
			r.askedCut[a.Node] = max(d-setExpireLifetime, 0)
			d = min(d, setExpireLifetime)
		}

		r.asked = time.Now().Add(d)

		err = cl.SetExpirySooner(ctx, r.asked)

		require.NotNil(t, a.Exit, "%s: set-expire without its exit status", stepName)
		want, got := answer(*a.Exit != 0), answer(err != nil)
		r.sameAnswer(t, stepName, a, want, got, fmt.Append(nil, err))

	case strings.HasPrefix(args, "set --hostname="):
		r.hostinfo[a.Node].Hostname = strings.TrimPrefix(args, "set --hostname=")
		r.sendHostinfo(ctx, t, a.Node)

	case a.Kind == "cli" && strings.HasPrefix(args, "ping "):
		// A reachability probe changes nothing; the harness has no data
		// plane, and the peer's netmap checks judge what it showed.

	case a.Kind == "down", a.Kind == "cli" && args == "down":
		cl.Disconnect(t)

		r.stopped[a.Node] = true

	case a.Kind == "up" && r.silentUp(stepName, a.Node):
		// A client that no login let in has no node key to register again on.

	case a.Kind == "up", a.Kind == "cli" && args == "up":
		// tailscaled registers again on its node key, then polls.
		r.comesBack(t, stepName, a, cl.ReloginAndPoll(ctx))

	default:
		t.Fatalf("%s: no replay for %s %q", stepName, a.Kind, a.Args)
	}
}

// setExpireLifetime bounds the key lifetime a replayed
// `tailscale debug set-expire` asks for.
const setExpireLifetime = 5 * time.Second

// expireDueKeys expires each minted key whose SaaS expiry passed before at,
// so a step taken after a key's lifetime finds it expired, as SaaS did,
// without the replay waiting.
func (r *stepReplay) expireDueKeys(t *testing.T, at time.Time) {
	t.Helper()

	for label, exp := range r.keyExpires {
		if exp.Before(at) {
			require.NoError(
				t,
				r.srv.State().ExpirePreAuthKey(r.keyIDs[label]),
				"expire key %s",
				label,
			)
			delete(r.keyExpires, label)
		}
	}
}

// remember records the nodes alias's machine made since the last call.
func (r *stepReplay) remember(alias string) {
	for _, nv := range r.machineNodes(alias) {
		if !slices.Contains(r.made[alias], nv.StringID()) {
			r.made[alias] = append(r.made[alias], nv.StringID())
		}
	}
}

// v2Path maps a SaaS API path onto headscale's v2 API, and its device and
// key labels onto the replay's IDs. {device:x} is the first device x's
// machine made and {device:x#2} the second, deleted or not. It reports false
// for a label the replay never created.
func (r *stepReplay) v2Path(path string) (string, bool) {
	if rest, ok := strings.CutPrefix(path, "/device/{device:"); ok {
		label, tail, closed := strings.Cut(rest, "}")
		alias, nth, numbered := strings.Cut(label, "#")
		r.remember(alias)

		n := 1
		if numbered {
			n, _ = strconv.Atoi(nth)
		}

		if !closed || n < 1 || n > len(r.made[alias]) {
			return "", false
		}

		return "/api/v2/device/" + r.made[alias][n-1] + tail, true
	}

	if rest, ok := strings.CutPrefix(path, "/tailnet/-/keys/{client:"); ok {
		label, tail, _ := strings.Cut(rest, "}")
		id, ok := r.oauthIDs[label]

		return "/api/v2/tailnet/-/keys/" + id + tail, ok
	}

	if rest, ok := strings.CutPrefix(path, "/tailnet/-/keys/{key:"); ok {
		label, tail, _ := strings.Cut(rest, "}")
		id, ok := r.keyIDs[label]

		return "/api/v2/tailnet/-/keys/" + strconv.FormatUint(id, 10) + tail, ok
	}

	return "/api/v2" + path, true
}

// requestTags is the Hostinfo.RequestTags a login sends: the action's when
// it set them, else the ones the node sent last.
func requestTags(a testcapture.Action, last []string) []string {
	if a.RequestTags == nil {
		return last
	}

	// As the client sends them: in order, each once.
	return slices.Compact(slices.Sorted(slices.Values(*a.RequestTags)))
}

// approver completes an interactive login as the user who owns key.
func (r *stepReplay) approver(
	ctx context.Context,
	t *testing.T,
	key string,
) func(string) error {
	t.Helper()

	user, ok := r.keyUsers[key]
	require.True(t, ok, "interactive login for unknown key %s", key)
	require.Empty(t, r.keyTags[key], "interactive login for tagged key %s", key)

	return func(authID string) error {
		return r.srv.ApproveAuth(ctx, authID, user.Name)
	}
}

func (r *stepReplay) setPolicy(t *testing.T, stepName, policy string) {
	t.Helper()

	policy = adminPolicy(r.c.Tailnet, policy)
	if slices.Contains(askCompatTests, r.c.TestID) {
		policy = r.withReplayAddrs(policy)
		policy = strings.ReplaceAll(policy, memberApprover, ownApprover)
	}

	changed, err := r.srv.State().SetPolicy(convertPolicyEmails(t, r.c.TestID, policy))
	require.NoError(t, err, "%s: policy", stepName)

	if changed {
		_, err = r.srv.State().ReloadPolicy()
		require.NoError(t, err)
	}
}

// api replays one API exchange, the i-th action of its step, through the v2 API
// as recorded. A policy goes to State, as its users get other names. Reads are
// replayed only with readAPI.
func (r *stepReplay) api(t *testing.T, stepName string, i int, a testcapture.Action) {
	t.Helper()

	switch {
	case a.Method == http.MethodGet:
		if !r.readAPI {
			return
		}

		if path, ok := r.v2Path(a.Path); ok {
			r.exchange(t, stepName, i, a, path)
		}

	case a.Method == http.MethodPost && a.Path == "/tailnet/-/acl":
		require.Equal(
			t,
			http.StatusOK,
			a.Status,
			"%s: replay of a refused policy",
			stepName,
		)
		r.setPolicy(t, stepName, string(a.Body))

	case a.Method == http.MethodPost && a.Path == "/tailnet/-/keys":
		r.mint(t, stepName, a)

	case r.unmade[path.Base(a.Path)]:

	default:
		path, ok := r.v2Path(a.Path)
		require.True(t, ok, "%s: %s names nothing the replay made", stepName, a.Path)

		if r.exchange(t, stepName, i, a, path) || a.Status != http.StatusOK {
			return
		}

		// Headscale refused what SaaS did, as [answerDiffers] has it. The
		// change is made another way where there is one, so what follows
		// starts from the same state.
		switch {
		case strings.HasSuffix(a.Path, "/routes"):
			status, resp := r.send(t, a, path, []byte(`{"routes":[]}`))
			require.Equal(t, http.StatusOK, status, "%s: %s", stepName, resp)

		case a.Path == "/tailnet/-/settings":
			var body struct {
				DevicesApprovalOn *bool `json:"devicesApprovalOn"`
			}
			require.NoError(t, json.Unmarshal(a.Body, &body))
			require.NotNil(
				t,
				body.DevicesApprovalOn,
				"%s: no replay for %s",
				stepName,
				a.Body,
			)
			r.srv.State().SetDeviceApprovalForTesting(*body.DevicesApprovalOn)
		}
	}
}

// mint replays the creation of an auth key or an OAuth client.
func (r *stepReplay) mint(t *testing.T, stepName string, a testcapture.Action) {
	t.Helper()

	status, resp := r.send(t, a, "/api/v2"+a.Path, a.Body)
	if !r.sameAnswer(
		t,
		stepName,
		a,
		strconv.Itoa(a.Status),
		strconv.Itoa(status),
		resp,
	) ||
		status != http.StatusOK {
		r.unmade["{key:"+a.Key+"}"] = a.Status == http.StatusOK

		return
	}

	var made struct {
		ID, Key, KeyType string
	}
	require.NoError(t, json.Unmarshal(resp, &made), "%s: %s", stepName, a.Key)

	if made.KeyType == "client" {
		r.oauthIDs[a.Client], r.oauthSecrets[a.Client] = made.ID, made.Key

		return
	}

	var body struct {
		Capabilities struct {
			Devices struct {
				Create struct{ Tags []string }
			}
		}
	}
	require.NoError(t, json.Unmarshal(a.Body, &body), "%s: key body", stepName)

	id, err := strconv.ParseUint(made.ID, 10, 64)
	require.NoError(t, err, "%s: key %s", stepName, a.Key)

	r.keys[a.Key] = made.Key
	r.keyIDs[a.Key] = id
	r.keyTags[a.Key] = body.Capabilities.Devices.Create.Tags

	if user := r.principalUser(t, a); user != nil {
		r.keyUsers[a.Key] = user
	}

	var minted struct {
		Expires time.Time `json:"expires"`
	}
	if json.Unmarshal(a.Response, &minted) == nil && !minted.Expires.IsZero() {
		r.keyExpires[a.Key] = minted.Expires
	}
}

// principalUser is the user who sent a, or nil for an OAuth client's token.
// The admin is the tailnet's owner.
func (r *stepReplay) principalUser(t *testing.T, a testcapture.Action) *types.User {
	t.Helper()

	if strings.HasPrefix(a.Principal, "token:") {
		return nil
	}

	name, ok := strings.CutPrefix(a.Principal, "user:")
	if !ok {
		return r.admin
	}

	require.Contains(t, r.users, name, "request of an unknown user")

	return r.users[name]
}

// token replays an OAuth client's request for an access token.
func (r *stepReplay) token(t *testing.T, stepName string, a testcapture.Action) {
	t.Helper()

	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {r.oauthIDs[a.Client]},
		"client_secret": {r.oauthSecrets[a.Client]},
	}
	if a.Scope != nil {
		form.Set("scope", *a.Scope)
	}

	if a.RequestTags != nil {
		form.Set("tags", strings.Join(*a.RequestTags, " "))
	}

	req, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		r.srv.URL+"/api/v2/oauth/token",
		strings.NewReader(form.Encode()),
	)
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := r.http.Do(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	out, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	want, got := strconv.Itoa(a.Status), strconv.Itoa(resp.StatusCode)
	if !r.sameAnswer(t, stepName, a, want, got, out) || resp.StatusCode != http.StatusOK {
		return
	}

	var made struct {
		AccessToken string `json:"access_token"`
	}
	require.NoError(t, json.Unmarshal(out, &made))
	r.tokens["token:"+a.Client] = made.AccessToken
}

// sameAnswer reports whether headscale answered a as SaaS did. An answer that
// differs must be the one [answerDiffers] lists.
func (r *stepReplay) sameAnswer(
	t *testing.T,
	stepName string,
	a testcapture.Action,
	want, got string,
	detail []byte,
) bool {
	t.Helper()

	what := a.Method + " " + a.Path
	if a.Kind != "api" {
		what = a.Kind + " " + a.Node + a.Client
	}

	key := r.c.TestID + "/" + stepName + " " + what

	for reason, answers := range answerDiffers {
		if listed, ok := answers[key]; ok && r.applies(reason) {
			r.answered[key] = true

			assert.NotEqual(t, want, got, "answers as SaaS; delete the entry %q", key)

			want = listed

			break
		}
	}

	assert.Equal(t, want, got, "%s: %s", key, detail)

	if want == got && !r.answered[key] && a.Status >= http.StatusBadRequest {
		var hs, saas struct {
			Message string `json:"message"`
			OAuth   string `json:"error_description"`
		}

		_, _ = json.Unmarshal(detail, &hs), json.Unmarshal(a.Response, &saas)
		assert.Equal(
			t,
			saas.Message,
			cmp.Or(hs.Message, hs.OAuth),
			"%s: refusal text",
			key,
		)
	}

	return !r.answered[key]
}

// applies reports whether a reason of [answerDiffers] holds in this replay:
// without an auth key headscale does not drop an asked expiry.
func (r *stepReplay) applies(reason string) bool {
	return true
}

// requireAnswered fails on an entry of [answerDiffers] the replay never reached.
func (r *stepReplay) requireAnswered(t *testing.T) {
	t.Helper()

	for reason, answers := range answerDiffers {
		for key := range answers {
			if strings.HasPrefix(key, r.c.TestID+"/") && !r.answered[key] &&
				r.applies(reason) {
				t.Errorf("entry %q names no request", key)
			}
		}
	}
}

// exchange sends a's request to headscale at path. With readAPI the answer
// is kept for the consumer; otherwise it must be SaaS's, which it reports, or
// the one [answerDiffers] lists.
func (r *stepReplay) exchange(
	t *testing.T,
	stepName string,
	i int,
	a testcapture.Action,
	path string,
) bool {
	t.Helper()

	status, resp := r.send(t, a, path, a.Body)
	if r.readAPI {
		r.answers[i] = apiAnswer{status: status, body: resp}

		return status == a.Status
	}

	return r.sameAnswer(
		t,
		stepName,
		a,
		strconv.Itoa(a.Status),
		strconv.Itoa(status),
		resp,
	)
}

// call sends one v2 API request as the admin.
func (r *stepReplay) call(t *testing.T, method, path string) (int, []byte) {
	t.Helper()

	return r.send(t, testcapture.Action{Method: method}, path, nil)
}

// send sends a to path with body, by the credential of its principal.
func (r *stepReplay) send(
	t *testing.T,
	a testcapture.Action,
	path string,
	body []byte,
) (int, []byte) {
	t.Helper()

	// A body that is no JSON is stored as a JSON string, an empty one as "".
	if bytes.HasPrefix(body, []byte(`"`)) {
		var text string
		require.NoError(t, json.Unmarshal(body, &text))

		body = []byte(text)
	}

	bearer := r.apiKey
	if user := r.principalUser(t, a); user == nil {
		bearer = r.tokens[a.Principal]
	} else if user != r.admin {
		if r.userKeys[user.Name] == "" {
			r.userKeys[user.Name] = r.srv.CreateAPIKey(t, user)
		}

		bearer = r.userKeys[user.Name]
	}

	req, err := http.NewRequestWithContext(
		context.Background(),
		a.Method,
		r.srv.URL+path,
		bytes.NewReader(body),
	)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")

	resp, err := r.http.Do(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	out, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	return resp.StatusCode, out
}

// machineNodes lists the nodes alias's machine holds now, first made first.
func (r *stepReplay) machineNodes(alias string) []types.NodeView {
	cl, ok := r.clients[alias]
	if !ok {
		return nil
	}

	// Not by the store's machine index, which has one node for each owner.
	var nodes []types.NodeView

	// Derived once: every check asks at every tick.
	machine := cl.MachineKey()

	for _, nv := range r.srv.State().ListNodes().All() {
		if nv.MachineKey() == machine {
			nodes = append(nodes, nv)
		}
	}

	slices.SortFunc(nodes, func(a, b types.NodeView) int {
		return cmp.Or(
			a.CreatedAt().Compare(b.CreatedAt()),
			cmp.Compare(a.ID(), b.ID()),
		)
	})

	return nodes
}

// node is the one node alias's machine holds now.
func (r *stepReplay) node(t *testing.T, alias string) types.NodeView {
	t.Helper()

	nodes := r.machineNodes(alias)
	require.Len(t, nodes, 1, "%s: nodes on its machine", alias)

	return nodes[0]
}

// waitSession holds a join, kill or start until headscale shows the node's
// session up or gone, and a join's routes approved, as the probe waited for
// the device's control connection. A join's poll starts in the background,
// and the election keeps the router that came online first.
func (r *stepReplay) waitSession(t *testing.T, stepName string, a testcapture.Action) {
	t.Helper()

	if a.Kind != "join" && a.Kind != "kill" && a.Kind != "start" {
		return
	}

	want := a.Kind != "kill"
	routes := prefixes(t, a.Routes)

	require.Eventuallyf(t, func() bool {
		nodes := r.machineNodes(a.Node)
		if len(nodes) != 1 {
			return false
		}

		online := nodes[0].IsOnline()
		approved := nodes[0].AllApprovedRoutes()

		return online.Valid() && online.Get() == want &&
			!slices.ContainsFunc(
				routes,
				func(p netip.Prefix) bool { return !slices.Contains(approved, p) },
			)
	}, 30*time.Second, 50*time.Millisecond, "%s: %s %s", stepName, a.Kind, a.Node)
}

// saasAlias is the capture alias of SaaS node id.
func (r *stepReplay) saasAlias(id tailcfg.NodeID) (string, bool) {
	for alias, saasID := range r.c.NodeIDs {
		if saasID == id {
			return alias, true
		}
	}

	return "", false
}

// hsAlias is the alias whose machine holds node id, or last held it: a
// deleted node a client still lists must count, as saasAlias counts it.
func (r *stepReplay) hsAlias(id tailcfg.NodeID) (string, bool) {
	for alias := range r.clients {
		for _, nv := range r.machineNodes(alias) {
			if nv.ID().NodeID() == id {
				return alias, true
			}
		}
	}

	for alias, made := range r.made {
		if slices.Contains(made, strconv.FormatInt(int64(id), 10)) {
			return alias, true
		}
	}

	return "", false
}

// peerAliases names the peers in nm that alias resolves.
func peerAliases(
	nm *netmap.NetworkMap,
	alias func(tailcfg.NodeID) (string, bool),
) string {
	if nm == nil {
		return "no netmap"
	}

	var out []string

	for _, p := range nm.Peers {
		if name, ok := alias(p.ID()); ok {
			out = append(out, name)
		}
	}

	return sortedStrings(out)
}

func (r *stepReplay) announce(
	ctx context.Context,
	t *testing.T,
	alias string,
	routes []string,
) {
	t.Helper()

	r.hostinfo[alias].RoutableIPs = prefixes(t, routes)
	r.sendHostinfo(ctx, t, alias)
}

func (r *stepReplay) sendHostinfo(ctx context.Context, t *testing.T, alias string) {
	t.Helper()

	if r.awaitsLogin[alias] || r.cutOff[alias] {
		return
	}

	cl := r.clients[alias]
	cl.Direct().SetHostinfo(r.hostinfo[alias].Clone())

	err := cl.Direct().SendUpdate(ctx)
	if len(r.twins) > 0 {
		r.refused[alias] = err

		return
	}

	require.NoError(t, err, "%s: hostinfo update", alias)
}

// deviceAlias extracts x from a "/device/{device:x}/..." path.
func deviceAlias(t *testing.T, path string) string {
	t.Helper()

	rest, ok := strings.CutPrefix(path, "/device/{device:")
	alias, _, found := strings.Cut(rest, "}")
	require.True(t, ok && found, "no device label in %q", path)

	return alias
}

func prefixes(t *testing.T, routes []string) []netip.Prefix {
	t.Helper()

	out := make([]netip.Prefix, 0, len(routes))
	for _, r := range routes {
		out = append(out, netip.MustParsePrefix(r))
	}

	return out
}
