package servertest_test

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
)

// haPropClient bundles a TestClient with the node ID and route it
// advertises. The property test mutates connection state through
// these handles and inspects the resulting NodeStore snapshot.
type haPropClient struct {
	tc    *servertest.TestClient
	id    types.NodeID
	name  string
	route netip.Prefix
	// connected mirrors the prober's view (Hub.IsConnected).
	// Tracked alongside the runtime read so anti-flap invariants can
	// reason about the candidate set the prober actually evaluates.
	connected bool
	// freshSinceReconnect is true between a successful Reconnect and
	// the prober's second observation of the new SessionEpoch — the
	// window in which the session-stability guard must defer instead
	// of installing an Unhealthy bit. Reset by the first ProberTick
	// that runs against the new session; cleared on Disconnect.
	freshSinceReconnect bool
}

// checkTB embeds *testing.T to satisfy testing.TB (which requires an
// unexported method only the testing package can provide) while
// collecting Cleanup functions in a local LIFO stack. runCleanups()
// runs them when the rapid check body exits so each check's resources
// are released immediately, not at the outer test's teardown — which
// would otherwise accumulate hundreds of servers and tens of thousands
// of goroutines across a 300-check run.
//
// Fatal/Fatalf still call through to *testing.T and fail the outer
// test. Inside a rapid check use rt.Fatalf instead so rapid can shrink
// the failing op sequence.
type checkTB struct {
	*testing.T

	mu       sync.Mutex
	cleanups []func()
}

func (c *checkTB) Cleanup(fn func()) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.cleanups = append(c.cleanups, fn)
}

func (c *checkTB) runCleanups() {
	c.mu.Lock()
	cs := c.cleanups
	c.cleanups = nil
	c.mu.Unlock()

	for _, v := range slices.Backward(cs) {
		v()
	}
}

// haReadvertise pushes hostinfo + approved routes again. Called after
// every Reconnect so the new poll session re-publishes the prefix. The
// controlclient.Direct carries the SetHostinfo state across
// re-registration, but pushing again removes a race where the test
// inspects PrimaryRoutes before the initial map of the new session
// landed.
func haReadvertise(
	tb testing.TB,
	srv *servertest.TestServer,
	c *haPropClient,
) {
	tb.Helper()

	c.tc.Direct().SetHostinfo(&tailcfg.Hostinfo{
		BackendLogID: "servertest-" + c.name,
		Hostname:     c.name,
		RoutableIPs:  []netip.Prefix{c.route},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_ = c.tc.Direct().SendUpdate(ctx)

	_, err := srv.State().SetApprovedRoutes(c.id, []netip.Prefix{c.route})
	require.NoError(tb, err)
}

// haReconnect starts a new poll session for c through restart and waits
// until the server has admitted it. The hub can still hold the ended
// session, so only a new SessionEpoch says the new one began.
func haReconnect(
	srv *servertest.TestServer,
	c *haPropClient,
	restart func() error,
) error {
	before, _ := srv.State().GetNodeByID(c.id)

	err := restart()
	if err != nil {
		return err
	}

	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		nv, ok := srv.State().GetNodeByID(c.id)
		if ok && nv.SessionEpoch() > before.SessionEpoch() &&
			srv.App.MapHub().IsConnected(c.id) {
			return nil
		}

		<-tick.C
	}

	//nolint:err113
	return fmt.Errorf("reconnect: server admitted no new session for %s", c.name)
}

// readPrimaries builds the prefix→owner map by inverting
// State.GetNodePrimaryRoutes for every client in the fleet. The State
// API does not expose the raw snapshot map directly; iterating the
// known clients reconstructs it without poking at NodeStore internals.
// Any inconsistency between routes and isPrimaryRoute surfaces as a
// duplicate ownership claim and trips invariant 4.
func readPrimaries(
	rt *rapid.T,
	srv *servertest.TestServer,
	clients []*haPropClient,
) map[netip.Prefix]types.NodeID {
	rt.Helper()

	out := make(map[netip.Prefix]types.NodeID)

	for _, c := range clients {
		for _, p := range srv.State().GetNodePrimaryRoutes(c.id) {
			if prev, ok := out[p]; ok {
				rt.Fatalf(
					"prefix %s has two owners: %d and %d "+
						"(GetNodePrimaryRoutes claimed both)",
					p,
					prev,
					c.id,
				)
			}

			out[p] = c.id
		}
	}

	return out
}

// checkHAInvariants walks every prefix → primary mapping in the live
// snapshot and asserts the six properties documented in the test
// header. prevPrimaries is the snapshot taken before the just-applied
// op, the primary that keeps a prefix while no router is available.
//
//nolint:gocyclo // invariant checker over several independent properties
func checkHAInvariants(
	rt *rapid.T,
	srv *servertest.TestServer,
	clients []*haPropClient,
	prevPrimaries map[netip.Prefix]types.NodeID,
) {
	rt.Helper()

	st := srv.State()
	primaries := readPrimaries(rt, srv, clients)

	// Collect every prefix advertised by the fleet so the no-router
	// check can iterate them, even prefixes with zero current
	// advertisers.
	prefixSet := make(map[netip.Prefix]struct{})
	for _, c := range clients {
		prefixSet[c.route] = struct{}{}
	}

	// Build the candidate set per prefix from state: a node is a
	// candidate when it is IsOnline=true and AllApprovedRoutes contains
	// the prefix. This is exactly the input to electPrimaryRoutes; the
	// prober's Hub.IsConnected view is a separate gate the
	// prober consults before dispatching a probe, not part of the
	// election input.
	// approversByPrefix also holds the offline routers, which keep a
	// prefix while no candidate can serve it.
	advertisersByPrefix := make(map[netip.Prefix][]types.NodeID)
	approversByPrefix := make(map[netip.Prefix][]types.NodeID)

	for _, c := range clients {
		nv, ok := st.GetNodeByID(c.id)
		if !ok || !nv.Valid() {
			continue
		}

		online, known := nv.IsOnline().GetOk()

		for _, p := range nv.AllApprovedRoutes() {
			if p != c.route {
				continue
			}

			approversByPrefix[p] = append(approversByPrefix[p], c.id)

			if known && online {
				advertisersByPrefix[p] = append(advertisersByPrefix[p], c.id)
			}
		}
	}

	// Invariant 4: isPrimaryRoute must be consistent with routes.
	for prefix, owner := range primaries {
		got := srv.State().GetNodePrimaryRoutes(owner)
		if !slices.Contains(got, prefix) {
			rt.Fatalf(
				"prefix %s primary=%d but GetNodePrimaryRoutes(%d)=%v missing it",
				prefix,
				owner,
				owner,
				got,
			)
		}
	}

	for prefix, owner := range primaries {
		nv, ok := st.GetNodeByID(owner)
		if !ok || !nv.Valid() {
			rt.Fatalf("prefix %s primary %d missing from NodeStore", prefix, owner)
		}

		// Invariant 1: primary IsOnline in the NodeStore view while any
		// candidate is healthy. state.Disconnect's 15s grace can leave a
		// recently-disconnected node with IsOnline=true; the structural
		// rule still requires the bit before the snapshot may keep it as
		// primary over a healthy candidate.
		healthyCandidate := slices.ContainsFunc(
			advertisersByPrefix[prefix],
			st.IsNodeHealthy,
		)

		online, known := nv.IsOnline().GetOk()
		if (!known || !online) && healthyCandidate {
			rt.Fatalf(
				"prefix %s primary %d is not online (IsOnline=%v known=%v) "+
					"but %v has a healthy candidate",
				prefix,
				owner,
				online,
				known,
				advertisersByPrefix[prefix],
			)
		}

		// Invariant 2: primary advertises the prefix and, while any
		// candidate is healthy, is among the snapshot's candidate set.
		approved := nv.AllApprovedRoutes()
		if !slices.Contains(approved, prefix) {
			rt.Fatalf(
				"prefix %s primary %d does not advertise it (approved=%v)",
				prefix,
				owner,
				approved,
			)
		}

		if healthyCandidate && !slices.Contains(advertisersByPrefix[prefix], owner) {
			rt.Fatalf(
				"prefix %s primary %d not in advertiser set %v",
				prefix,
				owner,
				advertisersByPrefix[prefix],
			)
		}

		// Invariant 5 (oldest session): no healthy online candidate
		// opened its control session before the primary's. A router
		// that reconnects joins as a standby; one that keeps its
		// session wins again once healthy.
		for _, c := range advertisersByPrefix[prefix] {
			cv, _ := st.GetNodeByID(c)
			if st.IsNodeHealthy(c) && cv.SessionStart().Before(nv.SessionStart()) {
				rt.Fatalf(
					"prefix %s primary %d holds it over %d, whose session is older",
					prefix,
					owner,
					c,
				)
			}
		}
	}

	// Invariant 6 (no router available): with no healthy online
	// candidate the prefix stays mapped. The previous primary keeps it
	// while it still approves the prefix; otherwise the primary must be
	// a router the prober has not declared unreachable, or there is none.
	for prefix := range prefixSet {
		owner, hasPrimary := primaries[prefix]
		candidates := advertisersByPrefix[prefix]
		anyHealthy := slices.ContainsFunc(candidates, st.IsNodeHealthy)

		// Healthy preference: a primary should not be unhealthy when a
		// healthy candidate exists. Asserting this through the real
		// prober → State → NodeStore seam catches any divergence the
		// unit-level model would miss.
		if hasPrimary && anyHealthy && !st.IsNodeHealthy(owner) {
			rt.Fatalf(
				"prefix %s primary %d unhealthy but %v has a healthy candidate",
				prefix,
				owner,
				candidates,
			)
		}

		if anyHealthy {
			continue
		}

		prevOwner, hadPrev := prevPrimaries[prefix]
		prevStillApproves := hadPrev &&
			slices.Contains(approversByPrefix[prefix], prevOwner)

		if prevStillApproves && owner != prevOwner {
			rt.Fatalf(
				"prefix %s with no router available elected %d, "+
					"but prev primary %d still approves it",
				prefix,
				owner,
				prevOwner,
			)
		}

		selectedReplacement := !prevStillApproves && hasPrimary && owner != prevOwner
		if selectedReplacement && !st.IsNodeHealthy(owner) {
			rt.Fatalf(
				"prefix %s with no router available moved to %d, "+
					"which the prober declared unreachable",
				prefix,
				owner,
			)
		}
	}
}

// snapshotPrimaries returns a defensive copy of the live primary
// route map so the caller can compare to a later snapshot without
// aliasing. Inverts GetNodePrimaryRoutes since State does not expose
// the raw snapshot map.
func snapshotPrimaries(
	rt *rapid.T,
	srv *servertest.TestServer,
	clients []*haPropClient,
) map[netip.Prefix]types.NodeID {
	return readPrimaries(rt, srv, clients)
}

// TestRapidHAProber drives a real Headscale TestServer with a small
// fleet of HA-route-advertising clients through a randomised sequence
// of connect / disconnect / reconnect / prober-tick operations and
// asserts that the live PrimaryRoutes() snapshot honours every HA
// invariant after each step.
//
// Coverage versus the unit-level primaries property test:
//
//   - This test exercises the FULL seam: real prober → real Hub.Ping
//     dispatch → real responseCh handling → State.BatchSetNodeHealth
//     → graph election → map stream updates. The unit test
//     bypasses the prober entirely.
//
//   - Disconnect/Reconnect goes through the real poll-session
//     lifecycle: Hub.Leave flips IsConnected, the 15s
//     grace period defers state.Disconnect, and state.Connect bumps
//     SessionEpoch on rejoin. The prober defers fresh-session probes
//     so a reconnect mid-cycle does not install a stale Unhealthy.
//
//   - The batched BatchSetNodeHealth is observable through the
//     no-router preserve-prev invariant: per-call writes would
//     publish an intermediate "one unhealthy, one healthy" snapshot,
//     leaving primary on a non-prev node after both flips land.
//
//   - The fallback with no router available is covered by the
//     no-router invariant: the previous primary keeps the prefix
//     while it still approves it, and the fallback never moves it
//     to a router the prober declared unreachable.
//
// A ProberTick draws lost pings and a reconnect at one of the prober's
// connectivity checks, so a session can begin anywhere in the cycle: a
// session the cycle never judged must come out of it healthy.
//
// Ops drawn by rapid:
//
//   - ClientDisconnect(i)     — cancel poll session, flips IsConnected
//   - ClientReconnect(i)      — re-register and start new poll session
//   - ProberTick(lost, at, i) — invoke prober.ProbeOnce synchronously
//   - WaitForSnapshot()       — re-check invariants without a new op
//
// Initial connect happens once during setup so the fleet always has
// the same baseline. Drawing ClientConnect in the op loop would
// require setting up auth keys and waiting for peer convergence
// inside the rapid body, which would dominate the per-check budget
// for little extra coverage.
func TestRapidHAProber(t *testing.T) {
	// Per-check wall-cost is ~15-25s (real Noise handshake on each
	// reconnect), so the default 100-check rapid budget blows past
	// the 10-minute go test timeout used by the Tests workflow.
	// Skip on CI by default so the everyday sweep stays fast; runs
	// locally so seed shrinking works without an opt-in flag.
	if util.IsCI() {
		t.Skip("skipping HA prober property test in CI; runs locally")
	}

	if testing.Short() {
		t.Skip("skipping property test in short mode")
	}

	rapid.Check(t, func(rt *rapid.T) {
		// Fresh server per rapid check: rapid shrinks by replaying ops
		// from a clean state, so we cannot reuse a server across runs.
		// Cleanups registered against checkTB run at the end of THIS
		// check so server resources are released before the next one
		// starts.
		tb := &checkTB{T: t}
		defer tb.runCleanups()

		srv := servertest.NewServer(tb)
		user := srv.CreateUser(tb, "ha-prop")

		// Three HA candidates is the smallest set that exercises every
		// election shape (primary, secondary, tertiary) while keeping
		// per-check setup under ~10 seconds. Higher numbers blow out
		// the wall-clock budget without adding new failure modes — the
		// dual-disconnect and reconnect-during-probe regressions all
		// reproduce at N=3.
		const numClients = 3

		route := netip.MustParsePrefix("10.200.0.0/24")

		clients := make([]*haPropClient, 0, numClients)

		for i := range numClients {
			name := fmt.Sprintf("ha-prop-r%d", i+1)
			tc := servertest.NewClient(tb, srv, name, servertest.WithUser(user))

			// Wait for at least the initial netmap so the registration
			// committed and findNodeID is guaranteed to see the node.
			tc.WaitForUpdate(tb, 10*time.Second)

			id := findNodeID(tb, srv, name)

			c := &haPropClient{
				tc:        tc,
				id:        id,
				name:      name,
				route:     route,
				connected: true,
			}
			clients = append(clients, c)

			haReadvertise(tb, srv, c)
		}

		// Prober uses a short timeout so each ProberTick op drains
		// the cycle in well under a second. TestClient answers pings
		// over Noise (see TestPingNode); lost pings are drawn.
		// A probe cycle is drawn with lost pings and a reconnect at one of
		// the prober's connectivity checks, so a session can start at any
		// point of the cycle.
		var (
			hookMu      sync.Mutex
			lostPing    map[types.NodeID]bool
			checks      int
			reconnectAt = -1
			reconnectFn func()
		)

		prober := state.NewHAHealthProber(
			srv.State(),
			types.HARouteConfig{
				ProbeInterval: 30 * time.Second,
				ProbeTimeout:  50 * time.Millisecond,
			},
			srv.URL,
			func(id types.NodeID) bool {
				var fn func()

				hookMu.Lock()

				if checks == reconnectAt {
					fn = reconnectFn
				}

				checks++

				hookMu.Unlock()

				if fn != nil {
					fn()
				}

				return srv.App.MapHub().IsConnected(id)
			},
			func(id types.NodeID, pr *tailcfg.PingRequest) bool {
				hookMu.Lock()
				lost := lostPing[id]
				hookMu.Unlock()

				if lost {
					return true
				}

				return srv.App.MapHub().Ping(id, pr)
			},
		)

		// Sanity: every client should now be an advertiser of route,
		// and the snapshot must have an HA primary already.
		require.Eventually(tb, func() bool {
			for _, c := range clients {
				if slices.Contains(
					srv.State().GetNodePrimaryRoutes(c.id),
					route,
				) {
					return true
				}
			}

			return false
		}, 10*time.Second, 50*time.Millisecond,
			"setup: route should have a primary before drawing ops")

		idxGen := rapid.IntRange(0, numClients-1)
		opGen := rapid.IntRange(0, 3)
		opCount := rapid.IntRange(15, 35).Draw(rt, "opCount")

		for step := range opCount {
			op := opGen.Draw(rt, fmt.Sprintf("op_%d", step))

			prev := snapshotPrimaries(rt, srv, clients)

			switch op {
			case 0: // ClientDisconnect
				idx := idxGen.Draw(rt, fmt.Sprintf("disc_idx_%d", step))
				c := clients[idx]

				// Refuse to disconnect the last connected node. The
				// prober's HANodes gate requires ≥2 online candidates
				// per prefix; with only one node left, no probe runs
				// and the prober-driven invariants (health
				// failover, reconnect-defer) become unfalsifiable. Keeping at
				// least two candidates is enough to exercise every
				// failure shape we care about.
				connectedCount := 0

				for _, cc := range clients {
					if cc.connected {
						connectedCount++
					}
				}

				if c.connected && connectedCount > 2 {
					c.tc.Disconnect(tb)
					c.connected = false
					c.freshSinceReconnect = false
				}

			case 1: // ClientReconnect
				idx := idxGen.Draw(rt, fmt.Sprintf("rec_idx_%d", step))
				c := clients[idx]

				if !c.connected {
					require.NoError(tb, haReconnect(srv, c, func() error {
						c.tc.Reconnect(tb)

						return nil
					}))

					c.connected = true
					c.freshSinceReconnect = true

					// Re-push hostinfo so the new session's initial
					// map sets RoutableIPs as expected. SetApprovedRoutes
					// is idempotent on the same set.
					haReadvertise(tb, srv, c)
				}

			case 2: // ProberTick — drive one synchronous probe cycle.
				// Capture freshness BEFORE running the probe; the
				// prober itself flips a node from "fresh" to "stable"
				// when it sees the same SessionEpoch twice, and the
				// "fresh sessions must defer" rule is expressed
				// against the pre-probe state.
				freshThisCycle := make(map[types.NodeID]bool, len(clients))
				for _, c := range clients {
					freshThisCycle[c.id] = c.freshSinceReconnect
				}

				lost := make(map[types.NodeID]bool, len(clients))
				for _, c := range clients {
					lost[c.id] = rapid.Bool().
						Draw(rt, fmt.Sprintf("lost_%d_%d", c.id, step))
				}

				// Two checks per node: before its ping, and when its
				// probe times out.
				at := rapid.IntRange(-1, 2*numClients-1).
					Draw(rt, fmt.Sprintf("reconnect_at_%d", step))

				var (
					reconnected *haPropClient
					reconnErr   error
				)

				if at >= 0 {
					reconnected = clients[idxGen.Draw(rt, fmt.Sprintf("reconnect_idx_%d", step))]
				}

				hookMu.Lock()
				lostPing, checks, reconnectAt = lost, 0, at
				reconnectFn = func() {
					// Runs on a prober goroutine: no tb here.
					reconnErr = haReconnect(srv, reconnected, func() error {
						return reconnected.tc.RestartPoll(context.Background())
					})
				}
				hookMu.Unlock()

				ctx, cancel := context.WithTimeout(
					context.Background(),
					5*time.Second,
				)

				// The prober applies the cycle's results in one
				// BatchSetNodeHealth write, so the election sees a
				// single transition.
				prober.ProbeOnce(ctx)
				cancel()

				hookMu.Lock()
				ran := checks > reconnectAt && reconnectAt >= 0
				lostPing, reconnectAt, reconnectFn = nil, -1, nil
				hookMu.Unlock()

				// A session that started during the cycle was never
				// judged by it.
				if ran {
					require.NoError(tb, reconnErr)

					reconnected.connected = true
					freshThisCycle[reconnected.id] = true
				}

				// Session-stability rule: the first probe against a
				// freshly-reconnected node must defer instead of
				// installing an Unhealthy bit, and a verdict on an
				// ended session must not reach the one after it.
				for _, c := range clients {
					if !freshThisCycle[c.id] || !c.connected {
						continue
					}

					if !srv.State().IsNodeHealthy(c.id) {
						rt.Fatalf(
							"node %d (%s) was marked unhealthy by "+
								"the first probe after reconnect; "+
								"session-stability guard should have "+
								"deferred",
							c.id,
							c.name,
						)
					}

					c.freshSinceReconnect = false
				}

				if ran {
					haReadvertise(tb, srv, reconnected)
				}

			case 3: // WaitForSnapshot — re-check invariants without
				// applying a new op. NodeStore writes are synchronous
				// inside UpdateNode/UpdateNodes, so there is nothing
				// to wait on; the no-op step still verifies that two
				// consecutive reads (one snapshot, the same snapshot)
				// stay consistent. This is invariant 3: stable
				// conditions = stable primary.
				checkHAInvariants(rt, srv, clients, prev)

				continue
			}

			checkHAInvariants(rt, srv, clients, prev)
		}
	})
}
