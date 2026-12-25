package hscontrol

import (
	"context"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
)

// SetServerURLForTest updates the server URL in the configuration.
// This is needed for test servers where the URL is not known until
// the HTTP test server starts.
// It panics when called outside of tests.
func (h *Headscale) SetServerURLForTest(tb testing.TB, url string) {
	tb.Helper()

	h.cfg.ServerURL = url
}

// SetConnectedSeenForTest sets the last seen that API v0 reports for a
// connected node, so the minute a test expects is the one the server
// prints. Nothing else follows it. It must come before the first
// HTTPHandler or SocketHandler.
func (h *Headscale) SetConnectedSeenForTest(tb testing.TB, now func() time.Time) {
	tb.Helper()

	h.connectedSeen = now
}

// SetBeforeMapRequestForTest runs fn with each map request, before its
// session starts, so a test can hold a request back. It registers a cleanup
// on tb removing fn.
func (h *Headscale) SetBeforeMapRequestForTest(
	tb testing.TB,
	fn func(types.NodeID, tailcfg.MapRequest),
) {
	tb.Helper()

	h.beforeMapRequest.Store(&fn)
	tb.Cleanup(func() { h.beforeMapRequest.Store(nil) })
}

// DrainMapSessions ends streams and waits for their final writes in a test.
func (h *Headscale) DrainMapSessions() {
	h.clientStreams.close()
	h.mapHub.Close()
	h.clientStreams.wait(context.Background())
}

// StartMapSessionsForTest starts the same watcher and drain as Serve.
func (h *Headscale) StartMapSessionsForTest(tb testing.TB) {
	tb.Helper()
	tb.Cleanup(
		h.startMapSessions(
			func() context.Context { return context.WithoutCancel(tb.Context()) },
		),
	)
}

// CloseOIDCForTest stops the OIDC state cache when tb ends, as
// [Headscale.Serve] does when it returns. Its sweeper holds the whole
// server until then.
func (h *Headscale) CloseOIDCForTest(tb testing.TB) {
	tb.Helper()
	tb.Cleanup(h.closeOIDC)
}

// StartEphemeralGCForTest starts the ephemeral node garbage collector as
// [Headscale.Serve] does. It registers a cleanup function on tb to stop the
// collector.
func (h *Headscale) StartEphemeralGCForTest(tb testing.TB) {
	tb.Helper()

	tb.Cleanup(h.startEphemeralGC())
}

// CollectEphemeralForTest is the inactivity timer of node id running out now.
// It reports whether it deleted the node.
func (h *Headscale) CollectEphemeralForTest(id types.NodeID) (bool, error) {
	h.ephemeralGC.Cancel(id)

	return h.collectEphemeral(id)
}

// ExpireNodesForTest is a tick of the expiry check, of the keys that ended since
// last. It returns the next last, and whether one did.
func (h *Headscale) ExpireNodesForTest(last time.Time) (time.Time, bool) {
	return h.expireNodes(last)
}

// StartTasksForTest runs the scheduled tasks until tb ends.
func (h *Headscale) StartTasksForTest(tb testing.TB) {
	tb.Helper()
	tb.Cleanup(h.startTasks(context.Background()))
}

// StartPolicyWatchForTest watches the policy file as [Headscale.Serve] does,
// until tb ends.
func (h *Headscale) StartPolicyWatchForTest(tb testing.TB) {
	tb.Helper()

	stop, err := h.startPolicyWatch(tb.Context())
	if err != nil {
		tb.Fatalf("watching the policy file: %v", err)
	}

	tb.Cleanup(stop)
}

// CloseChallengesForTest removes the pending ACME challenge records when tb
// ends, as [Headscale.Serve] does when it returns.
func (h *Headscale) CloseChallengesForTest(tb testing.TB) {
	tb.Helper()
	tb.Cleanup(func() { h.closeChallenges(context.Background()) })
}
