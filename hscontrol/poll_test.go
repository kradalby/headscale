package hscontrol

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/mapper"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

type delayedSuccessResponseWriter struct {
	header http.Header

	firstWriteDelay time.Duration

	firstWriteStarted     chan struct{}
	firstWriteStartedOnce sync.Once

	firstWriteFinished     chan struct{}
	firstWriteFinishedOnce sync.Once

	mu         sync.Mutex
	writeCount int
	body       []byte
}

// deadlineResponseWriter simulates an HTTP/2 response blocked on flow control.
// The write only returns when the handler expires its per-stream write deadline.
type deadlineResponseWriter struct {
	header http.Header

	blockWrites atomic.Bool
	writeCount  atomic.Int64

	writeStarted     chan struct{}
	writeStartedOnce sync.Once
	deadlineSet      chan struct{}
	deadlineSetOnce  sync.Once
	deadlineReturn   <-chan struct{}
}

func newDeadlineResponseWriter() *deadlineResponseWriter {
	return &deadlineResponseWriter{
		header:       make(http.Header),
		writeStarted: make(chan struct{}),
		deadlineSet:  make(chan struct{}),
	}
}

func (w *deadlineResponseWriter) Header() http.Header {
	return w.header
}

func (w *deadlineResponseWriter) WriteHeader(int) {}

func (w *deadlineResponseWriter) Write(data []byte) (int, error) {
	w.writeCount.Add(1)

	if !w.blockWrites.Load() {
		return len(data), nil
	}

	w.writeStartedOnce.Do(func() { close(w.writeStarted) })
	<-w.deadlineSet

	return 0, context.DeadlineExceeded
}

func (w *deadlineResponseWriter) Flush() {}

func (w *deadlineResponseWriter) SetWriteDeadline(deadline time.Time) error {
	if !deadline.IsZero() {
		w.deadlineSetOnce.Do(func() { close(w.deadlineSet) })
	}

	if w.deadlineReturn != nil {
		<-w.deadlineReturn
	}

	return nil
}

func (w *deadlineResponseWriter) WriteStarted() <-chan struct{} {
	return w.writeStarted
}

func (w *deadlineResponseWriter) BlockWrites() {
	w.blockWrites.Store(true)
}

func (w *deadlineResponseWriter) WriteCount() int64 {
	return w.writeCount.Load()
}

func newDelayedSuccessResponseWriter(
	firstWriteDelay time.Duration,
) *delayedSuccessResponseWriter {
	return &delayedSuccessResponseWriter{
		header:             make(http.Header),
		firstWriteDelay:    firstWriteDelay,
		firstWriteStarted:  make(chan struct{}),
		firstWriteFinished: make(chan struct{}),
	}
}

func (w *delayedSuccessResponseWriter) Header() http.Header {
	return w.header
}

func (w *delayedSuccessResponseWriter) WriteHeader(int) {}

func (w *delayedSuccessResponseWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	w.writeCount++
	writeCount := w.writeCount
	w.body = append(w.body, data...)
	w.mu.Unlock()

	if writeCount == 1 {
		// Only the first write is delayed. This simulates a transiently
		// wedged map response the session must recover from.
		w.firstWriteStartedOnce.Do(func() {
			close(w.firstWriteStarted)
		})

		timer := time.NewTimer(w.firstWriteDelay)
		defer timer.Stop()

		<-timer.C

		w.firstWriteFinishedOnce.Do(func() {
			close(w.firstWriteFinished)
		})
	}

	return len(data), nil
}

func (w *delayedSuccessResponseWriter) Flush() {}

func (w *delayedSuccessResponseWriter) FirstWriteStarted() <-chan struct{} {
	return w.firstWriteStarted
}

func (w *delayedSuccessResponseWriter) FirstWriteFinished() <-chan struct{} {
	return w.firstWriteFinished
}

func (w *delayedSuccessResponseWriter) WriteCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()

	return w.writeCount
}

func (w *delayedSuccessResponseWriter) Body() string {
	w.mu.Lock()
	defer w.mu.Unlock()

	return string(w.body)
}

// recordingResponseWriter records the status code and whether anything was
// written, so a test can tell an explicit error response apart from a handler
// that returned without writing (which net/http turns into an empty 200 the
// client reads as "unexpected EOF").
type recordingResponseWriter struct {
	mu     sync.Mutex
	header http.Header
	status int
	writes int
}

func (w *recordingResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}

	return w.header
}

func (w *recordingResponseWriter) WriteHeader(code int) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.status == 0 {
		w.status = code
	}
}

func (w *recordingResponseWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.status == 0 {
		w.status = http.StatusOK
	}

	w.writes++

	return len(data), nil
}

func (w *recordingResponseWriter) Flush() {}

func (w *recordingResponseWriter) statusCode() int {
	w.mu.Lock()
	defer w.mu.Unlock()

	return w.status
}

// TestServeLongPollWritesErrorWhenInitialMapFails proves that when the initial
// map cannot be generated (here: the node's own GivenName is invalid, so
// WithSelfNode fails and AddNode errors), serveLongPoll writes an explicit HTTP
// error instead of returning with no body. Returning empty leaves net/http to
// send an empty 200, which the Tailscale client reports as
// "PollNetMap: ... unexpected EOF" and retries forever (issue #3346).
func TestServeLongPollWritesErrorWhenInitialMapFails(t *testing.T) {
	app := createTestApp(t)
	user := app.state.CreateUserForTest("self-bad-name-user")
	createdNode := app.state.CreateRegisteredNodeForTest(user, "self-bad-name-node")

	// Corrupt the node's stored name to empty so GetFQDN fails for itself,
	// then reload state so the bad row enters memory verbatim.
	require.NoError(t, app.state.Close())

	database, err := db.NewHeadscaleDatabase(t.Context(), app.cfg)
	require.NoError(t, err)
	require.NoError(t, database.DB.
		Model(&types.Node{}).
		Where("id = ?", createdNode.ID).
		Update("given_name", "").Error)
	require.NoError(t, database.Close())

	app.state, err = state.NewState(t.Context(), app.cfg)
	require.NoError(t, err)
	app.mapHub.Close()
	app.mapHub = mapper.NewHub()
	watchTestWorld(t, app.mapHub, app.state)
	app.state.OnNodeDeleted(app.ephemeralGC.Cancel)
	t.Cleanup(func() {
		require.NoError(t, app.state.Close())
	})

	nodeView, ok := app.state.GetNodeByID(createdNode.ID)
	require.True(t, ok)

	node := nodeView.AsStruct()

	ctx, cancel := context.WithCancel(context.Background())
	writer := &recordingResponseWriter{}
	session := app.newMapSession(ctx, tailcfg.MapRequest{
		Stream:  true,
		Version: tailcfg.CapabilityVersion(100),
	}, writer, node.View())

	serveDone := make(chan struct{})

	go func() {
		session.serveLongPoll()
		close(serveDone)
	}()

	t.Cleanup(func() {
		// Break the post-disconnect reconnect wait so the goroutine exits.
		// A second live session lets the cleanup skip the reconnect grace.
		other := app.mapHub.Join(node.ID, func() {})

		cancel()

		select {
		case <-serveDone:
		case <-time.After(2 * time.Second):
		}

		app.mapHub.Leave(other)
	})

	assert.Eventually(
		t,
		func() bool {
			return writer.statusCode() >= http.StatusInternalServerError
		},
		2*time.Second,
		10*time.Millisecond,
		"serveLongPoll must write an HTTP error response when the initial map cannot be built, not an empty 200",
	)
	require.Eventually(t, func() bool {
		return !app.mapHub.IsConnected(node.ID)
	}, 2*time.Second, 10*time.Millisecond, "a failed initial map must leave no connected session")
}

// TestFailedReconnectDoesNotCancelEphemeralGC proves that a
// long-poll reconnect attempt which fails in [state.State.Connect] must
// not cancel a previously armed ephemeral GC timer. Cancelling at the start of
// [mapSession.serveLongPoll] left departed ephemeral nodes stuck offline with
// no deletion scheduled (https://github.com/juanfont/headscale/issues/3382).
func TestFailedReconnectDoesNotCancelEphemeralGC(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	app.cfg.Node.Ephemeral.InactivityTimeout = time.Hour
	app.StartEphemeralGCForTest(t)

	user := app.state.CreateUserForTest("eph-gc-cancel-user")
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), false, true, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()

	_, err = app.handleRegister(context.Background(), tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pak.Key,
		},
		NodeKey: nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "eph-gc-cancel-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}, machineKey.Public())
	require.NoError(t, err)

	nodeView, ok := app.state.GetNodeByNodeKey(nodeKey.Public())
	require.True(t, ok)
	require.True(
		t,
		nodeView.IsEphemeral(),
		"node must be ephemeral so Cancel would arm on long-poll",
	)

	node := nodeView.AsStruct()

	// Arm a long-lived deletion timer — the state after a normal disconnect
	// has called afterServeLongPoll. A long expiry avoids racing the
	// fail-before-Connect path below.
	app.ephemeralGC.Schedule(node.ID, time.Hour)
	require.True(
		t,
		app.ephemeralGC.IsScheduled(node.ID),
		"test sanity: GC timer must be armed",
	)

	// Drop the node from memory so Connect fails, while the session still
	// carries an ephemeral AuthKey (so the old Cancel-on-entry path would
	// clear the timer).
	app.state.DeleteNodeFromStoreForTest(node.ID)

	writer := &recordingResponseWriter{}
	session := app.newMapSession(context.Background(), tailcfg.MapRequest{
		Stream:  true,
		Version: tailcfg.CapabilityVersion(100),
	}, writer, node.View())

	session.serveLongPoll()

	assert.GreaterOrEqual(t, writer.statusCode(), http.StatusInternalServerError,
		"failed reconnect must write an HTTP error before Connect")
	assert.True(t, app.ephemeralGC.IsScheduled(node.ID),
		"failed reconnect must not cancel the ephemeral GC timer (issue #3382)")
}

// TestEphemeralGCDoesNotDeleteReconnectedNode replays, in order, the
// interleaving of two sessions from
// https://github.com/juanfont/headscale/issues/3535: the old session takes the
// node offline, a reconnect brings it back online and cancels the GC before
// the old session arms its timer. The armed timer is stale; firing it must not
// delete a node that has a live session.
func TestEphemeralGCDoesNotDeleteReconnectedNode(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	app.cfg.Node.Ephemeral.InactivityTimeout = 50 * time.Millisecond
	app.StartEphemeralGCForTest(t)

	user := app.state.CreateUserForTest("eph-gc-reconnect-user")
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), false, true, nil, nil)
	require.NoError(t, err)

	nodeKey := key.NewNode()

	_, err = app.handleRegister(context.Background(), tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pak.Key,
		},
		NodeKey: nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "eph-gc-reconnect-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}, key.NewMachine().Public())
	require.NoError(t, err)

	nodeView, ok := app.state.GetNodeByNodeKey(nodeKey.Public())
	require.True(t, ok)
	require.True(t, nodeView.IsEphemeral(), "test sanity: node must be ephemeral")
	require.True(t, app.ephemeralGC.IsScheduled(nodeView.ID()),
		"test sanity: registration must arm the GC timer")
	// Stands in for the first poll's Cancel; the sessions below are replayed
	// by hand and must not race the registration's timer.
	app.ephemeralGC.Cancel(nodeView.ID())

	node := nodeView.AsStruct()
	session := app.newMapSession(context.Background(), tailcfg.MapRequest{
		Stream:  true,
		Version: tailcfg.CapabilityVersion(100),
	}, &recordingResponseWriter{}, node.View())

	oldGen := app.state.Connect(node.ID)

	// Old session's cleanup releases the last session.
	err = app.state.Disconnect(node.ID, oldGen)
	require.NoError(t, err)

	offline, ok := app.state.GetNodeByID(node.ID)
	require.True(t, ok)
	require.False(
		t,
		offline.Online(),
		"test sanity: old session must take the node offline",
	)

	// Reconnect: what serveLongPoll does at Connect.
	newGen := app.state.Connect(node.ID)
	app.ephemeralGC.Cancel(node.ID)

	// Old session's cleanup continues and arms the GC.
	session.afterServeLongPoll()

	online, ok := app.state.GetNodeByID(node.ID)
	require.True(t, ok)
	require.True(t, online.Online(), "test sanity: reconnected node must be online")

	// Watch well past the inactivity timeout, so a stale timer has fired.
	assert.Never(t, func() bool {
		_, ok := app.state.GetNodeByID(node.ID)

		return !ok
	}, 2*time.Second, 10*time.Millisecond,
		"ephemeral GC must not delete a node with a live session (issue #3535)")

	// Once the reconnected session ends, the node is idle and must still be
	// collected.
	err = app.state.Disconnect(node.ID, newGen)
	require.NoError(t, err)
	session.afterServeLongPoll()

	assert.Eventually(t, func() bool {
		_, ok := app.state.GetNodeByID(node.ID)

		return !ok
	}, 5*time.Second, 10*time.Millisecond,
		"an idle ephemeral node must still be garbage collected")
}

// TestDeletedNodeEndsLongPoll proves that deleting a node ends its long-poll
// session, rather than leaving the goroutine streaming to a node that no longer
// exists. An orphaned session blocks server shutdown on clientStreamsOpen and
// keeps the client polling instead of re-authenticating.
//
// It also pins the teardown latency: a deleted node cannot reconnect, so the
// session must not spend the reconnect grace period waiting for one.
//
// See: https://github.com/juanfont/headscale/issues/3410
func TestDeletedNodeEndsLongPoll(t *testing.T) {
	t.Parallel()

	// A deletion while a name the policy lists is ambiguous must clean up
	// just the same: the node leaves memory and the database, and its
	// session ends.
	for _, ambiguous := range []bool{false, true} {
		t.Run(fmt.Sprintf("ambiguous_name=%t", ambiguous), func(t *testing.T) {
			t.Parallel()

			app := createTestApp(t)
			user := app.state.CreateUserForTest("poll-delete-user")
			createdNode := app.state.CreateRegisteredNodeForTest(user, "poll-delete-node")
			require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())

			// Reload so memory is populated from the database; the create
			// helpers only write to the database.
			require.NoError(t, app.state.Close())

			reloadedState, err := state.NewState(t.Context(), app.cfg)
			require.NoError(t, err)

			app.state = reloadedState

			// The hub watched the state it was built with.
			app.mapHub.Close()
			app.mapHub = mapper.NewHub()
			watchTestWorld(t, app.mapHub, reloadedState)
			app.state.OnNodeDeleted(app.ephemeralGC.Cancel)
			t.Cleanup(func() {
				require.NoError(t, app.state.Close())
			})

			nodeView, ok := app.state.GetNodeByID(createdNode.ID)
			require.True(t, ok)

			node := nodeView.AsStruct()

			if ambiguous {
				// A second user of the same name makes the nodeAttrs target
				// ambiguous; it then grants nothing, and compiles go on.
				_, err = app.state.SetPolicy(
					[]byte(`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}],
					"nodeAttrs":[{"target":["poll-delete-user@"],"attr":["custom:x"]}]}`),
				)
				require.NoError(t, err)

				dup := types.User{
					Name:               "poll-delete-user",
					ProviderIdentifier: sql.NullString{String: "oidc|dup", Valid: true},
				}
				require.NoError(t, app.state.DB().DB.Create(&dup).Error)
				require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())
				require.NoError(t, app.state.Snapshot().PolicyErr())
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			writer := newDelayedSuccessResponseWriter(0)
			session := app.newMapSession(ctx, tailcfg.MapRequest{
				Stream:  true,
				Version: tailcfg.CapabilityVersion(100),
			}, writer, node.View())

			serveDone := make(chan struct{})

			go func() {
				session.serveLongPoll()
				close(serveDone)
			}()

			select {
			case <-writer.FirstWriteStarted():
			case <-time.After(2 * time.Second):
				t.Fatal("expected the initial map write to start")
			}

			require.NoError(t, app.state.DeleteNode(nodeView))

			_, ok = app.state.GetNodeByID(nodeView.ID())
			assert.False(t, ok, "the deleted node must leave memory")

			_, err = app.state.DB().GetNodeByID(nodeView.ID())
			require.Error(t, err, "and the database")

			// The reconnect grace period is 10s, so a generous bound here still fails
			// if teardown waits for a node that can never come back.
			select {
			case <-serveDone:
			case <-time.After(3 * time.Second):
				t.Fatal("deleting a node must promptly end its long-poll session")
			}

			streamsClosed := make(chan struct{})

			go func() {
				app.clientStreams.wait(context.Background())
				close(streamsClosed)
			}()

			select {
			case <-streamsClosed:
			case <-time.After(2 * time.Second):
				t.Fatal(
					"an orphaned session would block server shutdown on clientStreamsOpen",
				)
			}
		})
	}
}

func TestDeletedNodeInterruptsBlockedWrite(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	user := app.state.CreateUserForTest("poll-delete-blocked-user")
	createdNode := app.state.CreateRegisteredNodeForTest(user, "poll-delete-blocked-node")
	require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())
	app.cfg.Tuning.BatchChangeDelay = 20 * time.Millisecond

	require.NoError(t, app.state.Close())

	reloadedState, err := state.NewState(t.Context(), app.cfg)
	require.NoError(t, err)

	app.state = reloadedState

	// The hub watched the state it was built with.
	app.mapHub.Close()
	app.mapHub = mapper.NewHub()
	watchTestWorld(t, app.mapHub, reloadedState)
	app.state.OnNodeDeleted(app.ephemeralGC.Cancel)
	t.Cleanup(func() {
		require.NoError(t, app.state.Close())
	})

	nodeView, ok := app.state.GetNodeByID(createdNode.ID)
	require.True(t, ok)

	writer := newDeadlineResponseWriter()
	session := app.newMapSession(t.Context(), tailcfg.MapRequest{
		Stream:  true,
		Version: tailcfg.CapabilityVersion(100),
	}, writer, nodeView)

	serveDone := make(chan struct{})

	go func() {
		session.serveLongPoll()
		close(serveDone)
	}()

	require.Eventually(t, func() bool {
		return writer.WriteCount() >= 1 && app.mapHub.IsConnected(nodeView.ID())
	}, 2*time.Second, 10*time.Millisecond,
		"expected the initial map to be delivered")

	writer.BlockWrites()

	// Any change the node sees produces a write that now blocks.
	expiry := time.Now().Add(time.Hour)
	_, err = app.state.SetNodeExpiry(nodeView.ID(), &expiry)
	require.NoError(t, err)

	select {
	case <-writer.WriteStarted():
	case <-time.After(2 * time.Second):
		t.Fatal("expected the update write to block")
	}

	require.NoError(t, app.state.DeleteNode(nodeView))

	select {
	case <-serveDone:
	case <-time.After(2 * time.Second):
		t.Fatal("deleting a node must interrupt its blocked map response write")
	}
}

// TestDeletedNodeEndsStreamCleanly deletes a node over a real HTTP/2
// stream: idle, with a write in flight the client keeps reading, and with
// a client that stopped reading. The first two must end the stream
// cleanly, not reset it; the stalled one must still end.
func TestDeletedNodeEndsStreamCleanly(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name              string
		inFlight, stalled bool
	}{
		{name: "idle"},
		{name: "write_in_flight", inFlight: true},
		{name: "client_stalled", inFlight: true, stalled: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			app := createTestApp(t, func(cfg *types.Config) {
			})

			user := app.state.CreateUserForTest("poll-delete-clean-user")
			pak, err := app.state.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
			require.NoError(t, err)

			nodeKey := key.NewNode()

			_, err = app.handleRegister(context.Background(), tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  nodeKey.Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "poll-delete-clean-node"},
				Expiry:   time.Now().Add(24 * time.Hour),
			}, key.NewMachine().Public())
			require.NoError(t, err)

			nodeView, ok := app.state.GetNodeByNodeKey(nodeKey.Public())
			require.True(t, ok)

			sessions := make(chan *mapSession, 1)
			served := make(chan struct{})

			srv := httptest.NewUnstartedServer(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					session := app.newMapSession(r.Context(), tailcfg.MapRequest{
						Stream:  true,
						Version: tailcfg.CapabilityVersion(100),
					}, w, nodeView)
					sessions <- session

					//nolint:contextcheck // the session carries r.Context()
					session.serveLongPoll()
					close(served)
				}),
			)
			srv.Config.Protocols = new(http.Protocols)
			srv.Config.Protocols.SetUnencryptedHTTP2(true)
			srv.Start()
			t.Cleanup(srv.Close)

			h2c := new(http.Protocols)
			h2c.SetUnencryptedHTTP2(true)
			// A small window lets a client that pauses reading block a write.
			client := &http.Client{Transport: &http.Transport{
				Protocols: h2c,
				HTTP2:     &http.HTTP2Config{MaxReceiveBufferPerStream: 64 << 10},
			}}

			req, err := http.NewRequestWithContext(
				t.Context(),
				http.MethodPost,
				srv.URL,
				nil,
			)
			require.NoError(t, err)

			resp, err := client.Do(req)
			require.NoError(t, err)

			defer resp.Body.Close()

			var size [4]byte

			_, err = io.ReadFull(resp.Body, size[:])
			require.NoError(t, err, "expected the initial map")

			session := <-sessions

			if tt.inFlight {
				// A peer joining with a Hostinfo far larger than the
				// client's window, so the blocked write carries peers.
				services := make([]tailcfg.Service, 20000)
				for i := range services {
					//nolint:gosec // small
					services[i] = tailcfg.Service{
						Proto:       tailcfg.TCP,
						Port:        uint16(i),
						Description: "a-service-name",
					}
				}

				// The test app allocates no addresses; peers need them.
				self := nodeView.AsStruct()
				self.IPv4 = new(netip.MustParseAddr("100.64.0.1"))
				app.state.PutNodeInStoreForTest(*self)

				peer := app.state.CreateRegisteredNodeForTest(
					user,
					"poll-delete-clean-peer",
				)
				peer.Hostinfo = &tailcfg.Hostinfo{
					Hostname: "poll-delete-clean-peer",
					Services: services,
				}
				app.state.PutNodeInStoreForTest(*peer)
				require.Contains(
					t,
					app.state.Snapshot().ListPeerIDs(nodeView.ID()),
					peer.ID,
					"test sanity: the viewer sees the peer",
				)

				require.Eventually(
					t,
					func() bool { return session.writing.Load() != 0 },
					5*time.Second,
					10*time.Millisecond,
					"test sanity: the frame must outgrow the window and block",
				)
			}

			require.NoError(t, app.state.DeleteNode(nodeView))

			if tt.stalled {
				select {
				case <-served:
				case <-time.After(writeStallTimeout + stopWriteGrace + 3*time.Second):
					t.Fatal(
						"a client that stopped reading must not keep a stopped session",
					)
				}

				return
			}

			if tt.inFlight {
				// The hub forgets the node before it stops the session, so
				// the write completes only after the history is gone.
				require.Eventually(
					t,
					session.cancelChClosed.Load,
					5*time.Second,
					10*time.Millisecond,
					"test sanity: the deletion stopped the session",
				)
			}

			_, err = io.Copy(io.Discard, resp.Body)
			require.NoError(t, err, "a clean stop must end the stream, not reset it")

			<-served
			assert.False(t, app.mapHub.HasPeerHistoryForTest(nodeView.ID()),
				"a write completing after its node's deletion must record no history")
		})
	}
}

// TestDeleteNodeCancelsEphemeralGC deletes a disconnected ephemeral node
// through the API while its inactivity timer is armed. The timer belongs to
// the deleted node, so the delete must disarm it rather than leave it to fire
// at a node that is no longer there.
func TestDeleteNodeCancelsEphemeralGC(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	// Registration arms the timer too; it must not fire during the test.
	app.cfg.Node.Ephemeral.InactivityTimeout = time.Hour
	app.StartEphemeralGCForTest(t)

	user := app.state.CreateUserForTest("eph-gc-delete-user")
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), false, true, nil, nil)
	require.NoError(t, err)

	nodeKey := key.NewNode()

	_, err = app.handleRegister(context.Background(), tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "eph-gc-delete-node"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}, key.NewMachine().Public())
	require.NoError(t, err)

	node, ok := app.state.GetNodeByNodeKey(nodeKey.Public())
	require.True(t, ok)
	require.True(t, node.IsEphemeral(), "test sanity: node must be ephemeral")

	// The state a disconnect leaves behind.
	app.ephemeralGC.Schedule(node.ID(), time.Hour)
	require.True(
		t,
		app.ephemeralGC.IsScheduled(node.ID()),
		"test sanity: GC timer must be armed",
	)

	api := registerAPIV2(t, app)
	require.Equal(t, http.StatusOK, api.Delete("/api/v2/device/"+node.ID().String()).Code)

	assert.False(t, app.ephemeralGC.IsScheduled(node.ID()),
		"deleting a node must cancel its ephemeral GC timer")
}

func TestEphemeralGCDeletesNodeThatNeverPolled(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	app.cfg.Node.Ephemeral.InactivityTimeout = time.Second
	app.StartEphemeralGCForTest(t)

	user := app.state.CreateUserForTest("eph-gc-never-polled-user")
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), false, true, nil, nil)
	require.NoError(t, err)

	nodeKey := key.NewNode()

	_, err = app.handleRegister(context.Background(), tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pak.Key,
		},
		NodeKey: nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "eph-gc-never-polled-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}, key.NewMachine().Public())
	require.NoError(t, err)

	nodeView, ok := app.state.GetNodeByNodeKey(nodeKey.Public())
	require.True(t, ok)
	require.True(t, nodeView.IsEphemeral(), "test sanity: node must be ephemeral")

	assert.Eventually(t, func() bool {
		_, ok := app.state.GetNodeByID(nodeView.ID())

		return !ok
	}, 5*time.Second, 10*time.Millisecond,
		"an ephemeral node that never long-polled must be garbage collected")
}

var (
	errInjectedListUsers  = errors.New("injected user listing failure")
	errRegistrationGCName = errors.New("injected registration name persistence failure")
)

// TestEphemeralGCArmedWhenPolicyRefreshFails pins that a node saved by a
// registration whose user refresh then fails still registers and gets its
// timer: the client may never poll, and no session would ever arm one. The
// refresh's user listing is made to fail once the node row exists.
func TestEphemeralGCArmedWhenPolicyRefreshFails(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	app.cfg.Node.Ephemeral.InactivityTimeout = time.Hour
	app.StartEphemeralGCForTest(t)

	user := app.state.CreateUserForTest("eph-gc-policy-fail-user")
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), false, true, nil, nil)
	require.NoError(t, err)

	var saved atomic.Bool

	gdb := app.state.DB().DB
	require.NoError(
		t,
		gdb.Callback().
			Create().
			After("gorm:create").
			Register("test:node-saved", func(tx *gorm.DB) {
				if tx.Statement.Table == "nodes" {
					saved.Store(true)
				}
			}),
	)
	require.NoError(
		t,
		gdb.Callback().
			Query().
			Before("gorm:query").
			Register("test:fail-users", func(tx *gorm.DB) {
				if saved.Load() && tx.Statement.Table == "users" {
					_ = tx.AddError(errInjectedListUsers)
				}
			}),
	)

	nodeKey := key.NewNode()

	_, err = app.handleRegister(context.Background(), tailcfg.RegisterRequest{
		Auth: &tailcfg.RegisterResponseAuth{
			AuthKey: pak.Key,
		},
		NodeKey: nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "eph-gc-policy-fail-node",
		},
		Expiry: time.Now().Add(24 * time.Hour),
	}, key.NewMachine().Public())
	require.NoError(t, err, "a committed registration does not fail on the refresh (D29)")

	nodeView, ok := app.state.GetNodeByNodeKey(nodeKey.Public())
	require.True(t, ok, "test sanity: the node must be saved")
	assert.True(t, app.ephemeralGC.IsScheduled(nodeView.ID()),
		"a saved ephemeral node must have a GC timer")
}

// TestEphemeralGCKeepsNodeReKeyedToPermanent pins that a timer armed while a
// node was ephemeral does not delete it once a permanent key took over.
func TestEphemeralGCKeepsNodeReKeyedToPermanent(t *testing.T) {
	t.Parallel()

	const timeout = time.Second

	app := createTestApp(t)
	app.cfg.Node.Ephemeral.InactivityTimeout = timeout
	app.StartEphemeralGCForTest(t)

	user := app.state.CreateUserForTest("eph-gc-rekey-user")
	require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())
	_, err := app.state.SetPolicy(
		[]byte(`{"tagOwners":{"tag:server":["eph-gc-rekey-user@"]}}`),
	)
	require.NoError(t, err)
	ephemeralKey, err := app.state.CreatePreAuthKey(
		user.TypedID(),
		false,
		true,
		nil,
		[]string{"tag:server"},
	)
	require.NoError(t, err)
	permanentKey, err := app.state.CreatePreAuthKey(
		user.TypedID(),
		false,
		false,
		nil,
		nil,
	)
	require.NoError(t, err)

	nodeKey := key.NewNode()
	machineKey := key.NewMachine()

	for _, authKey := range []string{ephemeralKey.Key, permanentKey.Key} {
		nodeKey = key.NewNode()
		_, err = app.handleRegister(context.Background(), tailcfg.RegisterRequest{
			Auth: &tailcfg.RegisterResponseAuth{
				AuthKey: authKey,
			},
			NodeKey: nodeKey.Public(),
			Hostinfo: &tailcfg.Hostinfo{
				Hostname: "eph-gc-rekey-node",
			},
			Expiry: time.Now().Add(24 * time.Hour),
		}, machineKey.Public())
		require.NoError(t, err)
	}

	nodeView, ok := app.state.GetNodeByNodeKey(nodeKey.Public())
	require.True(t, ok)
	require.False(t, nodeView.IsEphemeral(), "test sanity: node must be permanent")
	require.True(t, app.ephemeralGC.IsScheduled(nodeView.ID()),
		"test sanity: the ephemeral registration's timer must still be armed")

	assert.Never(t, func() bool {
		_, ok := app.state.GetNodeByID(nodeView.ID())

		return !ok
	}, 2*timeout, 20*time.Millisecond,
		"a stale timer must not delete a node that is no longer ephemeral")
}

func TestLongPollShutdownWaitsForCleanup(t *testing.T) {
	t.Parallel()

	for _, inGrace := range []bool{false, true} {
		t.Run(fmt.Sprintf("in_grace=%t", inGrace), func(t *testing.T) {
			t.Parallel()

			app := createTestApp(t)
			user := app.state.CreateUserForTest("poll-shutdown-user")
			createdNode := app.state.CreateRegisteredNodeForTest(
				user,
				"poll-shutdown-node",
			)
			require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())

			require.NoError(t, app.state.Close())

			var err error

			app.state, err = state.NewState(t.Context(), app.cfg)
			require.NoError(t, err)

			// The hub watched the state it was built with.
			app.mapHub.Close()
			app.mapHub = mapper.NewHub()
			watchTestWorld(t, app.mapHub, app.state)
			app.state.OnNodeDeleted(app.ephemeralGC.Cancel)

			node, ok := app.state.GetNodeByID(createdNode.ID)
			require.True(t, ok)

			ctx, cancel := context.WithCancel(t.Context())
			writer := newDelayedSuccessResponseWriter(0)
			session := app.newMapSession(ctx, tailcfg.MapRequest{
				Stream:  true,
				Version: tailcfg.CapabilityVersion(100),
			}, writer, node)

			serveDone := make(chan struct{})

			go func() {
				session.serveLongPoll()
				close(serveDone)
			}()

			t.Cleanup(func() {
				cancel()
				app.mapHub.Close()

				select {
				case <-serveDone:
				case <-time.After(15 * time.Second):
					t.Error("map session did not finish cleanup")
				}

				require.NoError(t, app.state.Close())
			})

			require.Eventually(t, func() bool {
				return writer.WriteCount() >= 1 && app.mapHub.IsConnected(node.ID())
			}, 2*time.Second, 10*time.Millisecond, "map session should connect")

			if inGrace {
				cancel()
				require.Eventually(t, func() bool {
					return !app.mapHub.IsConnected(node.ID())
				}, 2*time.Second, 10*time.Millisecond, "session should enter reconnect grace")

				pending, ok := app.state.GetNodeByID(node.ID())
				require.True(t, ok)
				require.Equal(
					t,
					1,
					pending.ActiveSessions(),
					"reconnect grace should keep the node online",
				)
			}

			streamsClosed := make(chan struct{})

			go func() {
				app.mapHub.Close()
				app.clientStreams.wait(context.Background())
				close(streamsClosed)
			}()

			select {
			case <-streamsClosed:
			case <-time.After(3 * time.Second):
				t.Fatal("shutdown must interrupt reconnect grace and wait for cleanup")
			}

			disconnected, ok := app.state.GetNodeByID(node.ID())
			require.True(t, ok)
			assert.Zero(
				t,
				disconnected.ActiveSessions(),
				"shutdown must wait for the session to release",
			)
			assert.False(
				t,
				disconnected.Online(),
				"the last session must take the node offline before shutdown returns",
			)

			persisted, err := app.state.DB().GetNodeByID(node.ID())
			require.NoError(t, err)
			require.NotNil(t, persisted.LastSeen)
			assert.True(t, persisted.LastSeen.Equal(disconnected.LastSeen().Get()),
				"shutdown must wait for the disconnect write to finish")
		})
	}
}

func TestEphemeralGCArmedAfterNamePersistFailure(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	app.cfg.Node.Ephemeral.InactivityTimeout = time.Hour
	app.StartEphemeralGCForTest(t)
	user := app.state.CreateUserForTest("gc-name-user")
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), true, true, nil, nil)
	require.NoError(t, err)

	req := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "shared"},
	}
	_, err = app.handleRegisterWithAuthKey(req, key.NewMachine().Public())
	require.NoError(t, err)

	first, ok := app.state.GetNodeByNodeKey(req.NodeKey)
	require.True(t, ok)

	require.NoError(t, app.state.DB().DB.Callback().Update().Before("gorm:update").
		Register("fail_gc_name_persist", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				_ = tx.AddError(errRegistrationGCName)
			}
		}))
	t.Cleanup(func() {
		_ = app.state.DB().DB.Callback().Update().Remove("fail_gc_name_persist")
	})

	app.cfg.Node.Ephemeral.InactivityTimeout = 200 * time.Millisecond
	req.NodeKey = key.NewNode().Public()
	_, err = app.handleRegisterWithAuthKey(req, key.NewMachine().Public())
	require.ErrorIs(t, err, errRegistrationGCName)

	second, ok := app.state.GetNodeByNodeKey(req.NodeKey)
	require.True(t, ok, "registration committed before the name UPDATE failed")
	require.Equal(t, "shared-1", second.GivenName())
	assert.True(t, app.ephemeralGC.IsScheduled(second.ID()))
	row, err := app.state.DB().GetNodeByID(second.ID())
	require.NoError(t, err)
	assert.Equal(t, "shared", row.GivenName)

	require.Eventually(t, func() bool {
		_, ok := app.state.GetNodeByID(second.ID())
		return !ok
	}, 5*time.Second, 10*time.Millisecond,
		"a committed registration must be collected after a name persistence error")

	_, err = app.state.DB().GetNodeByID(second.ID())
	require.ErrorIs(t, err, gorm.ErrRecordNotFound)

	_, ok = app.state.GetNodeByID(first.ID())
	require.True(t, ok)
}

func TestEphemeralGCArmedAtRegistration(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"new", "reregister", "policy failure"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			app := createTestApp(t)
			app.cfg.Node.Ephemeral.InactivityTimeout = 50 * time.Millisecond
			app.StartEphemeralGCForTest(t)
			user := app.state.CreateUserForTest("gc-register-user")
			pak, err := app.state.CreatePreAuthKey(user.TypedID(), true, true, nil, nil)
			require.NoError(t, err)

			req := tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "gc-register-node"},
			}

			machineKey := key.NewMachine().Public()
			if name == "reregister" {
				_, err = app.state.HandleNodeFromPreAuthKey(req, machineKey)
				require.NoError(t, err)
			}

			if name == "policy failure" {
				var saved atomic.Bool

				gdb := app.state.DB().DB
				require.NoError(
					t,
					gdb.Callback().
						Create().
						After("gorm:create").
						Register("gc:node-saved", func(tx *gorm.DB) {
							if tx.Statement.Table == "nodes" {
								saved.Store(true)
							}
						}),
				)
				require.NoError(
					t,
					gdb.Callback().
						Query().
						Before("gorm:query").
						Register("gc:fail-refresh", func(tx *gorm.DB) {
							if saved.Load() && tx.Statement.Table == "users" {
								_ = tx.AddError(errInjectedListUsers)
							}
						}),
				)
			}

			_, err = app.handleRegisterWithAuthKey(req, machineKey)
			require.NoError(
				t,
				err,
				"graph publication does not reload users after durable registration",
			)

			node, ok := app.state.GetNodeByNodeKey(req.NodeKey)
			require.True(t, ok, "registration committed the node")
			require.True(t, node.IsEphemeral())
			assert.True(t, app.ephemeralGC.IsScheduled(node.ID()))
			require.Eventually(t, func() bool {
				_, ok := app.state.GetNodeByID(node.ID())
				return !ok
			}, 5*time.Second, 10*time.Millisecond,
				"a node that never polls must be collected")

			_, err = app.state.DB().GetNodeByID(node.ID())
			require.ErrorIs(t, err, gorm.ErrRecordNotFound)
		})
	}
}

func TestGitHubIssue3129_BlockedWriteSessionLifecycle(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name       string
		writeDelay time.Duration
		evicted    bool
	}{
		{name: "transient", writeDelay: 250 * time.Millisecond},
		// Well past the stall budget, so a starved runner still evicts before the write returns.
		{name: "stalled", writeDelay: 10 * time.Second, evicted: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			app := createTestApp(t)
			user := app.state.CreateUserForTest("poll-stale-session-user")
			createdNode := app.state.CreateRegisteredNodeForTest(
				user,
				"poll-stale-session-node",
			)
			require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())

			app.cfg.Tuning.BatchChangeDelay = 20 * time.Millisecond

			app.mapHub.Close()
			require.NoError(t, app.state.Close())

			reloadedState, err := state.NewState(t.Context(), app.cfg)
			require.NoError(t, err)

			app.state = reloadedState

			app.mapHub = mapper.NewHub()
			watchTestWorld(t, app.mapHub, app.state)
			app.state.OnNodeDeleted(app.ephemeralGC.Cancel)

			t.Cleanup(func() {
				app.mapHub.Close()
				require.NoError(t, app.state.Close())
			})

			nodeView, ok := app.state.GetNodeByID(createdNode.ID)
			require.True(t, ok, "expected node to be present in NodeStore after reload")
			require.True(t, nodeView.Valid(), "expected valid node view after reload")
			node := nodeView.AsStruct()

			ctx, cancel := context.WithCancel(context.Background())
			writer := newDelayedSuccessResponseWriter(tt.writeDelay)
			session := app.newMapSession(ctx, tailcfg.MapRequest{
				NodeKey: node.NodeKey,
				Stream:  true,
				Version: tailcfg.CapabilityVersion(100),
			}, writer, node.View())

			serveDone := make(chan struct{})

			go func() {
				session.serveLongPoll()
				close(serveDone)
			}()

			t.Cleanup(func() {
				cancel()
				app.mapHub.Close()

				select {
				case <-serveDone:
				case <-time.After(2 * time.Second):
				}
			})

			select {
			case <-writer.FirstWriteStarted():
			case <-time.After(2 * time.Second):
				t.Fatal("expected initial map write to start")
			}

			streamsClosed := make(chan struct{})

			go func() {
				app.clientStreams.wait(context.Background())
				close(streamsClosed)
			}()

			// Distinct pings cannot collapse into a state refresh on retry. Both must
			// reach a recovering client after the blocked write completes.
			const (
				firstPing  = "https://example.com/queued-first"
				secondPing = "https://example.com/queued-second"
			)
			require.True(
				t,
				app.mapHub.Ping(node.ID, &tailcfg.PingRequest{URL: firstPing}),
			)
			require.True(
				t,
				app.mapHub.Ping(node.ID, &tailcfg.PingRequest{URL: secondPing}),
			)

			if tt.evicted {
				require.Eventually(t, func() bool {
					return app.mapHub.Connected()[node.ID] == 0
				}, 8*time.Second, 10*time.Millisecond, "a stalled session must be pruned from the batcher")
				require.Eventually(
					t,
					session.cancelChClosed.Load,
					time.Second,
					10*time.Millisecond,
					"stale eviction must stop the session before batcher shutdown",
				)
			}

			select {
			case <-writer.FirstWriteFinished():
			case <-time.After(tt.writeDelay + time.Second):
				t.Fatal("expected the blocked write to eventually complete")
			}

			if !tt.evicted {
				require.EventuallyWithT(t, func(c *assert.CollectT) {
					body := writer.Body()
					assert.Contains(c, body, firstPing)
					assert.Contains(c, body, secondPing)
				}, 2*time.Second, 10*time.Millisecond, "a transiently blocked session must receive both queued pings")
				assert.Equal(t, 1, app.mapHub.Connected()[node.ID],
					"transient backpressure must not evict the session")
				assert.False(
					t,
					session.cancelChClosed.Load(),
					"transient backpressure must not stop the session",
				)

				return
			}

			// Shutdown skips reconnect grace; the stream wait includes disconnect cleanup.
			app.mapHub.Close()

			assert.Eventually(t, func() bool {
				select {
				case <-streamsClosed:
					return true
				default:
					return false
				}
			}, time.Second, 20*time.Millisecond, "after stale-send cleanup, the stale session should exit")
		})
	}
}

func TestStaleGCTimerSparesPermanentNode(t *testing.T) {
	t.Parallel()
	app := createTestApp(t)
	app.cfg.Node.Ephemeral.InactivityTimeout = time.Hour
	app.StartEphemeralGCForTest(t)
	user := app.state.CreateUserForTest("gc-permanent-user")
	require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())
	_, err := app.state.SetPolicy(
		[]byte(`{"tagOwners":{"tag:server":["gc-permanent-user@"]}}`),
	)
	require.NoError(t, err)
	ephemeral, err := app.state.CreatePreAuthKey(
		user.TypedID(),
		true,
		true,
		nil,
		[]string{"tag:server"},
	)
	require.NoError(t, err)

	machineKey := key.NewMachine().Public()
	req := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: ephemeral.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "gc-permanent-node"},
	}
	_, err = app.handleRegisterWithAuthKey(req, machineKey)
	require.NoError(t, err)

	node, ok := app.state.GetNodeByNodeKey(req.NodeKey)
	require.True(t, ok)
	require.True(t, node.IsEphemeral())
	session := app.newMapSession(t.Context(), tailcfg.MapRequest{},
		&recordingResponseWriter{}, node)
	epoch := app.state.Connect(node.ID())
	app.ephemeralGC.Cancel(node.ID())

	// The user claiming the tagged node makes it permanent.
	authID := types.MustAuthID()
	require.NoError(
		t,
		app.state.SetAuthCacheEntry(
			authID,
			types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: machineKey,
				NodeKey:    key.NewNode().Public(),
				Hostname:   "gc-permanent-node",
				Hostinfo:   &tailcfg.Hostinfo{Hostname: "gc-permanent-node"},
			}),
		),
	)
	_, err = app.state.HandleNodeFromAuthPath(
		authID,
		types.UserID(user.ID),
		nil,
		"webauth",
	)
	require.NoError(t, err)

	fresh, ok := app.state.GetNodeByID(node.ID())
	require.True(t, ok)
	require.False(t, fresh.IsEphemeral())

	err = app.state.Disconnect(node.ID(), epoch)
	require.NoError(t, err)

	app.cfg.Node.Ephemeral.InactivityTimeout = 25 * time.Millisecond

	app.ephemeralGC.Schedule(node.ID(), app.cfg.Node.Ephemeral.InactivityTimeout)
	session.afterServeLongPoll()
	require.True(t, app.ephemeralGC.IsScheduled(node.ID()))

	require.Eventually(t, func() bool {
		return !app.ephemeralGC.IsScheduled(node.ID())
	}, time.Second, 5*time.Millisecond)
	assert.Never(t, func() bool {
		_, ok := app.state.GetNodeByID(node.ID())
		return !ok
	}, 2*time.Second, 5*time.Millisecond,
		"a stale session must not collect a node that became permanent")

	_, err = app.state.DB().GetNodeByID(node.ID())
	require.NoError(t, err)
}

func TestMapSessionRefusedAfterShutdownStarts(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)

	user := app.state.CreateUserForTest("late-session-user")
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	nodeKey := key.NewNode()

	_, err = app.handleRegister(context.Background(), tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "late-session-node"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}, key.NewMachine().Public())
	require.NoError(t, err)

	nodeView, ok := app.state.GetNodeByNodeKey(nodeKey.Public())
	require.True(t, ok)

	app.clientStreams.close()

	writer := &recordingResponseWriter{}
	session := app.newMapSession(context.Background(), tailcfg.MapRequest{
		NodeKey: nodeView.NodeKey(),
		Stream:  true,
		Version: tailcfg.CapabilityVersion(100),
	}, writer, nodeView)

	session.serveLongPoll()

	assert.Equal(t, http.StatusServiceUnavailable, writer.statusCode())

	nv, ok := app.state.GetNodeByID(nodeView.ID())
	require.True(t, ok)
	assert.False(t, nv.IsOnline().Get(), "a refused session must not connect the node")
}

func TestSessionsCloseDoesNotRaceWait(t *testing.T) {
	t.Parallel()

	var s sessions

	var started sync.WaitGroup

	for range 50 {
		started.Go(func() {
			if s.add() {
				s.done()
			}
		})
	}

	s.close()
	s.wait(t.Context())
	assert.False(t, s.add(), "add after close")

	started.Wait()
}

// The test may replace app.state or app.mapHub again before cleanup.
func watchTestWorld(t *testing.T, hub *mapper.Hub, st *state.State) {
	t.Helper()

	done := hub.Watch(st)

	t.Cleanup(func() {
		hub.Close()
		<-done

		_ = st.Close()
	})
}
