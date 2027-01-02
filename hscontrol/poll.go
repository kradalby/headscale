package hscontrol

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juanfont/headscale/hscontrol/mapper"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"tailscale.com/tailcfg"
	"tailscale.com/util/zstdframe"
)

const (
	keepAliveInterval = 50 * time.Second

	// stopWriteGrace is how long a stopped session's write in flight may
	// take to finish before its stream is reset.
	stopWriteGrace = 5 * time.Second

	// writeStallTimeout is how long one write may block before the session
	// is taken as stalled: it leaves the hub and stops, so a client that
	// stopped reading cannot hold a session that receives nothing. The
	// clock starts once the frame is encoded and progress counts per written
	// chunk ([frameChunkSize]), so a reader slower than one chunk per
	// timeout, about 3 KB/s once the transport's buffers are full, is
	// taken as stalled too.
	writeStallTimeout = 5 * time.Second

	// renderErrorEvery is how often a session whose render keeps failing
	// logs it; the failures between are counted in the next line.
	renderErrorEvery = time.Minute
)

// errMapSessionStopped is a write refused because the session was stopped;
// the poll loop ends as if it had seen cancelCh.
var errMapSessionStopped = errors.New("map session stopped")

type contextKey string

const nodeNameContextKey = contextKey("nodeName")

var errServerShuttingDown = NewHTTPError(
	http.StatusServiceUnavailable,
	"server shutting down",
	nil,
)

// errMapNodeChanged ends a map request whose node was deleted or got another node key
// after it was looked up. The client asks again, and is then told what became of it: a
// 404 now would have it log in again though its node key can live.
var errMapNodeChanged = NewHTTPError(
	http.StatusServiceUnavailable,
	"node changed, try again",
	nil,
)

type mapSession struct {
	h      *Headscale
	req    tailcfg.MapRequest
	ctx    context.Context //nolint:containedctx
	capVer tailcfg.CapabilityVersion

	cancelCh       chan struct{}
	cancelChClosed atomic.Bool
	stopOnce       sync.Once

	// writing is the number of the encoded write [mapSession.writeMap] is
	// sending, 0 while encoding or idle: [mapSession.stop] interrupts only
	// a write that may be stuck, and a stall timer only the write it was set for.
	writing atomic.Uint64

	// hubSession is the session's place in the map hub, left on a stall.
	hubSession atomic.Pointer[mapper.Session]

	// writeSeq numbers writes. stallTimeout is [writeStallTimeout],
	// shorter in tests.
	writeSeq     atomic.Uint64
	stallTimeout time.Duration

	keepAlive       time.Duration
	keepAliveTicker *time.Ticker

	node types.NodeView
	w    http.ResponseWriter

	log zerolog.Logger
}

func (h *Headscale) newMapSession(
	ctx context.Context,
	req tailcfg.MapRequest,
	w http.ResponseWriter,
	node types.NodeView,
) *mapSession {
	//nolint:gosec // weak random is fine for jitter
	ka := keepAliveInterval + (time.Duration(rand.IntN(9000)) * time.Millisecond)

	return &mapSession{
		h:      h,
		ctx:    ctx,
		req:    req,
		w:      w,
		node:   node,
		capVer: req.Version,

		cancelCh: make(chan struct{}),

		keepAlive:       ka,
		keepAliveTicker: nil,
		stallTimeout:    writeStallTimeout,

		log: log.With().
			Str(zf.Component, "poll").
			EmbedObject(node).
			Bool(zf.OmitPeers, req.OmitPeers).
			Bool(zf.Stream, req.Stream).
			Logger(),
	}
}

func (m *mapSession) isStreaming() bool {
	return m.req.Stream
}

func (m *mapSession) isEndpointUpdate() bool {
	return !m.req.Stream && m.req.OmitPeers
}

func (m *mapSession) resetKeepAlive() {
	m.keepAliveTicker.Reset(m.keepAlive)
}

// stallWrite ends the session if write seq is still the one running: a
// timer firing as its write returns finds no write, or the next one under
// another number.
func (m *mapSession) stallWrite(seq uint64) {
	if m.writing.Load() != seq {
		return
	}

	m.stall()
}

// stall ends a session whose write has blocked past [writeStallTimeout]:
// it leaves the hub at once, so the node no longer counts as connected,
// and stops, which bounds the write by [stopWriteGrace].
func (m *mapSession) stall() {
	m.log.Warn().
		Caller().
		Dur("stall", m.stallTimeout).
		Msg("map write stalled, ending session")

	if sess := m.hubSession.Load(); sess != nil {
		m.h.mapHub.Leave(sess)
	}

	m.stop()
}

// stop ends the session from outside its loop, e.g. on shutdown.
func (m *mapSession) stop() {
	// Handler cleanup must wait for a concurrent deadline call before its
	// ResponseWriter is released by net/http.
	m.stopOnce.Do(func() {
		m.cancelChClosed.Store(true)
		close(m.cancelCh)

		// A channel signal cannot interrupt a response write that is blocked on
		// HTTP/2 flow control, so a client that stopped reading would keep the
		// map session, and therefore server shutdown, alive indefinitely. An
		// expired write deadline resets the stream with INTERNAL_ERROR, which
		// the client reports as a server error, so it is only a bound: an idle
		// session sees cancelCh, and a write the client keeps reading finishes
		// first, both ending the stream cleanly. writeMap checks cancelChClosed
		// after setting writing, so one side always sees the other.
		if m.writing.Load() == 0 {
			return
		}

		err := http.NewResponseController(m.w).
			SetWriteDeadline(time.Now().Add(stopWriteGrace))
		if err != nil && !errors.Is(err, http.ErrNotSupported) {
			m.log.Debug().Caller().Err(err).Msg("failed to interrupt map response write")
		}
	})
}

// renderFirst renders stream's initial map within the hub's bound on
// concurrent first maps, releasing its slot even if the render panics. It
// reports false when done closed before a slot was free. A login can take the
// node key until then, so the map is made of the snapshot that has it.
func (m *mapSession) renderFirst(
	done <-chan struct{},
	stream *mapper.Stream,
) ([]*tailcfg.MapResponse, bool, error) {
	release, ok := m.h.mapHub.RenderFirst(done, m.cancelCh)
	if !ok {
		return nil, false, nil
	}
	defer release()

	snap := m.h.state.Snapshot()
	if m.nodeKeyTaken(snap) {
		return nil, true, errMapNodeChanged
	}

	initial, err := stream.Initial(snap)

	return initial, true, err
}

// afterServeLongPoll is called when a long-polling session ends and the node
// is disconnected.
func (m *mapSession) afterServeLongPoll() {
	// The live node, not the session's copy: it may have been deleted, or
	// re-registered permanent, while the session ran.
	if node, ok := m.h.state.GetNodeByID(m.node.ID()); ok && node.IsEphemeral() {
		m.h.ephemeralGC.Schedule(m.node.ID(), m.h.cfg.Node.Ephemeral.InactivityTimeout)
	}
}

// serve handles non-streaming requests: the node tells us about its
// current configuration and only wants a status code back.
func (m *mapSession) serve() {
	err := m.h.state.UpdateNodeFromMapRequest(m.ctx, m.node.ID(), m.req)
	if errors.Is(err, context.Canceled) {
		return // nobody is there to answer
	}

	if err != nil {
		// Tailscale maps a streaming 404 to re-registration; this lite
		// endpoint only gets its status logged, and the client's next full
		// request carries the new key anyway. The status is still kept
		// truthful: a request authenticated with a replaced key, or one
		// whose node was deleted, is a 404, not a 500.
		if errors.Is(err, state.ErrNodeKeyChanged) ||
			errors.Is(err, state.ErrNodeNotInNodeStore) {
			err = NewHTTPError(http.StatusNotFound, "node not found", err)
		}

		httpError(m.w, err)

		return
	}

	// A "lite" update (!Stream && OmitPeers) lets clients update their
	// endpoints without breaking an existing long poll. The client only
	// checks the status code.
	if m.isEndpointUpdate() {
		m.w.WriteHeader(http.StatusOK)
		mapResponseEndpointUpdates.WithLabelValues("ok").Inc()
	}
}

// serveLongPoll streams the node's map: a full map first, then whatever
// changes in what the node sees, as the world changes.
//
//nolint:gocyclo
func (m *mapSession) serveLongPoll() {
	m.log.Trace().Caller().Msg("long poll session started")

	// add/done must precede cleanup: LIFO defers make shutdown's wait cover Disconnect.
	if !m.h.clientStreams.add() {
		http.Error(m.w, "server shutting down", http.StatusServiceUnavailable)

		return
	}
	defer m.h.clientStreams.done()

	// connectGen is set by [state.State.Connect] below and captured by the
	// deferred cleanup. Each Connect acquires one live session in state;
	// the cleanup must release it with exactly one [state.State.Disconnect]
	// call in every exit path, or the node stays online forever.
	var (
		connectGen uint64
		sess       *mapper.Session
	)

	defer func() {
		m.stop()

		stillConnected := false

		if sess != nil {
			util.Yield("poll: leave")

			stillConnected = m.h.mapHub.Leave(sess)
		}

		if connectGen == 0 {
			return
		}

		// When a node disconnects, it might rapidly reconnect (e.g. mobile clients, network weather).
		// Instead of immediately marking the node as offline, we wait a few seconds to see if it reconnects.
		// If it reconnects during the wait, the new session's Connect raises the
		// session count, so the release below keeps the node online.
		//
		// This avoids flapping nodes in the UI and unnecessary churn in the network.
		// This is not my favourite solution, but it kind of works in our eventually consistent world.
		//
		// When another session already replaced this one (stillConnected), skip
		// the wait — but never the release itself. A cancelled map request whose
		// handler ran late is exactly such a session: if it kept its session
		// acquired on this path, the surviving session's release could never
		// take the node offline (the relogin flake).
		// A deleted or expired node, or one whose node key a login gave to another
		// node, cannot return online through a map reconnect, so release its
		// session without the reconnect grace.
		// See: https://github.com/juanfont/headscale/issues/3410
		node, nodeExists := m.h.state.GetNodeByID(m.node.ID())

		if !stillConnected && nodeExists && !node.IsExpired() &&
			!m.nodeKeyTaken(m.h.state.Snapshot()) {
			// Wait up to 15 seconds for the node to reconnect. SaaS tells peers
			// a node left after about that long, so an outage this short moves
			// no HA primary there either.
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()

		waitForReconnect:
			for range 15 {
				if m.h.mapHub.IsConnected(m.node.ID()) {
					break
				}

				select {
				case <-m.h.mapHub.Done():
					// Reconnect grace has no purpose once the server is stopping.
					break waitForReconnect
				case <-ticker.C:
				}
			}
		}

		util.Yield("poll: release")

		err := m.h.state.Disconnect(m.node.ID(), connectGen)
		if err != nil {
			// A node deleted mid-session is gone by the time its own session
			// releases; that is the expected order, not a failure.
			if errors.Is(err, state.ErrNodeNotFound) {
				m.log.Debug().
					Caller().
					Err(err).
					Msg("node deleted before its session was released")
			} else {
				m.log.Error().Caller().Err(err).Msg("failed to disconnect node")
			}
		}

		m.afterServeLongPoll()
		m.log.Info().Caller().Msg("node has disconnected")
	}()

	ctx, cancel := context.WithCancel(
		context.WithValue(m.ctx, nodeNameContextKey, m.node.Hostname()),
	)
	defer cancel()

	m.keepAliveTicker = time.NewTicker(m.keepAlive)

	// Streaming requests are read-only since capability 68: clients report
	// their state in a separate update, and a stream's captured payload may
	// predate that update or a reauthentication.
	// Connect before Join: an ending session that sees another hub session
	// skips the reconnect grace, so every hub session must already hold its
	// Connect, or that Disconnect takes the node offline under a live session.
	connectGen = m.h.state.ConnectForMapRequest(m.node.ID(), m.node.NodeKey(), m.capVer)
	if connectGen == 0 {
		// An empty 200 would make the client retry an unexpected EOF (#3346).
		httpError(m.w, errMapNodeChanged)

		return
	}

	// Join before rendering the initial map, so a change committed between
	// the two wakes the loop instead of being lost.
	util.Yield("poll: join")

	sess = m.h.mapHub.Join(m.node.ID(), m.stop)
	m.hubSession.Store(sess)

	if sess == nil {
		httpError(m.w, errServerShuttingDown)

		return
	}

	// Cancel ephemeral GC only after Connect succeeds, or a departed node
	// whose reconnect failed would have no deletion timer (issue #3382).
	// Cancelling a node without a timer does nothing.
	m.h.ephemeralGC.Cancel(m.node.ID())

	m.log.Info().Caller().Msg("node has connected")

	stream := mapper.NewStream(m.h.cfg, m.h.mapHub, m.node.ID(), m.capVer)
	stream.Attach(sess)

	initial, ok, err := m.renderFirst(ctx.Done(), stream)
	if !ok {
		return
	}

	if errors.Is(err, errMapNodeChanged) {
		httpError(m.w, err)

		return
	}

	if err != nil {
		m.log.Error().Caller().Err(err).Msg("failed to render initial map")
		httpError(m.w, err)

		return
	}

	if !m.writeAll(initial) {
		return
	}

	stream.Delivered()

	// coalesce bounds how often an update is rendered, so a burst of
	// writes reaches the client as one update.
	coalesce := m.h.cfg.Tuning.BatchChangeDelay

	var lastUpdate time.Time

	// A render that keeps failing is retried at every commit the hub
	// routes; its error is logged once per renderErrorEvery.
	var (
		renderErrorAt time.Time
		renderErrors  int
	)

	for {
		select {
		case <-m.cancelCh:
			m.log.Trace().Caller().Msg("poll cancelled received")
			mapResponseEnded.WithLabelValues("cancelled").Inc()

			return

		case <-ctx.Done():
			m.log.Trace().Caller().Msg("poll context done")
			mapResponseEnded.WithLabelValues("done").Inc()

			return

		case <-sess.Wakes():
			if wait := coalesce - time.Since(lastUpdate); wait > 0 {
				select {
				case <-time.After(wait):
				case <-ctx.Done():
					return
				case <-m.cancelCh:
					return
				}

				// A wake sent during the wait would open a second window. It
				// is taken before the snapshot, never after: the hub wakes only
				// for a commit that is published, so the snapshot holds it.
				select {
				case <-sess.Wakes():
				default:
				}
			}

			snap := m.h.state.Snapshot()
			if m.nodeKeyTaken(snap) {
				m.log.Info().Caller().
					Msg("a login gave the node key to another node, ending map session")

				return
			}

			lastUpdate = time.Now()

			resps, err := stream.Update(snap)
			if errors.Is(err, mapper.ErrNodeGone) {
				m.log.Info().Caller().Msg("node removed, ending map session")

				return
			}

			if err != nil {
				renderErrors++

				if time.Since(renderErrorAt) >= renderErrorEvery {
					m.log.Error().
						Caller().
						Err(err).
						Int("failures", renderErrors).
						Msg("rendering map update")
					renderErrorAt, renderErrors = time.Now(), 0
				}

				continue
			}

			if !m.writeAll(resps) {
				return
			}

			stream.Delivered()

		case pr := <-sess.Pings():
			if !m.writeAll(stream.Ping(pr)) {
				return
			}

		case <-m.keepAliveTicker.C:
			err := m.writeMap(&keepAlive)
			if errors.Is(err, errMapSessionStopped) {
				mapResponseEnded.WithLabelValues("cancelled").Inc()

				return
			}

			if err != nil {
				m.log.Error().Caller().Err(err).Msg("cannot write keep alive")
				return
			}

			if debugHighCardinalityMetrics {
				mapResponseLastSentSeconds.WithLabelValues("keepalive", m.node.ID().String()).
					Set(float64(time.Now().Unix()))
			}

			mapResponseSent.WithLabelValues("ok", "keepalive").Inc()
			m.resetKeepAlive()
		}
	}
}

// nodeKeyTaken reports whether in snap a login gave the node key of the session to
// another node, which may have lost it again or be gone: the client is not this node any
// more. After a login of the same node the client ends the session itself, when it has
// its answer. Ended before that, it would ask again under the old key and take its node
// for deleted.
func (m *mapSession) nodeKeyTaken(snap *state.Snapshot) bool {
	node, ok := snap.GetNode(m.node.ID())

	return ok && node.NodeKey() != m.node.NodeKey() &&
		node.KeyLosses() != m.node.KeyLosses()
}

// writeAll writes resps in order and reports whether the stream is still
// usable.
func (m *mapSession) writeAll(resps []*tailcfg.MapResponse) bool {
	for _, resp := range resps {
		err := m.writeMap(resp)
		if errors.Is(err, errMapSessionStopped) {
			mapResponseEnded.WithLabelValues("cancelled").Inc()

			return false
		}

		if err != nil {
			m.log.Error().Caller().Err(err).Msg("cannot write update to client")
			mapResponseSent.WithLabelValues("error", "update").Inc()

			return false
		}

		mapResponseSent.WithLabelValues("ok", "update").Inc()
	}

	if len(resps) > 0 {
		m.resetKeepAlive()
	}

	return true
}

// writeMap writes the map response to the client.
// It handles compression if requested and any headers that need to be set.
// It also handles flushing the response if the [http.ResponseWriter]
// implements [http.Flusher].
func (m *mapSession) writeMap(msg *tailcfg.MapResponse) error {
	seq := m.writeSeq.Add(1)

	defer m.writing.Store(0)

	if m.cancelChClosed.Load() {
		return errMapSessionStopped
	}

	startWrite := time.Now()

	// A slow reader keeps the write moving; one that stops reading for the
	// budget is taken as gone. Armed by the first progress, once the frame
	// is encoded: encoding is the server's time, not the client's.
	stalled := time.AfterFunc(m.stallTimeout, func() { m.stallWrite(seq) })
	stalled.Stop()

	defer stalled.Stop()

	progress := func() { stalled.Reset(m.stallTimeout) }

	// Sessions sending the same update share its encoding.
	encode := func(msg *tailcfg.MapResponse, compress bool) ([]byte, error) {
		body, err := m.h.mapHub.Encode(msg, compress, encodeMapResponse)
		if err != nil {
			return nil, err
		}

		// Encoding may outlast the stop grace. A stopped session sends no
		// frame; only a write already sending needs a deadline to interrupt it.
		m.writing.Store(seq)

		if m.cancelChClosed.Load() {
			return nil, errMapSessionStopped
		}

		return body, nil
	}

	err := writeMapFrame(
		m.w,
		m.isStreaming(),
		msg,
		m.req.Compress == util.ZstdCompression,
		encode,
		progress,
	)
	if err != nil {
		return err
	}

	m.log.Trace().
		Caller().
		TimeDiff("timeSpent", time.Now(), startWrite).
		Str(zf.MachineKey, m.node.MachineKey().String()).
		Bool("keepalive", msg.KeepAlive).
		Msg("finished writing mapresp to node")

	return nil
}

// writeMapResponse writes a single map response frame: the JSON body,
// zstd-framed when the client asked for compression, behind a little-endian
// length prefix. Tailscale clients request zstd unconditionally and decode
// every frame with it, so the compression step is not optional.
func writeMapResponse(
	w http.ResponseWriter,
	compress string,
	flush bool,
	msg *tailcfg.MapResponse,
) error {
	return writeMapFrame(
		w,
		flush,
		msg,
		compress == util.ZstdCompression,
		encodeMapResponse,
		nil,
	)
}

var mapJSONBuffers = sync.Pool{New: func() any { return new(bytes.Buffer) }}

// encodeMapResponse marshals msg and, when compress, zstd compresses it.
func encodeMapResponse(msg *tailcfg.MapResponse, compress bool) ([]byte, error) {
	if msg == &keepAlive {
		return keepAliveFrame(compress)
	}

	var (
		jsonBody []byte
		err      error
	)

	if compress {
		// JSON is temporary; only the independently owned compressed bytes escape.
		//nolint:forcetypeassert // only buffers stored
		buf := mapJSONBuffers.Get().(*bytes.Buffer)
		defer func() {
			buf.Reset()
			mapJSONBuffers.Put(buf)
		}()

		err = mapper.MarshalTo(buf, msg)
		jsonBody = buf.Bytes()
	} else {
		jsonBody, err = mapper.Marshal(msg)
	}

	if err != nil {
		return nil, fmt.Errorf("marshalling map response: %w", err)
	}

	if compress {
		jsonBody = zstdframe.AppendEncode(nil, jsonBody, zstdframe.FastestCompression)
	}

	return jsonBody, nil
}

// writeMapFrame writes msg encoded by encode, length prefixed.
// When streaming it writes in chunks, calling progress once the frame is
// encoded and after each chunk the client accepted, so a caller can tell a
// slow reader from a stopped one.
func writeMapFrame(
	w http.ResponseWriter,
	flush bool,
	msg *tailcfg.MapResponse,
	compress bool,
	encode func(*tailcfg.MapResponse, bool) ([]byte, error),
	progress func(),
) error {
	jsonBody, err := encode(msg, compress)
	if err != nil {
		return err
	}

	data := make(
		[]byte,
		reservedResponseHeaderSize,
		reservedResponseHeaderSize+len(jsonBody),
	)
	//nolint:gosec // G115: JSON response size will not exceed uint32 max
	binary.LittleEndian.PutUint32(data, uint32(len(jsonBody)))
	data = append(data, jsonBody...)

	if progress != nil {
		progress()
	}

	if !flush {
		_, err = w.Write(data)

		return err
	}

	for chunk := range slices.Chunk(data, frameChunkSize) {
		_, err = w.Write(chunk)
		if err != nil {
			return err
		}

		// HTTP/2 buffers a small write, so only the flush can fail.
		err = flushError(w)
		if errors.Is(err, http.ErrNotSupported) {
			log.Error().
				Caller().
				Msg("responseWriter does not implement http.Flusher, cannot flush")
		} else if err != nil {
			return err
		}

		if progress != nil {
			progress()
		}
	}

	return nil
}

// flushError flushes w and returns the error of the writer it wraps: the
// middleware wrapping the poll's writer implements only Flush, which drops
// it, and [http.ResponseController] would stop there.
func flushError(w http.ResponseWriter) error {
	for inner := w; ; {
		if f, ok := inner.(interface{ FlushError() error }); ok {
			return f.FlushError()
		}

		u, ok := inner.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			break
		}

		inner = u.Unwrap()
	}

	return http.NewResponseController(w).Flush()
}

// frameChunkSize is how much of a frame is written before checking the
// client keeps reading.
const frameChunkSize = 16 << 10

// keepAliveFrame returns keepAlive encoded, which every session sends.
func keepAliveFrame(compress bool) ([]byte, error) {
	i := 0
	if compress {
		i = 1
	}

	f := &keepAliveFrames[i]
	f.once.Do(func() {
		f.b, f.err = json.Marshal(&keepAlive)
		if f.err == nil && compress {
			f.b = zstdframe.AppendEncode(nil, f.b, zstdframe.FastestCompression)
		}
	})

	return f.b, f.err
}

var keepAliveFrames [2]struct {
	once sync.Once
	b    []byte
	err  error
}

var keepAlive = tailcfg.MapResponse{
	KeepAlive: true,
}

// sessions counts the open map sessions so shutdown can wait for them. Once
// closed it refuses new ones: a late request on a Noise tunnel that outlived
// the HTTP server cannot race wait, or write state after it closed.
type sessions struct {
	mu     sync.Mutex
	closed bool
	open   sync.WaitGroup
}

func (s *sessions) add() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return false
	}

	s.open.Add(1)

	return true
}

func (s *sessions) done() { s.open.Done() }

func (s *sessions) close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

// wait waits for the open sessions until ctx ends, and logs when it ends
// first: a session past the deadline may fail to save its last state.
func (s *sessions) wait(ctx context.Context) {
	done := make(chan struct{})

	go func() {
		s.open.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		log.Warn().
			Msg("map sessions still open at the shutdown deadline; closing state anyway")
	}
}
