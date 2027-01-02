package mapper

import (
	"container/list"
	"context"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/juanfont/headscale/hscontrol/graph"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/rs/zerolog/log"
	"tailscale.com/control/controlclient"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
	"tailscale.com/types/persist"
)

// Stream turns world snapshots into the map responses one map session
// writes. It holds the netMap the client was last sent; every update is
// the difference between that and a fresh render, so a long-lived stream
// converges on exactly what a new stream would be sent.
type Stream struct {
	cfg    *types.Config
	hub    *Hub
	nodeID types.NodeID
	r      *renderer
	// sent is what the responses last returned carry, set before they are
	// written: the next diff starts from it. So a write that fails must end
	// the session, as poll does; diffing on would skip what never arrived.
	sent *netMap

	// pending is the peer view the responses last returned carry, recorded
	// as the node's by [Stream.Delivered] once they are written.
	pending *sentView

	// sess is the hub session the stream writes for, see [Stream.Attach].
	sess *Session
}

// Attach ties st to its hub session: once the session has left the hub,
// or its node was deleted, st records no peer history, which nothing
// would clear again. A stream with no session always records.
func (st *Stream) Attach(s *Session) { st.sess = s }

// NewStream returns a stream for nodeID speaking capVer.
func NewStream(
	cfg *types.Config,
	hub *Hub,
	nodeID types.NodeID,
	capVer tailcfg.CapabilityVersion,
) *Stream {
	return &Stream{
		cfg:    cfg,
		hub:    hub,
		nodeID: nodeID,
		r:      newRenderer(cfg, hub, nodeID, capVer),
	}
}

// rendered tells the hub the session's render of snap ended, failed when
// err is set: a failed render leaves the session holding what it held. It
// runs before [Stream.record] publishes the render to the route audit, so
// a session the render log wakes again is due to render before the audit
// can hold it to what it just rendered. A first map ends through
// [Hub.firstEnded] instead.
func (st *Stream) rendered(snap *state.Snapshot, err error) {
	if st.sess != nil {
		st.hub.ended(st.sess, snap, err == nil)
	}
}

// Initial returns the responses that open the stream: the full map, then
// the peers removed while the node had no stream, which clients that only
// learn removals from deltas would otherwise miss. A node whose history the
// hub dropped (see [Hub.Join]) gets the full map alone.
func (st *Stream) Initial(snap *state.Snapshot) ([]*tailcfg.MapResponse, error) {
	snap, previous := st.hub.firstMap(st.nodeID, st.sess, snap)

	nm, err := st.r.render(snap)
	if err != nil {
		st.hub.firstEnded(st.sess, false)

		return nil, err
	}

	out := []*tailcfg.MapResponse{fullResponse(st.cfg, nm)}

	var removed []tailcfg.NodeID

	for _, id := range previous {
		if _, ok := nm.peer(id.NodeID()); !ok && id != st.nodeID {
			removed = append(removed, id.NodeID())
		}
	}

	if len(removed) > 0 {
		out = append(
			out,
			&tailcfg.MapResponse{PeersRemoved: removed, ControlTime: out[0].ControlTime},
		)
	}

	st.sent = nm
	// As in Update; a first map's changes name every peer it holds.
	nm.base, nm.changed, nm.removed = nil, nil, nil

	st.hub.firstEnded(st.sess, true)
	st.record(snap)

	st.pending = &sentView{ids: st.r.lastPeerIDs, rev: snap.Rev()}
	st.hub.mayHavePeers(st.sess, st.nodeID, *st.pending)
	st.dump(out)

	return out, nil
}

// Update returns the responses that bring the client from what it was
// last sent to snap, or nil when nothing it sees changed.
func (st *Stream) Update(snap *state.Snapshot) ([]*tailcfg.MapResponse, error) {
	st.hub.observe(snap)

	nm, err := st.r.render(snap)
	if err != nil {
		st.rendered(snap, err)

		return nil, err
	}

	out := diff(st.r.capVer, st.sent, nm, &st.hub.frames)
	for i, resp := range out {
		out[i] = st.hub.frames.share(resp)
	}

	peersMoved := peerSetChanged(nm)
	st.sent = nm

	// base and the peers moved from it were only for this diff: keeping
	// base would chain every render this stream ever made, and no render
	// reads either of the map it follows.
	nm.base, nm.changed, nm.removed = nil, nil, nil

	st.rendered(snap, nil)
	st.record(snap)

	if len(out) > 0 {
		if peersMoved {
			st.pending = &sentView{ids: st.r.lastPeerIDs, rev: snap.Rev()}
			st.hub.mayHavePeers(st.sess, st.nodeID, *st.pending)
		}

		st.dump(out)
	}

	return out, nil
}

// record keeps, under the policy audit, what the session now holds for
// the hub's route audit.
func (st *Stream) record(snap *state.Snapshot) {
	if st.sess != nil && state.PolicyAudit() {
		st.sess.sent.Store(
			&sentRecord{nm: st.sent, rev: snap.Rev(), cfg: st.cfg, capVer: st.r.capVer},
		)
	}
}

// peerSetChanged reports whether nm sees other peers than its base.
func peerSetChanged(nm *netMap) bool {
	if nm.base == nil || len(nm.removed) > 0 {
		return true
	}

	for _, id := range nm.changed {
		if _, ok := nm.base.peer(id); !ok {
			return true
		}
	}

	return false
}

// Ping returns the response carrying pr, counted and dumped as every
// response the stream sends is.
func (st *Stream) Ping(pr *tailcfg.PingRequest) []*tailcfg.MapResponse {
	resps := []*tailcfg.MapResponse{{PingRequest: pr}}
	st.dump(resps)

	return resps
}

func (st *Stream) dump(resps []*tailcfg.MapResponse) {
	for _, r := range resps {
		mapResponseGenerated.WithLabelValues(responseType(r)).Inc()

		if debugDumpMapResponsePath != "" {
			writeDebugMapResponse(r, st.nodeID)
		}
	}
}

var mapResponseGenerated = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Namespace: "headscale",
		Name:      "mapresponse_generated_total",
		Help:      "total count of mapresponses generated by response type",
	},
	[]string{"response_type"},
)

// responseType names what a response carries, as a bounded metric label.
func responseType(r *tailcfg.MapResponse) string {
	switch {
	case len(r.Peers) > 0:
		return "full"
	case len(r.PeersChanged) > 0 || len(r.PeersRemoved) > 0:
		return "peers"
	case r.PacketFilters != nil || r.SSHPolicy != nil:
		return "policy"
	case len(r.PeersChangedPatch) > 0:
		return "patch"
	case r.Node != nil:
		return "self"
	case r.DERPMap != nil || r.DNSConfig != nil || r.Domain != "":
		return "config"
	case len(r.UserProfiles) > 0:
		return "profiles"
	case r.PingRequest != nil:
		return "ping"
	default:
		return "unknown"
	}
}

// Hub tracks every live map session so the server can tell whether a node
// is connected, deliver pings to it and end its sessions on shutdown.
type Hub struct {
	mu sync.Mutex
	// core holds the hub's sessions and peer history, under mu.
	core       hubCore
	latest     *state.Snapshot
	watchState *state.State
	watchDone  chan struct{}

	// firstMaps bounds the first maps rendering at once: after a restart
	// every node reconnects and asks for a full map together.
	firstMaps chan struct{}

	// shared is the render cache, held weakly: it lives as long as a
	// renderer does.
	shared weak.Pointer[renderCache]
	// rev and peersRev are the newest snapshot the watcher advanced the
	// cache to. A new cache starts there, so a render of an older
	// snapshot cannot admit a node or class cleanup already dropped.
	rev, peersRev uint64

	// frames is shared by every session's encoder.
	frames frameCache

	// renders are what sessions rendered and failed to since the last
	// routing, for the commits a routing compares end to end.
	renders renderLog

	// done ends [Hub.Watch].
	done chan struct{}

	now func() time.Time

	// beforeRoute, loaded, drained and routed are test hooks, set before
	// [Hub.Watch]. beforeRoute runs before the watcher takes a commit's
	// snapshot, so a slow one lets commits coalesce; loaded once it took
	// one and worked out Route's answer, before the render log is visited;
	// drained once every shard was visited; routed once the watcher woke
	// what a routing from revision from to revision to reached, with how
	// many of those only the render log named.
	beforeRoute     func()
	loaded, drained func()
	routed          func(from, to uint64, between int)
}

// hubCore is what the hub decides sessions, their first maps and peer
// history with. Its fields are read and written only under [Hub.mu], by its
// own methods and the hub's queries. Its methods take no lock and read no
// clock, and reach a session's channels only through what the hub passes
// them: the hub carries out what they return.
type hubCore struct {
	sessions map[types.NodeID]map[*Session]struct{}
	admitted uint64
	closed   bool

	// sentPeers is the peer view each node was last sent, kept across its
	// sessions so a reconnect can announce peers removed in between. Views
	// are the snapshot's, shared by every node seeing the same peers, so
	// this costs no copy per node within one generation. Offline nodes can
	// pin different generations, O(nodes²) in aggregate, so their entries
	// are bounded (see offline): a node back after its entry was dropped
	// gets the full map alone.
	sentPeers map[types.NodeID]sentView

	// offline lists, oldest first, the nodes whose history outlived their
	// last session, and offlineAt indexes it. Their history is dropped
	// after peerHistoryTTL, or oldest first while retained exceeds
	// maxHistoryIDs.
	offline   list.List
	offlineAt map[types.NodeID]*list.Element
	// views counts the offline histories holding each view, so a view
	// shared by many nodes counts once in retained.
	views map[viewKey]int
	// retained is what the history beyond each connected node's shared
	// views costs, in IDs of backing arrays: one per offline history and
	// the views it holds, and the folded attempts of connected nodes, which
	// no snapshot shares.
	retained int

	maxHistoryIDs int
}

// peerHistoryTTL is how long a node's peer history outlives its last
// session, as upstream kept a disconnected node's sent peers.
const peerHistoryTTL = 15 * time.Minute

// peerHistorySweep is how often [Hub.Watch] drops expired history when no
// reconnect does, as often as upstream swept.
const peerHistorySweep = 5 * time.Minute

// maxPeerHistoryIDs bounds the peer IDs offline histories retain: the TTL
// alone lets a burst of churn pin one generation per offline node.
const maxPeerHistoryIDs = 1 << 19

// offlineHistory is the history of a node with no session, and the views
// it was counted with.
type offlineHistory struct {
	id    types.NodeID
	since time.Time
	views [][]types.NodeID
}

// viewKey identifies a view by its backing array.
type viewKey struct {
	first *types.NodeID
	n     int
}

// expireHistory drops the peer history of nodes offline for longer than
// [peerHistoryTTL].
func (h *Hub) expireHistory() {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.core.expire(h.now())
}

func (c *hubCore) expire(now time.Time) {
	for e := c.offline.Front(); e != nil; e = c.offline.Front() {
		o, _ := e.Value.(*offlineHistory)
		if now.Sub(o.since) < peerHistoryTTL {
			return
		}

		c.dropHistory(o.id)
	}
}

// offlineNode starts bounding nodeID's history: its last session left.
func (c *hubCore) offlineNode(nodeID types.NodeID, now time.Time) {
	c.expire(now)

	cur, ok := c.sentPeers[nodeID]
	if _, listed := c.offlineAt[nodeID]; !ok || listed {
		return
	}

	// Its folded attempts are counted as a view now.
	c.retained -= foldedCost(cur)

	o := &offlineHistory{
		id:    nodeID,
		since: now,
		views: append([][]types.NodeID{cur.ids}, cur.attempts...),
	}
	for _, v := range o.views {
		c.holdView(v, 1)
	}

	// The entry itself costs, so histories with no IDs are bounded too.
	c.retained++
	c.offlineAt[nodeID] = c.offline.PushBack(o)

	c.bound(nodeID)
}

// bound drops histories, oldest offline first, while retained is over the
// cap; when none is offline, nodeID's goes, as the node whose history just
// grew. A node whose history is dropped gets its next full map alone.
func (c *hubCore) bound(nodeID types.NodeID) {
	for c.retained > c.maxHistoryIDs {
		e := c.offline.Front()
		if e == nil {
			if _, ok := c.sentPeers[nodeID]; ok {
				c.dropHistory(nodeID)
			}

			return
		}

		oldest, _ := e.Value.(*offlineHistory)
		c.dropHistory(oldest.id)
	}
}

// foldedCost is what v's folded attempts cost while its node is connected:
// their union is the node's own, unlike the snapshot views attempts share.
func foldedCost(v sentView) int {
	if !v.folded {
		return 0
	}

	return cap(v.ids)
}

// onlineNode stops bounding nodeID's history: it has a session again, or
// its history goes.
func (c *hubCore) onlineNode(nodeID types.NodeID) {
	e, ok := c.offlineAt[nodeID]
	if !ok {
		return
	}

	c.offline.Remove(e)
	delete(c.offlineAt, nodeID)

	o, _ := e.Value.(*offlineHistory)
	for _, v := range o.views {
		c.holdView(v, -1)
	}

	c.retained--
	c.retained += foldedCost(c.sentPeers[nodeID])
}

func (c *hubCore) dropHistory(nodeID types.NodeID) {
	c.onlineNode(nodeID)
	c.retained -= foldedCost(c.sentPeers[nodeID])
	delete(c.sentPeers, nodeID)
}

// holdView adds delta offline holders to v, counting its backing array in
// retained while it has any: a view pins all of it.
func (c *hubCore) holdView(v []types.NodeID, delta int) {
	if len(v) == 0 {
		return
	}

	k := viewKey{first: &v[0], n: len(v)}
	before := c.views[k]

	switch after := before + delta; {
	case after == 0:
		delete(c.views, k)
		c.retained -= cap(v)
	case before == 0:
		c.views[k] = after
		c.retained += cap(v)
	default:
		c.views[k] = after
	}
}

// renderLog is what the hub knows of the renders that end around its
// routings. A routing from a to c compares a and c only, which is exact for
// a session holding a's render; one whose render was of a snapshot x
// strictly between can hold what neither end has, and needs waking exactly
// when the change from x to c reaches it, which [Route] over x and c says.
// A render reports the snapshot it rendered as it ends, a first map the one
// the hub chose for it: before the routing past it, it is left for that
// routing to weigh; after, the render itself asks [Route] up to where the
// hub has routed. A session woken but not yet
// rendering takes a snapshot at least as new as every routing so far, so
// nothing is kept for it but what its earlier renders left. The log is kept
// in shards, by session, so renders ending together seldom wait on one
// another.
type renderLog struct {
	shards [renderShards]renderShard

	// reach is, per revision rendered and revision routed to, whom the
	// change between them reaches: the renders of one commit, the hub's
	// weighing of them and the routing's own answer are worked out once,
	// whatever snapshot of the commit each holds. A routing drops the
	// pairs of the routings before it.
	reachMu sync.Mutex
	reach   map[[2]uint64]*reachSet

	// hook, set by tests, runs at the points renderPoint names, in the
	// shard named, so a test can put a routing, or a render's end, exactly
	// there.
	hook func(renderPoint, *renderShard)
	// route, set by tests, answers in Route's place for two snapshots, so a
	// test can drive the hub against a model.
	route func(old, cur *state.Snapshot) (bool, map[types.NodeID]struct{})
}

// reachSet is [Route] over a pair of snapshots, worked out once. ok is set
// when it was: a Route that panicked leaves it unset, and a session asking
// is then woken rather than left.
type reachSet struct {
	once sync.Once
	ok   bool
	all  bool
	wake map[types.NodeID]struct{}
}

const renderShards = 16

// renderPoint names a point in [renderLog.end] or [renderLog.between] for
// its test hook.
type renderPoint int

const (
	// renderDecided is where end has decided and recorded what to do with
	// a render, its shard's lock still held.
	renderDecided renderPoint = iota
	// routingDrained is where a routing has taken a shard's renders and
	// moved the shard on, its lock still held.
	routingDrained
)

type renderShard struct {
	logShard

	mu sync.Mutex
}

// logShard is a shard's log as plain data: each of its methods decides and
// records in one call, which the shard's lock holds whole.
type logShard struct {
	// routed is the snapshot the last routing went to.
	routed *state.Snapshot
	// done are the renders finished since then, of snapshots past it, for
	// the next routings to weigh.
	done []renderDone
	// failed are the nodes whose render failed since then, of a snapshot no
	// routing has gone past. They hold what they held before, which no
	// routing describes, so the next routing wakes them whatever it names:
	// only a new snapshot can render otherwise.
	//
	// TODO(kradalby): overwake/failed-render-rewake: a session whose render
	// keeps failing is woken and renders again at every routing, whatever
	// the routing names, until a render succeeds (a node whose own stored
	// data fails to render). Safe: it costs a render per routing and keeps
	// the session converging once it can. Fixing it takes waking it only
	// when the routing's change reaches what failed, or backing off. No
	// test bounds it: the hub properties hold convergence only. No upstream
	// reference: headscale's own hub.
	failed []types.NodeID
}

type renderDone struct {
	id   types.NodeID
	snap *state.Snapshot
}

func (l *renderLog) shard(
	s *Session,
) *renderShard {
	return &l.shards[s.admitted%renderShards]
}

func (l *renderLog) at(p renderPoint, sh *renderShard) {
	if l.hook != nil {
		l.hook(p, sh)
	}
}

// end records that s rendered snap, or failed to, and reports whether s
// must be woken again now, and up to which revision the hub routed. A
// render of the snapshot its shard was routed to is exact and leaves
// nothing. If a routing has gone past snap, nothing will weigh the render
// but this: s is woken again when the change from snap to where the hub
// routed reaches it, or when the render failed, since a newer snapshot may
// render. A failed render of the routed snapshot is left for the next
// routing, which a newer snapshot comes with.
func (l *renderLog) end(s *Session, snap *state.Snapshot, ok bool) (uint64, bool) {
	sh := l.shard(s)
	sh.mu.Lock()
	routed := sh.end(s.NodeID, snap, ok)
	l.at(renderDecided, sh)
	sh.mu.Unlock()

	if routed == nil {
		return 0, false
	}

	return routed.Rev(), !ok ||
		l.set(snap.Rev(), routed.Rev()).has(l, snap, routed, s.NodeID)
}

// end records that id rendered snap, or failed to, unless a routing went
// past snap: then it records nothing and returns where that routing went.
func (sh *logShard) end(id types.NodeID, snap *state.Snapshot, ok bool) *state.Snapshot {
	routed := sh.routed

	switch {
	case routed != nil && routed.Rev() > snap.Rev():
		return routed
	case !ok:
		sh.failed = append(sh.failed, id)
	case routed == nil || routed.Rev() != snap.Rev():
		sh.done = append(sh.done, renderDone{id: id, snap: snap})
	}

	return nil
}

// set returns the reach set of revisions from and to, made if need be.
func (l *renderLog) set(from, to uint64) *reachSet {
	key := [2]uint64{from, to}

	l.reachMu.Lock()
	defer l.reachMu.Unlock()

	r, ok := l.reach[key]
	if !ok {
		if l.reach == nil {
			l.reach = make(map[[2]uint64]*reachSet)
		}

		r = &reachSet{}
		l.reach[key] = r
	}

	return r
}

// routing starts the routing from a to c: it drops the reach sets of the
// routings before and keeps the routing's own, all and wake, for the
// renders of a that end after it.
func (l *renderLog) routing(
	a, c *state.Snapshot,
	all bool,
	wake map[types.NodeID]struct{},
) {
	l.reachMu.Lock()
	defer l.reachMu.Unlock()

	for key := range l.reach {
		if key[1] != c.Rev() {
			delete(l.reach, key)
		}
	}

	if a == nil {
		return
	}

	r := &reachSet{ok: true, all: all, wake: wake}
	r.once.Do(func() {})

	if l.reach == nil {
		l.reach = make(map[[2]uint64]*reachSet)
	}

	l.reach[[2]uint64{a.Rev(), c.Rev()}] = r
}

// answer is Route over old and cur, whose change is c.
func (l *renderLog) answer(
	old, cur *state.Snapshot,
	c state.Change,
) (bool, map[types.NodeID]struct{}) {
	if l.route != nil {
		return l.route(old, cur)
	}

	return Route(old, cur, c)
}

func (r *reachSet) has(l *renderLog, old, cur *state.Snapshot, id types.NodeID) bool {
	r.once.Do(func() {
		r.all, r.wake = l.answer(old, cur, cur.Since(old))
		r.ok = true
	})

	_, named := r.wake[id]

	return !r.ok || r.all || named
}

// between returns the nodes whose sessions a routing from snapshot from to
// snapshot to must wake besides those it names: a session whose render
// failed, and one that rendered a snapshot strictly between the two that
// the change from it to the routing's end reaches, weighed unless the
// routing wakes every session anyway. Every shard moves to that end;
// renders of snapshots past it are kept for the next routing.
func (l *renderLog) between(from, to *state.Snapshot, all bool) []types.NodeID {
	var (
		out   []types.NodeID
		weigh []renderDone
	)

	for i := range l.shards {
		out, weigh = l.shards[i].between(l, out, weigh, from, to)
	}

	if all {
		return out
	}

	sets := map[uint64]*reachSet{}

	for _, d := range weigh {
		r, ok := sets[d.snap.Rev()]
		if !ok {
			r = l.set(d.snap.Rev(), to.Rev())
			sets[d.snap.Rev()] = r
		}

		if r.has(l, d.snap, to, d.id) {
			out = append(out, d.id)
		}
	}

	return out
}

func (sh *renderShard) between(
	l *renderLog,
	out []types.NodeID,
	weigh []renderDone,
	from, to *state.Snapshot,
) ([]types.NodeID, []renderDone) {
	sh.mu.Lock()
	defer sh.mu.Unlock()

	out, weigh = sh.visit(out, weigh, from, to)
	l.at(routingDrained, sh)

	return out, weigh
}

// visit hands the routing from `from` to `to` the shard's failed renders,
// to wake, and its renders of a snapshot strictly between, to weigh; it
// keeps the renders past `to`, and moves the shard there.
func (sh *logShard) visit(
	out []types.NodeID,
	weigh []renderDone,
	from, to *state.Snapshot,
) ([]types.NodeID, []renderDone) {
	out = append(out, sh.failed...)
	sh.failed = nil

	kept := sh.done[:0]

	// TODO(kradalby): overwake/render-log-stale-entries: every render a
	// session ended since the last routing is weighed, also one older than
	// a later render of the same session, which can wake it again for a
	// change its later render already holds (a session woken twice between
	// two routings). Safe: a render that sends nothing. Fixing it takes
	// keeping each session's latest render only. No test bounds it: the
	// hub properties hold convergence only. No upstream reference:
	// headscale's own hub.
	for _, d := range sh.done {
		switch rev := d.snap.Rev(); {
		case rev > to.Rev():
			kept = append(kept, d)
		case rev == to.Rev(), from != nil && rev == from.Rev():
			// A routing's end: compared from or to, exactly.
		default:
			weigh = append(weigh, d)
		}
	}

	clear(sh.done[len(kept):])
	sh.done = kept
	sh.routed = to

	return out, weigh
}

// Session is one live map stream of a node.
type Session struct {
	NodeID types.NodeID

	pings chan *tailcfg.PingRequest
	wakes chan struct{}
	stop  func()

	// left is set, under the hub's lock, once the session left the hub or
	// its node was deleted; a write still in flight then records nothing.
	left     bool
	admitted uint64
	// first is, under the hub's lock, the snapshot its first map renders,
	// from [Hub.firstMap] until [Hub.firstEnded].
	first *state.Snapshot

	// woken is, under the policy audit and the hub's lock, the latest
	// commit that woke the session; sent what its stream last rendered.
	woken uint64
	sent  atomic.Pointer[sentRecord]
}

// sentRecord is what a session's stream rendered, at which commit, for
// the route audit.
type sentRecord struct {
	nm     *netMap
	rev    uint64
	cfg    *types.Config
	capVer tailcfg.CapabilityVersion
}

// Pings delivers ping requests for the session's node.
func (s *Session) Pings() <-chan *tailcfg.PingRequest { return s.pings }

// Wakes receives when a commit may have changed what the session's node
// is sent; at most one wake-up is pending.
func (s *Session) Wakes() <-chan struct{} { return s.wakes }

func (s *Session) wake() {
	select {
	case s.wakes <- struct{}{}:
	default:
	}
}

// NewHub returns an empty hub.
func NewHub() *Hub {
	return &Hub{
		core: hubCore{
			sessions:      make(map[types.NodeID]map[*Session]struct{}),
			sentPeers:     make(map[types.NodeID]sentView),
			offlineAt:     make(map[types.NodeID]*list.Element),
			views:         make(map[viewKey]int),
			maxHistoryIDs: maxPeerHistoryIDs,
		},
		done:      make(chan struct{}),
		firstMaps: make(chan struct{}, runtime.GOMAXPROCS(0)),

		now: time.Now,
	}
}

// RenderFirst waits for a slot to render a session's first map and
// returns its release, or false when done or stop closes first, or the
// hub does: a session that ended while queued renders nothing.
func (h *Hub) RenderFirst(done, stop <-chan struct{}) (func(), bool) {
	select {
	case h.firstMaps <- struct{}{}:
		return func() { <-h.firstMaps }, true
	case <-done:
		return nil, false
	case <-stop:
		return nil, false
	case <-h.done:
		return nil, false
	}
}

// Watch follows s until the hub closes. After each commit it wakes the
// sessions [Route] names, and those the render log does: sessions that
// rendered between commits it routed together and whom the rest reaches,
// and sessions whose render failed. It ends the sessions of nodes that were
// deleted, even a session whose write is blocked, which its own loop cannot
// notice. It subscribes before returning: a session that renders after
// Watch returns is woken for every later commit.
// The returned channel closes after the subscription and watcher have stopped.
// A Hub belongs to exactly one State, including after that State closes.
// Reconstructed worlds start their revisions over and require a fresh Hub.
func (h *Hub) Watch(s *state.State) <-chan struct{} {
	first := s.Snapshot()

	h.mu.Lock()
	if h.core.closed {
		done := h.watchDone
		h.mu.Unlock()

		if done == nil {
			return h.done
		}

		return done
	}

	if h.watchState != nil {
		same := h.watchState == s
		h.mu.Unlock()

		if !same {
			panic(hubWorldMismatch)
		}

		return h.watchDone
	}

	if h.latest != nil && !h.latest.SameWorld(first) {
		h.mu.Unlock()
		panic(hubWorldMismatch)
	}

	h.watchDone = make(chan struct{})
	h.watchState = s
	h.mu.Unlock()

	sub := s.Subscribe()
	last := s.Snapshot()

	h.observe(last)
	go func() {
		defer close(h.watchDone)

		h.watch(s, sub, last)
	}()

	return h.watchDone
}

func (h *Hub) watch(s *state.State, sub *graph.Subscription, last *state.Snapshot) {
	defer sub.Close()

	expire := time.NewTicker(peerHistorySweep)
	defer expire.Stop()

	for {
		select {
		case <-h.done:
			return
		case <-expire.C:
			h.expireHistory()

			continue
		case <-sub.C:
		}

		if h.beforeRoute != nil {
			h.beforeRoute()
		}

		snap := s.Snapshot()
		from := last.Rev()
		change, all, wake, between := h.route(last, snap)
		last = snap

		h.advance(snap)
		cleanup := snap

		if change.Resync {
			// The edit log can no longer name transient deleted nodes.
			// Check only state retained by the hub, not the whole tailnet.
			h.mu.Lock()
			for id := range h.core.sessions {
				change.Nodes = append(change.Nodes, id)
			}

			for id := range h.core.sentPeers {
				change.Nodes = append(change.Nodes, id)
			}
			h.mu.Unlock()

			if rc := h.held(); rc != nil {
				rc.renders.m.Range(func(id, _ any) bool {
					//nolint:forcetypeassert // keyed by NodeID
					change.Nodes = append(change.Nodes, id.(types.NodeID))
					return true
				})
			}
			// A retained session may have joined after snap was read.
			cleanup = s.Snapshot()
			h.advance(cleanup)
		}

		slices.Sort(change.Nodes)

		change.Nodes = slices.Compact(change.Nodes)
		for _, id := range change.Nodes {
			if _, live := cleanup.GetNode(id); !live {
				h.forget(id)
			}
		}

		if !state.PolicyAudit() {
			h.wake(all, wake)
		} else {
			h.wakeAt(all, wake, snap.Rev())

			if !all {
				h.auditRoutes(snap, wake)
			}
		}

		if h.routed != nil {
			h.routed(from, snap.Rev(), between)
		}
	}
}

// route returns what changed from last to snap and the sessions it
// reaches, as [Route], and how many of those the render log alone named.
// Wakes coalesce: snap can be several commits past last, and Since covers
// them all for a session holding last's render; a session that rendered a
// snapshot in between is woken again when the rest reaches it.
func (h *Hub) route(
	last, snap *state.Snapshot,
) (state.Change, bool, map[types.NodeID]struct{}, int) {
	change := snap.Since(last)
	all, wake := h.renders.answer(last, snap, change)

	h.renders.routing(last, snap, all, wake)

	if h.loaded != nil {
		h.loaded()
	}

	between := h.renders.between(last, snap, all)

	if h.drained != nil {
		h.drained()
	}

	if all || len(between) == 0 {
		return change, all, wake, 0
	}

	// wake is the reach set renders of last now read: wake a copy.
	wake = maps.Clone(wake)
	added := 0

	for _, id := range between {
		if _, ok := wake[id]; !ok {
			wake[id] = struct{}{}
			added++
		}
	}

	return change, all, wake, added
}

// cache returns the render cache, made anew once no renderer holds it.
func (h *Hub) cache() *renderCache {
	h.mu.Lock()
	defer h.mu.Unlock()

	if rc := h.shared.Value(); rc != nil {
		return rc
	}

	rc := &renderCache{}
	rc.renders.floor, rc.classes.pruned = h.rev, h.peersRev
	h.shared = weak.Make(rc)

	return rc
}

// held returns the render cache while a renderer still holds it.
func (h *Hub) held() *renderCache {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.shared.Value()
}

// advance moves the render cache to snap, and starts a cache made from
// now on there. The watcher calls it before deletion cleanup, even
// when a resync finds no retained IDs.
func (h *Hub) advance(snap *state.Snapshot) {
	h.mu.Lock()
	if h.latest != nil && !h.latest.SameWorld(snap) {
		h.mu.Unlock()
		panic(hubWorldMismatch)
	}

	if h.latest == nil || h.latest.Rev() < snap.Rev() {
		h.latest = snap
	}

	h.rev, h.peersRev = max(h.rev, snap.Rev()), max(h.peersRev, snap.PeersRev())
	h.mu.Unlock()

	if rc := h.held(); rc != nil {
		rc.renders.advance(snap.Rev())
		rc.classes.advance(snap)
	}

	h.frames.release(snap.Time())
}

// Route returns the nodes whose sessions a change from old to cur can
// reach: all of them, or those in wake. A node's map holds itself, its
// peers and what every map reads, so a change reaches
//   - every node, when something every map reads changed;
//   - a node, when it changed, gained or lost a primary route, its peers
//     or its policy capabilities changed, its packet filter or SSH policy
//     can have changed, or its side set or side facts did, which the
//     routes every peer offers it read;
//   - the nodes that see a node before and after, when it changed, its
//     primary routes moved, its capabilities changed, or it serves a route
//     whose cover moved, which the routes it offers them read;
//   - the nodes that see any node serving routes, when what every route
//     reads moved.
//
// Peer visibility is not symmetric: an exit node sees every source of a
// capability grant whose destination reaches the internet, which does not
// see it. So the nodes a change reaches are the node's readers
// ([state.Snapshot.PeerReaders]), not its own view. Its readers in old
// suffice: one that starts or stops reading it has its peers changed, so
// PeerSets names it. An online flip needs no check of the node's role
// (router, relay, via): a peer's map reads the node's online state only
// through the node's own entry and the primaries, and both wake the peer.
func Route(old, cur *state.Snapshot, c state.Change) (bool, map[types.NodeID]struct{}) {
	if old == nil || c.Global {
		return true, nil
	}

	wake := make(map[types.NodeID]struct{})

	add := func(ids []types.NodeID) {
		for _, id := range ids {
			wake[id] = struct{}{}
		}
	}

	// A node whose change no map renders wakes nobody; its health reaches
	// the election, and so Primaries, on its own.
	//
	// TODO(kradalby): overwake/announce-readers: SameRender reads the node's
	// own render and its peer render as one, so a change only its own map
	// shows (the routes it announces, which no peer render carries) wakes
	// every node that sees it for nothing. Safe: wakes that send nothing.
	// Fixing it takes telling the node's own render from its peer render
	// here: the node itself for the first, its viewers for the second.
	// Tolerated by the woken-with-nothing-to-send ceiling of
	// TestRapidSessionsFollowGeneratedScenarios. No upstream reference: the
	// render split is headscale's.
	nodes := slices.DeleteFunc(slices.Clone(c.Nodes), func(id types.NodeID) bool {
		was, wasOK := old.GetNode(id)
		is, isOK := cur.GetNode(id)

		return cur.Rev() == old.Rev()+1 && wasOK && isOK && was.SameRender(is)
	})

	add(nodes)

	// How a node is sent its filter reads what its client reports of
	// itself ([policyv2.FilterDelivery]), which no other map renders: only
	// the node's own session can move.
	if cur.FilterChunks() {
		for _, id := range c.Nodes {
			was, wasOK := old.GetNode(id)
			is, isOK := cur.GetNode(id)

			if wasOK && isOK &&
				deliveryKeyOf(
					true,
					was.Hostinfo(),
				) != deliveryKeyOf(
					true,
					is.Hostinfo(),
				) {
				wake[id] = struct{}{}
			}
		}
	}

	add(c.Primaries)
	add(c.PeerSets)
	add(c.Filters)
	add(c.Caps)
	add(c.RouteViewers)

	// TODO(kradalby): overwake/stamp-viewers, overwake/routers-cover,
	// overwake/all-routers: every node that sees a node of Caps, Routers, or,
	// with AllRouters, any routed node, is woken whole, whether or not what
	// it is sent of that node moved; see those keys at their sources
	// (PeerCapMap, Sides.RoutersMovedSince, Snapshot.Since). Readers woken
	// so are a large part of the sessions woken for nothing between
	// neighbouring commits, which the ceiling of
	// TestRapidSessionsFollowGeneratedScenarios pins. No upstream reference:
	// headscale's own routing.
	viewed := [][]types.NodeID{nodes, c.Primaries, c.Caps, c.Routers}

	if c.AllRouters {
		viewed = append(viewed, old.RoutedNodes(), cur.RoutedNodes())
	}

	for _, v := range reachedViews(old, viewed...) {
		add(v)
	}

	return false, wake
}

// reachedViews returns, as distinct lists, the nodes that see a node of ids
// in snap. The lists are shared holder lists, so a change of many nodes
// walks each once rather than once per node.
func reachedViews(snap *state.Snapshot, ids ...[]types.NodeID) [][]types.NodeID {
	type viewKey struct {
		first *types.NodeID
		n     int
	}

	seen := make(map[viewKey]struct{})

	var out [][]types.NodeID

	for _, group := range ids {
		for _, id := range group {
			for _, v := range snap.PeerReaders(id) {
				if len(v) == 0 {
					continue
				}

				if _, ok := seen[viewKey{&v[0], len(v)}]; ok {
					continue
				}

				seen[viewKey{&v[0], len(v)}] = struct{}{}
				out = append(out, v)
			}
		}
	}

	return out
}

// wake wakes every session, or the sessions of the nodes in ids.
func (h *Hub) wake(all bool, ids map[types.NodeID]struct{}) { h.wakeAt(all, ids, 0) }

// rewake wakes s again for the render log, the hub having routed to rev:
// under the audit s is then due to render rev, as a routing's wake makes
// it, so the route audit does not hold it to the render it just ended.
func (h *Hub) rewake(s *Session, rev uint64) {
	if state.PolicyAudit() {
		h.mu.Lock()
		h.core.woke(s, rev)
		h.mu.Unlock()
	}

	s.wake()
}

// woke records, for the route audit, that s is due to render rev.
func (c *hubCore) woke(s *Session, rev uint64) { s.woken = max(s.woken, rev) }

// wakeAt is [Hub.wake] for commit rev, which the route audit tells the
// sessions still to render it by; zero, as without the audit, records
// nothing.
func (h *Hub) wakeAt(all bool, ids map[types.NodeID]struct{}, rev uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.core.wake(all, ids, rev, (*Session).wake)
}

// wake rings, through ring, every session or the sessions of the nodes in
// ids, recording rev for the route audit unless it is zero.
func (c *hubCore) wake(
	all bool,
	ids map[types.NodeID]struct{},
	rev uint64,
	ring func(*Session),
) {
	woke := func(s *Session) {
		if rev != 0 {
			c.woke(s, rev)
		}

		ring(s)
	}

	if all {
		for _, set := range c.sessions {
			for s := range set {
				woke(s)
			}
		}

		return
	}

	for id := range ids {
		for s := range c.sessions[id] {
			woke(s)
		}
	}
}

var (
	routeAuditRuns     atomic.Uint64
	routeAuditFailures atomic.Uint64
)

// RouteAuditRuns counts the sessions the route audit rendered afresh.
func RouteAuditRuns() uint64 { return routeAuditRuns.Load() }

// RouteAuditFailures counts the sessions the route audit found holding a
// map other than a fresh render's.
func RouteAuditFailures() uint64 { return routeAuditFailures.Load() }

// auditRoutes holds routing to the snapshot, under the policy audit: every
// session [Route] did not wake for snap, single or coalesced, and that
// rendered no earlier than it was last woken, must hold what a fresh render
// of snap gives, or a write it was never told of left it stale. A change
// that wakes everyone is not audited: coalesced commits that moved anything
// a map renders besides the nodes are such a change, so under load, when
// commits coalesce, fewer are audited.
//
// A fresh render has render caches of its own and filters cut afresh, none
// carried over on routing's word, and reads SSH without filling the
// compile's caches, which SSH routing reads; it shares only the snapshot's
// lazily built values, which no routing decision reads. What sessions hold
// is immutable once recorded, and the renders run on the hub's goroutine,
// after waking, under no lock commits wait on.
func (h *Hub) auditRoutes(snap *state.Snapshot, woken map[types.NodeID]struct{}) {
	h.mu.Lock()
	todo := h.core.unwoken(snap.Rev(), woken)
	h.mu.Unlock()

	if len(todo) == 0 {
		return
	}

	fresh := snap.Uncached()
	rc := &renderCache{}

	for _, t := range todo {
		out, err := freshDiff(t.rec.cfg, fresh, t.id, t.rec.capVer, t.rec.nm, rc)
		if errors.Is(err, ErrNodeGone) {
			continue
		}

		routeAuditRuns.Add(1)

		if err != nil {
			log.Error().
				Err(err).
				Uint64(zf.NodeID, t.id.Uint64()).
				Msg("policy audit: route: rendering afresh")

			continue
		}

		if len(out) > 0 {
			routeAuditFailures.Add(1)
			log.Error().
				Uint64(zf.NodeID, t.id.Uint64()).
				Uint64("sent.rev", t.rec.rev).
				Uint64("rev", snap.Rev()).
				Str("diff", describeResponses(out)).
				Msg("policy audit: route: a session routing did not wake holds a stale map")
		}
	}
}

// auditHeld is what a session the route audit renders afresh held.
type auditHeld struct {
	id  types.NodeID
	rec *sentRecord
}

// unwoken returns what the sessions routing to rev did not wake hold, of
// those that rendered no earlier than they were last woken.
func (c *hubCore) unwoken(rev uint64, woken map[types.NodeID]struct{}) []auditHeld {
	var todo []auditHeld

	for id, set := range c.sessions {
		if _, ok := woken[id]; ok {
			continue
		}

		for s := range set {
			if rec := s.sent.Load(); !s.left && rec != nil && rec.rev >= s.woken &&
				rec.rev <= rev {
				todo = append(todo, auditHeld{id: id, rec: rec})
			}
		}
	}

	return todo
}

// freshDiff renders node's map from snap with caches of its own, rc, and
// returns what would bring a client holding sent to it: nothing when sent
// is what the session should hold.
func freshDiff(
	cfg *types.Config,
	snap *state.Snapshot,
	node types.NodeID,
	capVer tailcfg.CapabilityVersion,
	sent *netMap,
	rc *renderCache,
) ([]*tailcfg.MapResponse, error) {
	r := &renderer{
		cfg:     cfg,
		nodeID:  node,
		capVer:  capVer,
		renders: &rc.renders,
		classes: &rc.classes,
	}

	nm, err := r.render(snap)
	if err != nil {
		return nil, err
	}

	return diff(capVer, sent, nm, nil), nil
}

// describeResponses names what responses carry, for a log line.
func describeResponses(resps []*tailcfg.MapResponse) string {
	var parts []string

	for _, r := range resps {
		if r.Node != nil {
			parts = append(parts, "self")
		}

		if r.PacketFilters != nil {
			parts = append(parts, "filter")
		}

		if r.SSHPolicy != nil {
			parts = append(parts, "ssh")
		}

		if r.DNSConfig != nil {
			parts = append(parts, "dns")
		}

		if r.DERPMap != nil {
			parts = append(parts, "derp")
		}

		if len(r.UserProfiles) > 0 {
			parts = append(parts, "profiles")
		}

		for _, ids := range [][]tailcfg.NodeID{peerIDsOf(r.Peers), peerIDsOf(r.PeersChanged), r.PeersRemoved} {
			if len(ids) > 0 {
				parts = append(parts, fmt.Sprintf("peers%v", ids))
			}
		}

		for _, p := range r.PeersChangedPatch {
			parts = append(parts, fmt.Sprintf("patch[%d]", p.NodeID))
		}
	}

	return strings.Join(parts, " ")
}

func peerIDsOf(nodes []*tailcfg.Node) []tailcfg.NodeID {
	ids := make([]tailcfg.NodeID, 0, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.ID)
	}

	return ids
}

// forget ends the sessions of a deleted node and drops its hub state.
func (h *Hub) forget(id types.NodeID) {
	h.mu.Lock()
	stops := h.core.forget(id)
	h.mu.Unlock()

	if rc := h.held(); rc != nil {
		rc.renders.forget(id)
	}

	for _, stop := range stops {
		stop()
	}
}

// forget ends the sessions of a deleted node and drops its history; it
// returns the sessions' stops.
func (c *hubCore) forget(id types.NodeID) []func() {
	stops := make([]func(), 0, len(c.sessions[id]))
	for s := range c.sessions[id] {
		s.left = true
		stops = append(stops, s.stop)
	}

	delete(c.sessions, id)

	c.dropHistory(id)

	return stops
}

// maxConcurrentMapSessionsPerNode bounds overlapping authenticated map requests.
const maxConcurrentMapSessionsPerNode = 4

// Join registers a session of nodeID, keeping its peer history unless the
// node was offline longer than [peerHistoryTTL]. stop ends the session;
// the hub calls it on shutdown. It returns nil once the hub is closed.
func (h *Hub) Join(nodeID types.NodeID, stop func()) *Session {
	h.mu.Lock()
	s, evicted := h.core.join(nodeID, stop, h.now())
	h.mu.Unlock()

	if evicted != nil {
		evicted.stop()
	}

	return s
}

// join admits a session of nodeID, or none once closed, and returns the
// session it evicted past the limit, if any, for its stop.
func (c *hubCore) join(
	nodeID types.NodeID,
	stop func(),
	now time.Time,
) (*Session, *Session) {
	if c.closed {
		return nil, nil
	}

	// Expired first: a node back after the TTL must not replay it.
	c.expire(now)
	c.onlineNode(nodeID)

	c.admitted++
	s := &Session{
		NodeID:   nodeID,
		admitted: c.admitted,
		pings:    make(chan *tailcfg.PingRequest, 8), //nolint:mnd
		wakes:    make(chan struct{}, 1),
		stop:     stop,
	}

	if c.sessions[nodeID] == nil {
		c.sessions[nodeID] = make(map[*Session]struct{})
	}

	var evicted *Session

	if len(c.sessions[nodeID]) >= maxConcurrentMapSessionsPerNode {
		for current := range c.sessions[nodeID] {
			if evicted == nil || current.admitted < evicted.admitted {
				evicted = current
			}
		}

		delete(c.sessions[nodeID], evicted)
		evicted.left = true
	}

	c.sessions[nodeID][s] = struct{}{}

	return s, evicted
}

// Leave unregisters s and reports whether the node still has other
// sessions.
func (h *Hub) Leave(s *Session) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.core.leave(s, h.now())
}

func (c *hubCore) leave(s *Session, now time.Time) bool {
	s.left = true

	set := c.sessions[s.NodeID]
	delete(set, s)

	if len(set) == 0 {
		delete(c.sessions, s.NodeID)
		c.offlineNode(s.NodeID, now)

		return false
	}

	return true
}

// HasPeerHistoryForTest reports whether the hub keeps peer history for
// nodeID.
func (h *Hub) HasPeerHistoryForTest(nodeID types.NodeID) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	_, ok := h.core.sentPeers[nodeID]

	return ok
}

// IsConnected reports whether nodeID has a live session.
func (h *Hub) IsConnected(nodeID types.NodeID) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	return len(h.core.sessions[nodeID]) > 0
}

// Connected returns the nodes with a live session and how many each has.
func (h *Hub) Connected() map[types.NodeID]int {
	h.mu.Lock()
	defer h.mu.Unlock()

	out := make(map[types.NodeID]int, len(h.core.sessions))
	for id, set := range h.core.sessions {
		out[id] = len(set)
	}

	return out
}

// Ping asks every session of nodeID to send pr. It reports whether one
// accepted it; a session with a full ping queue drops it.
func (h *Hub) Ping(nodeID types.NodeID, pr *tailcfg.PingRequest) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	sent := false

	for s := range h.core.sessions[nodeID] {
		select {
		case s.pings <- pr:
			sent = true
		default:
		}
	}

	return sent
}

// Done is closed once the hub is closed, when the server is stopping.
func (h *Hub) Done() <-chan struct{} { return h.done }

// Close ends every session and refuses new ones.
func (h *Hub) Close() {
	h.mu.Lock()
	if h.core.closed {
		h.mu.Unlock()
		return
	}

	close(h.done)

	stops := h.core.close()
	h.mu.Unlock()

	for _, stop := range stops {
		stop()
	}
}

// close ends every session and refuses new ones; it returns the sessions'
// stops.
func (c *hubCore) close() []func() {
	c.closed = true

	var stops []func()

	for _, set := range c.sessions {
		for s := range set {
			s.left = true
			stops = append(stops, s.stop)
		}
	}

	c.sessions = make(map[types.NodeID]map[*Session]struct{})

	return stops
}

// lastPeers returns the peer view nodeID was last sent; it may hold the
// node itself.
func (h *Hub) lastPeers(nodeID types.NodeID) []types.NodeID {
	h.mu.Lock()
	cur := h.core.sentPeers[nodeID]
	h.mu.Unlock()

	if len(cur.attempts) == 0 {
		return cur.ids
	}

	return mergeViews(cur)
}

const hubWorldMismatch = "mapper: a Hub belongs to one State; use a new Hub for a reconstructed State"

// firstMap returns the snapshot s's first map renders, the newest the hub
// observed, and the history nodeID's removals are announced from. An
// obsolete initial snapshot must neither remove future peers nor lose an
// older removal when a newer attempted write failed before its removal
// frame. The hub keeps the snapshot for [Hub.firstEnded], so the render log
// weighs the first map as what it rendered, whatever its stream was handed.
func (h *Hub) firstMap(
	nodeID types.NodeID,
	s *Session,
	snap *state.Snapshot,
) (*state.Snapshot, []types.NodeID) {
	h.mu.Lock()
	if h.latest != nil && !h.latest.SameWorld(snap) {
		h.mu.Unlock()
		panic(hubWorldMismatch)
	}

	if h.latest == nil || h.latest.Rev() < snap.Rev() {
		h.latest = snap
	} else {
		snap = h.latest
	}

	h.core.firstMap(s, snap)
	cur := h.core.sentPeers[nodeID]
	h.mu.Unlock()

	if len(cur.attempts) == 0 {
		return snap, cur.ids
	}

	return snap, mergeViews(cur)
}

// firstEnded tells the hub s's first map ended, failed unless ok, as
// [Stream.rendered] does for the snapshot [Hub.firstMap] returned.
func (h *Hub) firstEnded(s *Session, ok bool) {
	if s == nil {
		return
	}

	h.mu.Lock()
	snap := h.core.firstEnded(s)
	h.mu.Unlock()

	if snap != nil {
		h.ended(s, snap, ok)
	}
}

// ended puts s's render of snap in the render log, and wakes s again when
// the log says a routing that went past snap reaches it.
func (h *Hub) ended(s *Session, snap *state.Snapshot, ok bool) {
	if rev, again := h.renders.end(s, snap, ok); again {
		h.rewake(s, rev)
	}
}

// firstMap records that s's first map renders snap.
func (c *hubCore) firstMap(s *Session, snap *state.Snapshot) {
	if s != nil {
		s.first = snap
	}
}

// firstEnded returns the snapshot s's first map rendered, and forgets it.
func (c *hubCore) firstEnded(s *Session) *state.Snapshot {
	snap := s.first
	s.first = nil

	return snap
}

func (h *Hub) observe(snap *state.Snapshot) {
	h.mu.Lock()
	if h.latest != nil && !h.latest.SameWorld(snap) {
		h.mu.Unlock()
		panic(hubWorldMismatch)
	}

	if h.latest == nil || h.latest.Rev() < snap.Rev() {
		h.latest = snap
	}
	h.mu.Unlock()
}

// setLastPeers records v as nodeID's last delivered view, unless a newer
// one was: a write finishing late on an old session must not roll the
// history back.
func (h *Hub) setLastPeers(by *Session, nodeID types.NodeID, v sentView) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.core.setLastPeers(by, nodeID, v)
}

func (c *hubCore) setLastPeers(by *Session, nodeID types.NodeID, v sentView) {
	if by != nil && by.left {
		return
	}

	// Only an older render is refused. Two renders of one revision carry
	// the same view (a snapshot's views are fixed), so an equal one is the
	// same history, and its delivery must still clear the attempts.
	cur, ok := c.sentPeers[nodeID]
	if ok && cur.rev > v.rev {
		return
	}

	c.retained -= foldedCost(cur)
	c.sentPeers[nodeID] = v
}

// mayHavePeers widens nodeID's history by v, a view about to be written:
// a write that fails part way can still deliver some of it, and a later
// reconnect must announce the removal of any peer the client may hold.
// [Stream.Delivered] narrows it back to what was written.
// Views are kept as they are, shared, and merged only when a reconnect
// reads them.
func (h *Hub) mayHavePeers(by *Session, nodeID types.NodeID, v sentView) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.core.mayHavePeers(by, nodeID, v)
}

func (c *hubCore) mayHavePeers(by *Session, nodeID types.NodeID, v sentView) {
	if by != nil && by.left {
		return
	}

	cur := c.sentPeers[nodeID]
	cur.attempts = append(slices.Clip(cur.attempts), v.ids)
	cur.rev = max(cur.rev, v.rev)

	// A node that keeps failing folds its attempts into one view. The
	// union is its own and only grows while nothing is delivered, though
	// the node never leaves, so it counts against the cap.
	if len(cur.attempts) > maxPeerAttempts {
		c.retained -= foldedCost(cur)
		cur.ids, cur.attempts, cur.folded = mergeViews(cur), nil, true
		c.retained += foldedCost(cur)
		c.sentPeers[nodeID] = cur
		c.bound(nodeID)

		return
	}

	c.sentPeers[nodeID] = cur
}

// maxPeerAttempts bounds the unconfirmed views kept per node.
const maxPeerAttempts = 8

// mergeViews returns the sorted union of v's confirmed and attempted views,
// in an array of its own size: a kept union must not pin the concatenation.
func mergeViews(v sentView) []types.NodeID {
	union := slices.Concat(append([][]types.NodeID{v.ids}, v.attempts...)...)
	slices.Sort(union)
	union = slices.Compact(union)

	out := make([]types.NodeID, len(union))
	copy(out, union)

	return out
}

// sentView is a peer view delivered to a node, and the snapshot revision
// it was rendered from.
type sentView struct {
	ids []types.NodeID
	rev uint64
	// attempts are the views written since ids was confirmed, which a
	// failed write may have delivered in part.
	attempts [][]types.NodeID
	// folded is set when ids is the union of attempts, not a delivered
	// snapshot view.
	folded bool
}

// Delivered records that the responses the stream last returned were
// written to the client. Until then a reconnect still announces the peers
// they removed: a removal written to a broken connection is not lost.
func (st *Stream) Delivered() {
	if st.pending != nil {
		st.hub.setLastPeers(st.sess, st.nodeID, *st.pending)
		st.pending = nil
	}
}

// frameCache lets sessions that send the same update share one response
// and one encoding of it. Under endpoint churn every viewer of a node is
// sent the same single patch at the same commit time; encoding it once
// instead of once per viewer is most of what sending it costs. A shared
// response and its encoding must not be modified.
type frameCache struct {
	mu sync.Mutex

	// at is the commit time the cache is for. Only sessions sending the
	// same commit share, so a later one starts the cache over: what an
	// earlier commit's entries hold, superseded renders among them, is
	// garbage by then.
	at time.Time

	// patches holds the patch between two shared renders, so sessions
	// sending it hold the same one.
	patches map[[2]*tailcfg.Node]patchResult

	// derpMaps holds the DERP map between two of the snapshots' that lose
	// their region scores ([derpMapAfter]), so sessions sending it hold the
	// same one.
	derpMaps map[[2]*tailcfg.DERPMap]*tailcfg.DERPMap

	// frames holds the shared response by what it carries: its one patch
	// or its DERP map.
	frames map[any]*sharedFrame
	byResp map[*tailcfg.MapResponse]*sharedFrame
}

// advance moves the cache to commit time at, starting it over when at is
// later, and reports whether at is the cache's: a session late with an
// older commit shares nothing. The caller holds mu.
func (fc *frameCache) advance(at time.Time) bool {
	if at.Before(fc.at) {
		return false
	}

	if fc.frames == nil || at.After(fc.at) {
		fc.at = at
		fc.patches = map[[2]*tailcfg.Node]patchResult{}
		fc.derpMaps = map[[2]*tailcfg.DERPMap]*tailcfg.DERPMap{}
		fc.frames = map[any]*sharedFrame{}
		fc.byResp = map[*tailcfg.MapResponse]*sharedFrame{}
	}

	return true
}

// release drops the entries of commits before at. Only a session sharing
// a frame starts the cache over, so without this a commit that shares
// nothing (a removal, say) would leave the earlier commit's patches, and
// the renders they hold, rooted until the next shared frame.
func (fc *frameCache) release(at time.Time) {
	fc.mu.Lock()
	defer fc.mu.Unlock()

	if at.After(fc.at) {
		fc.at = at
		fc.patches, fc.derpMaps, fc.frames, fc.byResp = nil, nil, nil, nil
	}
}

type patchResult struct {
	patch     *tailcfg.PeerChange
	patchable bool
}

// maxSharedPatches bounds the patch cache within one commit; it starts
// over when full.
const maxSharedPatches = 1 << 14

type sharedFrame struct {
	resp    *tailcfg.MapResponse
	once    [2]sync.Once // per compression
	encoded [2][]byte
	err     [2]error
}

// patch is [peerPatch], shared between sessions sending the same renders
// at commit time at.
func (fc *frameCache) patch(
	at time.Time,
	before, after *tailcfg.Node,
) (*tailcfg.PeerChange, bool) {
	if fc == nil {
		return peerPatch(before, after)
	}

	key := [2]*tailcfg.Node{before, after}

	fc.mu.Lock()
	defer fc.mu.Unlock()

	if !fc.advance(at) {
		return peerPatch(before, after)
	}

	if r, ok := fc.patches[key]; ok {
		return r.patch, r.patchable
	}

	if len(fc.patches) >= maxSharedPatches {
		fc.patches = map[[2]*tailcfg.Node]patchResult{}
	}

	p, ok := peerPatch(before, after)
	fc.patches[key] = patchResult{patch: p, patchable: ok}

	return p, ok
}

// derpMap is [derpMapAfter], shared between sessions sending it at commit
// time at.
func (fc *frameCache) derpMap(
	at time.Time,
	before, after *tailcfg.DERPMap,
) *tailcfg.DERPMap {
	if fc == nil || !losesScores(before, after) {
		return derpMapAfter(before, after)
	}

	fc.mu.Lock()
	defer fc.mu.Unlock()

	if !fc.advance(at) {
		return derpMapAfter(before, after)
	}

	key := [2]*tailcfg.DERPMap{before, after}
	if _, ok := fc.derpMaps[key]; !ok {
		fc.derpMaps[key] = derpMapAfter(before, after)
	}

	return fc.derpMaps[key]
}

// share returns the response all sessions with resp's content send: one
// holding just a single shared patch and a ControlTime is shared, any
// other is returned as is.
func (fc *frameCache) share(resp *tailcfg.MapResponse) *tailcfg.MapResponse {
	var p any

	switch {
	case patchOnly(resp):
		p = resp.PeersChangedPatch[0]
	case derpOnly(resp):
		p = resp.DERPMap
	default:
		return resp
	}

	at := *resp.ControlTime

	fc.mu.Lock()
	defer fc.mu.Unlock()

	if !fc.advance(at) {
		return resp
	}

	if f, ok := fc.frames[p]; ok {
		return f.resp
	}

	f := &sharedFrame{resp: resp}
	fc.frames[p] = f
	fc.byResp[resp] = f

	return resp
}

// derpOnly reports whether resp holds a DERP map and its time and nothing
// else; every session is sent the snapshot's, or the same one made from it
// ([frameCache.derpMap]).
func derpOnly(resp *tailcfg.MapResponse) bool {
	if resp.ControlTime == nil || resp.DERPMap == nil {
		return false
	}

	rest := *resp
	rest.DERPMap, rest.ControlTime = nil, nil

	// Check every remaining field, including future MapResponse additions.
	return reflect.ValueOf(rest).IsZero()
}

// patchOnly reports whether resp holds a single patch and its time and
// nothing else.
func patchOnly(resp *tailcfg.MapResponse) bool {
	if resp.ControlTime == nil || len(resp.PeersChangedPatch) != 1 {
		return false
	}

	rest := *resp
	rest.PeersChangedPatch, rest.ControlTime = nil, nil

	return reflect.ValueOf(rest).IsZero()
}

// Encode returns resp encoded by encode: once for a response sessions
// share, per compression. The bytes may be shared; callers copy them.
func (h *Hub) Encode(
	resp *tailcfg.MapResponse,
	compress bool,
	encode func(*tailcfg.MapResponse, bool) ([]byte, error),
) ([]byte, error) {
	h.frames.mu.Lock()
	f := h.frames.byResp[resp]
	h.frames.mu.Unlock()

	if f == nil {
		return encode(resp, compress)
	}

	i := 0
	if compress {
		i = 1
	}

	f.once[i].Do(func() { f.encoded[i], f.err[i] = encode(resp, compress) })

	return f.encoded[i], f.err[i]
}

// Marshal encodes resp as [encoding/json.Marshal] does, writing each node
// it holds from the encoding cached for that render: a peer's render is
// shared by every session that sees it and never changes, so its JSON is
// made once for all the maps that carry it.
func Marshal(resp *tailcfg.MapResponse) ([]byte, error) {
	return jsonv2.Marshal(resp, jsonv1.DefaultOptionsV1(), nodeMarshalers)
}

// FirstMapForTest is the first map a fresh session of node id is given at
// snap: the bytes the wire carries and the filter the session cut for the
// client. The time it is sent at is the one field two sessions of a
// snapshot do not share, so it is left out of the bytes. The properties
// hold every session to this one shape.
func FirstMapForTest(
	cfg *types.Config,
	snap *state.Snapshot,
	id types.NodeID,
	cv tailcfg.CapabilityVersion,
) ([]byte, []tailcfg.FilterRule, error) {
	st := NewStream(cfg, NewHub(), id, cv)

	resps, err := st.Initial(snap)
	if err != nil {
		return nil, nil, err
	}

	if len(resps) != 1 {
		return nil, nil, fmt.Errorf(
			"%w: a fresh session of r%d opens with %d responses",
			errNotOneResponse,
			snap.Rev(),
			len(resps),
		)
	}

	resp := *resps[0]
	resp.ControlTime = nil

	wire, err := Marshal(&resp)
	if err != nil {
		return nil, nil, err
	}

	return wire, st.sent.filter, nil
}

// errNotOneResponse is a first map that opened with other than the one
// response a first map is.
var errNotOneResponse = errors.New("not one response")

// ClientNetmapForTest is the netmap a client builds off the wire bytes of
// a first map, reading its own node key from p: what every held map is
// held to. Kept apart from [FirstMapForTest] so a caller reusing a
// judged first map builds no second netmap.
func ClientNetmapForTest(wire []byte, p persist.PersistView) (*netmap.NetworkMap, error) {
	var onWire tailcfg.MapResponse

	err := jsonv1.Unmarshal(wire, &onWire)
	if err != nil {
		return nil, err
	}

	return controlclient.NetmapFromMapResponseForDebug(context.Background(), p, &onWire)
}

// MarshalTo writes the same JSON as [Marshal] to w, which may receive partial
// output on error. A caller with a reusable buffer avoids Marshal's output copy.
func MarshalTo(w io.Writer, resp *tailcfg.MapResponse) error {
	return jsonv2.MarshalWrite(w, resp, jsonv1.DefaultOptionsV1(), nodeMarshalers)
}

var (
	nodeMarshalers = jsonv2.WithMarshalers(jsonv2.MarshalToFunc(marshalNode))

	// nodeJSON holds the encoding of each node render while the render
	// lives, by a weak pointer to it. It is right only because a render is
	// never modified once built: a change is always a new *tailcfg.Node.
	nodeJSON sync.Map
)

func marshalNode(enc *jsontext.Encoder, n *tailcfg.Node) error {
	key := weak.Make(n)
	if b, ok := nodeJSON.Load(key); ok {
		//nolint:forcetypeassert // only values stored
		return enc.WriteValue(b.(jsontext.Value))
	}

	b, err := jsonv2.Marshal(n, jsonv1.DefaultOptionsV1())
	if err != nil {
		return err
	}

	if _, loaded := nodeJSON.LoadOrStore(key, jsontext.Value(b)); !loaded {
		runtime.AddCleanup(
			n,
			func(k weak.Pointer[tailcfg.Node]) { nodeJSON.Delete(k) },
			key,
		)
	}

	return enc.WriteValue(b)
}
