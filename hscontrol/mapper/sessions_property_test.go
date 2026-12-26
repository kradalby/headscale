package mapper

import (
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"go4.org/mem"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
)

// wakeFields are the parts of a [state.Change] Route reads, each with how
// to take it out.
var wakeFields = []struct {
	name string
	drop func(*state.Change)
}{
	{"Nodes", func(c *state.Change) { c.Nodes = nil }},
	{"Primaries", func(c *state.Change) { c.Primaries = nil }},
	{"PeerSets", func(c *state.Change) { c.PeerSets = nil }},
	{"Filters", func(c *state.Change) { c.Filters = nil }},
	{"Caps", func(c *state.Change) { c.Caps = nil }},
	{"RouteViewers", func(c *state.Change) { c.RouteViewers = nil }},
	{"Routers", func(c *state.Change) { c.Routers = nil }},
	{"AllRouters", func(c *state.Change) { c.AllRouters = false }},
}

// wakeTally counts, for the stale pairs a routing property judges (a
// session holding x's render, a commit c whose fresh render would send it
// something), what made Route wake it: everyone, or which one field of
// the change alone, the rest naming nobody for it. A field that is never
// alone is one a routing could drop and no stale pair would show.
type wakeTally struct {
	stale, global int
	// globalDocuments counts everyone woken across a policy write.
	globalDocuments int
	// selective counts stale pairs Route answered without waking
	// everyone, coalesced those across more than one commit, and
	// documents those across a policy write.
	selective, coalesced, documents int
	// sole counts by field, and soleCoalesced and soleDocuments as above.
	sole, soleCoalesced, soleDocuments map[string]int
	// shared counts selective pairs two fields or more woke.
	shared int
	// by counts, per field, the commits that made it alone, by kind.
	by map[string]map[string]int
}

func newWakeTally() *wakeTally {
	return &wakeTally{
		sole:          map[string]int{},
		soleCoalesced: map[string]int{},
		soleDocuments: map[string]int{},
		by:            map[string]map[string]int{},
	}
}

// droppedWakes holds, per pair of one State's snapshots, the sessions
// Route wakes with each of [wakeFields] taken out, in order: they are the
// pair's, whichever session asks.
type droppedWakes map[[2]uint64][]map[types.NodeID]struct{}

func (d droppedWakes) of(
	x, cur *state.Snapshot,
	c state.Change,
) []map[types.NodeID]struct{} {
	k := [2]uint64{x.Rev(), cur.Rev()}
	if w, ok := d[k]; ok {
		return w
	}

	out := make([]map[types.NodeID]struct{}, len(wakeFields))

	for i, f := range wakeFields {
		dropped := c
		f.drop(&dropped)
		_, out[i] = Route(x, cur, dropped)
	}

	d[k] = out

	return out
}

// soleWake returns the field of c without which Route(x, cur, c) would not
// wake id, or "" when another field wakes it too.
func soleWake(
	d droppedWakes,
	x, cur *state.Snapshot,
	c state.Change,
	id types.NodeID,
) string {
	for i, wake := range d.of(x, cur, c) {
		if !hasWake(wake, id) {
			return wakeFields[i].name
		}
	}

	return ""
}

func hasWake(wake map[types.NodeID]struct{}, id types.NodeID) bool {
	_, ok := wake[id]

	return ok
}

// add counts one stale pair Route woke id for: all, or c's fields; between
// when x is before c's neighbour, document when a policy write lies
// between them; kind names what made cur. d is the State's.
func (w *wakeTally) add(
	d droppedWakes,
	x, cur *state.Snapshot,
	all bool,
	c state.Change,
	id types.NodeID,
	between, document bool,
	kind string,
) {
	w.stale++

	if all {
		w.global++

		if document {
			w.globalDocuments++
		}

		return
	}

	w.selective++

	if between {
		w.coalesced++
	}

	if document {
		w.documents++
	}

	f := soleWake(d, x, cur, c, id)
	if f == "" {
		w.shared++

		return
	}

	w.sole[f]++

	if w.by[f] == nil {
		w.by[f] = map[string]int{}
	}

	w.by[f][kind]++

	if between {
		w.soleCoalesced[f]++
	}

	if document {
		w.soleDocuments[f]++
	}
}

func (w *wakeTally) String() string {
	var sb strings.Builder

	fmt.Fprintf(
		&sb,
		"stale pairs %d: everyone woken %d (across a policy write %d), selectively %d (coalesced %d, across a policy write %d), by two fields or more %d; alone:",
		w.stale,
		w.global,
		w.globalDocuments,
		w.selective,
		w.coalesced,
		w.documents,
		w.shared,
	)

	for _, f := range wakeFields {
		fmt.Fprintf(
			&sb,
			" %s %d (coalesced %d, policy %d)",
			f.name,
			w.sole[f.name],
			w.soleCoalesced[f.name],
			w.soleDocuments[f.name],
		)
	}

	for _, f := range wakeFields {
		if len(w.by[f.name]) > 0 {
			fmt.Fprintf(&sb, "; %s alone after %v", f.name, w.by[f.name])
		}
	}

	return sb.String()
}

// connect opens a connection of id, as a map session's start does; one
// with none open begins a run.
func (p *pbtWorld) connect(id types.NodeID) {
	p.t.Helper()

	run := len(p.conns[id]) == 0
	if run {
		// A run starts when the State's clock says. On the wall clock the
		// next reading is waited for, so runs keep the order they began
		// in; a bubble's clock stands still, so runs begun in one tick tie,
		// which the election breaks to the lowest ID.
		for !p.clocked && !time.Now().After(p.started) {
			runtime.Gosched()
		}

		//nolint:gosec // after 1970
		p.elections.Started[id] = uint64(time.Now().UnixNano())
	}

	p.call(func() {
		epoch := p.s.Connect(id)
		if epoch == 0 {
			p.t.Fatalf("n%d does not connect", id)
		}

		p.conns[id] = append(p.conns[id], epoch)
	})

	if n, ok := p.s.Snapshot().GetNode(id); ok && run {
		p.started = n.SessionStart()
	}
}

// disconnect closes id's oldest connection, as a map session's end does.
func (p *pbtWorld) disconnect(id types.NodeID) { p.disconnectAt(id, 0) }

// disconnectAt closes id's i-th connection, oldest first.
func (p *pbtWorld) disconnectAt(id types.NodeID, i int) {
	p.t.Helper()

	epoch := p.conns[id][i]
	p.conns[id] = slices.Delete(p.conns[id], i, i+1)
	from := time.Now()

	p.call(func() {
		err := p.s.Disconnect(id, epoch)
		if err != nil {
			p.t.Fatalf("n%d disconnects: %v", id, err)
		}
	})

	if len(p.conns[id]) == 0 {
		p.ended[id] = statemodel.Window{From: from, To: time.Now()}
	}
}

// elect advances the election history to the latest commit, reading of
// each node what the election reads: its routes, whether it is online and
// unexpired, and the prober's mark.
func (p *pbtWorld) elect() {
	p.elections.Commit(statemodel.ElectionNodes(p.s.Snapshot()))
}

// sessionKind is a write a node's client, the HA prober or an operator
// makes through its production entry point, beside the model's edits.
type sessionKind int

const (
	// writeReconnect: a connection ends and a new one opens, a new run.
	writeReconnect sessionKind = iota
	// writeOverlap: a new connection opens before the old one ends, the
	// same run.
	writeOverlap
	// writeHomeDERP: a map request setting the node's home DERP, or
	// clearing it.
	writeHomeDERP
	// writeHost: a map request reporting its host anew: its hostname,
	// OS, services, SSH host keys, any of them alone or together.
	writeHost
	// writeDiscoKey: a map request with a new disco key.
	writeDiscoKey
	// writeGivenName: an operator renaming the node.
	writeGivenName
	// writeExpiry: an operator expiring the node's key, or renewing it.
	writeExpiry
	// writeHealth: the HA prober failing a router, or passing it again.
	writeHealth
	// writeExtraRecords: the extra DNS records changing.
	writeExtraRecords
	// writeDERPMap: the DERP map changing.
	writeDERPMap
	// writeReplay: a client, connected or not, sending what it last
	// reported.
	writeReplay
	// writeRewrite: the policy in force written again, rendered anew, by
	// any write path.
	writeRewrite
	// writeRestate: the DERP map and extra records written as they are.
	writeRestate
	// writeEnd: one of a node's connections ends, any of them, its last
	// taking the node offline.
	writeEnd
	numSessionKinds
)

var sessionKindNames = [numSessionKinds]string{
	"reconnect",
	"overlap",
	"home DERP",
	"host",
	"disco key",
	"given name",
	"expiry",
	"health",
	"extra records",
	"DERP map",
	"replay",
	"rewrite",
	"restate",
	"end",
}

func (k sessionKind) String() string { return sessionKindNames[k] }

// sessionWrite is one such write: its kind, the node it goes to (an index
// into the nodes it can go to), a value it writes, and for a host write
// what of the host moves.
type sessionWrite struct {
	Kind       sessionKind
	Who, Value int
	Host       policymodel.HostMove
}

func (w sessionWrite) GoString() string {
	return fmt.Sprintf("%s #%d =%d %s", w.Kind, w.Who, w.Value, w.Host)
}

var sessionWrites = rapid.Custom(func(t *rapid.T) sessionWrite {
	sw := sessionWrite{
		Kind:  sessionKind(rapid.IntRange(0, int(numSessionKinds)-1).Draw(t, "kind")),
		Who:   rapid.IntRange(0, 15).Draw(t, "who"),
		Value: rapid.IntRange(0, 2).Draw(t, "value"),
	}
	if sw.Kind == writeHost {
		sw.Host = policymodel.HostMoves.Draw(t, "host")
	}

	return sw
})

// expiredAt is when a node expired: in the past, as the model writes it.
var expiredAt = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

// setExpired expires id as an admin's expire does, which turns key expiry
// on where a tagged node has it off, or clears its expiry.
func setExpired(s *state.State, id types.NodeID, expired bool) error {
	return setExpiry(s, id, expiryOf(expired))
}

// expiryOf is the expiry an expired node has, none otherwise.
func expiryOf(expired bool) *time.Time {
	if expired {
		return &expiredAt
	}

	return nil
}

// setExpiry sets id's key to expire at at as an admin's expire does, or
// clears its expiry when at is nil.
func setExpiry(s *state.State, id types.NodeID, at *time.Time) error {
	if at != nil {
		_, err := s.ExpireNodeAt(id, *at)

		return err
	}

	_, err := s.SetNodeExpiry(id, nil)

	return err
}

// session makes sw and returns what it did, or "" when no node can take
// it: a map request comes only from a connected node, the prober probes
// only a connected router serving routes.
func (p *pbtWorld) session(sw sessionWrite) string {
	p.t.Helper()

	snap := p.s.Snapshot()

	if sw.Kind.replays() {
		return p.replay(sw)
	}

	if sw.Kind == writeExtraRecords || sw.Kind == writeDERPMap {
		p.count(sw.Kind)
	}

	if sw.Kind == writeExtraRecords {
		var records []tailcfg.DNSRecord
		if snap.DNS().ExtraRecords().Len() == 0 {
			records = []tailcfg.DNSRecord{
				{
					Name:  fmt.Sprintf("r%d.headscale.test", sw.Value),
					Type:  "A",
					Value: "100.64.0.1",
				},
			}
		}

		p.call(func() { p.s.SetExtraRecords(records) })

		return fmt.Sprintf("extra records %v", records)
	}

	if sw.Kind == writeDERPMap {
		regions := map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{999: {RegionID: 999}}
		if len(snap.DERPMap().Regions) == 1 {
			regions[900] = &tailcfg.DERPRegion{RegionID: 900}
		}

		p.call(func() { p.s.SetDERPMap(&tailcfg.DERPMap{Regions: regions}) })

		return fmt.Sprintf("DERP map of %d regions", len(regions))
	}

	var from []*types.Node

	for _, nv := range snap.ListNodes().All() {
		if n := nv.AsStruct(); p.takes(sw.Kind, n) {
			from = append(from, n)
		}
	}

	if len(from) == 0 {
		return ""
	}

	n := from[sw.Who%len(from)]
	did := p.sessionAt(n, sw)
	p.requireStored("a " + sw.Kind.String() + " write")

	return fmt.Sprintf("n%d: %s", n.ID, did)
}

// count notes a write of kind made.
func (p *pbtWorld) count(k sessionKind) { p.made[k.String()]++ }

// takes reports whether n can take a write of kind k: a map request comes
// only from a connected node, the prober probes only a connected router
// serving routes.
func (p *pbtWorld) takes(k sessionKind, n *types.Node) bool {
	switch k {
	case writeReconnect, writeOverlap, writeHomeDERP, writeHost, writeDiscoKey, writeEnd:
		return len(p.conns[n.ID]) > 0
	case writeHealth:
		return n.Online() && len(n.AllApprovedRoutes()) > 0
	case writeGivenName,
		writeExpiry,
		writeExtraRecords,
		writeDERPMap,
		writeReplay,
		writeRewrite,
		writeRestate,
		numSessionKinds:
	}

	return true
}

// sessionAt makes sw on n.
func (p *pbtWorld) sessionAt(n *types.Node, sw sessionWrite) string {
	id := n.ID

	p.count(sw.Kind)

	// Whatever the write, it applies the node's due key.
	before := p.s.Snapshot().Rev()

	defer func() {
		if p.s.Snapshot().Rev() != before {
			p.w = p.w.Apply(policymodel.Touch{ID: id})
		}
	}()

	switch sw.Kind {
	case writeReconnect:
		p.disconnect(id)
		p.connect(id)

		return "reconnects"
	case writeOverlap:
		p.connect(id)
		p.disconnect(id)

		return "reconnects before its old connection ends"
	case writeHomeDERP:
		// Set when unset, cleared when set: a clear is what no patch says.
		derp := 450 * tailcfg.DERPRegionID(sw.Value+1) //nolint:gosec // small
		if n.Hostinfo != nil && n.Hostinfo.NetInfo != nil &&
			n.Hostinfo.NetInfo.PreferredDERP != 0 {
			derp = 0
		}

		p.mapRequest(n, func(hi *tailcfg.Hostinfo, _ *tailcfg.MapRequest) {
			hi.NetInfo = &tailcfg.NetInfo{PreferredDERP: derp}
		})
		p.derp[id] = derp

		return fmt.Sprintf("home DERP %d", derp)
	case writeHost:
		p.mapRequest(
			n,
			func(hi *tailcfg.Hostinfo, _ *tailcfg.MapRequest) { sw.Host.Apply(hi, id) },
		)

		return "host " + sw.Host.String()
	case writeDiscoKey:
		raw := make([]byte, 32)
		raw[0], raw[1] = 3, byte(sw.Value+1) //nolint:gosec // small
		binary.BigEndian.PutUint64(raw[24:], uint64(id))
		disco := key.DiscoPublicFromRaw32(mem.B(raw))

		p.mapRequest(
			n,
			func(_ *tailcfg.Hostinfo, req *tailcfg.MapRequest) { req.DiscoKey = disco },
		)
		// The entry's keys follow the client's last report.
		p.regkeys[id] = regKeys{node: p.regkeys[id].node, disco: disco}

		return "disco key " + disco.ShortString()
	case writeGivenName:
		name := fmt.Sprintf("g%d-%d", id, sw.Value)

		p.call(func() {
			_, err := p.s.RenameNode(id, name)
			if err != nil {
				p.t.Fatalf("n%d renamed %s: %v", id, name, err)
			}
		})
		p.named[id] = name

		return "given name " + name
	case writeExpiry:
		expired := !n.ExpiryApplied

		p.call(func() {
			err := setExpired(p.s, id, expired)
			if err != nil {
				p.t.Fatalf("n%d's expiry: %v", id, err)
			}
		})
		p.expiryWritten(id, expiryOf(expired))

		p.w = p.w.Apply(policymodel.SetExpired{ID: id, Expired: expired})

		if expired {
			return "key expired"
		}

		return "key renewed"
	case writeHealth:
		healthy := n.Unhealthy

		p.call(func() { p.s.SetNodeHealth(id, healthy) })

		if healthy {
			return "the prober passes it"
		}

		return "the prober fails it"
	case writeEnd:
		of := len(p.conns[id])
		p.disconnectAt(id, sw.Value%of)

		if of > 1 {
			return fmt.Sprintf("connection %d of %d ends", sw.Value%of+1, of)
		}

		p.w = p.w.Apply(policymodel.SetOnline{ID: id, Online: false})

		return "its last connection ends"
	case writeReplay:
		p.mapRequest(n, func(*tailcfg.Hostinfo, *tailcfg.MapRequest) {})

		return fmt.Sprintf("replays its last report (online=%t)", n.Online())
	case writeExtraRecords, writeDERPMap, writeRewrite, writeRestate, numSessionKinds:
	}

	return ""
}

// replays reports whether k writes only what the world holds.
func (k sessionKind) replays() bool {
	return k == writeReplay || k == writeRewrite || k == writeRestate
}

// replay makes sw, a write of what the world holds, and holds it to
// changing nothing: no viewer's fresh render moves and Route wakes no one.
func (p *pbtWorld) replay(sw sessionWrite) string {
	p.t.Helper()

	before := p.s.Snapshot()

	var (
		did string
		due bool
	)

	switch sw.Kind {
	case writeRewrite:
		// A write is refused while the users make a token of it ambiguous.
		if len(policymodel.NewView(p.w).AmbiguousRefs()) > 0 {
			return ""
		}

		p.count(sw.Kind)
		p.writePolicy(p.w.Policy, true)

		did = "the policy in force rewritten"
	case writeRestate:
		p.count(sw.Kind)
		p.call(func() {
			p.s.SetDERPMap(before.DERPMap())
			p.s.SetExtraRecords(before.DNS().ExtraRecords().AsSlice())
		})

		did = "the DERP map and extra records restated"
	case writeReplay,
		writeReconnect,
		writeOverlap,
		writeHomeDERP,
		writeHost,
		writeDiscoKey,
		writeGivenName,
		writeExpiry,
		writeHealth,
		writeExtraRecords,
		writeDERPMap,
		writeEnd,
		numSessionKinds:
		nodes := before.ListNodes()
		if nodes.Len() == 0 {
			return ""
		}

		n := nodes.At(sw.Who % nodes.Len()).AsStruct()
		// A write applies the node's due key, which is a change.
		due = n.IsExpired() && !n.ExpiryApplied
		did = fmt.Sprintf("n%d: %s", n.ID, p.sessionAt(n, sw))
	}

	after := p.s.Snapshot()
	if after.Rev() == before.Rev() || due {
		return did
	}

	all, wake := Route(before, after, after.Since(before))
	if all || len(wake) > 0 {
		p.t.Fatalf(
			"%s woke viewers (all=%t, %v), changing nothing",
			did,
			all,
			slices.Sorted(maps.Keys(wake)),
		)
	}

	for _, n := range after.ListNodes().All() {
		was, is := freshRender(
			p.t,
			p.cfg,
			before,
			n.ID(),
		), freshRender(
			p.t,
			p.cfg,
			after,
			n.ID(),
		)
		if out := diff(capVer, was, is, nil); len(out) > 0 {
			p.t.Fatalf(
				"%s moved what n%d is sent: %s",
				did,
				n.ID(),
				describeResponses(out),
			)
		}
	}

	p.requireStored(did)

	return did
}

// freshRender renders id at snap with caches of its own.
func freshRender(
	t pbtT,
	cfg *types.Config,
	snap *state.Snapshot,
	id types.NodeID,
) *netMap {
	rc := &renderCache{}
	rd := &renderer{
		cfg:     cfg,
		nodeID:  id,
		capVer:  capVer,
		renders: &rc.renders,
		classes: &rc.classes,
	}

	nm, err := rd.render(snap.Uncached())
	if err != nil {
		t.Fatalf("n%d: rendering r%d afresh: %v", id, snap.Rev(), err)
	}

	return nm
}

// mapRequest has n's client send a map request: what it holds, as edit
// changes it.
func (p *pbtWorld) mapRequest(
	n *types.Node,
	edit func(*tailcfg.Hostinfo, *tailcfg.MapRequest),
) {
	p.t.Helper()

	hi := n.Hostinfo.Clone()
	if hi == nil {
		hi = &tailcfg.Hostinfo{}
	}

	req := tailcfg.MapRequest{
		NodeKey:   n.NodeKey,
		DiscoKey:  n.DiscoKey,
		Endpoints: n.Endpoints,
		Hostinfo:  hi,
	}
	edit(hi, &req)

	if l := p.life[n.ID]; l != nil {
		edit(l.Host, &tailcfg.MapRequest{})
	}

	p.call(func() {
		err := p.s.UpdateNodeFromMapRequest(p.t.Context(), n.ID, req)
		if err != nil {
			p.t.Fatalf("n%d's map request: %v", n.ID, err)
		}
	})
}

// sessionTo makes a write of kind on node id with value, if the node can
// take it (see [pbtWorld.session]).
func (p *pbtWorld) sessionTo(id types.NodeID, kind sessionKind, value int) string {
	nv, ok := p.s.Snapshot().GetNode(id)
	if !ok {
		return ""
	}

	n := nv.AsStruct()
	if !p.takes(kind, n) {
		return ""
	}

	did := p.sessionAt(n, sessionWrite{Kind: kind, Value: value})
	p.requireStored("a " + kind.String() + " write")

	return fmt.Sprintf("n%d: %s", id, did)
}

// scriptAct is one act of a drawn script: a model step, or a write of a
// kind to one node. A key act is one of the moves the script is for; the
// acts before the first set it up.
type scriptAct struct {
	step *policymodel.Step
	node types.NodeID
	kind sessionKind
	key  bool
}

// accepted reports whether a is still a write headscale accepts in w,
// which other writes may have moved since the script was drawn: its edits
// still apply (a rule it inserts lands in the list), and a policy write is
// refused while a token it holds names two users.
func (a scriptAct) accepted(w policymodel.World) bool {
	if a.step == nil {
		return true
	}

	var (
		next    policymodel.World
		applies bool
	)

	func() {
		defer func() { _ = recover() }()

		next, applies = w.Apply(a.step.Edits...), true
	}()

	if !applies {
		return false
	}

	return string(next.Policy.HuJSON()) == string(w.Policy.HuJSON()) ||
		len(policymodel.NewView(next).AmbiguousRefs()) == 0
}

// play makes a on p, a step's edits a commit each, and says what it did.
func (a scriptAct) play(p *pbtWorld) string {
	if a.step != nil {
		for _, e := range a.step.Edits {
			p.edit(e)
		}

		return a.step.String()
	}

	return p.sessionTo(a.node, a.kind, 0)
}

// sessionScripts are the change-routing scripts of policymodel, each
// moving one part of what a viewer is sent alone.
var sessionScripts = []struct {
	name  string
	steps func(policymodel.World) []policymodel.Step
}{
	{"peer set", policymodel.PeerSetScript},
	{"stamps", policymodel.StampScript},
	{"cover", policymodel.CoverScript},
	{"route view", policymodel.RouteViewScript},
}

// failoverActs are what can happen to an HA router once a failover is
// set up: it goes down or comes back, the prober fails or passes it, it
// reconnects, or reconnects before its old connection ends.
var failoverActs = []string{"down", "up", "health", "reconnect", "overlap"}

// scriptedWorld is the most nodes a world starts with that the routing
// properties end a case with a script in, or delivery plays membership
// churn in: in a larger one each act judges dozens of sessions, and its
// drawn rules leave a script's move alone least.
const scriptedWorld = 8

// drawScript draws a script to play from w: one of [sessionScripts], or a
// failover and what then happens to its routers. Nothing when it does not
// apply to w.
func drawScript(t *rapid.T, w policymodel.World) (string, []scriptAct) {
	k := rapid.IntRange(0, len(sessionScripts)).Draw(t, "script")

	steps := func(sts []policymodel.Step) []scriptAct {
		out := make([]scriptAct, len(sts))
		for i := range sts {
			out[i] = scriptAct{step: &sts[i]}
		}

		return out
	}

	if k < len(sessionScripts) {
		acts := steps(sessionScripts[k].steps(w))

		// Each ends with its moves: a member in and out, twice, and back.
		for i := max(0, len(acts)-5); i < len(acts); i++ {
			acts[i].key = true
		}

		return sessionScripts[k].name, acts
	}

	f, ok := policymodel.FailoverScript(w)
	if !ok {
		return "failover", nil
	}

	acts := steps(f.Steps)

	for _, act := range rapid.SliceOfN(rapid.SampledFrom(failoverActs), 1, 6).Draw(t, "failovers") {
		id := f.Routers[rapid.IntRange(0, 1).Draw(t, "router")]

		switch act {
		case "down", "up":
			acts = append(
				acts,
				scriptAct{
					step: &policymodel.Step{
						Edits: []policymodel.Edit{
							policymodel.SetOnline{ID: id, Online: act == "up"},
						},
					},
					key: true,
				},
			)
		case "health":
			acts = append(acts, scriptAct{node: id, kind: writeHealth, key: true})
		case "reconnect":
			acts = append(acts, scriptAct{node: id, kind: writeReconnect, key: true})
		case "overlap":
			acts = append(acts, scriptAct{node: id, kind: writeOverlap, key: true})
		}
	}

	return "failover", acts
}

// addrIndex is the client's index of nodes by address, kept across
// responses as tailscaled keeps it (nodeBackend.UpdateNetmapDelta,
// TestCanaryCapLookupForgetsAddressOnRemoval): a response the client
// applies as mutations ([netmap.MutationsFromMapResponse]) moves it entry
// by entry, a removed or changed peer taking out the entries of its old
// addresses that are still its own, whoever else holds them; any other
// response rebuilds it from the netmap, the last node listed holding an
// address. A peer changed in place is taken as replaced, which keeps more
// entries than patching it can: what that misses, it misses soundly.
type addrIndex map[netip.Addr]tailcfg.NodeID

// apply moves ix over resp, which took the client from before to after.
func (ix addrIndex) apply(
	before, after *netmap.NetworkMap,
	resp *tailcfg.MapResponse,
) addrIndex {
	muts, delta := netmap.MutationsFromMapResponse(resp, time.Unix(0, 0))
	if ix == nil || before == nil || !delta {
		out := addrIndex{}

		for _, n := range append([]tailcfg.NodeView{after.SelfNode}, after.Peers...) {
			out.add(n)
		}

		return out
	}

	held := map[tailcfg.NodeID]tailcfg.NodeView{}
	for _, p := range before.Peers {
		held[p.ID()] = p
	}

	for _, m := range muts {
		switch m := m.(type) {
		case netmap.NodeMutationUpsert:
			ix.evict(held[m.Node.ID()], m.Node.ID())
			ix.add(m.Node)
		case netmap.NodeMutationRemove:
			ix.evict(held[m.NodeIDBeingMutated()], m.NodeIDBeingMutated())
		}
	}

	return ix
}

func (ix addrIndex) add(n tailcfg.NodeView) {
	if !n.Valid() {
		return
	}

	for _, p := range n.Addresses().All() {
		if p.IsSingleIP() {
			ix[p.Addr()] = n.ID()
		}
	}
}

func (ix addrIndex) evict(n tailcfg.NodeView, id tailcfg.NodeID) {
	if !n.Valid() {
		return
	}

	for _, p := range n.Addresses().All() {
		if p.IsSingleIP() && ix[p.Addr()] == id {
			delete(ix, p.Addr())
		}
	}
}

// forgotten returns an address a node of nm holds that ix indexes no node
// for, and that node: the client would match a capability source from that
// address against nobody.
func (ix addrIndex) forgotten(nm *netmap.NetworkMap) (netip.Addr, tailcfg.NodeID, bool) {
	for _, n := range append([]tailcfg.NodeView{nm.SelfNode}, nm.Peers...) {
		for _, p := range n.Addresses().All() {
			if _, ok := ix[p.Addr()]; p.IsSingleIP() && !ok {
				return p.Addr(), n.ID(), true
			}
		}
	}

	return netip.Addr{}, 0, false
}
