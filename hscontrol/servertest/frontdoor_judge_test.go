package servertest

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/mapper"
	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
	"tailscale.com/types/persist"
)

// Quiet is read off the goroutines of an idle bubble, since what still waits
// on its clock, a coalesced update or a reconnect grace, is work too: the
// server has nothing pending when every goroutine is parked on a channel,
// a condition or a select, with the hub's watcher at its select, every map
// session at the select it waits at between updates, and no session's
// end waiting out its reconnect grace; and no commit landed while the
// goroutines were read. A commit wakes the watcher, a wake its session, a
// write the client's reader, and each of them runs until it parks, so a
// change in flight always shows as a goroutine that is not parked.
// The one wait outside the process is a client running a command, whose
// output is on its way with every goroutine parked.
// A parked goroutine may also wait for the kernel or a timer, which its state
// does not tell, so a client says itself that its stream delivered: one that
// polls without a map is work, however still the process is.
// Timers that fire later (keep-alives, the hub's history sweep, the
// ephemeral collector's hour) change no map.

// parkedStates are the goroutine states of a goroutine waiting for
// another one; any other state is work in progress.
var parkedStates = map[string]bool{
	"select":                  true,
	"select (no cases)":       true,
	"chan receive":            true,
	"chan send":               true,
	"chan receive (nil chan)": true,
	"chan send (nil chan)":    true,
	"sync.Cond.Wait":          true,
	"sync.WaitGroup.Wait":     true,
	"IO wait":                 true,
	"finalizer wait":          true,
	"force gc (idle)":         true,
	"GC worker (idle)":        true,
	"GC sweep wait":           true,
	"GC scavenge wait":        true,
	// The goroutine running a bubble waits for it.
	"synctest.Run": true,
}

const (
	pollFunc  = "github.com/juanfont/headscale/hscontrol.(*mapSession).serveLongPoll"
	watchFunc = "github.com/juanfont/headscale/hscontrol/mapper.(*Hub).watch"
	// execFunc runs a command: a client's first map does, for its hostinfo.
	execFunc = "os/exec.(*Cmd)."
	// followupFunc waits for an interactive login's verdict.
	followupFunc = "github.com/juanfont/headscale/hscontrol.(*Headscale).waitForFollowup"
)

// pollLoopLine is the line of hscontrol/poll.go at which serveLongPoll
// waits between updates: the select of its loop, not the one that
// coalesces a burst after a wake.
func pollLoopLine() (int, error) {
	fset := token.NewFileSet()

	f, err := parser.ParseFile(fset, filepath.Join("..", "poll.go"), nil, 0)
	if err != nil {
		return 0, err
	}

	line := 0

	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "serveLongPoll" {
			continue
		}

		for _, s := range fn.Body.List {
			loop, ok := s.(*ast.ForStmt)
			if !ok || loop.Cond != nil {
				continue
			}

			for _, s := range loop.Body.List {
				if sel, ok := s.(*ast.SelectStmt); ok {
					line = fset.Position(sel.Pos()).Line
				}
			}
		}
	}

	if line == 0 {
		//nolint:err113
		return 0, errors.New(
			"serveLongPoll waits at no select of its loop in hscontrol/poll.go",
		)
	}

	return line, nil
}

// quiet waits until the server has nothing pending; see above.
func (fd *frontDoor) quiet(at string) {
	start := time.Now()

	// The goroutines are read once the bubble is idle, again at every tick,
	// which moves its clock: coarse enough that a reconnect grace takes few
	// reads.
	const every = 100 * time.Millisecond

	// An update just sent holds the next one back: once for what was held back to be
	// sent, once more for the next to be free.
	window := fd.srv.cfg.Tuning.BatchChangeDelay + time.Millisecond

	tick := time.NewTicker(every)
	defer tick.Stop()

	var rested uint64

	for {
		synctest.Wait()

		before := fd.srv.State().Snapshot().Rev()
		if before != rested && time.Since(start) <= fdQuietLimit {
			rested = before

			time.Sleep(window) //nolint:forbidigo // synctest fake clock
			fd.sentAll(at, before)
			time.Sleep(window) //nolint:forbidigo // synctest fake clock

			continue
		}

		busy := fd.busy()

		if len(busy) == 0 && fd.srv.State().Snapshot().Rev() == before &&
			!fd.sweep() && fd.unmoved(before) {
			took := time.Since(start)
			fd.run.tally.quiets++
			fd.run.tally.quietAll += took
			fd.run.tally.quietMax = max(fd.run.tally.quietMax, took)

			fd.contacts()

			if d := fd.srv.State().UntendedForTest(); d != "" {
				fd.t.Fatalf("%s: the server is at rest, and %s", at, d)
			}

			fd.restedAt = before

			return
		}

		if time.Since(start) > fdQuietLimit {
			fd.t.Fatalf(
				"%s: the server is not quiet after %v; still at work:\n%s",
				at,
				fdQuietLimit,
				strings.Join(busy, "\n\n"),
			)
		}

		<-tick.C
	}
}

// sentAll fails if a session still holds an update back a window after rev, the last
// commit: it has sent all there was, and the next change would wait for nothing.
func (fd *frontDoor) sentAll(at string, rev uint64) {
	synctest.Wait()

	held := slices.DeleteFunc(goroutines(fd.dump()), func(g goroutine) bool {
		return !waitsOutWindow(g, fd.run.loopLine)
	})

	if len(held) > 0 && fd.srv.State().Snapshot().Rev() == rev {
		fd.t.Fatalf(
			"%s: %d sessions hold an update back a whole window after the last change",
			at,
			len(held),
		)
	}
}

// waitsOutWindow reports whether g is a map session that holds an update back.
func waitsOutWindow(g goroutine, loopLine int) bool {
	return g.state == "select" && g.top == pollFunc && !atPollLoop(g, loopLine)
}

// atPollLoop reports whether g is where serveLongPoll waits between updates.
func atPollLoop(g goroutine, loopLine int) bool {
	return strings.Contains(g.at, "/poll.go:"+strconv.Itoa(loopLine)+" ")
}

// rests is quiet before a race if something was written since the last one: how long a
// session that is just sent it holds back what the race writes can be the machine's matter.
func (fd *frontDoor) rests(at string) {
	if fd.srv.State().Snapshot().Rev() != fd.restedAt {
		fd.quiet(at)
		fd.elect()
	}
}

// unmoved reports whether the server has done nothing since rev, also not at the
// moment the clock moved on to, as the collector can.
func (fd *frontDoor) unmoved(rev uint64) bool {
	synctest.Wait()

	return fd.srv.State().Snapshot().Rev() == rev
}

// sweep runs the expiry sweep the server's scheduled tasks run, which a
// test server leaves out: the bubble's clock stands still while
// the server works, so a key expired "now" is due rather than past until
// the clock moves on and the sweep commits it. It reports whether the
// sweep expired a node.
func (fd *frontDoor) sweep() bool {
	// The sweep commits: the history reads the commit before it, or a
	// route the sweep strands falls back to an older holder.
	fd.elect()

	time.Sleep(time.Millisecond) //nolint:forbidigo // synctest fake clock

	var expired bool

	fd.lastSweep, expired = fd.srv.App.ExpireNodesForTest(fd.lastSweep)
	fd.apply(policymodel.Sweep{})

	return expired
}

// dump is every goroutine's stack, the caller's first.
func (fd *frontDoor) dump() string {
	for {
		n := runtime.Stack(fd.stacks, true)
		if n < len(fd.stacks) {
			return string(fd.stacks[:n])
		}

		fd.stacks = make([]byte, 2*len(fd.stacks))
	}
}

// busy lists the goroutines at work, each with why.
func (fd *frontDoor) busy() []string {
	dump := fd.dump()
	out := pending(goroutines(dump), fd.run.loopLine)

	for _, id := range slices.Sorted(maps.Keys(fd.nodes)) {
		for _, tc := range append([]*TestClient{fd.nodes[id].tc}, fd.nodes[id].extras...) {
			if _, got := tc.Stream(); tc.Polling() && got == 0 {
				out = append(
					out,
					fmt.Sprintf("n%d's client waits for its first map:\n%s", id, dump),
				)
			}
		}
	}

	return out
}

// goroutine is one goroutine of a dump: its state, the first function
// outside the runtime and where in it, and its whole stack.
type goroutine struct {
	state, top, at, stack string
}

// goroutines reads dump, but for its first goroutine, the caller.
func goroutines(dump string) []goroutine {
	var out []goroutine

	for i, g := range strings.Split(dump, "\n\n") {
		if i == 0 {
			continue
		}

		header, body, _ := strings.Cut(g, "\n")

		state := header
		if a, b := strings.Index(
			header,
			"[",
		), strings.LastIndex(
			header,
			"]",
		); a >= 0 &&
			b > a {
			state = header[a+1 : b]
		}

		state, _, _ = strings.Cut(state, ",")
		state = strings.TrimSuffix(state, " (durable)")
		gr := goroutine{state: state, stack: g}

		// Frames alternate a call and its file:line; the first outside
		// the runtime is where the goroutine waits.
		lines := strings.Split(body, "\n")

		for j := 0; j+1 < len(lines); j += 2 {
			call := lines[j]
			if strings.HasPrefix(call, "runtime.") ||
				strings.HasPrefix(call, "created by ") {
				continue
			}

			fn, _, _ := strings.Cut(call, "(0x")
			gr.top = strings.TrimSuffix(strings.TrimSuffix(fn, "(...)"), "()")
			gr.at = strings.TrimSpace(lines[j+1])

			break
		}

		out = append(out, gr)
	}

	return out
}

// pending lists the goroutines at work, each with why.
func pending(gs []goroutine, loopLine int) []string {
	var out []string

	for _, g := range gs {
		var why string

		switch {
		case strings.Contains(g.stack, "\nruntime.runCleanups("),
			strings.Contains(g.stack, "\nruntime.runFinalizers("):
			// The collector's goroutines run when it likes, for no request.
		case strings.Contains(g.stack, pollFunc+".func"):
			why = "a map session ending"
		case strings.Contains(g.stack, pollFunc+"("):
			if g.state != "select" || g.top != pollFunc || !atPollLoop(g, loopLine) {
				why = "a map session between a wake and its write"
			}
		case strings.Contains(g.stack, watchFunc+"("):
			if g.state != "select" || g.top != watchFunc {
				why = "the hub routing a commit"
			}
		case strings.Contains(g.stack, execFunc):
			why = "a command running"
		case !parkedStates[g.state]:
			why = g.state
		}

		if why != "" {
			out = append(out, why+": "+g.stack)
		}
	}

	return out
}

// judgeClients holds every client that polls, as the model says it must,
// to a fresh session of its node, then to the reference.
func (fd *frontDoor) judgeClients(at string) {
	snap := fd.srv.State().Snapshot()
	w := fd.w
	client := fd.run.slice.Judges("client")

	for _, n := range w.Topology.Nodes {
		nd := fd.nodes[n.ID]

		// A node with several live sessions is online while any of them
		// polls; the model says nothing of the sessions themselves.
		polling := nd.tc.Polling() ||
			slices.ContainsFunc(nd.extras, (*TestClient).Polling)

		if client && polling == n.Offline {
			fd.t.Fatalf(
				"%s: n%d's client polls: %t; the model has it offline: %t",
				at,
				n.ID,
				polling,
				n.Offline,
			)
		}
	}

	var ref *policymodel.Held

	if fd.run.slice.Judges("reference") {
		m := statemodel.Moment(fd)
		maps.Copy(m.Unheld, fd.unheld)
		ref = fd.run.held.At(m)
	}

	for _, n := range w.Topology.Nodes {
		if n.Offline {
			continue
		}

		nd := fd.nodes[n.ID]

		nm := nd.tc.Netmap()
		if nm == nil {
			fd.t.Fatalf("%s: n%d's client polls, and holds no map", at, n.ID)
		}

		if client {
			fresh := freshNetmap(fd, snap, n.ID, nd.tc.Persist())

			fd.run.tally.clients++

			if d := policymodel.NetmapDiff(nm, fresh); d != "" {
				fd.t.Fatalf(
					"%s: n%d's client, the server quiet, holds other than a fresh session of r%d is given: %s",
					at,
					n.ID,
					snap.Rev(),
					d,
				)
			}

			if d := policymodel.WireKeys(nm, fd.registrationKeys); d != "" {
				fd.t.Fatalf(
					"%s: n%d's client holds an entry whose keys differ from its registration: %s",
					at,
					n.ID,
					d,
				)
			}

			if d := statemodel.Served(fd, fd.srv.cfg, nm.SelfNode, nm.Peers); d != "" {
				fd.t.Fatalf(
					"%s: n%d's client holds an entry that differs from what the server stores: %s",
					at,
					n.ID,
					d,
				)
			}

			// Of a held map only: a fresh one can be wrong with it.
			if d := sameJSON(
				"DERP map",
				policymodel.ScoredRelays(nm.DERPMap),
				policymodel.ScoredRelays(fd.derpMap()),
			); d != "" {
				fd.t.Fatalf("%s: n%d's client: %s", at, n.ID, d)
			}

			// The extra records the records step published are part of
			// every client's DNS config; a fresh session and a held one
			// could lose them together, so they are checked against what
			// the server was given, not against a fresh session.
			// A waiting device is given no DNS config at all.
			want := recordKeys(fd.given.records)
			if n.Pending {
				want = nil
			}

			if got := recordKeys(nm.DNS.ExtraRecords); !slices.Equal(got, want) {
				fd.t.Fatalf(
					"%s: n%d's DNS config holds %v, the server was given %v",
					at,
					n.ID,
					got,
					want,
				)
			}
		}

		if ref == nil {
			continue
		}

		if d := ref.Client(n.ID, nm, fd.capSources); d != "" {
			fd.t.Fatalf("%s: n%d: reference: %s", at, n.ID, d)
		}

		// A second stream of the node is held to the same fresh session
		// its first is: a commit the hub routed to the node must reach
		// every live session of it.
		for _, extra := range nd.extras {
			if !extra.Polling() {
				continue
			}

			if client {
				fresh := freshNetmap(fd, snap, n.ID, extra.Persist())

				fd.run.tally.clients++

				if d := policymodel.NetmapDiff(extra.Netmap(), fresh); d != "" {
					fd.t.Fatalf(
						"%s: n%d's second stream, the server quiet, holds other than a fresh session of r%d is given: %s",
						at,
						n.ID,
						snap.Rev(),
						d,
					)
				}
			}

			if d := ref.Client(n.ID, extra.Netmap(), fd.capSources); d != "" {
				fd.t.Fatalf("%s: n%d: reference: %s", at, n.ID, d)
			}
		}
	}
}

// freshNetmap is what a fresh session of id is given at snap, as its
// client builds it off the wire.
func freshNetmap(
	fd *frontDoor,
	snap *state.Snapshot,
	id types.NodeID,
	p persist.Persist,
) *netmap.NetworkMap {
	wire, _, err := mapper.FirstMapForTest(
		fd.srv.cfg,
		snap,
		id,
		tailcfg.CurrentCapabilityVersion,
	)
	if err != nil {
		fd.t.Fatalf("n%d: a fresh session of r%d: %v", id, snap.Rev(), err)
	}

	nm, err := mapper.ClientNetmapForTest(wire, p.View())
	if err != nil {
		fd.t.Fatalf("n%d: the client refuses a fresh first map: %v", id, err)
	}

	fd.judgeFirstMap(id, wire, nm)

	return nm
}

// durable is what of a netmap a restart must keep. A restart ends every
// session, so peers' online state and last-seen times move, and the new
// server elects HA routers in the order their clients reconnect, keeping
// no history: which router is primary, and which peer carries a subnet
// route in AllowedIPs, may change. A peer's capability version is what its
// client last reported to the running server, so a peer that has not come
// back carries none. Times are as the database keeps them. Everything else must
// not change.
func durable(nm *netmap.NetworkMap) string {
	strip := func(n tailcfg.NodeView) string {
		if !n.Valid() {
			return "none"
		}

		c := n.AsStruct()
		c.Online, c.LastSeen, c.PrimaryRoutes, c.Cap = nil, nil, nil, 0
		c.Created = c.Created.Truncate(statemodel.StoredTo)
		c.AllowedIPs = slices.DeleteFunc(
			slices.Clone(c.AllowedIPs),
			func(q netip.Prefix) bool {
				return !slices.Contains(c.Addresses, q) && !tsaddr.IsExitRoute(q)
			},
		)

		// Nothing but a route, of a peer without an address that the client sees.
		if len(c.AllowedIPs) == 0 {
			c.AllowedIPs = nil
		}

		return policymodel.ClientPeer(c.View())
	}

	var sb strings.Builder

	fmt.Fprintf(&sb, "self %s;", strip(nm.SelfNode))

	for _, p := range nm.Peers {
		fmt.Fprintf(&sb, "\n peer %s;", strip(p))
	}

	fmt.Fprintf(
		&sb,
		"\n filter %v;\n ssh %s;\n dns %s;\n profiles %s;\n caps %s",
		policymodel.CountsDiff(
			policymodel.RuleCounts(nm.PacketFilterRules.AsSlice()),
			nil,
		),
		policymodel.JSON(nm.SSHPolicy),
		policymodel.JSON(dnsWithoutRuntime(nm.DNS)),
		policymodel.JSON(nm.UserProfiles),
		policymodel.JSON(nm.AllCaps),
	)

	return sb.String()
}

// dnsWithoutRuntime is the DNS config a restart must keep: extra records
// are the running server's own state ([state.State.SetExtraRecords]; a
// restart serves the configured ones alone), so they are not durable.
func dnsWithoutRuntime(d tailcfg.DNSConfig) tailcfg.DNSConfig {
	d.ExtraRecords = nil

	return d
}

// recordKeys is the records as a sorted list of name-type-value strings,
// so two sets compare whatever order the server normalised them into.
func recordKeys(rs []tailcfg.DNSRecord) []string {
	out := make([]string, 0, len(rs))

	for _, r := range rs {
		out = append(out, r.Name+"|"+r.Type+"|"+r.Value)
	}

	slices.Sort(out)

	return out
}

// requireStored holds what the server stored to the model
// ([statemodel.Stored]).
func (fd *frontDoor) requireStored(after string) {
	if !fd.run.slice.Judges("stored") {
		return
	}

	// The collector may have come since the last look.
	synctest.Wait()
	fd.collect(after, false)

	if d := statemodel.Stored(fd); d != "" {
		fd.t.Fatalf("after %s: %s", after, d)
	}

	if !fd.goesOn {
		return
	}

	if d := statemodel.Persisted(fd.srv.State()); d != "" {
		fd.t.Fatalf("after %s, a COMMIT unanswered before: %s", after, d)
	}
}

// The front door is a level the shared judges read.
var _ statemodel.Level = (*frontDoor)(nil)

func (fd *frontDoor) Model() policymodel.World { return fd.w }
func (fd *frontDoor) State() *state.State      { return fd.srv.State() }

func (fd *frontDoor) Joined(
	id types.NodeID,
) statemodel.Joined {
	return fd.nodes[id].Joined
}
func (fd *frontDoor) Elections() *policymodel.Elections { return fd.elections }

func (fd *frontDoor) Ended(id types.NodeID) (statemodel.Window, bool) {
	w, ok := fd.ended[id]
	n, has := fd.w.Topology.Node(id)

	// Inside a step a session since may have ended too, which the ledger
	// takes in once the step settled.
	if !fd.settling {
		w.To = time.Now()
	}

	return w, ok && has && n.Offline
}
