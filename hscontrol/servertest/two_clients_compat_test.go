package servertest_test

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
	"tailscale.com/wgengine/filter"
)

// twoClientsCompatTests are the captures in which clients share one state, so
// one device has several map streams.
var twoClientsCompatTests = []string{
	"node-two-clients",
	"node-two-clients-taken",
	"node-replaced-key",
}

// twoClientsDiffers are the checks, by capture, where headscale differs from
// Tailscale, and why.
var twoClientsDiffers = map[string]map[string]string{
	"node-replaced-key": {
		"rk-login/rk-b/key":         keyToldAtOnce,
		"rk-report/rk-b/key":        keyToldAtOnce,
		"rk-ask/rk-b/key":           keyToldAtOnce,
		"rk-ask-wait/rk-b/key":      keyToldAtOnce,
		"rk-report-again/rk-b/key":  keyToldAtOnce,
		"rk-old-key/rk-b/key":       keyToldAtOnce,
		"rk-old-key-login/rk-a/key": keyToldAtOnce,
	},
	"node-two-clients": {
		"tw-login/tw-b/key":      keyToldAtOnce,
		"tw-login-wait/tw-b/key": keyToldAtOnce,
	},
}

const (
	keyToldAtOnce = "headscale tells the device's other client the new node key " +
		"at once, Tailscale with the next update"
)

// TestTwoClientsCompat replays clients that run on copies of one state. After
// each step it holds every client to what its Tailscale counterpart showed:
//   - outcome: the server's answer to a login, a restart or a first start;
//   - stream: whether the map stream of a client that did nothing ended;
//   - report: whether the server refused a report without a stream;
//   - state: running, or in need of a login;
//   - self: the device the client is told it is, and its owner;
//   - key: which node key that device has, numbered as the clients saw them;
//   - peers, filter: what the client has of the tailnet.
//
// A client whose stream ends polls again by itself, as tailscaled does.
func TestTwoClientsCompat(t *testing.T) {
	t.Parallel()

	for _, id := range twoClientsCompatTests {
		t.Run(id, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) { runTwoClientsCompat(t, id) })
		})
	}
}

func runTwoClientsCompat(t *testing.T, id string) {
	t.Helper()

	run := &twoClientsRun{
		differs:   twoClientsDiffers[id],
		evaluated: map[string]bool{},
		r: newStepReplay(
			t,
			readStepCapture(t, id),
			servertest.WithNodeExpiry(180*24*time.Hour),
			servertest.ForSynctest(),
		),
	}

	for _, step := range run.r.c.Steps {
		if step.Name == "teardown" {
			break
		}

		run.step(t, step)
	}

	for k := range run.differs {
		if !run.evaluated[k] {
			t.Errorf("entry %q names no check", k)
		}
	}

	run.r.requireAnswered(t)
}

type twoClientsRun struct {
	r       *stepReplay
	differs map[string]string

	// evaluated are the checks held.
	evaluated map[string]bool

	// saasKeys and hsKeys are the node keys the clients were told they have, in
	// the order they saw them.
	saasKeys, hsKeys []key.NodePublic
}

func (run *twoClientsRun) step(t *testing.T, step testcapture.Step) {
	t.Helper()

	r := run.r
	streams, attempts := map[string]int{}, map[string]int{}
	polled := map[string]bool{}

	for name, cl := range r.clients {
		streams[name], _ = cl.Stream()
		attempts[name] = len(cl.RegisterAttempts())
		polled[name] = cl.Polling()
	}

	r.apply(t, step)

	devices, _, ok := stepDeviceRead(step)
	if !ok {
		return
	}

	acted := map[string]bool{}
	for _, a := range step.Actions {
		acted[a.Node] = true
	}

	var names []string

	for name := range step.Captures {
		if name != "obs" {
			names = append(names, name)
		}
	}

	slices.Sort(names)

	var checks []stepCheck

	for _, name := range names {
		view, cl := step.Captures[name], r.clients[name]
		check := func(what, want string, got func() string) {
			checks = append(checks, stepCheck{name + "/" + what, want, got})
		}

		if acted[name] {
			check("outcome", registerOutcome(step.Register[name]), func() string {
				return registerOutcome(cl.RegisterAttempts()[attempts[name]:])
			})
		} else if view.BackendState != "NeedsLogin" {
			// A refused client asks again at its own pace.
			ended := strings.Contains(step.Note, name+" stream ends") ||
				strings.Contains(step.Note, name+" stream starts")
			check("stream", fmt.Sprintf("ended %t", ended), func() string {
				n, _ := cl.Stream()

				err := r.pollAgain(name)
				if err != nil {
					return "no stream: " + err.Error()
				}

				return fmt.Sprintf(
					"ended %t",
					n != streams[name] || polled[name] && !cl.Polling(),
				)
			})
		}

		if slices.ContainsFunc(step.Actions, func(a testcapture.Action) bool {
			return a.Kind == "advertise" && a.Node == name
		}) {
			refused := strings.Contains(step.Note, name+" report refused")
			check("report", fmt.Sprintf("refused %t", refused), func() string {
				return fmt.Sprintf("refused %t", r.refused[name] != nil)
			})
		}

		checks = append(checks, run.clientChecks(name, view, devices)...)
	}

	holdChecks(t, run.differs, step.Name+"/", checks, run.evaluated)

	run.see(step)
}

// clientChecks hold what the client name shows to view, its Tailscale
// counterpart.
func (run *twoClientsRun) clientChecks(
	name string,
	view testcapture.Node,
	devices []saasDevice,
) []stepCheck {
	cl := run.r.clients[name]
	checks := make([]stepCheck, 0, 5)
	checks = append(checks, stepCheck{
		name + "/state",
		view.BackendState,
		func() string { return run.state(name) },
	})

	if view.Netmap == nil {
		return checks
	}

	return append(
		checks,
		stepCheck{
			name + "/self",
			selfOwner(view.Netmap),
			func() string { return selfOwner(cl.Netmap()) },
		},
		stepCheck{name + "/key", keyNumber(run.saasKeys, view.Netmap), func() string {
			return keyNumber(run.hsKeys, cl.Netmap())
		}},
		stepCheck{
			name + "/peers",
			twoPeers(view.Netmap),
			func() string { return twoPeers(cl.Netmap()) },
		},
		stepCheck{
			name + "/filter",
			twoFilter(view.Netmap, view.PacketFilterMatches, saasDeviceAddrs(devices)),
			func() string {
				nm := cl.Netmap()
				if nm == nil {
					return "no netmap"
				}

				return twoFilter(nm, nm.PacketFilter, run.r.addrNames())
			},
		},
	)
}

// see remembers the node keys the step's clients were told.
func (run *twoClientsRun) see(step testcapture.Step) {
	for _, name := range slices.Sorted(maps.Keys(step.Captures)) {
		cl, ok := run.r.clients[name]
		if !ok || name == "obs" {
			continue
		}

		if nm := step.Captures[name].Netmap; nm != nil {
			run.saasKeys = seenKey(run.saasKeys, nm)
		}

		if nm := cl.Netmap(); nm != nil {
			run.hsKeys = seenKey(run.hsKeys, nm)
		}
	}
}

// pollAgain polls for the client name when its stream ended, as tailscaled does.
func (r *stepReplay) pollAgain(name string) error {
	cl := r.clients[name]
	if cl.PollErr() == nil || r.awaitsLogin[name] {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	return cl.RestartPoll(ctx)
}

// state is what tailscaled would call the client's state.
func (run *twoClientsRun) state(name string) string {
	cl := run.r.clients[name]
	nm := cl.Netmap()

	if run.r.stopped[name] {
		return "Stopped"
	}

	if run.r.awaitsLogin[name] || nm == nil || !cl.Polling() ||
		strings.Contains(fmt.Sprint(cl.PollErr()), "404") {
		return "NeedsLogin"
	}

	if _, maps := cl.Stream(); maps == 0 {
		return "NeedsLogin"
	}

	if exp := nm.SelfNode.KeyExpiry(); !exp.IsZero() && exp.Before(time.Now()) {
		return "NeedsLogin"
	}

	return "Running"
}

func nodeOwner(nm *netmap.NetworkMap, n tailcfg.NodeView) string {
	name, _, _ := strings.Cut(n.Name(), ".")
	user := "tagged"

	if n.Tags().Len() == 0 {
		user, _, _ = strings.Cut(nm.UserProfiles[n.User()].LoginName(), "@")
	}

	return name + " of " + user
}

func selfOwner(nm *netmap.NetworkMap) string {
	if nm == nil {
		return "no netmap"
	}

	return nodeOwner(nm, nm.SelfNode)
}

func twoPeers(nm *netmap.NetworkMap) string {
	if nm == nil {
		return "no netmap"
	}

	var out []string
	for _, p := range nm.Peers {
		out = append(out, nodeOwner(nm, p))
	}

	return sortedStrings(out)
}

// keyNumber is the place in seen of the node key nm gives the client.
func keyNumber(seen []key.NodePublic, nm *netmap.NetworkMap) string {
	if nm == nil {
		return "no netmap"
	}

	if i := slices.Index(seen, nm.SelfNode.Key()); i >= 0 {
		return fmt.Sprintf("key %d", i+1)
	}

	return "new key"
}

func seenKey(seen []key.NodePublic, nm *netmap.NetworkMap) []key.NodePublic {
	if slices.Contains(seen, nm.SelfNode.Key()) {
		return seen
	}

	return append(seen, nm.SelfNode.Key())
}

func twoFilter(
	nm *netmap.NetworkMap,
	matches []filter.Match,
	names map[netip.Addr]string,
) string {
	var out []string

	// A deleted device is in no list, but its client still holds a filter.
	names = maps.Clone(names)
	for _, p := range nm.SelfNode.Addresses().All() {
		if _, ok := names[p.Addr()]; !ok {
			names[p.Addr()] = "self"
		}
	}

	for _, m := range matches {
		srcs := slices.Clone(m.Srcs)
		for _, c := range m.SrcCaps {
			srcs = append(srcs, servertest.CapHolders(nm, c)...)
		}

		for _, d := range m.Dsts {
			out = append(
				out,
				familyLines(srcs, names, d.Net, tailcfg.PortRange(d.Ports), nm)...)
		}
	}

	return cmp.Or(filterLines(out), "closed")
}
