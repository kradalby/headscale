// The reference semantics in policymodel held to what Tailscale's hosted
// service was captured doing, and then used as the judge of headscale's
// filters, peers, routes and stamps over generated scenarios, served the
// way the world serves them: every cell updated from its previous value
// step by step. The reference shares no code with this package; the client
// oracle (the client's own packet filter) compares rules by what they let
// through, never by how they are written.

package v2

import (
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/juanfont/headscale/hscontrol/graph"
	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/stretchr/testify/require"
	"go4.org/netipx"
	"pgregory.net/rapid"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
)

// refInputs is users and nodes as the reference reads them: their fields,
// not headscale's accessors.
func refInputs(
	users types.Users,
	nodes types.Nodes,
) ([]policymodel.User, []policymodel.RefNode) {
	us := make([]policymodel.User, len(users))
	for i, u := range users {
		us[i] = policymodel.User{ID: u.ID, Name: u.Name, Email: u.Email}
		if u.ProviderIdentifier.Valid {
			us[i].Provider = u.ProviderIdentifier.String
		}
	}

	ns := make([]policymodel.RefNode, len(nodes))

	for i, n := range nodes {
		rn := policymodel.RefNode{ID: n.ID, Tags: n.Tags, Approved: n.ApprovedRoutes}

		if n.User != nil &&
			slices.ContainsFunc(
				us,
				func(u policymodel.User) bool { return u.ID == n.User.ID },
			) {
			rn.User = n.User.ID
		}

		for _, a := range []*netip.Addr{n.IPv4, n.IPv6} {
			if a != nil && a.IsValid() {
				rn.Addrs = append(rn.Addrs, *a)
			}
		}

		if n.Hostinfo != nil {
			rn.Announced = n.Hostinfo.RoutableIPs
		}

		ns[i] = rn
	}

	return us, ns
}

type refGoldenTally struct {
	mu sync.Mutex

	files, refused, unreadable, captures int
	filters, filtersAgree, probes        int
	peers, peersAgree                    int
	routes, routesAgree                  int
	ssh, sshAgree                        int
	// routesSteered counts the judged pairs via steering decides the
	// steered routes of, which no capture can confirm or refute; the rest
	// of each such pair is judged like any other. routesInDoubt counts
	// node captures whose routes SaaS's answer is in doubt for;
	// routesUnseen the routes the reference gives that no viewer's netmap
	// shows as the peer's primary, which the captures cannot confirm or
	// refute.
	routesSteered, routesInDoubt, routesUnseen int
	known                                      []string
}

// judge fails a check the reference answers otherwise than SaaS, unless
// refGoldenDivergences lists it, and a listed check it answers alike. It
// reports whether the check agreed.
func (g *refGoldenTally) judge(
	t *testing.T,
	key string,
	agree bool,
	detail func() string,
) bool {
	t.Helper()

	reason, listed := refGoldenDivergences[key]

	switch {
	case agree && listed:
		t.Errorf(
			"%s: the reference agrees with SaaS; delete its divergence entry (%s)",
			key,
			reason,
		)
	case !agree && listed:
		g.add(func(g *refGoldenTally) { g.known = append(g.known, key) })
	case !agree:
		t.Errorf("%s: the reference differs from SaaS: %s", key, detail())
	}

	return agree
}

func (g *refGoldenTally) add(f func(*refGoldenTally)) {
	g.mu.Lock()
	defer g.mu.Unlock()

	f(g)
}

// TestReferenceAgreesWithCaptures holds the reference to the hosted
// service: for every captured node, the captured filter and the
// reference's rules must let the same packets through the node's own
// client, the captured peers must be the reference's, and each captured
// peer's routes the reference's route access over the routes the service
// made primary for anyone.
func TestReferenceAgreesWithCaptures(t *testing.T) {
	t.Parallel()

	tally := &refGoldenTally{}

	t.Cleanup(func() {
		g := tally
		t.Logf(
			"capture files %d: %d refused by SaaS, %d unreadable by the reference, %d node captures",
			g.files,
			g.refused,
			g.unreadable,
			g.captures,
		)
		t.Logf(
			"filters: %d of %d agree (%d probes)",
			g.filtersAgree,
			g.filters,
			g.probes,
		)
		t.Logf(
			"peers: %d of %d agree",
			g.peersAgree,
			g.peers,
		)
		t.Logf(
			"ssh: %d of %d agree",
			g.sshAgree,
			g.ssh,
		)
		t.Logf(
			"routes: %d of %d viewer and peer pairs agree; not compared: %d node captures in doubt; %d of the pairs are steered, judged outside the routes a via election decides for them; %d routes the reference gives no viewer sees as primary",
			g.routesAgree,
			g.routes,
			g.routesInDoubt,
			g.routesSteered,
			g.routesUnseen,
		)
		slices.Sort(g.known)
		t.Logf("listed divergences %v", g.known)
	})

	for _, src := range goldenFilterSources() {
		files, err := filepath.Glob(filepath.Join("testdata", src.dir, src.glob))
		require.NoError(t, err)

		for _, file := range files {
			t.Run(filepath.Join(src.dir, filepath.Base(file)), func(t *testing.T) {
				t.Parallel()

				c := readCapture(t, file)

				tally.add(func(g *refGoldenTally) { g.files++ })

				if c.Error || c.Input.APIResponseCode != 200 {
					tally.add(func(g *refGoldenTally) { g.refused++ })

					return
				}

				doc, err := policymodel.ParseDoc([]byte(c.Input.FullPolicy))
				if err != nil {
					tally.add(func(g *refGoldenTally) { g.unreadable++ })
					t.Logf("unreadable: %v", err)

					return
				}

				users, nodes := src.build(t, c)
				ru, rn := refInputs(users, nodes)
				ref := policymodel.NewRef(doc, ru, rn)

				refGoldenCapture(t, tally, c.TestID, c.Captures, ref, nodes, rn, doc)
			})
		}
	}

	t.Run("steps/policy-generation", func(t *testing.T) {
		t.Parallel()
		refGoldenSequence(t, tally, "policy-generation")
	})
}

// refGoldenDivergences lists, keyed <test_id>[/<step>]/<node>/<check>, the
// captured answers the reference gives otherwise, each for a reason
// headscale already records against SaaS. A listed answer the reference
// gives alike fails, so a fix must delete its entry.
var refGoldenDivergences = map[string]string{
	"users-short-name/server/filter":  shortUsername,
	"users-short-name/server/peers":   shortUsername,
	"users-short-name/user-tid/peers": shortUsername,
}

// refGoldenSequence replays a step capture: at each step the policy in
// force and the devices listed, against what each captured node held.
func refGoldenSequence(t *testing.T, tally *refGoldenTally, id string) {
	t.Helper()

	c := readCapture(
		t,
		filepath.Join("..", "..", "servertest", "testdata", "steps", id+".hujson"),
	)

	users := setupGrantsCompatUsers()
	ids := map[string]types.NodeID{}

	var policy []byte

	for _, step := range c.Steps {
		for _, a := range step.Actions {
			if _, ok := ids[a.Node]; a.Kind == "join" && !ok {
				//nolint:gosec // a handful of nodes
				ids[a.Node] = types.NodeID(len(ids) + 1)
			}
		}

		nodes, _ := sequenceNodes(t, users, step, ids)
		if pushed := stepPolicy(t, step); pushed != nil {
			policy = pushed
		}

		doc, err := policymodel.ParseDoc(policy)
		require.NoError(t, err)

		ru, rn := refInputs(users, nodes)
		refGoldenCapture(
			t,
			tally,
			id+"/"+step.Name,
			step.Captures,
			policymodel.NewRef(doc, ru, rn),
			nodes,
			rn,
			doc,
		)
	}
}

// capturedSSHBaseURL is the control URL the SSH captures hold in their
// check rules' hold URL.
const capturedSSHBaseURL = "https://unused"

func refGoldenCapture(
	t *testing.T,
	tally *refGoldenTally,
	id string,
	captures map[string]testcapture.Node,
	ref *policymodel.Ref,
	nodes types.Nodes,
	rn []policymodel.RefNode,
	doc policymodel.Doc,
) {
	t.Helper()

	primaries := unsteeredPrimaries(captures, ref, nodes)

	for _, alias := range slices.Sorted(maps.Keys(captures)) {
		capture := captures[alias]
		key := id + "/" + alias

		// SaaS's answer is in doubt there, see policySequenceNotCompared.
		if capture.Netmap == nil ||
			notCompared(policySequenceNotCompared, key+"/filter") {
			continue
		}

		node := findNodeByGivenName(nodes, alias)
		require.NotNilf(t, node, "node %s not built", alias)

		if capture.SSHRules != nil {
			var j policymodel.SSHJudged

			msg := ref.JudgeSSHRules(capturedSSHBaseURL, node.ID, capture.SSHRules, &j)
			sshAgrees := tally.judge(
				t,
				key+"/ssh",
				msg == "",
				func() string { return msg },
			)

			tally.add(func(g *refGoldenTally) {
				g.ssh++

				if sshAgrees {
					g.sshAgree++
				}
			})
		}

		view := policymodel.ViewFromNetmap(capture.Netmap)
		rep := policymodel.Compare(capture.PacketFilterRules, ref.Rules(node.ID), view)

		var want, got []string

		for _, p := range capture.Netmap.Peers {
			name, _, _ := strings.Cut(p.Name(), ".")
			if findNodeByGivenName(nodes, name) != nil {
				want = append(want, name)
			}
		}

		for _, id := range ref.Peers(node.ID) {
			got = append(got, nameOf(nodes, id))
		}

		slices.Sort(want)
		slices.Sort(got)

		// SaaS's peers and routes are in doubt there, see routesNotCompared.
		comparePeers := !notCompared(routesNotCompared, key+"/peers")

		filterAgrees := tally.judge(t, key+"/filter", rep.Equivalent(), func() string {
			return fmt.Sprintf(
				"filter (reference SaaS, candidate the reference): %s",
				rep,
			)
		})
		peersAgree := comparePeers &&
			tally.judge(t, key+"/peers", slices.Equal(want, got), func() string {
				return fmt.Sprintf("peers: SaaS %v, reference %v", want, got)
			})

		tally.add(func(g *refGoldenTally) {
			g.captures++
			g.filters++
			g.probes += rep.Probes

			if filterAgrees {
				g.filtersAgree++
			}

			if comparePeers {
				g.peers++
			}

			if peersAgree {
				g.peersAgree++
			}
		})

		if notCompared(routesNotCompared, key+"/peer-allowed-ips") {
			tally.add(func(g *refGoldenTally) { g.routesInDoubt++ })

			continue
		}

		refGoldenRoutes(t, tally, key, capture, ref, nodes, rn, node, primaries, doc)
	}
}

// unsteeredPrimaries is each peer's primaries as every viewer via steering
// leaves alone saw them: a route the reference gives that is such a
// viewer's primary is comparable with every such viewer's AllowedIPs, an
// over-grant included. A steered viewer's primaries are steering's choice.
func unsteeredPrimaries(
	captures map[string]testcapture.Node,
	ref *policymodel.Ref,
	nodes types.Nodes,
) map[string][]netip.Prefix {
	primaries := map[string][]netip.Prefix{}

	for alias, capture := range captures {
		viewer := findNodeByGivenName(nodes, alias)
		if capture.Netmap == nil || viewer == nil {
			continue
		}

		for _, p := range capture.Netmap.Peers {
			name, _, _ := strings.Cut(p.Name(), ".")
			if peer := findNodeByGivenName(
				nodes,
				name,
			); peer != nil &&
				!ref.Steered(viewer.ID, peer.ID) {
				primaries[name] = append(primaries[name], p.PrimaryRoutes().AsSlice()...)
			}
		}
	}

	return primaries
}

// refGoldenRoutes holds each captured peer's routes in node's netmap to
// the reference's route access, both ways, over the routes some unsteered
// viewer sees as the peer's primary. A pair the reference calls steered
// ([policymodel.Ref.Steered]) is judged the same way outside the routes a
// via election may hand the peer ([steeredRoutes]); which router an
// election hands one of those routes to is the one thing a capture cannot
// be held to, because no netmap records the session history it reads, and
// the reference deliberately does not model elections.
func refGoldenRoutes(
	t *testing.T,
	tally *refGoldenTally,
	key string,
	capture testcapture.Node,
	ref *policymodel.Ref,
	nodes types.Nodes,
	rn []policymodel.RefNode,
	node *types.Node,
	primaries map[string][]netip.Prefix,
	doc policymodel.Doc,
) {
	t.Helper()

	refNode := func(id types.NodeID) policymodel.RefNode {
		return rn[slices.IndexFunc(rn, func(n policymodel.RefNode) bool { return n.ID == id })]
	}

	// A router is given the primary's route for a prefix it serves
	// itself, whatever the policy: elections, not route access.
	ownRoutes := refNode(node.ID).ServedRoutes()

	for _, nmPeer := range capture.Netmap.Peers {
		name, _, _ := strings.Cut(nmPeer.Name(), ".")

		peer := findNodeByGivenName(nodes, name)
		if peer == nil {
			continue
		}

		var steered []netip.Prefix
		if ref.Steered(node.ID, peer.ID) {
			steered = steeredRoutes(doc, refNode(peer.ID))

			tally.add(func(g *refGoldenTally) { g.routesSteered++ })
		}

		var wantR, gotR []netip.Prefix

		unseen := 0

		for _, p := range nmPeer.AllowedIPs().All() {
			ownAddr := p.IsSingleIP() && slices.Contains(refNode(peer.ID).Addrs, p.Addr())
			if !ownAddr && !slices.Contains(ownRoutes, p) &&
				!slices.Contains(steered, p) {
				wantR = append(wantR, p)
			}
		}

		for _, p := range ref.Routes(node.ID, peer.ID) {
			switch {
			case slices.Contains(ownRoutes, p) || slices.Contains(steered, p):
			case p.Bits() == 0 || slices.Contains(primaries[name], p):
				gotR = append(gotR, p)
			default:
				unseen++
			}
		}

		slices.SortFunc(wantR, netip.Prefix.Compare)
		slices.SortFunc(gotR, netip.Prefix.Compare)

		agree := tally.judge(
			t,
			key+"/routes/"+name,
			slices.Equal(wantR, gotR),
			func() string {
				return fmt.Sprintf(
					"routes of %s: SaaS %v, reference %v",
					name,
					wantR,
					gotR,
				)
			},
		)

		tally.add(func(g *refGoldenTally) {
			g.routes++
			g.routesUnseen += unseen

			if agree {
				g.routesAgree++
			}
		})
	}
}

func nameOf(nodes types.Nodes, id types.NodeID) string {
	for _, n := range nodes {
		if n.ID == id {
			return n.GivenName
		}
	}

	return fmt.Sprintf("node%d", id)
}

// steeredRoutes is what a via election may hand the peer of the routes it
// serves, as far as the document alone can say: the routes of a grant the
// peer carries a via tag of, whose destination overlaps them, plus its
// exit routes when a destination reaches the internet — and a peer
// steering may offer as an exit node is shown whatever routes it serves,
// not its exit routes alone (grant-via-public-prefix-exit-routes). The
// reference does not model elections ([policymodel.Ref.Steered]); which
// router the election hands one of these routes to is what no capture can
// confirm or refute.
func steeredRoutes(doc policymodel.Doc, peer policymodel.RefNode) []netip.Prefix {
	var out []netip.Prefix

	exitOffered := false

	for _, rl := range doc.Rules {
		if len(rl.Via) == 0 || !slices.ContainsFunc(peer.Tags, func(t string) bool {
			return slices.Contains(rl.Via, t)
		}) {
			continue
		}

		dsts, internet := viaDestinations(rl, doc)

		reaches := internet
		for _, d := range dsts {
			reaches = reaches || refInternet.OverlapsPrefix(d)
		}

		for _, q := range peer.ServedRoutes() {
			steerable := q.Bits() > 0 && (slices.ContainsFunc(dsts, q.Overlaps) ||
				internet && refInternet.ContainsPrefix(q))
			if steerable && !slices.Contains(out, q) {
				out = append(out, q)
			}
		}

		if reaches &&
			slices.ContainsFunc(
				peer.ServedRoutes(),
				func(q netip.Prefix) bool { return q.Bits() == 0 },
			) {
			exitOffered = true
		}
	}

	if exitOffered {
		return peer.ServedRoutes()
	}

	return out
}

// viaDestinations resolves a via grant's destination entries to prefixes:
// the destination of a grant with via is refused unless it is one
// (headscale and the hosted service both), so every other spelling needs
// no reading here. The second return reports an autogroup:internet entry.
func viaDestinations(rl policymodel.DocRule, doc policymodel.Doc) ([]netip.Prefix, bool) {
	var dsts []netip.Prefix

	internet := false

	for _, d := range rl.Dst {
		switch d {
		case "autogroup:internet":
			internet = true
		default:
			p, err := netip.ParsePrefix(d)
			if err == nil {
				dsts = append(dsts, p)

				continue
			}

			h, ok := doc.Hosts[d]
			if ok {
				dsts = append(dsts, h)

				continue
			}

			a, err := netip.ParseAddr(d)
			if err == nil {
				dsts = append(dsts, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}

	return dsts, internet
}

// refInternet is the internet the reference has an exit node serve
// autogroup:internet for: public IPv4 and global unicast IPv6.
var refInternet = func() *netipx.IPSet {
	b := &netipx.IPSetBuilder{}
	b.AddPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	b.AddPrefix(netip.MustParsePrefix("2000::/3"))
	b.RemovePrefix(netip.MustParsePrefix("10.0.0.0/8"))
	b.RemovePrefix(netip.MustParsePrefix("172.16.0.0/12"))
	b.RemovePrefix(netip.MustParsePrefix("192.168.0.0/16"))
	b.RemovePrefix(netip.MustParsePrefix("100.64.0.0/10"))
	b.RemovePrefix(netip.MustParsePrefix("169.254.0.0/16"))
	s, _ := b.IPSet()

	return s
}()

// served is what headscale serves for one world, from the cells the world
// serves from: filters in both modes, peers, route access, and the CapMaps
// it renders.
type served struct {
	w   policymodel.World
	ref *policymodel.Ref

	users types.Users
	// list is the nodes in ID order, each the pointer the step that last
	// changed it wrote; nm holds them as the world's node table.
	list types.Nodes
	nm   *NodeMap

	pm    *PolicyManager
	sel   *Selectors
	us    *UserSets
	t     *Templates
	roles Roles
	posts Postings
	appr  SubnetApprovals
	sides Sides
	peers *PeerClasses
	caps  *graph.Map[types.NodeID, tailcfg.NodeCapMap]
	recv  Receivers

	ip, cap *Filters
}

func sameCapMaps(a, b tailcfg.NodeCapMap) bool { return a.Equal(b) }

// serve returns what headscale serves for w, following prev across the
// step that led to w, which change describes, as the world's cells do:
// each updated from its previous value, a node the step did not change
// keeping its pointer. With prev nil it builds w from scratch.
func serve(
	prev *served,
	w policymodel.World,
	change policymodel.Change,
) (*served, error) {
	users, built := w.Topology.Build()

	sv := &served{w: w, ref: policymodel.RefOf(compiled(w)), users: users}

	if prev == nil {
		prev = &served{
			nm:   graph.NewMap[types.NodeID](graph.Same[*types.Node], nil),
			caps: graph.NewMap[types.NodeID](sameCapMaps, nil),
		}
		change = policymodel.Change{}

		for _, n := range built {
			change.Nodes = append(change.Nodes, n.ID)
		}
	}

	e := prev.nm.Edit()
	for _, id := range change.Removed {
		e.Delete(id)
	}

	for _, n := range built {
		if slices.Contains(change.Nodes, n.ID) {
			e.Set(n.ID, n)
		}
	}

	sv.nm = e.Done()

	for _, n := range built {
		cur, _ := sv.nm.Get(n.ID)
		sv.list = append(sv.list, cur)
	}

	var err error

	if prev.pm == nil {
		sv.pm, err = NewPolicyManager(w.Policy.HuJSON(), users, sv.list.ViewSlice())
	} else {
		sv.pm, err = NewPolicyManagerFrom(
			prev.pm,
			w.Policy.HuJSON(),
			users,
			sv.list.ViewSlice(),
		)
	}

	if err != nil {
		return nil, err
	}

	sv.sel = SelectorsFor(prev.sel, sv.pm)
	sv.us = NewUserSets(prev.us, sv.sel, users)
	sv.roles = prev.roles.Update(sv.us, sv.nm, nil)
	sv.posts = prev.posts.Update(sv.roles)
	sv.t = BuildTemplates(prev.t, sv.sel)
	sv.appr = prev.appr.Update(sv.nm)
	sv.sides = UpdateSides(prev.sides, sv.t, sv.roles, sv.posts, sv.appr, sv.nm)
	sv.peers = RolePeers(prev.peers, sv.sides)

	caps := sv.pm.NodeCapMaps()
	ce := prev.caps.Edit()

	for id, c := range caps {
		if old, ok := prev.caps.Get(id); !ok || !old.Equal(c) {
			ce.Set(id, c)
		}
	}

	for id := range prev.caps.All() {
		if _, ok := caps[id]; !ok {
			ce.Delete(id)
		}
	}

	sv.caps = ce.Done()
	sv.recv = prev.recv.Update(sv.nm, sv.caps)

	views := sv.list.ViewSlice()
	sv.ip = FollowFiltersFor(
		AddressSources,
		prev.ip,
		sv.t,
		sv.posts,
		sv.appr,
		views,
		sv.sides,
	)
	sv.cap = FollowFiltersFor(
		CapabilitySources,
		prev.cap,
		sv.t,
		sv.posts,
		sv.appr,
		views,
		sv.sides,
	)

	return sv, nil
}

// compiled is w as the policy alone reads it: every node it is given. A
// device's approval is the world's to apply (its members cell), never
// the compile's.
func compiled(w policymodel.World) policymodel.World {
	w.Topology.Nodes = slices.Clone(w.Topology.Nodes)
	for i := range w.Topology.Nodes {
		w.Topology.Nodes[i].Pending = false
	}

	return w
}

// render is node id as headscale renders it in capability mode, to
// itself or to a peer.
func (sv *served) render(id types.NodeID, self bool) tailcfg.NodeView {
	n, _ := sv.nm.Get(id)
	rs, _ := sv.roles.Of(id)
	c, _ := sv.caps.Get(id)
	caps := WithStamps(c, sv.t.StampsOf(rs))

	//nolint:gosec // test IDs are small
	tn := &tailcfg.Node{
		ID:        tailcfg.NodeID(id),
		Addresses: n.Prefixes(),
		CapMap:    PeerCapMap(n.View(), caps, true),
	}
	if self {
		tn.CapMap = caps
	}

	return tn.View()
}

// peersOf is the nodes headscale shows node id.
func (sv *served) peersOf(id types.NodeID) []types.NodeID {
	return slices.DeleteFunc(
		slices.Clone(sv.peers.Peers(id)),
		func(p types.NodeID) bool { return p == id },
	)
}

// refSteps is how long a drawn scenario may be: a failing case replays
// every step for each shrink candidate.
const refSteps = 10

// drive draws a scenario and serves it step by step, incrementally, as the
// world does, calling f after each with the nodes whose sessions read
// then: every node at the start, the step's readers after it.
func drive(
	t *rapid.T,
	f func(t *rapid.T, step int, sv *served, reads []types.NodeID),
) {
	s := policymodel.Scenarios(refSteps).Draw(t, "scenario")

	slice, err := refSlice()
	if err != nil {
		t.Fatal(err)
	}

	if !slice.Holds(s) {
		return
	}

	s = withRefusals(t, s)

	sv, err := serve(nil, s.Start, policymodel.Change{})
	if err != nil {
		t.Fatalf("the start's policy is refused: %s", stableError(err))
	}

	all := make([]types.NodeID, 0, len(s.Start.Topology.Nodes))
	for _, n := range s.Start.Topology.Nodes {
		all = append(all, n.ID)
	}

	f(t, 0, sv, all)

	w := s.Start

	for i, st := range s.Steps {
		next, change := w.Commit(st)

		sv, err = serve(sv, next, change)
		if err != nil {
			t.Fatalf("after step %d the policy is refused: %s", i+1, stableError(err))
		}

		reads := slices.DeleteFunc(slices.Clone(st.Reads), func(id types.NodeID) bool {
			_, ok := next.Topology.Node(id)

			return !ok
		})

		f(t, i+1, sv, reads)

		w = next
	}
}

// The [policymodel.Prefixes] that hold the addresses of the first nodes.
const overV4, overV6 = 2, 5

// withRefusals is s where, in one case of three, clients ask for tags they
// may not have: devices marked at the start, or marked and cleared on the way.
func withRefusals(t *rapid.T, s policymodel.Scenario) policymodel.Scenario {
	nodes := len(s.Start.Topology.Nodes)
	if nodes == 0 || rapid.IntRange(0, 2).Draw(t, "refusals") != 2 {
		return s
	}

	draw := func(label string) []policymodel.Edit {
		devices := rapid.SliceOfN(rapid.IntRange(0, nodes-1), 0, 2).Draw(t, label)
		out := make([]policymodel.Edit, 0, len(devices))

		for _, i := range devices {
			out = append(out, policymodel.SetRefused{
				ID:      s.Start.Topology.Nodes[i].ID,
				Refused: rapid.Bool().Draw(t, "refused"),
			})
		}

		return out
	}

	start := draw("refused-at-start")

	s.Steps = slices.Clone(s.Steps)
	for i := range s.Steps {
		s.Steps[i].Edits = append(
			slices.Clip(s.Steps[i].Edits),
			draw("refused-in-step")...,
		)
	}

	// A router over a refused device and rules for each user's own devices: they
	// meet in what the device sees of the router, and seldom do by chance.
	if len(start) > 0 && nodes > 1 && !s.Start.Policy.AllowAll &&
		rapid.Bool().Draw(t, "refused-routed") {
		router := s.Start.Topology.Nodes[rapid.IntRange(0, nodes-1).Draw(t, "router")].ID
		over := []int{rapid.SampledFrom([]int{overV4, overV6}).Draw(t, "over")}
		start = append(
			start,
			policymodel.Announce{ID: router, Routes: over},
			policymodel.Approve{ID: router, Routes: over},
		)

		all := policymodel.Sel{Kind: policymodel.SelAll}
		self := policymodel.Sel{Kind: policymodel.SelSelf}

		s.Start.Policy.ACLs = append(
			slices.Clip(s.Start.Policy.ACLs),
			policymodel.Rule{
				Src: []policymodel.Sel{all},
				Dst: []policymodel.Dest{{Sel: self}},
			},
		)
	}

	s.Start = s.Start.Apply(start...)

	return s
}

// judgedCounts are what a property judged: cases, and cases with
// something at stake (a rule on either side, a peer, a route, a stamp).
type judgedCounts struct {
	judged, atStake int
}

func (j *judgedCounts) String() string {
	return fmt.Sprintf("judged %d (%d with something at stake)", j.judged, j.atStake)
}

// judgedFloor is what a property must judge: the share of judged cases
// with something at stake, and a count of them.
type judgedFloor struct {
	atStake float64
	// cases is the least count with something at stake, at 100 checks.
	cases int
}

// refSlice is the shapes a run of the reference properties is narrowed
// to; each property is one judge.
var refSlice = sync.OnceValues(
	func() (policymodel.Slice, error) { return policymodel.SliceOf() },
)

// requireJudged fails a property that judged less than floor.
//
// ran is how many cases ran: rapid stops early near the time limit.
func requireJudged(
	t *testing.T,
	what string,
	j judgedCounts,
	floor judgedFloor,
	ran int,
) {
	t.Helper()

	if slice, _ := refSlice(); !slice.Whole() {
		t.Logf("%s: %v over %v", what, &j, slice)

		return
	}

	atStake := float64(j.atStake) / float64(max(1, j.judged))
	cases := floor.cases * ran / 100

	t.Logf("%s: %v; at stake %.2f", what, &j, atStake)

	switch {
	case ran < 100:
		// Twenty checks swing too widely for a floor to mean anything.
	case atStake < floor.atStake:
		t.Errorf(
			"%s: %.2f of the judged cases had something at stake, want at least %.2f",
			what,
			atStake,
			floor.atStake,
		)
	case j.atStake < cases:
		t.Errorf(
			"%s: only %d cases with something at stake judged, want at least %d",
			what,
			j.atStake,
			cases,
		)
	}
}

// Floors sit at least five standard deviations below what default runs
// measure, so that no random seed misses one: CI draws a seed per run.
// Shares stay near half the mean where that allows, so halving what is
// judged still fails; counts follow what a run draws, route sets most, and
// sit lower: the route count at half the least seen.
var (
	floorAddressForm = judgedFloor{atStake: 0.30, cases: 170}
	floorCapForm     = judgedFloor{atStake: 0.31, cases: 180}
	floorPeers       = judgedFloor{atStake: 0.40, cases: 450}
	floorRoutes      = judgedFloor{atStake: 0.16, cases: 150}
	floorStamps      = judgedFloor{atStake: 0.18, cases: 500}
	floorSSH         = judgedFloor{atStake: 0.03, cases: 25}
)

// TestRapidServedFiltersFollowReference holds each node's filter, as the
// world serves it after each step to the sessions that read, to the
// reference's rules for it, through the node's own client: in address
// form, or in capability form with the netmap headscale renders, as the
// case's options draw policy.capability_sources. Oracle: the reference
// (no production code) and the client's filter.
func TestRapidServedFiltersFollowReference(t *testing.T) {
	t.Parallel()

	var j filterJudge

	ran := 0

	rapid.Check(t, func(t *rapid.T) {
		ran++

		j.capForm = policymodel.DrawOptions(t).CapabilitySources

		drive(t, j.judge)
	})

	t.Logf("%d probes; %d rules from nobody; %v", j.probes, j.fromNobody, &j.classes)
	requireJudged(t, "served filters", j.counts, floorAddressForm, ran)
}

// filterJudge is the judge of [TestRapidServedFiltersFollowReference], and what it met.
type filterJudge struct {
	capForm bool
	counts  judgedCounts
	probes  int
	classes policymodel.Verdicts
	// fromNobody counts the capability rules that nobody was in the sources of.
	fromNobody int
}

func (j *filterJudge) judge(t *rapid.T, step int, sv *served, reads []types.NodeID) {
	for _, id := range reads {
		n, _ := sv.w.Topology.Node(id)

		filters, facts, view := sv.ip, ReceiverFacts{}, policymodel.ModelView(
			n,
			sv.w,
			nil,
			nil,
		)
		if j.capForm {
			filters, facts, view = sv.cap, sv.recv.Of(
				id,
			), sv.renderedView(
				t,
				step,
				n,
			)
		}

		got, err := filters.ForNode(id, facts)
		if err != nil {
			t.Fatalf("after step %d n%d: %v", step, id, err)
		}

		rep := j.classes.CompareAt(sv.ref, id, got, view, j.capForm)

		if !j.capForm {
			nobody, err := policymodel.SentFromNobody(got)
			want := sv.ref.FromNobody(id)

			if err != nil || !slices.Equal(want, nobody) {
				t.Fatalf(
					"after step %d n%d's filter grants from nobody %v, the reference %v: %v",
					step,
					id,
					nobody,
					want,
					err,
				)
			}

			j.fromNobody += len(want)
		}

		j.counts.judged++
		j.probes += rep.Probes

		if len(got) > 0 || len(sv.ref.Rules(id)) > 0 {
			j.counts.atStake++
		}

		if !rep.Equivalent() {
			t.Fatalf(
				"after step %d n%d's filter (capability form %t) differs from the reference (reference, candidate headscale): %s\nreference %v\nheadscale %v",
				step,
				id,
				j.capForm,
				rep,
				sv.ref.Rules(id),
				got,
			)
		}
	}
}

// renderedView is what node n's client knows when it filters, with the
// netmap headscale renders it: its own capabilities and its peers'.
func (sv *served) renderedView(
	t *rapid.T,
	step int,
	n policymodel.Node,
) policymodel.ClientView {
	ids := sv.peersOf(n.ID)
	peers := make([]tailcfg.NodeView, 0, len(ids))

	for _, p := range ids {
		if _, ok := sv.nm.Get(p); !ok {
			t.Fatalf(
				"after step %d headscale shows n%d n%d, which is not in the tailnet",
				step,
				n.ID,
				p,
			)
		}

		peers = append(peers, sv.render(p, false))
	}

	caps := policymodel.NewNetmapCaps(sv.render(n.ID, true), peers)

	return policymodel.ModelView(n, sv.w, &caps, nil)
}

// TestRapidCapabilityFormFollowsReference holds each node's capability-form
// filter, as served to the sessions that read, to the reference's rules
// for it, through its client, twice: with the netmap headscale renders
// (its peers and stamps), and with one built from the reference's peers
// and stamps, so that membership comes from somewhere other than the code
// under test. A client not known to match capabilities matches none.
// Allowed besides the address-form classes: cross-family ICMP, which
// capability form refuses.
func TestRapidCapabilityFormFollowsReference(t *testing.T) {
	t.Parallel()

	var j capFormJudge

	ran := 0

	rapid.Check(t, func(t *rapid.T) {
		ran++

		drive(t, j.judge)
	})

	t.Logf("%d probes", j.probes)
	t.Logf("with the rendered netmap: %v", &j.rendered)
	t.Logf("with the reference's netmap: %v", &j.referenced)
	t.Logf("form: %v", &j.form)
	requireJudged(t, "capability form", j.counts, floorCapForm, ran)
	requireForm(t, j.form, ran)
}

// capFormJudge is the judge of [TestRapidCapabilityFormFollowsReference], and what it met.
type capFormJudge struct {
	counts               judgedCounts
	probes               int
	rendered, referenced policymodel.Verdicts
	form                 policymodel.FormJudge
}

func (j *capFormJudge) judge(t *rapid.T, step int, sv *served, reads []types.NodeID) {
	for _, id := range reads {
		got, err := sv.cap.ForNode(id, sv.recv.Of(id))
		if err != nil {
			t.Fatalf("after step %d n%d: %v", step, id, err)
		}

		if msg := j.form.Check(sv.w, sv.ref, id, got, true); msg != "" {
			t.Fatalf(
				"after step %d n%d's capability-form filter is in the wrong form: %s\nheadscale %v",
				step,
				id,
				msg,
				got,
			)
		}

		n, _ := sv.w.Topology.Node(id)
		view := sv.renderedView(t, step, n)
		rep := j.rendered.CompareAt(sv.ref, id, got, view, true)

		j.counts.judged++
		j.probes += rep.Probes

		if len(got) > 0 || len(sv.ref.Rules(id)) > 0 {
			j.counts.atStake++
		}

		if !rep.Equivalent() {
			t.Fatalf(
				"after step %d n%d's capability-form filter, with the netmap headscale renders, differs from the reference (reference, candidate headscale): %s\nreference %v\nheadscale %v",
				step,
				id,
				rep,
				sv.ref.Rules(id),
				got,
			)
		}

		self, refPeers := sv.ref.Netmap(id)
		refCaps := policymodel.NewNetmapCaps(self, refPeers)
		view = policymodel.ModelView(n, sv.w, &refCaps, nil)

		rep = j.referenced.CompareAt(sv.ref, id, got, view, true)
		j.probes += rep.Probes

		if !rep.Equivalent() {
			t.Fatalf(
				"after step %d n%d's capability-form filter, with the reference's peers and stamps, differs from the reference (reference, candidate headscale): %s\nreference %v\nheadscale %v",
				step,
				id,
				rep,
				sv.ref.Rules(id),
				got,
			)
		}
	}
}

// TestRapidPeersAndRoutesFollowReference holds headscale's peers, after every
// step, to the reference's visibility, and route access between peers to
// the reference's. Route access is compared on every route the peer
// serves, before elections: a via grant gives its sources none, steering
// does ([policymodel.Ref.ServedRoutes]).
func TestRapidPeersAndRoutesFollowReference(t *testing.T) {
	t.Parallel()

	j := peerJudge{contested: map[policymodel.Contested]int{}}

	ran := 0

	rapid.Check(t, func(t *rapid.T) {
		ran++

		drive(t, j.judge)
	})

	t.Logf("contested %v", policymodel.ContestedCounts(j.contested))
	requireJudged(t, "peers", j.peers, floorPeers, ran)
	requireJudged(t, "routes", j.routes, floorRoutes, ran)
}

// peerJudge is the judge of [TestRapidPeersAndRoutesFollowReference], and what it met.
type peerJudge struct {
	peers, routes judgedCounts
	contested     map[policymodel.Contested]int
}

func (j *peerJudge) judge(t *rapid.T, step int, sv *served, _ []types.NodeID) {
	for _, n := range sv.w.Topology.Nodes {
		got, want := sv.peersOf(n.ID), sv.ref.Peers(n.ID)
		slices.Sort(got)

		j.peers.judged++

		if len(got)+len(want) > 0 {
			j.peers.atStake++
		}

		if !slices.Equal(got, want) {
			if k, ok := policymodel.ContestedPeers(sv.ref, n.ID, got); ok {
				j.contested[k]++

				continue
			}

			t.Fatalf(
				"after step %d n%d is shown %v, the reference shows it %v",
				step,
				n.ID,
				got,
				want,
			)
		}
	}

	for _, n := range sv.list {
		got, want := readersAndViewers(sv.peers, sv.list, n.ID)
		if !slices.Equal(got, want) {
			t.Fatalf(
				"after step %d n%d has the readers %v, the views of %v hold it",
				step,
				n.ID,
				got,
				want,
			)
		}
	}

	for _, v := range sv.w.Topology.Nodes {
		for _, p := range sv.ref.Peers(v.ID) {
			peer, _ := sv.w.Topology.Node(p)

			var routes []netip.Prefix

			for _, r := range peer.Approved {
				if slices.Contains(peer.Announced, r) {
					routes = append(routes, policymodel.Prefixes[r])
				}
			}

			// The world offers exit routes as a pair only
			// ([types.Node.OfferedExitRoutes]).
			if slices.ContainsFunc(routes, tsaddr.IsExitRoute) &&
				(!slices.Contains(routes, tsaddr.AllIPv4()) || !slices.Contains(routes, tsaddr.AllIPv6())) {
				routes = slices.DeleteFunc(routes, tsaddr.IsExitRoute)
			}

			if len(routes) == 0 {
				continue
			}

			got, want := sv.sides.RouteAccess(
				v.ID,
				routes,
			), sv.ref.Routes(
				v.ID,
				p,
			)
			slices.SortFunc(got, netip.Prefix.Compare)
			slices.SortFunc(want, netip.Prefix.Compare)

			j.routes.judged++

			if len(got)+len(want) > 0 {
				j.routes.atStake++
			}

			if !slices.Equal(got, want) {
				if k, ok := policymodel.ContestedRoutes(
					sv.ref,
					v.ID,
					p,
					got,
				); ok {
					j.contested[k]++

					continue
				}

				t.Fatalf(
					"after step %d n%d is given %v of n%d's routes %v, the reference gives it %v",
					step,
					v.ID,
					got,
					p,
					routes,
					want,
				)
			}
		}
	}
}

// TestRapidStampsFollowReference holds the source capabilities headscale
// renders on a node after every step, to itself and to its peers, to the
// reference: a stamp for every source selector the node is a member of
// that capability form can name, and nothing else in the reserved
// namespace. Membership, not holding a member's address, which no client
// verdict tells apart.
func TestRapidStampsFollowReference(t *testing.T) {
	t.Parallel()

	var j stampJudge

	ran := 0

	rapid.Check(t, func(t *rapid.T) {
		ran++

		drive(t, j.judge)
	})

	requireJudged(t, "stamps", j.counts, floorStamps, ran)
}

// stampJudge is the judge of [TestRapidStampsFollowReference], and what it met.
type stampJudge struct {
	counts judgedCounts
}

func (j *stampJudge) judge(t *rapid.T, step int, sv *served, _ []types.NodeID) {
	for _, n := range sv.w.Topology.Nodes {
		var want []string
		for _, s := range sv.ref.Stamps(n.ID) {
			want = append(want, policymodel.StampPrefix+s)
		}

		for _, self := range []bool{false, true} {
			var got []string

			for c := range sv.render(n.ID, self).CapMap().All() {
				if strings.Contains(
					string(c),
					strings.TrimPrefix(policymodel.StampPrefix, "https://"),
				) {
					got = append(got, string(c))
				}
			}

			slices.Sort(got)

			j.counts.judged++

			if len(got)+len(want) > 0 {
				j.counts.atStake++
			}

			if !slices.Equal(got, want) {
				t.Fatalf(
					"after step %d n%d is rendered (to itself %t) with stamps %v, the reference stamps it %v",
					step,
					n.ID,
					self,
					got,
					want,
				)
			}
		}
	}
}

// TestRapidSSHFollowsReference holds what the policy serves for SSH, after
// each step, to the reference's reading of the ssh section: each node's
// rules through the client's first-match decision and the form the hosted
// service sends them in, and the check period SSHCheckParams resolves when
// a client calls back. Oracle: the reference and the hosted service's
// goldens.
func TestRapidSSHFollowsReference(t *testing.T) {
	t.Parallel()

	var j sshJudge

	ran := 0

	rapid.Check(t, func(t *rapid.T) {
		ran++

		drive(t, j.judge)
	})

	t.Logf("%+v", j.met)
	requireJudged(t, "ssh", j.counts, floorSSH, ran)
}

// sshJudge is the judge of [TestRapidSSHFollowsReference], and what it met.
type sshJudge struct {
	counts judgedCounts
	met    policymodel.SSHJudged
}

func (j *sshJudge) judge(t *rapid.T, step int, sv *served, _ []types.NodeID) {
	const baseURL = "https://headscale.example.com"

	served := policymodel.SSHServed{
		BaseURL: baseURL,
		Policy: func(id types.NodeID) *tailcfg.SSHPolicy {
			n, _ := sv.nm.Get(id)

			pol, err := sv.pm.SSHPolicy(baseURL, n.View())
			if err != nil {
				t.Fatalf(
					"after step %d n%d's SSH policy does not compile: %s",
					step,
					id,
					stableError(err),
				)
			}

			return pol
		},
		CheckParams: sv.pm.SSHCheckParams,
	}

	before := j.met

	j.counts.judged++

	if msg := sv.ref.JudgeSSH(served, &j.met); msg != "" {
		t.Fatalf("after step %d: %s", step, msg)
	}

	if j.met.Granted > before.Granted || j.met.Rules > before.Rules {
		j.counts.atStake++
	}
}
