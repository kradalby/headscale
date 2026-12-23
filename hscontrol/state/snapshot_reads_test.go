package state

import (
	"bytes"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"pgregory.net/rapid"
)

// readPair is a world driven step by step and one built from scratch for
// the same inputs; reads are the sessions whose served filters may be cut.
type readPair struct {
	inc, scr *Snapshot
	reads    []types.NodeID
}

// snapshotReads holds every exported Snapshot read, by method name, to a
// world built from scratch: a read missing here and from
// snapshotReadsExcluded fails TestSnapshotReadsAllJudged, so a new read
// is judged from the day it is served.
var snapshotReads = map[string]func(p readPair) string{
	"DstEntries": func(p readPair) string {
		if got, want := p.inc.DstEntries(), p.scr.DstEntries(); got != want {
			return fmt.Sprintf("incremental %d entries, from scratch %d", got, want)
		}

		return ""
	},
	"Uncached": func(p readPair) string {
		ui := p.inc.Uncached()

		return eachNode(p, func(id types.NodeID) string {
			got, errGot := ui.FilterForNode(id)
			want, errWant := p.scr.FilterForNode(id)

			if (errGot == nil) != (errWant == nil) || !reflect.DeepEqual(got, want) {
				return fmt.Sprintf(
					"n%d's filter cut afresh: incremental %s, from scratch %s",
					id,
					rulesString(got, errGot),
					rulesString(want, errWant),
				)
			}

			return ""
		})
	},
	// Only sessions' filters are read as served: a read cuts the filter,
	// so the next commit has it to carry.
	"FilterForNode": func(p readPair) string {
		for _, id := range p.reads {
			if _, ok := p.scr.GetNode(id); !ok {
				continue
			}

			got, errGot := p.inc.FilterForNode(id)
			want, errWant := p.scr.FilterForNode(id)

			if (errGot == nil) != (errWant == nil) || !reflect.DeepEqual(got, want) {
				return fmt.Sprintf(
					"n%d is served %s, from scratch %s",
					id,
					rulesString(got, errGot),
					rulesString(want, errWant),
				)
			}
		}

		return ""
	},
	"Filter": func(p readPair) string {
		gi, mi, errI := p.inc.Filter()
		gs, ms, errS := p.scr.Filter()

		if (errI == nil) != (errS == nil) || !reflect.DeepEqual(gi, gs) ||
			len(mi) != len(ms) {
			return fmt.Sprintf(
				"incremental %s, from scratch %s",
				rulesString(gi, errI),
				rulesString(gs, errS),
			)
		}

		return ""
	},
	// Every node reads it, as a session does, so the next commit has
	// entries to carry.
	"SSHPolicy": func(p readPair) string {
		return eachPeer(p, func(id types.NodeID, vi, vs types.NodeView) string {
			got, errGot := p.inc.SSHPolicy(sshBaseURL, vi)
			want, errWant := p.scr.SSHPolicy(sshBaseURL, vs)

			if (errGot == nil) != (errWant == nil) || !reflect.DeepEqual(got, want) {
				return fmt.Sprintf(
					"n%d's: incremental %s, from scratch %s",
					id,
					sshString(got, errGot),
					sshString(want, errWant),
				)
			}

			return ""
		})
	},
	"PolicyErr": func(p readPair) string {
		if a, b := errString(p.inc.PolicyErr()), errString(p.scr.PolicyErr()); a != b {
			return fmt.Sprintf("incremental %q, from scratch %q", a, b)
		}

		return ""
	},
	"PolicySource": func(p readPair) string {
		if !bytes.Equal(p.inc.PolicySource(), p.scr.PolicySource()) {
			return fmt.Sprintf(
				"incremental %q, from scratch %q",
				p.inc.PolicySource(),
				p.scr.PolicySource(),
			)
		}

		return ""
	},
	"Users": func(p readPair) string {
		return deepDiffers(p.inc.Users(), p.scr.Users())
	},
	"DERPMap": func(p readPair) string {
		return deepDiffers(p.inc.DERPMap(), p.scr.DERPMap())
	},
	"DNS": func(p readPair) string {
		if !p.inc.DNS().Equal(p.scr.DNS()) {
			return fmt.Sprintf(
				"incremental %+v, from scratch %+v",
				p.inc.DNS(),
				p.scr.DNS(),
			)
		}

		return ""
	},
	"CapabilitySources": func(p readPair) string {
		return deepDiffers(p.inc.CapabilitySources(), p.scr.CapabilitySources())
	},
	"FilterChunks": func(p readPair) string {
		return deepDiffers(p.inc.FilterChunks(), p.scr.FilterChunks())
	},
	"ListNodes": func(p readPair) string {
		return deepDiffers(
			viewIDs(p.inc.ListNodes().All()),
			viewIDs(p.scr.ListNodes().All()),
		)
	},
	"GetNode": func(p readPair) string {
		return nodesDiffer(p, (*Snapshot).GetNode)
	},
	"Node": func(p readPair) string {
		return nodesDiffer(p, (*Snapshot).Node)
	},
	"Index": func(p readPair) string {
		ii, is := p.inc.Index(), p.scr.Index()
		if msg := deepDiffers(ii.Tags(), is.Tags()); msg != "" {
			return "tags: " + msg
		}

		ids := func(vs []types.NodeView) []types.NodeID {
			return viewIDs(slices.All(vs))
		}

		if msg := deepDiffers(ids(ii.NodesAfter(0)), ids(is.NodesAfter(0))); msg != "" {
			return "nodes: " + msg
		}

		for _, tag := range is.Tags() {
			if msg := deepDiffers(
				ids(ii.NodesWithTag(tag)),
				ids(is.NodesWithTag(tag)),
			); msg != "" {
				return tag + ": " + msg
			}
		}

		return ""
	},
	"GetNodeByNodeKey": func(p readPair) string {
		return eachPeer(p, func(id types.NodeID, vi, vs types.NodeView) string {
			a, okA := p.inc.GetNodeByNodeKey(vs.NodeKey())
			b, okB := p.scr.GetNodeByNodeKey(vs.NodeKey())

			if okA != okB || a.ID() != b.ID() {
				return fmt.Sprintf(
					"n%d's key: incremental n%d, from scratch n%d",
					id,
					a.ID(),
					b.ID(),
				)
			}

			return ""
		})
	},
	"GetNodesByMachineKeyAllUsers": func(p readPair) string {
		return eachPeer(p, func(id types.NodeID, vi, vs types.NodeView) string {
			ids := func(m map[types.UserID]types.NodeView) map[types.UserID]types.NodeID {
				out := make(map[types.UserID]types.NodeID, len(m))
				for u, n := range m {
					out[u] = n.ID()
				}

				return out
			}

			return deepDiffers(
				ids(p.inc.GetNodesByMachineKeyAllUsers(vs.MachineKey())),
				ids(p.scr.GetNodesByMachineKeyAllUsers(vs.MachineKey())),
			)
		})
	},
	"GetTaggedNodesByMachineKey": func(p readPair) string {
		return eachPeer(p, func(id types.NodeID, vi, vs types.NodeView) string {
			return deepDiffers(
				viewIDs(slices.All(p.inc.GetTaggedNodesByMachineKey(vs.MachineKey()))),
				viewIDs(slices.All(p.scr.GetTaggedNodesByMachineKey(vs.MachineKey()))),
			)
		})
	},
	"ListNodesByUser": func(p readPair) string {
		for _, u := range p.scr.Users() {
			uid := types.UserID(u.ID)
			if msg := deepDiffers(
				viewIDs(p.inc.ListNodesByUser(uid).All()),
				viewIDs(p.scr.ListNodesByUser(uid).All()),
			); msg != "" {
				return fmt.Sprintf("user %d: %s", uid, msg)
			}
		}

		return ""
	},
	"ListPeerIDs": func(p readPair) string {
		return eachNode(p, func(id types.NodeID) string {
			return nodeDiffers(id, p.inc.ListPeerIDs(id), p.scr.ListPeerIDs(id))
		})
	},
	"ListPeers": func(p readPair) string {
		return eachNode(p, func(id types.NodeID) string {
			return nodeDiffers(
				id,
				viewIDs(p.inc.ListPeers(id).All()),
				viewIDs(p.scr.ListPeers(id).All()),
			)
		})
	},
	"PeerView": func(p readPair) string {
		return eachNode(p, func(id types.NodeID) string {
			return nodeDiffers(id, p.inc.PeerView(id), p.scr.PeerView(id))
		})
	},
	"PeerViews": func(p readPair) string {
		return deepDiffers(sortedViews(p.inc.PeerViews()), sortedViews(p.scr.PeerViews()))
	},
	// The side set is a key into the world's own role tables; its effect,
	// the routes a peer carries, is RoutesForPeer's.
	"PeerViewAndSideSet": func(p readPair) string {
		return eachNode(p, func(id types.NodeID) string {
			a, _ := p.inc.PeerViewAndSideSet(id)
			b, _ := p.scr.PeerViewAndSideSet(id)

			return nodeDiffers(id, a, b)
		})
	},
	"PeerReaders": func(p readPair) string {
		return eachNode(p, func(id types.NodeID) string {
			return nodeDiffers(id, readersOf(p.inc, id), readersOf(p.scr, id))
		})
	},
	"Stamps": func(p readPair) string {
		return eachNode(p, func(id types.NodeID) string {
			return nodeDiffers(id, p.inc.Stamps(id), p.scr.Stamps(id))
		})
	},
	"NodeCaps": func(p readPair) string {
		return eachNode(p, func(id types.NodeID) string {
			if a, b := p.inc.NodeCaps(id), p.scr.NodeCaps(id); !a.Equal(b) {
				return fmt.Sprintf(
					"n%d: incremental %v, from scratch %v",
					id,
					capNames(a),
					capNames(b),
				)
			}

			return ""
		})
	},
	"ReceiverFacts": func(p readPair) string {
		return eachNode(p, func(id types.NodeID) string {
			return nodeDiffers(id, p.inc.ReceiverFacts(id), p.scr.ReceiverFacts(id))
		})
	},
	"ViewerFacts": func(p readPair) string {
		return eachNode(p, func(id types.NodeID) string {
			return nodeDiffers(id, p.inc.ViewerFacts(id), p.scr.ViewerFacts(id))
		})
	},
	"IsNodeHealthy": func(p readPair) string {
		return eachNode(p, func(id types.NodeID) string {
			return nodeDiffers(id, p.inc.IsNodeHealthy(id), p.scr.IsNodeHealthy(id))
		})
	},
	"RouterSession": func(p readPair) string {
		return eachNode(p, func(id types.NodeID) string {
			ta, a := p.inc.RouterSession(id)
			tb, b := p.scr.RouterSession(id)

			return nodeDiffers(id, fmt.Sprint(ta, a), fmt.Sprint(tb, b))
		})
	},
	"SelfRoutes": func(p readPair) string {
		return eachPeer(p, func(id types.NodeID, vi, vs types.NodeView) string {
			return nodeDiffers(
				id,
				prefixesSorted(p.inc.SelfRoutes(vi)),
				prefixesSorted(p.scr.SelfRoutes(vs)),
			)
		})
	},
	"AddressHolders": func(p readPair) string {
		hi, hs := p.inc.AddressHolders(), p.scr.AddressHolders()
		if hi.Valid() != hs.Valid() {
			return fmt.Sprintf(
				"valid: incremental %t, from scratch %t",
				hi.Valid(),
				hs.Valid(),
			)
		}

		if !hs.Valid() {
			return ""
		}

		return eachPeer(p, func(id types.NodeID, _, vs types.NodeView) string {
			for _, addr := range vs.IPs() {
				if msg := deepDiffers(hi.Of(addr), hs.Of(addr)); msg != "" {
					return fmt.Sprintf("%s of n%d: %s", addr, id, msg)
				}
			}

			return ""
		})
	},
	"RoutedNodes": func(p readPair) string {
		return deepDiffers(p.inc.RoutedNodes(), p.scr.RoutedNodes())
	},
	"HANodes": func(p readPair) string {
		return deepDiffers(p.inc.HANodes(), p.scr.HANodes())
	},
	// A prefix no candidate serves keeps whoever held it: history a world
	// built from scratch never held.
	"PrimaryRoutes": func(p readPair) string {
		return deepDiffers(
			elected(p, p.inc.PrimaryRoutes()),
			elected(p, p.scr.PrimaryRoutes()),
		)
	},
	"PrimaryRouteFor": func(p readPair) string {
		for pr := range p.scr.PrimaryRoutes() {
			a, okA := p.inc.PrimaryRouteFor(pr)
			b, okB := p.scr.PrimaryRouteFor(pr)

			if (okA != okB || a != b) && !unelected(p.inc, pr) {
				return fmt.Sprintf("%s: incremental n%d, from scratch n%d", pr, a, b)
			}
		}

		return ""
	},
	"PrimaryRoutesForNode": func(p readPair) string {
		return eachNode(p, func(id types.NodeID) string {
			elected := func(s *Snapshot) []netip.Prefix {
				return slices.DeleteFunc(
					s.PrimaryRoutesForNode(id),
					func(pr netip.Prefix) bool { return unelected(p.inc, pr) },
				)
			}

			return nodeDiffers(id, elected(p.inc), elected(p.scr))
		})
	},
	"PrimaryRoutesString": func(p readPair) string {
		if historyDecides(p) {
			return ""
		}

		return deepDiffers(p.inc.PrimaryRoutesString(), p.scr.PrimaryRoutesString())
	},
	"RoutesForPeer": func(p readPair) string {
		return eachPair(
			p,
			func(v, peer types.NodeID, vi, pi, vs, ps types.NodeView) string {
				got, want := prefixesSorted(
					p.inc.RoutesForPeer(vi, pi),
				), prefixesSorted(
					p.scr.RoutesForPeer(vs, ps),
				)
				if !slices.Equal(got, want) {
					return fmt.Sprintf(
						"n%d is given %v of n%d's routes, from scratch %v",
						v,
						got,
						peer,
						want,
					)
				}

				return ""
			},
		)
	},
	"CompiledRoutesForPeer": func(p readPair) string {
		return eachPair(
			p,
			func(v, peer types.NodeID, vi, pi, vs, ps types.NodeView) string {
				got, errGot := p.inc.CompiledRoutesForPeer(vi, pi)
				want, errWant := p.scr.CompiledRoutesForPeer(vs, ps)

				if (errGot == nil) != (errWant == nil) ||
					!slices.Equal(prefixesSorted(got), prefixesSorted(want)) {
					return fmt.Sprintf(
						"n%d is given %v of n%d's routes (%v), from scratch %v (%v)",
						v,
						got,
						peer,
						errGot,
						want,
						errWant,
					)
				}

				return ""
			},
		)
	},
	// ViaElection is compared by identity within one world; across worlds,
	// by the routers it steers every pair to.
	"ViaElection": func(p readPair) string {
		vi, vs := p.inc.ViaElection(), p.scr.ViaElection()

		return eachPair(
			p,
			func(v, peer types.NodeID, ivi, ipi, svi, spi types.NodeView) string {
				if msg := deepDiffers(
					vi.ForPeer(ivi, ipi),
					vs.ForPeer(svi, spi),
				); msg != "" {
					return fmt.Sprintf("n%d through n%d: %s", v, peer, msg)
				}

				return ""
			},
		)
	},
	"FallbackCensus": func(p readPair) string {
		ci, errI := p.inc.FallbackCensus()
		cs, errS := p.scr.FallbackCensus()

		if (errI == nil) != (errS == nil) || ci != cs {
			return fmt.Sprintf("incremental %+v, from scratch %+v", ci, cs)
		}

		return ""
	},
}

// snapshotReadsExcluded are the exported Snapshot methods no world built
// from scratch can be held to, and why.
var snapshotReadsExcluded = map[string]string{
	"Rev":                 "the commit count: history",
	"Time":                "when the commit ran: history",
	"SameWorld":           "identity of the graph, not a read of it",
	"Since":               "a delta within one world: TestRapidSinceSoundOverAnyPair holds it",
	"PrimariesVersion":    "a cursor for PrimariesMovedSince, a delta within one world",
	"PrimariesMovedSince": "a delta within one world, which Since reports",
	"CapsVersion":         "a cursor for CapsChangedSince, a delta within one world",
	"CapsChangedSince":    "a delta within one world, which Since reports",
	"NodesVersion":        "a cursor for NodesTouchedSince, a delta within one world",
	"NodesTouchedSince":   "a delta within one world, which Since reports",
	"RouteCover":          "a cursor for RoutersMovedSince, a delta within one world",
	"RoutersMovedSince":   "a delta within one world, which Since reports",
	"CapsRev":             "a revision: history",
	"SidesRev":            "a revision: history",
	"RouteRulesRev":       "a revision: history",
	"FiltersRev":          "a revision: history",
	"PolicyRev":           "a revision: history",
	"PeersRev":            "a revision: history",
	"PrimariesRev":        "a revision: history",
	"DNSRev":              "a revision: history",
	"Policy":              "the compile itself: what it serves is compared through Filter, SSHPolicy, NodeCaps and the routes",
	"MembershipAudited":   "test hook reporting the audit's progress, which the audit watch judges",
	"FilterAudited":       "test hook reporting the audit's progress, which the audit watch judges",
	"SidesAudited":        "test hook reporting the audit's progress, which the audit watch judges",
	"ViaElectionAudited":  "test hook reporting the audit's progress, which the audit watch judges",
}

// TestSnapshotReadsAllJudged fails on an exported Snapshot method that is
// neither compared against a world built from scratch nor excluded with a
// reason, and on a stale entry in either list.
func TestSnapshotReadsAllJudged(t *testing.T) {
	t.Parallel()

	typ := reflect.TypeFor[*Snapshot]()
	methods := make(map[string]bool, typ.NumMethod())

	for m := range typ.Methods() {
		methods[m.Name] = true

		_, compared := snapshotReads[m.Name]
		_, excluded := snapshotReadsExcluded[m.Name]

		switch {
		case compared && excluded:
			t.Errorf("Snapshot.%s is both compared and excluded", m.Name)
		case !compared && !excluded:
			t.Errorf(
				"Snapshot.%s is neither compared against a world built from scratch (snapshotReads) nor excluded with a reason (snapshotReadsExcluded)",
				m.Name,
			)
		}
	}

	for name := range snapshotReads {
		if !methods[name] {
			t.Errorf("snapshotReads names Snapshot.%s, which does not exist", name)
		}
	}

	for name := range snapshotReadsExcluded {
		if !methods[name] {
			t.Errorf(
				"snapshotReadsExcluded names Snapshot.%s, which does not exist",
				name,
			)
		}
	}
}

// nodesDiffer holds every node as get reads it in both worlds.
func nodesDiffer(
	p readPair,
	get func(*Snapshot, types.NodeID) (types.NodeView, bool),
) string {
	return eachNode(p, func(id types.NodeID) string {
		vi, ok := get(p.inc, id)
		if !ok {
			return fmt.Sprintf("n%d is missing", id)
		}

		vs, _ := get(p.scr, id)
		got, want := vi.AsStruct(), vs.AsStruct()

		// The reference holds a due key unexpired (policymodel.World.Unswept,
		// scratchOfSnapshot).
		if got.IsExpired() && !got.ExpiryApplied && want.Expiry == nil {
			want.Expiry = got.Expiry
		}

		// When a node went offline is history a scratch world never saw.
		got.OfflineSince, want.OfflineSince = nil, nil

		return nodeDiffers(id, got, want)
	})
}

// snapshotDiffers returns how inc, a world driven step by step, serves
// otherwise than scr, one built from scratch for the same inputs, over
// every read in snapshotReads; reads are the sessions whose served filters
// are read.
func snapshotDiffers(inc, scr *Snapshot, reads []types.NodeID) string {
	p := readPair{inc: inc, scr: scr, reads: reads}

	for _, name := range slices.Sorted(maps.Keys(snapshotReads)) {
		if msg := snapshotReads[name](p); msg != "" {
			return name + ": " + msg
		}
	}

	return ""
}

// scratchOfSnapshot is a world built from nothing for s's nodes, users,
// policy, DNS and options. A due key that no write applied counts unexpired
// until the sweep commits it (DECISIONS.md, "HA elections follow the expiry
// sweep"), so the reference holds every such key unexpired: a build would
// otherwise apply it. That a write takes its node offline when the key is
// due is held where the writes are driven (dueWritesOnline), not here.
func scratchOfSnapshot(t *rapid.T, s *Snapshot) *Snapshot {
	nodes := make(types.Nodes, 0, s.ListNodes().Len())

	for _, v := range s.ListNodes().All() {
		n := v.AsStruct()
		if n.IsExpired() && !n.ExpiryApplied {
			n.Expiry = nil
		}

		nodes = append(nodes, n)
	}

	sw, err := newWorldMode(
		nodes,
		s.Users(),
		s.PolicySource(),
		s.DNS(),
		worldOptions{capSources: s.CapabilitySources(), filterChunks: s.FilterChunks()},
	)
	if err != nil {
		t.Fatalf("the inputs are refused from scratch: %v", err)
	}

	return sw.snapshot()
}

// elected is primaries without the prefixes only history decides; see
// unelected.
func elected(
	p readPair,
	primaries map[netip.Prefix]types.NodeID,
) map[netip.Prefix]types.NodeID {
	return maps.Collect(func(yield func(netip.Prefix, types.NodeID) bool) {
		for pr, id := range primaries {
			if !unelected(p.inc, pr) && !yield(pr, id) {
				return
			}
		}
	})
}

// historyDecides reports whether some prefix's primary is one only history
// decides; see unelected.
func historyDecides(p readPair) bool {
	for pr := range p.inc.PrimaryRoutes() {
		if unelected(p.inc, pr) {
			return true
		}
	}

	for pr := range p.scr.PrimaryRoutes() {
		if unelected(p.inc, pr) {
			return true
		}
	}

	return false
}

func eachNode(p readPair, f func(id types.NodeID) string) string {
	for _, n := range p.scr.ListNodes().All() {
		if msg := f(n.ID()); msg != "" {
			return msg
		}
	}

	return ""
}

// eachPeer is eachNode with the node's view in both worlds.
func eachPeer(p readPair, f func(id types.NodeID, vi, vs types.NodeView) string) string {
	return eachNode(p, func(id types.NodeID) string {
		vi, ok := p.inc.GetNode(id)
		if !ok {
			return fmt.Sprintf("n%d is missing", id)
		}

		vs, _ := p.scr.GetNode(id)

		return f(id, vi, vs)
	})
}

// eachPair calls f for every viewer and each of its peers whose primaries
// no history decides.
func eachPair(
	p readPair,
	f func(v, peer types.NodeID, vi, pi, vs, ps types.NodeView) string,
) string {
	return eachPeer(p, func(v types.NodeID, vi, vs types.NodeView) string {
		for _, peer := range p.scr.ListPeerIDs(v) {
			if !slices.Equal(
				p.inc.PrimaryRoutesForNode(peer),
				p.scr.PrimaryRoutesForNode(peer),
			) {
				continue
			}

			pi, ok := p.inc.GetNode(peer)
			if !ok {
				return fmt.Sprintf("n%d is missing", peer)
			}

			ps, _ := p.scr.GetNode(peer)

			if msg := f(v, peer, vi, pi, vs, ps); msg != "" {
				return msg
			}
		}

		return ""
	})
}

func viewIDs(seq func(func(int, types.NodeView) bool)) []types.NodeID {
	var out []types.NodeID
	for _, n := range seq {
		out = append(out, n.ID())
	}

	return out
}

func sortedViews(vs [][]types.NodeID) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, fmt.Sprint(v))
	}

	// Views are distinct instances; two classes may hold equal ones.
	slices.Sort(out)

	return slices.Compact(out)
}

func nodeDiffers[E any](id types.NodeID, a, b E) string {
	if deepDiffers(a, b) != "" {
		return fmt.Sprintf(
			"n%d (-incremental +from scratch):\n%s",
			id,
			cmp.Diff(
				a,
				b,
				append(
					util.Comparers,
					cmpopts.EquateEmpty(),
					cmpopts.IgnoreUnexported(types.User{}),
				)...),
		)
	}

	return ""
}

// deepDiffers is reflect.DeepEqual, but a nil and an empty slice or map
// are the same read.
func deepDiffers[E any](a, b E) string {
	if reflect.DeepEqual(a, b) {
		return ""
	}

	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	if k := va.Kind(); (k == reflect.Slice || k == reflect.Map) && va.Len() == 0 &&
		vb.Len() == 0 {
		return ""
	}

	return fmt.Sprintf("incremental %+v, from scratch %+v", a, b)
}

func errString(err error) string {
	if err == nil {
		return ""
	}

	return strings.TrimSpace(err.Error())
}
