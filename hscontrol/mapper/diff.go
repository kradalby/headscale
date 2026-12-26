package mapper

import (
	"bytes"
	"maps"
	"reflect"
	"slices"
	"time"

	"github.com/juanfont/headscale/hscontrol/capver"
	"github.com/juanfont/headscale/hscontrol/graph"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
)

// fullResponse is the map that opens a stream: everything the node needs,
// with the whole peer list.
func fullResponse(cfg *types.Config, nm *netMap) *tailcfg.MapResponse {
	// A full map can follow a quiet spell; it is per session anyway, so
	// it carries the current time, not the snapshot's.
	now := time.Now()

	resp := &tailcfg.MapResponse{
		ControlTime:   &now,
		Node:          nm.self,
		DERPMap:       nm.derpMap,
		Domain:        cfg.Domain(),
		Debug:         cfg.TailcfgDebug(),
		SSHPolicy:     nm.ssh,
		DNSConfig:     nm.dns,
		UserProfiles:  nm.userProfiles(),
		PacketFilters: filterReset(nm),
		Peers:         sortedPeers(nm),
	}
	resp.CollectServices.Set(false)

	return resp
}

// filterReset returns the PacketFilters that leave a client holding
// exactly nm's filter, whatever it held: "*": null, then nm's chunks or its
// whole filter under "base". Every stream's first response carries it, in
// every mode: a client may keep the chunks of an earlier map session, of
// this server or of one before a restart, which this stream knows nothing
// of, and every supported client applies the clear before the rest.
func filterReset(nm *netMap) map[string][]tailcfg.FilterRule {
	if nm.chunked {
		return nm.chunks.Reset()
	}

	return map[string][]tailcfg.FilterRule{"*": nil, "base": nm.filter}
}

// diff returns the responses that take a client holding sent to next, or
// nil when there is nothing to tell it. Removed peers go first, in a
// response of their own: clients before capability version 148 report
// removals to delta-only IPN watchers (the Android app) only from
// responses they apply as deltas, and the second response can carry fields
// that force a full rebuild.
func diff(
	version tailcfg.CapabilityVersion,
	sent, next *netMap,
	frames *frameCache,
) []*tailcfg.MapResponse {
	resp := &tailcfg.MapResponse{}
	changed := false

	if sent.self != next.self && !reflect.DeepEqual(sent.self, next.self) {
		resp.Node = next.self
		changed = true
	}

	changedIDs, removed := peerChanges(sent, next)

	refresh := false
	firstMutationOnly := capver.FirstPeerMutationOnly(version)

	for _, id := range changedIDs {
		after, _ := next.peer(id)
		before, ok := sent.peer(id)

		switch {
		case !ok:
			resp.PeersChanged = append(resp.PeersChanged, after)
		case before == after:
			continue
		default:
			patch, patchable := frames.patch(next.at, before, after)

			switch {
			case patchable && patch == nil:
				continue
			case needsMagicsockRefresh(firstMutationOnly, before, after):
				// Older clients patchify a whole peer too. Self forces the
				// full netmap path that updates both fields in magicsock.
				resp.Node = next.self
				resp.PeersChanged = append(resp.PeersChanged, after)
				resp.PeersChangedPatch = appendLastSeen(
					resp.PeersChangedPatch,
					before,
					after,
				)
			case patchable:
				resp.PeersChangedPatch = append(resp.PeersChangedPatch, patch)
			case needsPeerListRefresh(before, after):
				refresh = true
			default:
				resp.PeersChanged = append(resp.PeersChanged, after)
				resp.PeersChangedPatch = appendLastSeen(
					resp.PeersChangedPatch,
					before,
					after,
				)
			}
		}
	}

	// A peer removed, or moved off an address, takes the address out of
	// the client's index without indexing another node holding it (see
	// TestCanaryCapLookupForgetsAddressOnRemoval): a capability source from
	// it would match no node until a whole peer list indexes it again.
	if !refresh && next.holders.Valid() {
		refresh = evictsHeldAddress(sent, next, changedIDs, removed)
	}

	if refresh {
		// The client turns a PeersChanged entry back into a patch, which
		// cannot express this clear; only a whole peer list applies it.
		resp.Peers = sortedPeers(next)
		resp.PeersChanged, resp.PeersChangedPatch = nil, nil
	}

	if len(resp.Peers)+len(resp.PeersChanged)+len(resp.PeersChangedPatch) > 0 {
		changed = true
	}

	if pf := filtersToSend(sent, next); pf != nil {
		resp.PacketFilters = pf
		changed = true
	}

	if sent.ssh != next.ssh && !reflect.DeepEqual(sent.ssh, next.ssh) {
		resp.SSHPolicy = next.ssh
		changed = true
	}

	if sent.dns != next.dns && !reflect.DeepEqual(sent.dns, next.dns) {
		resp.DNSConfig = next.dns
		changed = true
	}

	if sent.derpMap != next.derpMap && !reflect.DeepEqual(sent.derpMap, next.derpMap) {
		resp.DERPMap = frames.derpMap(next.at, sent.derpMap, next.derpMap)
		changed = true
	}

	if next.base != sent || !next.sameProfiles {
		for _, id := range profilesToCompare(sent, next) {
			p, ok := next.profile(id)
			if !ok {
				continue
			}

			if old, ok := sent.profile(id); !ok || !sameProfile(old, p) {
				resp.UserProfiles = append(resp.UserProfiles, p)
				changed = true
			}
		}
	}

	var out []*tailcfg.MapResponse

	// Every response carries the time of the state it shows.
	at := next.at

	if len(removed) > 0 {
		out = append(out, &tailcfg.MapResponse{PeersRemoved: removed, ControlTime: &at})
	}

	if changed {
		resp.ControlTime = &at
		out = append(out, resp)
	}

	return out
}

// derpMapAfter returns the DERP map that takes a client holding before to after.
// A client keeps its region scores when a map has none, so scores that go are
// sent as 1, what a region without a score counts as. after is shared and stays
// as it is.
func derpMapAfter(before, after *tailcfg.DERPMap) *tailcfg.DERPMap {
	if !losesScores(before, after) {
		return after
	}

	scores := make(
		map[tailcfg.DERPRegionID]float64,
		len(before.HomeParams.RegionScore),
	)
	for id := range before.HomeParams.RegionScore {
		scores[id] = 1
	}

	out := *after
	out.HomeParams = &tailcfg.DERPHomeParams{RegionScore: scores}

	return &out
}

// losesScores reports whether before has region scores and after has none.
func losesScores(before, after *tailcfg.DERPMap) bool {
	scored := func(dm *tailcfg.DERPMap) bool {
		return dm.HomeParams != nil && len(dm.HomeParams.RegionScore) > 0
	}

	return before != nil && after != nil && scored(before) && !scored(after)
}

// appendLastSeen adds to patches the LastSeen a whole after carries that
// before lacked: the client turns a whole peer it holds into a patch, and
// that patch keeps a LastSeen only where the peer had one.
func appendLastSeen(
	patches []*tailcfg.PeerChange,
	before, after *tailcfg.Node,
) []*tailcfg.PeerChange {
	if before.LastSeen != nil || after.LastSeen == nil || after.LastSeen.IsZero() {
		return patches
	}

	return append(
		patches,
		&tailcfg.PeerChange{NodeID: after.ID, LastSeen: new(*after.LastSeen)},
	)
}

func needsMagicsockRefresh(firstMutationOnly bool, before, after *tailcfg.Node) bool {
	return firstMutationOnly && before.HomeDERP != after.HomeDERP &&
		after.HomeDERP != 0 &&
		len(after.Endpoints) > 0 &&
		!slices.Equal(before.Endpoints, after.Endpoints) &&
		!needsPeerListRefresh(before, after)
}

// filtersToSend returns the PacketFilters that take a client holding sent's
// filter to next's, nil when it holds it already.
func filtersToSend(sent, next *netMap) map[string][]tailcfg.FilterRule {
	switch {
	case sent.chunked != next.chunked:
		// The session's delivery changed (its client reports another
		// client): the client's chunks are no help.
		return filterReset(next)
	case sameRules(sent.filter, next.filter):
		return nil
	case next.chunked:
		// A chunk's name is a hash of its rules: the names the client
		// holds say what it holds.
		return next.chunks.Delta(sent.chunks)
	case !reflect.DeepEqual(sent.filter, next.filter):
		return map[string][]tailcfg.FilterRule{"base": next.filter}
	}

	return nil
}

// profilesToCompare returns the users whose profile may differ between
// sent and next, sorted: when next follows sent with the same owner state,
// those the class's profiles changed and the node's own; otherwise all of
// next's.
func profilesToCompare(sent, next *netMap) []tailcfg.UserID {
	if next.base != sent || sent.ownerless != next.ownerless {
		return next.profileIDs()
	}

	ids := graph.Changes(sent.profiles, next.profiles)
	if next.selfProfile != nil {
		ids = append(ids, next.selfProfile.ID)
	}

	slices.Sort(ids)

	return slices.Compact(ids)
}

// peerPatch returns the patch taking a client from before to after, nil
// when they are wire-equal, and false when a changed field cannot be
// patched. It masks the patchable fields and compares the rest, so a new
// [tailcfg.Node] field is never silently dropped. A field changed to its
// zero value cannot be patched: the wire omits the zero, so the patch
// would tell the client nothing.
func peerPatch(before, after *tailcfg.Node) (*tailcfg.PeerChange, bool) {
	var patch *tailcfg.PeerChange

	p := func() *tailcfg.PeerChange {
		if patch == nil {
			patch = &tailcfg.PeerChange{NodeID: after.ID}
		}

		return patch
	}

	if before.HomeDERP != after.HomeDERP {
		if after.HomeDERP == 0 {
			return nil, false
		}

		p().DERPRegion = after.HomeDERP
	}

	if !slices.Equal(before.Endpoints, after.Endpoints) {
		if len(after.Endpoints) == 0 {
			return nil, false
		}

		p().Endpoints = slices.Clone(after.Endpoints)
	}

	if before.Key != after.Key {
		if after.Key.IsZero() {
			return nil, false
		}

		p().Key = new(after.Key)
	}

	if before.DiscoKey != after.DiscoKey {
		if after.DiscoKey.IsZero() {
			return nil, false
		}

		p().DiscoKey = new(after.DiscoKey)
	}

	if !before.KeyExpiry.Equal(after.KeyExpiry) {
		// PeerChange omitzero drops a pointed zero time; a whole peer clears it.
		if after.KeyExpiry.IsZero() {
			return nil, false
		}

		p().KeyExpiry = new(after.KeyExpiry)
	}

	if !equalPtr(before.Online, after.Online) {
		if after.Online == nil {
			return nil, false
		}

		p().Online = new(*after.Online)
	}

	// LastSeen is only rendered for offline peers. A peer coming online
	// clears it, which a patch cannot say; the Online patch is what the
	// client acts on, so the stale LastSeen it keeps is harmless.
	if !equalTimePtr(before.LastSeen, after.LastSeen) && after.LastSeen != nil {
		if after.LastSeen.IsZero() {
			return nil, false
		}

		p().LastSeen = new(*after.LastSeen)
	}

	if !bytes.Equal(before.KeySignature, after.KeySignature) {
		if len(after.KeySignature) == 0 {
			return nil, false
		}

		p().KeySignature = slices.Clone(after.KeySignature)
	}

	if before.Cap != after.Cap {
		if after.Cap == 0 {
			return nil, false
		}

		p().Cap = after.Cap
	}

	if !before.CapMap.Equal(after.CapMap) {
		// JSON omits an empty patch map; a complete changed peer clears it.
		if len(after.CapMap) == 0 {
			return nil, false
		}

		p().CapMap = maps.Clone(after.CapMap)
	}

	if !peerRestEqual(before, after) {
		return nil, false
	}

	return patch, true
}

// peerRestEqual reports whether a and b agree on every field a patch cannot
// carry. TestPeerRestEqualCoversEveryField fails when [tailcfg.Node] gains
// a field this does not compare, so an unknown change is never patched
// away.
func peerRestEqual(a, b *tailcfg.Node) bool {
	return a.ID == b.ID &&
		a.StableID == b.StableID &&
		a.Name == b.Name &&
		a.User == b.User &&
		a.Sharer == b.Sharer &&
		a.Machine == b.Machine &&
		slices.Equal(a.Addresses, b.Addresses) &&
		slices.Equal(a.AllowedIPs, b.AllowedIPs) &&
		//nolint:staticcheck // deprecated fields are still on the wire
		a.LegacyDERPString == b.LegacyDERPString &&
		(a.Hostinfo == b.Hostinfo || a.Hostinfo.Equal(b.Hostinfo)) &&
		a.Created.Equal(b.Created) &&
		slices.Equal(a.Tags, b.Tags) &&
		slices.Equal(a.PrimaryRoutes, b.PrimaryRoutes) &&
		a.MachineAuthorized == b.MachineAuthorized &&
		//nolint:staticcheck // deprecated fields are still on the wire
		slices.Equal(a.Capabilities, b.Capabilities) &&
		a.UnsignedPeerAPIOnly == b.UnsignedPeerAPIOnly &&
		a.ComputedName == b.ComputedName &&
		a.ComputedNameWithHost == b.ComputedNameWithHost &&
		a.DataPlaneAuditLogID == b.DataPlaneAuditLogID &&
		a.Expired == b.Expired &&
		equalPtr(a.SelfNodeV4MasqAddrForThisPeer, b.SelfNodeV4MasqAddrForThisPeer) &&
		equalPtr(a.SelfNodeV6MasqAddrForThisPeer, b.SelfNodeV6MasqAddrForThisPeer) &&
		a.IsWireGuardOnly == b.IsWireGuardOnly &&
		a.IsJailed == b.IsJailed &&
		reflect.DeepEqual(a.ExitNodeDNSResolvers, b.ExitNodeDNSResolvers) &&
		a.StableTailnetID == b.StableTailnetID
}

// peerChanges returns the peers to compare and the peers gone between sent
// and next. When next was rendered right after sent its render already
// knows; otherwise every peer is compared.
func peerChanges(sent, next *netMap) ([]tailcfg.NodeID, []tailcfg.NodeID) {
	if next.base == sent {
		return next.changed, next.removed
	}

	var removed []tailcfg.NodeID

	for id := range sent.allPeers() {
		if _, ok := next.peer(id); !ok {
			removed = append(removed, id)
		}
	}

	slices.Sort(removed)

	return peerIDs(next), removed
}

// evictsHeldAddress reports whether a removed peer, or a changed peer
// moving off an address, leaves an address of its own that next's node or
// another of its peers holds.
func evictsHeldAddress(sent, next *netMap, changed, removed []tailcfg.NodeID) bool {
	held := func(before, after *tailcfg.Node) bool {
		for _, p := range before.Addresses {
			if !p.IsSingleIP() || after != nil && slices.Contains(after.Addresses, p) {
				continue
			}

			for _, id := range next.holders.Of(p.Addr()) {
				other := id.NodeID()
				if other == before.ID {
					continue
				}

				if _, ok := next.peer(
					other,
				); ok ||
					next.self != nil && other == next.self.ID {
					return true
				}
			}
		}

		return false
	}

	for _, id := range removed {
		if before, ok := sent.peer(id); ok && held(before, nil) {
			return true
		}
	}

	for _, id := range changed {
		before, ok := sent.peer(id)
		if after, _ := next.peer(
			id,
		); ok && before != after && after != nil &&
			held(before, after) {
			return true
		}
	}

	return false
}

// needsPeerListRefresh reports a change only a whole peer list can apply:
// clients drop an Endpoints, HomeDERP, Cap, Online or KeySignature clear
// from both a patch and a PeersChanged entry they turn into one.
func needsPeerListRefresh(before, after *tailcfg.Node) bool {
	return before.HomeDERP != 0 && after.HomeDERP == 0 ||
		len(before.Endpoints) > 0 && len(after.Endpoints) == 0 ||
		before.Cap != 0 && after.Cap == 0 ||
		before.Online != nil && after.Online == nil ||
		len(before.KeySignature) > 0 && len(after.KeySignature) == 0
}

// sameRules reports whether a and b are the same slice, as the policy's
// cached filters are from one render to the next.
func sameRules(a, b []tailcfg.FilterRule) bool {
	return len(a) > 0 && len(a) == len(b) && &a[0] == &b[0]
}

func equalPtr[T comparable](a, b *T) bool {
	return a == b || a != nil && b != nil && *a == *b
}

func equalTimePtr(a, b *time.Time) bool {
	return a == b || a != nil && b != nil && a.Equal(*b)
}

// peerIDs returns the IDs of the peers in nm.
func peerIDs(nm *netMap) []tailcfg.NodeID {
	ids := make([]tailcfg.NodeID, 0, nm.peers.Len())
	for id := range nm.allPeers() {
		ids = append(ids, id)
	}

	slices.Sort(ids)

	return ids
}
