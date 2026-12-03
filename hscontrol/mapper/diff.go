package mapper

import (
	"bytes"
	"maps"
	"reflect"
	"slices"
	"time"

	"tailscale.com/tailcfg"
)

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

func equalPtr[T comparable](a, b *T) bool {
	return a == b || a != nil && b != nil && *a == *b
}

func equalTimePtr(a, b *time.Time) bool {
	return a == b || a != nil && b != nil && a.Equal(*b)
}
