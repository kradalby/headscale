package mapper

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func testPeer(id tailcfg.NodeID) *tailcfg.Node {
	return &tailcfg.Node{
		ID:        id,
		Key:       key.NewNode().Public(),
		HomeDERP:  1,
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641")},
		Online:    new(true),
		Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
	}
}

func testNetMap(peers ...*tailcfg.Node) *netMap {
	return &netMap{
		self:     testPeer(1),
		peers:    peerMapOf(peers...),
		profiles: profileMapOf(tailcfg.UserProfile{ID: 1, LoginName: "a"}),
		filter:   []tailcfg.FilterRule{{SrcIPs: []string{"*"}}},
		ssh:      &tailcfg.SSHPolicy{Rules: []*tailcfg.SSHRule{}},
	}
}

func peerMapOf(peers ...*tailcfg.Node) *peerMap {
	e := newPeerMap().Edit()
	for _, p := range peers {
		e.Set(p.ID, p)
	}

	return e.Done()
}

func profileMapOf(profiles ...tailcfg.UserProfile) *profileMap {
	e := newProfileMap().Edit()
	for _, p := range profiles {
		e.Set(p.ID, p)
	}

	return e.Done()
}

// patchableFields are the [tailcfg.Node] fields [peerPatch] carries in a
// [tailcfg.PeerChange]; every other field must be compared by
// [peerRestEqual].
var patchableFields = map[string]bool{
	"HomeDERP": true, "Endpoints": true, "Key": true, "DiscoKey": true, "KeyExpiry": true,
	"Online": true, "LastSeen": true, "KeySignature": true, "Cap": true, "CapMap": true,
}

// TestPeerRestEqualCoversEveryField changes each non-patchable field of a
// peer in turn and requires peerRestEqual to see it, so a field added to
// tailcfg.Node fails here instead of being silently patched away.
func TestPeerRestEqualCoversEveryField(t *testing.T) {
	base := testPeer(2)

	typ := reflect.TypeFor[tailcfg.Node]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		// Unexported fields never reach the wire.
		if patchableFields[f.Name] || !f.IsExported() {
			continue
		}

		t.Run(f.Name, func(t *testing.T) {
			changed := base.Clone()
			v := reflect.ValueOf(changed).Elem().Field(i)

			if !setDifferent(v) {
				t.Fatalf(
					"no way to change field %s of kind %s; teach setDifferent and peerRestEqual about it",
					f.Name,
					v.Kind(),
				)
			}

			if peerRestEqual(base, changed) {
				t.Fatalf("peerRestEqual misses a change to %s", f.Name)
			}
		})
	}
}

// setDifferent sets v to a value different from the testPeer default.
func setDifferent(v reflect.Value) bool {
	switch v.Type() {
	case reflect.TypeFor[time.Time]():
		v.Set(reflect.ValueOf(time.Unix(1, 0)))

		return true
	case reflect.TypeFor[tailcfg.HostinfoView]():
		v.Set(reflect.ValueOf((&tailcfg.Hostinfo{Hostname: "changed"}).View()))

		return true
	case reflect.TypeFor[key.MachinePublic]():
		v.Set(reflect.ValueOf(key.NewMachine().Public()))

		return true
	}

	switch v.Kind() { //nolint:exhaustive // other kinds fail the test below
	case reflect.String:
		v.SetString(v.String() + "x")
	case reflect.Bool:
		v.SetBool(!v.Bool())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(v.Int() + 1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(v.Uint() + 1)
	case reflect.Slice:
		v.Set(reflect.Append(v, reflect.New(v.Type().Elem()).Elem()))
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
	case reflect.Array:
		// Keys are fixed-size arrays; flip a byte.
		b := v.Index(v.Len() - 1)
		b.SetUint(b.Uint() + 1)
	default:
		return false
	}

	return true
}

func TestDiffSendsOnlyChangedSections(t *testing.T) {
	sent := testNetMap(testPeer(2))

	self := cloneNode(sent.self)
	self.Name = "renamed."
	next := *sent
	next.self = self
	next.filter = []tailcfg.FilterRule{{SrcIPs: []string{"100.64.0.2/32"}}}

	got := diff(capVer, sent, &next, nil)
	if len(got) != 1 {
		t.Fatalf("got %d responses, want 1", len(got))
	}

	r := got[0]
	if r.Node == nil || r.PacketFilters == nil {
		t.Fatalf("missing changed sections: %+v", r)
	}

	if r.SSHPolicy != nil || r.DNSConfig != nil || r.DERPMap != nil ||
		len(r.UserProfiles) != 0 {
		t.Fatalf("unchanged sections resent: %+v", r)
	}
}
func cloneNode(n *tailcfg.Node) *tailcfg.Node { return n.Clone() }
