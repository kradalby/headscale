package servertest

import (
	"cmp"
	"encoding/json"
	"net/netip"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
)

// fdProfile is a user's profile at the identity provider, beside the
// username.
type fdProfile struct{ email, name, picture string }

var (
	fdDisplayNames = []string{"Erin E.", "Alice", "Bob B."}
	fdPictures     = []string{
		"https://idp.example.com/a.png",
		"https://idp.example.com/b.png",
	}
)

// profileClaims puts sub's display name and picture into the claims of its
// next login, each into the ID token, the userinfo answer or both, and
// returns them. Both sources are read (docs/ref/oidc.md, "Supported OIDC
// claims"); which wins when they differ is open (PBT.md), so they never do,
// and so is what a login without the claim leaves, so one always carries it.
// Another subject's userinfo carries others, which must not be used.
func (fd *frontDoor) profileClaims(sub string, token, info map[string]any) fdProfile {
	p := fd.profiles[sub]

	if p.name == "" || rapid.IntRange(0, 2).Draw(fd.t, "oidc-display-changed") == 0 {
		p.name = fdDisplayNames[uniform(fd.t, len(fdDisplayNames), "oidc-display")]
	}

	if p.picture == "" || rapid.IntRange(0, 2).Draw(fd.t, "oidc-picture-changed") == 0 {
		p.picture = fdPictures[uniform(fd.t, len(fdPictures), "oidc-picture")]
	}

	fd.profiles[sub] = p

	own := info != nil && info["sub"] == sub

	for _, c := range []struct{ claim, v, other string }{
		{"name", p.name, "Mallory M."}, {"picture", p.picture, "https://idp.example.com/m.png"},
	} {
		where := uniform(fd.t, 3, "oidc-"+c.claim+"-from")

		if !own || where != 1 {
			token[c.claim] = c.v
		}

		switch {
		case own && where != 0:
			info[c.claim] = c.v
			fd.run.tally.steps[stepNames[stepOIDC]+": the "+c.claim+" from userinfo"]++
		case info != nil && !own:
			info[c.claim] = c.other
		}
	}

	return p
}

// profiled has user id hold profile p, its last login's.
func (fd *frontDoor) profiled(id uint, p fdProfile) {
	fd.apply(policymodel.SetEmail{ID: id, Email: p.email})
	fd.apply(policymodel.SetDisplayName{ID: id, Name: p.name})
	fd.apply(policymodel.SetPicture{ID: id, URL: p.picture})
}

// atProvider changes the display name at the identity provider for a user
// the callback made, and reports whether it did.
func (fd *frontDoor) atProvider(e policymodel.SetDisplayName) bool {
	for sub, id := range fd.oidcUsers {
		if id != e.ID {
			continue
		}

		// A profile always carries a name.
		if p := fd.profiles[sub]; e.Name != "" {
			p.name = e.Name
			fd.profiles[sub] = p
		}

		return true
	}

	return false
}

// addrPorts is eps as a node stores them.
func addrPorts(eps []tailcfg.Endpoint) []netip.AddrPort {
	out := make([]netip.AddrPort, len(eps))
	for i, ep := range eps {
		out[i] = ep.Addr
	}

	return out
}

// judgeFirstMap holds the first map of a fresh session of id, wire, which nm
// was built from, to the configuration and the model
// ([statemodel.FirstMap]): what every held map is held to in turn.
func (fd *frontDoor) judgeFirstMap(id types.NodeID, wire []byte, nm *netmap.NetworkMap) {
	var m tailcfg.MapResponse

	err := json.Unmarshal(wire, &m)
	if err != nil {
		fd.t.Fatalf("n%d: a fresh first map: %v", id, err)
	}

	n, _ := fd.w.Topology.Node(id)
	want := statemodel.MapWant{
		Cfg: fd.srv.cfg, World: fd.w, Node: n, Records: fd.records, DERP: fd.derpMap(),
		Name: func(id types.NodeID) string { return fd.nodes[id].name },
	}

	for _, p := range nm.Peers {
		want.Peers = append(want.Peers, types.NodeID(p.ID())) //nolint:gosec // small
	}

	if d := statemodel.FirstMap(&m, want); d != "" {
		fd.t.Fatalf("n%d: a fresh first map: %s", id, d)
	}
}

// derpMap is the DERP map in force: the configured one, and the region the
// policy adds while it names one.
func (fd *frontDoor) derpMap() *tailcfg.DERPMap {
	dm := fd.relays.Clone()
	if !fd.derp {
		return dm
	}

	var doc struct {
		DERPMap tailcfg.DERPMap `json:"derpMap"`
	}

	err := json.Unmarshal([]byte("{"+fdDERPDoc+"}"), &doc)
	if err != nil {
		fd.t.Fatalf("test sanity: %v", err)
	}

	dm.Regions[fdDERPRegion] = doc.DERPMap.Regions[fdDERPRegion]

	return dm
}

// wantProfile is u as a client shows it.
func wantProfile(u policymodel.User) tailcfg.UserProfile {
	return tailcfg.UserProfile{
		ID: tailcfg.UserID(u.ID), //nolint:gosec // small
		LoginName: loginName(
			u,
		),
		DisplayName:   cmp.Or(u.DisplayName, loginName(u)),
		ProfilePicURL: u.Picture,
	}
}
