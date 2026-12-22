package servertest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
)

// noiseStep sends, over a polling client's own Noise tunnel, what its
// daemon or anyone holding its machine key may send besides polls and
// registrations: `tailscale cert`'s set-dns, and a map request naming a
// node key another machine registered. The machine key is the tunnel's
// identity, and a node key belongs to the machine that registered it
// (tailcfg.MapRequest, tailcfg.SetDNSRequest: "the client's current
// node key"), so a request for another machine's node is refused and
// changes nothing.
func (fd *frontDoor) noiseStep(at string) {
	fd.run.tally.steps[stepNames[stepNoise]]++

	n, ok := fd.pick(
		"noise-client",
		func(_ policymodel.Node, nd *fdNode) bool { return !nd.loggedOut && nd.tc.Polling() },
	)
	if !ok {
		fd.run.tally.steps[stepNames[stepNoise]+" (no node)"]++

		return
	}

	// A second value on a name is held back past the CA's cache, a
	// minute the wall clock would wait out: set-dns runs in a bubble.
	if fd.certs != nil && fd.sched != nil && uniform(fd.t, 4, "noise-set-dns") != 0 {
		fd.setDNS(at, n)

		return
	}

	victim, ok := fd.foreign(n.ID)
	if !ok {
		fd.run.tally.steps[stepNames[stepNoise]+": map (no other machine)"]++

		return
	}

	fd.run.tally.steps[stepNames[stepNoise]+": map with another machine's node key"]++

	keys := fd.keys[victim]
	req := tailcfg.MapRequest{
		Version:  tailcfg.CurrentCapabilityVersion,
		NodeKey:  keys.node,
		DiscoKey: keys.disco,
		OmitPeers: rapid.Bool().
			Draw(fd.t, "noise-omit-peers"),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "forged"},
	}

	body, err := json.Marshal(req)
	if err != nil {
		fd.t.Fatalf("%s: map request: %v", at, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	hreq, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		strings.Replace(fd.srv.URL, "http://", "https://", 1)+"/machine/map",
		bytes.NewReader(body),
	)
	if err != nil {
		fd.t.Fatalf("%s: map request: %v", at, err)
	}

	hreq.Header.Set("Content-Type", "application/json")

	resp, err := fd.nodes[n.ID].tc.Direct().DoNoiseRequest(hreq)
	if err != nil {
		fd.t.Fatalf("%s: n%d's map request for n%d's node key: %v", at, n.ID, victim, err)
	}

	_ = resp.Body.Close()

	if resp.StatusCode < http.StatusBadRequest {
		fd.t.Fatalf(
			"%s: n%d's map request for n%d's node key, which another machine registered, is answered %d",
			at,
			n.ID,
			victim,
			resp.StatusCode,
		)
	}
}

// foreign draws a node of another machine than id's.
func (fd *frontDoor) foreign(id types.NodeID) (types.NodeID, bool) {
	mine := fd.nodes[id].tc.MachineKey()

	var others []types.NodeID

	for _, o := range fd.w.Topology.Nodes {
		if od := fd.nodes[o.ID]; od != nil && od.tc.MachineKey() != mine {
			others = append(others, o.ID)
		}
	}

	if len(others) == 0 {
		return 0, false
	}

	return others[rapid.IntRange(0, len(others)-1).Draw(fd.t, "noise-other")], true
}

// setDNS publishes an ACME challenge as `tailscale cert` does: at the
// name it builds from the first of its netmap's CertDomains, or at
// another name, the same length or another node's, or for another
// machine's node key. The server publishes exactly the challenge of the
// node's own name ("TLS certificates for their MagicDNS names",
// `dns.certificates`), for an unexpired node, an expired one having to
// log in again first, of the tunnel's machine; anything else is refused
// and reaches no provider.
func (fd *frontDoor) setDNS(at string, n policymodel.Node) {
	names := func(id types.NodeID) []string {
		nm := fd.nodes[id].tc.Netmap()
		if nm == nil {
			return nil
		}

		return nm.DNS.CertDomains
	}

	domains := names(n.ID)
	if len(domains) == 0 {
		fd.run.tally.steps[stepNames[stepNoise]+": set-dns (no certificate name"+map[bool]string{true: ", expired"}[fd.expired(n)]+")"]++

		return
	}

	own := types.ACMEChallengePrefix + domains[0]
	req := tailcfg.SetDNSRequest{
		NodeKey: fd.keys[n.ID].node,
		Type:    "TXT",
		Value:   challengeOf(n.ID),
	}

	// Another name of the same length: one letter of the host label
	// changed.
	label := strings.IndexByte(domains[0], '.')
	if label < 1 {
		label = len(domains[0])
	}

	other := []byte(own)
	i := len(
		types.ACMEChallengePrefix,
	) + rapid.IntRange(0, label-1).
		Draw(fd.t, "set-dns-letter")

	other[i] = 'a'
	if own[i] == 'a' {
		other[i] = 'b'
	}

	var others []string

	for _, o := range fd.w.Topology.Nodes {
		if d := names(o.ID); o.ID != n.ID && len(d) > 0 && d[0] != domains[0] {
			others = append(others, types.ACMEChallengePrefix+d[0])
		}
	}

	kinds := []string{"its own name", "a name of its length", "another node's name"}
	if len(others) == 0 {
		kinds = kinds[:2]
	}

	kind := kinds[uniform(fd.t, len(kinds), "set-dns-name")]

	switch kind {
	case kinds[0]:
		req.Name = own
	case kinds[1]:
		req.Name = string(other)
	default:
		req.Name = others[rapid.IntRange(0, len(others)-1).Draw(fd.t, "set-dns-other")]
	}

	forged := false

	if victim, ok := fd.foreign(
		n.ID,
	); ok &&
		rapid.IntRange(0, 3).Draw(fd.t, "set-dns-forged") == 0 {
		req.NodeKey, forged, kind = fd.keys[victim].node, true, "another machine's node key"
	}

	want := !forged && req.Name == own && !fd.expired(n)

	// A node holds a few challenge values at once; a fifth name is not
	// drawn.
	if want && !fd.published[n.ID][req.Name] && len(fd.published[n.ID]) >= 4 {
		fd.run.tally.steps[stepNames[stepNoise]+": set-dns (challenge limit)"]++

		return
	}

	if fd.expired(n) {
		kind += ", expired"
	}

	fd.run.tally.steps[stepNames[stepNoise]+": set-dns, "+kind]++

	calls := len(fd.certs.Calls())

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	err := fd.nodes[n.ID].tc.Direct().SetDNS(ctx, &req)

	switch {
	case want && err != nil:
		fd.t.Fatalf("%s: n%d's challenge at %s is refused: %v", at, n.ID, req.Name, err)
	case want && !slices.Contains(fd.certs.Values(req.Name+"."), req.Value):
		fd.t.Fatalf(
			"%s: n%d's challenge at %s is accepted and not published: %v",
			at,
			n.ID,
			req.Name,
			fd.certs.Values(req.Name+"."),
		)
	case want:
		if fd.published[n.ID] == nil {
			fd.published[n.ID] = map[string]bool{}
		}

		fd.published[n.ID][req.Name] = true
	case err == nil:
		fd.t.Fatalf(
			"%s: n%d's challenge at %s (%s; its own name %s, expired %t) is accepted",
			at,
			n.ID,
			req.Name,
			kind,
			own,
			fd.expired(n),
		)
	case len(fd.certs.Calls()) != calls:
		fd.t.Fatalf(
			"%s: n%d's refused challenge at %s reached the DNS provider",
			at,
			n.ID,
			req.Name,
		)
	}
}

// challengeOf is the challenge value n publishes: one per node, so a
// name published again is the same value.
func challengeOf(id types.NodeID) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "n%d", id))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}
