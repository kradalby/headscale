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

	victim, ok := fd.foreign(
		n.ID,
		func(_ policymodel.Node, nd *fdNode) bool { return !nd.loggedOut },
	)
	if !ok {
		fd.run.tally.steps[stepNames[stepNoise]+": map (no other machine)"]++

		return
	}

	fd.run.tally.steps[stepNames[stepNoise]+": map with another machine's node key"]++

	keys := fd.keys[victim]
	fd.requireHolds(at, victim)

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

	// The node key resolves, so the refusal is the machine key's. Which
	// client error it is stays open (PBT.md): the map answers 404 as for
	// a node gone, set-dns 401.
	if resp.StatusCode/100 != 4 {
		fd.t.Fatalf(
			"%s: n%d's map request for n%d's node key, which another machine registered, is answered %d, want a client error",
			at,
			n.ID,
			victim,
			resp.StatusCode,
		)
	}

	nv, ok := fd.srv.State().GetNodeByID(victim)
	if !ok {
		fd.t.Fatalf(
			"%s: n%d's refused map request for n%d's node key removed n%d",
			at,
			n.ID,
			victim,
			victim,
		)
	}

	if nv.Hostname() != fd.nodes[victim].host {
		fd.t.Fatalf(
			"%s: n%d's refused map request for n%d's node key left n%d's hostname %q, its client reports %q",
			at,
			n.ID,
			victim,
			victim,
			nv.Hostname(),
			fd.nodes[victim].host,
		)
	}
}

// requireHolds holds the server to resolving id's node key to id, so a
// request naming it reaches the machine-key check, not "no such node".
func (fd *frontDoor) requireHolds(at string, id types.NodeID) {
	if nv, ok := fd.srv.State().GetNodeByNodeKey(fd.keys[id].node); !ok || nv.ID() != id {
		fd.t.Fatalf("%s: n%d's node key resolves to no node or another (%v)", at, id, ok)
	}
}

// foreign draws a node of another machine than id's, among those ok
// takes.
func (fd *frontDoor) foreign(
	id types.NodeID,
	ok func(policymodel.Node, *fdNode) bool,
) (types.NodeID, bool) {
	mine := fd.nodes[id].tc.MachineKey()

	var others []types.NodeID

	for _, o := range fd.w.Topology.Nodes {
		if od := fd.nodes[o.ID]; od != nil && od.tc.MachineKey() != mine && ok(o, od) {
			others = append(others, o.ID)
		}
	}

	if len(others) == 0 {
		return 0, false
	}

	return others[rapid.IntRange(0, len(others)-1).Draw(fd.t, "noise-other")], true
}

// certName is id's MagicDNS name, which it may get a certificate for
// ("TLS certificates for their MagicDNS names", `dns.certificates`) once
// its device is approved (docs/ref/registration.md, "Device approval": a
// waiting device is not part of the tailnet).
func (fd *frontDoor) certName(id types.NodeID) string {
	return fd.nodes[id].name + "." + fdBaseDomain
}

// setDNS publishes an ACME challenge as `tailscale cert` does: at the
// challenge name of n's MagicDNS name, or at another name, the same
// length or another node's, or for another machine's node key at that
// node's own name. The server publishes exactly the challenge of the
// node's own name, for an approved, unexpired node, an expired one having
// to log in again first, of the tunnel's machine; anything else is refused
// and reaches no provider. The name the client advertises in its netmap
// is n's while n may have it.
//
//nolint:gocyclo // one branch per refusal the contract names
func (fd *frontDoor) setDNS(at string, n policymodel.Node) {
	eligible := func(n policymodel.Node) bool { return !n.Pending && !fd.expired(n) }

	name := fd.certName(n.ID)

	var advertised []string
	if nm := fd.nodes[n.ID].tc.Netmap(); nm != nil {
		advertised = nm.DNS.CertDomains
	}

	switch {
	case len(advertised) > 0 && !slices.Equal(advertised, []string{name}):
		fd.t.Fatalf(
			"%s: n%d's netmap offers certificates for %v, its MagicDNS name is %s",
			at,
			n.ID,
			advertised,
			name,
		)
	case len(advertised) == 0 && eligible(n):
		fd.t.Fatalf(
			"%s: n%d, approved and unexpired, is offered no certificate for %s",
			at,
			n.ID,
			name,
		)
	}

	own := types.ACMEChallengePrefix + name
	req := tailcfg.SetDNSRequest{
		NodeKey: fd.keys[n.ID].node,
		Type:    "TXT",
		Value:   challengeOf(n.ID),
	}

	var kind string

	victim, forged := fd.foreign(
		n.ID,
		func(o policymodel.Node, od *fdNode) bool { return !od.loggedOut && eligible(o) },
	)
	if forged = forged && rapid.IntRange(0, 3).Draw(fd.t, "set-dns-forged") == 0; forged {
		// Eligible but for ownership: the victim's own name, as its own
		// client would send.
		fd.requireHolds(at, victim)
		req.NodeKey, req.Name, kind = fd.keys[victim].node, types.ACMEChallengePrefix+fd.certName(
			victim,
		), "another machine's node key"
	} else {
		// Another name of the same length: one letter of the host label
		// changed.
		other := []byte(own)
		i := len(
			types.ACMEChallengePrefix,
		) + rapid.IntRange(0, strings.IndexByte(name, '.')-1).
			Draw(fd.t, "set-dns-letter")

		other[i] = 'a'
		if own[i] == 'a' {
			other[i] = 'b'
		}

		var others []string

		for _, o := range fd.w.Topology.Nodes {
			if d := fd.certName(o.ID); o.ID != n.ID && d != name {
				others = append(others, types.ACMEChallengePrefix+d)
			}
		}

		kinds := []string{"its own name", "a name of its length", "another node's name"}
		if len(others) == 0 {
			kinds = kinds[:2]
		}

		kind = kinds[uniform(fd.t, len(kinds), "set-dns-name")]

		switch kind {
		case kinds[0]:
			req.Name = own
		case kinds[1]:
			req.Name = string(other)
		default:
			req.Name = others[rapid.IntRange(0, len(others)-1).Draw(fd.t, "set-dns-other")]
		}
	}

	want := !forged && req.Name == own && eligible(n)
	fqdn := req.Name + "."
	live := slices.Contains(fd.certs.Values(fqdn), req.Value)

	// A node holds a few challenge values at once; a fifth name is not
	// drawn. A value counts while the zone holds it: the server removes it
	// once unused, and at a shutdown.
	if want && !live && fd.liveChallenges(n.ID) >= 4 {
		fd.run.tally.steps[stepNames[stepNoise]+": set-dns (challenge limit)"]++

		return
	}

	switch {
	case n.Pending:
		kind += ", waiting for approval"
	case fd.expired(n):
		kind += ", expired"
	}

	fd.run.tally.steps[stepNames[stepNoise]+": set-dns, "+kind]++

	appends := fd.appends(fqdn, req.Value)
	all := fd.appends("", "")

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	err := fd.nodes[n.ID].tc.Direct().SetDNS(ctx, &req)

	// The refusal: 401 for a node key the tunnel's machine does not own,
	// 403 for a name the node may not have (setdns_test.go).
	status := map[bool]string{true: "401", false: "403"}[forged]

	switch {
	case want && err != nil:
		fd.t.Fatalf("%s: n%d's challenge at %s is refused: %v", at, n.ID, req.Name, err)
	case want && !slices.Contains(fd.certs.Values(fqdn), req.Value):
		fd.t.Fatalf(
			"%s: n%d's challenge at %s is accepted and not published: %v",
			at,
			n.ID,
			req.Name,
			fd.certs.Values(fqdn),
		)
	case want && fd.appends(fqdn, req.Value)-appends != map[bool]int{false: 1, true: 0}[live]:
		// A TXT record set holds a value once (RFC 2181 5).
		fd.t.Fatalf(
			"%s: n%d's challenge at %s, live before %t, was written %d times",
			at,
			n.ID,
			req.Name,
			live,
			fd.appends(fqdn, req.Value)-appends,
		)
	case want:
		if fd.published[n.ID] == nil {
			fd.published[n.ID] = map[string]bool{}
		}

		fd.published[n.ID][req.Name] = true
	case err == nil:
		fd.t.Fatalf(
			"%s: n%d's challenge at %s (%s; its own name %s, waiting %t, expired %t) is accepted",
			at,
			n.ID,
			req.Name,
			kind,
			own,
			n.Pending,
			fd.expired(n),
		)
	case !strings.HasPrefix(err.Error(), "set-dns response: "+status+" "):
		fd.t.Fatalf(
			"%s: n%d's challenge at %s (%s): %v, want a %s",
			at,
			n.ID,
			req.Name,
			kind,
			err,
			status,
		)
	case fd.appends("", "") != all:
		fd.t.Fatalf(
			"%s: n%d's refused challenge at %s reached the DNS provider",
			at,
			n.ID,
			req.Name,
		)
	}

	// A CA retrying the order has the client send the same value again,
	// which the zone holds already.
	if want && rapid.IntRange(0, 2).Draw(fd.t, "set-dns-again") == 0 {
		fd.run.tally.steps[stepNames[stepNoise]+": set-dns, the same value again"]++

		appends = fd.appends(fqdn, req.Value)

		err = fd.nodes[n.ID].tc.Direct().SetDNS(ctx, &req)
		if err != nil || fd.appends(fqdn, req.Value) != appends {
			fd.t.Fatalf(
				"%s: n%d's challenge at %s sent again: %v, written %d more times",
				at,
				n.ID,
				req.Name,
				err,
				fd.appends(fqdn, req.Value)-appends,
			)
		}
	}
}

// liveChallenges counts the names id published its challenge at that the
// zone still holds.
func (fd *frontDoor) liveChallenges(id types.NodeID) int {
	live := 0

	for name := range fd.published[id] {
		if slices.Contains(fd.certs.Values(name+"."), challengeOf(id)) {
			live++
		}
	}

	return live
}

// appends counts the provider's appends of value at fqdn; empty, of
// anything.
func (fd *frontDoor) appends(fqdn, value string) int {
	n := 0

	for _, c := range fd.certs.Calls() {
		if c.Method == "append" && (fqdn == "" || c.Name == fqdn && c.Value == value) {
			n++
		}
	}

	return n
}

// challengeOf is the challenge value n publishes: one per node, so a
// name published again is the same value.
func challengeOf(id types.NodeID) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "n%d", id))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}
