package servertest

import (
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
)

// What the front door keeps of each node's life ([statemodel.Life]): it
// tells the life what a login, an administrator or a client did, and the
// life says what must follow of it in the row, the maps and the API.

func (fd *frontDoor) Life(id types.NodeID) *statemodel.Life {
	nd := fd.nodes[id]
	if nd == nil {
		return nil
	}

	n, _ := fd.w.Topology.Node(id)

	return fd.lifeOf(n, nd.life)
}

// lifeOf is l, the life of model node n, with what the front door's own
// inputs say of its client.
func (fd *frontDoor) lifeOf(n policymodel.Node, l statemodel.Life) *statemodel.Life {
	nd := fd.nodes[n.ID]
	k := fd.keys[n.ID]

	l.Machine, l.Node, l.Disco = nd.tc.MachineKey(), k.node, k.disco
	l.Host, l.Name = fd.hostinfo(n, true), nd.name
	// The end of its last session bounds it from below, its client's last
	// login or map request from above.
	l.Contact = statemodel.Window{From: l.Created.From, To: nd.contact}
	if e, ok := fd.ended[n.ID]; ok && e.To.After(l.Contact.To) {
		l.Contact.To = e.To
	}

	// The one address of the in-memory network; another is reach.
	if nd.mapped {
		l.Address = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}

	l.Sessions = 0

	for _, tc := range append([]*TestClient{nd.tc}, nd.extras...) {
		if tc.Polling() {
			l.Sessions++
		}
	}

	fd.spokeMu.Lock()
	defer fd.spokeMu.Unlock()

	// Inside a step a session may have ended that the ledger takes in only
	// once the step settled.
	if l.Sessions > 0 || !fd.settling || fd.spoke[n.ID] {
		l.Contact.To = time.Now()
	}

	return &l
}

// speaks notes that id's client was heard. Safe off the test's goroutine.
func (fd *frontDoor) speaks(id types.NodeID) {
	fd.spokeMu.Lock()
	defer fd.spokeMu.Unlock()

	fd.spoke[id] = true
}

// listen notes every map request the server takes.
func (fd *frontDoor) listen() {
	fd.srv.App.SetBeforeMapRequestForTest(
		fd.tb,
		func(id types.NodeID, _ tailcfg.MapRequest) { fd.speaks(id) },
	)
}

// contacts dates what the clients said since the server was last at rest: it
// is at rest again, so nothing they said is still to be written.
func (fd *frontDoor) contacts() {
	fd.spokeMu.Lock()
	defer fd.spokeMu.Unlock()

	for id := range fd.spoke {
		if nd := fd.nodes[id]; nd != nil {
			nd.contact = time.Now()
		}
	}

	clear(fd.spoke)
}

// heard tells the life of id that its client spoke to the running server.
func (fd *frontDoor) heard(id types.NodeID) {
	fd.speaks(id)

	if nd := fd.nodes[id]; nd != nil {
		nd.mapped = true
		nd.life.CapVer = tailcfg.CurrentCapabilityVersion
	}
}

// keyID is an auth key's ID as rows refer to it.
func keyID(id string) uint64 {
	n, _ := strconv.ParseUint(id, 10, 64)

	return n
}

// born starts the life of nd's node, registered between from and now with
// nd's key, or by a login as user.
func (fd *frontDoor) born(nd *fdNode, from time.Time, user uint) {
	in := statemodel.Login{User: user}
	if nd.keyID != "" {
		in = statemodel.Login{
			User:      fd.authKeys[nd.keyID].maker,
			Key:       keyID(nd.keyID),
			KeyTagged: nd.Tagged,
			Tagged:    nd.Tagged,
		}
	}

	nd.life = statemodel.Life{Created: statemodel.Window{From: from, To: time.Now()}}
	nd.contact = time.Now()
	nd.life.LoggedIn(in)

	if nd.mapped = nd.tc.reported; nd.mapped {
		nd.life.CapVer = tailcfg.CurrentCapabilityVersion
	}
}

// browserLogin is a login of model node n's client as user u, which leaves
// it tagged or not.
func (fd *frontDoor) browserLogin(
	n policymodel.Node,
	u uint,
	tagged bool,
) statemodel.Login {
	in := statemodel.Login{
		User:       u,
		WasTagged:  n.Tagged(),
		Tagged:     tagged,
		WasExpired: fd.expired(n),
	}

	// oidc.use_expiry_from_token: "instead of node.expiry", which no case
	// sets.
	if fd.tokenExpiry && !fd.oidcExpiry.IsZero() {
		in.Expiry = statemodel.ExpiryAt(&fd.oidcExpiry)
	}

	return in
}

// keyLoginOf is a login of model node n's client with its key.
func (fd *frontDoor) keyLoginOf(n policymodel.Node, claimed bool) statemodel.Login {
	nd := fd.nodes[n.ID]

	return statemodel.Login{
		User: fd.authKeys[nd.keyID].maker, Key: keyID(nd.keyID), KeyTagged: nd.Tagged,
		WasTagged: n.Tagged(), Tagged: n.Tagged() && !claimed, WasExpired: fd.expired(n),
	}
}

// loggedIn tells the life of id of a login; in a race the order that won
// says when.
func (fd *frontDoor) loggedIn(id types.NodeID, in statemodel.Login) {
	// The server takes a client's version from its map requests alone.
	if fd.nodes[id].tc.reported {
		fd.heard(id)
	}

	fd.speaks(id)

	if !fd.racing {
		fd.nodes[id].life.LoggedIn(in)
	}
}

// loggedOutAt tells the life of nd that its client logged out since from.
func (nd *fdNode) loggedOutAt(from time.Time) {
	nd.life.Expired(statemodel.Window{From: from, To: time.Now()})
}

var expirePath = regexp.MustCompile(`^/api/v1/node/(\d+)/expire$`)

// written tells the lives what the API request just answered, sent at from,
// wrote.
func (fd *frontDoor) written(method, path string, body any, from time.Time) {
	m := expirePath.FindStringSubmatch(path)
	if fd.racing || method != http.MethodPost || m == nil {
		return
	}

	id, _ := strconv.ParseUint(m[1], 10, 64)

	nd := fd.nodes[types.NodeID(id)]
	if nd == nil {
		return
	}

	b, _ := body.(map[string]any)
	at, timed := b["expiry"].(time.Time)

	switch {
	case b["disableExpiry"] == true:
		nd.life.NeverExpires()
	case timed:
		nd.life.Expired(statemodel.Window{From: at, To: at})
	default:
		nd.life.Expired(statemodel.Window{From: from, To: time.Now()})
	}
}

// keyRemoved tells every life that key id's record is gone.
func (fd *frontDoor) keyRemoved(id string) {
	for _, nd := range fd.nodes {
		if nd.life.AuthKey == keyID(id) {
			nd.life.AuthKey = 0
		}
	}
}

// userRemoved tells every life and key that user u is gone, with the keys
// that were the user's own, revoked ones too; a tagged key the user made
// stays (v0 DeletedUser.authKeyCount: "revoked and expired ones too; tagged
// keys it made stay").
func (fd *frontDoor) userRemoved(u uint) {
	for _, nd := range fd.nodes {
		nd.life.UserGone(u)
	}

	for id, k := range fd.authKeys {
		if k.user == u {
			k.gone, k.revoked = true, statemodel.Window{}

			fd.keyRemoved(id)
		}

		if k.maker == u {
			k.maker = 0
		}
	}
}

// raced is the life of node id once the racers of an order ran, one after
// another, from the life it had before: worlds are the worlds each ran in.
func (fd *frontDoor) raced(
	before statemodel.Life,
	o fdOrder,
	during statemodel.Window,
) statemodel.Life {
	l := before
	l.CapVer = fd.nodes[o.id].life.CapVer

	for i, r := range o.ran {
		if r.life != nil && !o.skipped[i] {
			r.life(o.worlds[i], o.ran[:i], &l, during)
		}
	}

	return l
}

// expiring is what an administrator's expiry of a racer leaves.
func expiring(
	_ policymodel.World,
	_ []*racer,
	l *statemodel.Life,
	during statemodel.Window,
) {
	l.Expired(during)
}

// loggingOut is what a racing logout leaves: nothing of a key expired or, for
// a stale one, a key replaced meanwhile.
func loggingOut(
	id types.NodeID,
	stale bool,
) func(policymodel.World, []*racer, *statemodel.Life, statemodel.Window) {
	return func(w policymodel.World, ran []*racer, l *statemodel.Life, during statemodel.Window) {
		n, ok := w.Topology.Node(id)
		if !ok || n.Expired ||
			stale && slices.ContainsFunc(ran, func(r *racer) bool { return r.keyed }) {
			return
		}

		l.Expired(during)
	}
}
