package servertest

import (
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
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

	if nd.bare != nil && !nd.mapped {
		l.Host = nd.bare
	}

	// The end of its last session bounds it from below, its client's last
	// login or map request from above.
	l.Contact = statemodel.Window{From: l.Created.From, To: nd.contact}
	if e, ok := fd.ended[n.ID]; ok && e.To.After(l.Contact.To) {
		l.Contact.To = e.To
	}

	// The one address of the in-memory network; another is reach.
	if (nd.mapped || nd.called) && !nd.unheard {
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
		nd.arrived(true)
	}
}

// arrived notes a map request of the node's client, which leaves the address it came
// from even if it broke off before the server took what it says.
func (nd *fdNode) arrived(taken bool) {
	nd.unheard = false

	if taken {
		nd.mapped, nd.life.CapVer = true, tailcfg.CurrentCapabilityVersion
		// It says all of its host.
		nd.bare = nil
	} else {
		nd.called = true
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
			User:   fd.authKeys[nd.keyID].maker,
			Key:    keyID(nd.keyID),
			Tagged: nd.Tagged,
		}
	}

	nd.life = statemodel.Life{Created: statemodel.Window{From: from, To: time.Now()}}
	nd.contact = time.Now()
	nd.life.LoggedIn(fd.defaultExpiry(in, nd.life.Created))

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
	return statemodel.Login{User: u, WasTagged: n.Tagged(), Tagged: tagged}
}

// keyLoginOf is a login of model node n's client with its key.
func (fd *frontDoor) keyLoginOf(n policymodel.Node) statemodel.Login {
	nd := fd.nodes[n.ID]

	return statemodel.Login{
		User: fd.authKeys[nd.keyID].maker, Key: keyID(nd.keyID),
		WasTagged: n.Tagged(), Tagged: nd.Tagged,
	}
}

// defaultExpiry is the login in, made during at, with node.expiry for one that
// asks for no expiry.
func (fd *frontDoor) defaultExpiry(
	in statemodel.Login,
	at statemodel.Window,
) statemodel.Login {
	if !in.Expiry.Set && fd.expires > 0 {
		in.Expiry = statemodel.Expiry{Set: true, At: statemodel.Window{
			From: at.From.Add(fd.expires), To: at.To.Add(fd.expires),
		}}
	}

	return in
}

// deadlines gives the world what node.expiry made of each login: maps carry it,
// so the world must know of one, though none comes due in a case.
func (fd *frontDoor) deadlines() {
	if fd.expires == 0 {
		return
	}

	for _, n := range fd.w.Topology.Nodes {
		life, at := fd.nodes[n.ID].life, time.Time{}
		if life.Expiry.Set && !life.NoExpiry {
			at = fdMicro(life.Expiry.At.From)
		}

		switch {
		case n.Expired || at.Equal(n.Deadline):
		case !at.IsZero():
			fd.w = fd.w.Apply(policymodel.SetDeadline{ID: n.ID, At: at})
		default:
			fd.w = fd.w.Apply(policymodel.SetExpired{ID: n.ID, Expired: false})
		}
	}
}

// dueSoon reports whether n's key may expire within the case, which
// node.expiry's never does.
func dueSoon(n policymodel.Node) bool {
	return !n.Deadline.IsZero() && n.Deadline.Before(time.Now().Add(24*time.Hour))
}

// loggedIn tells the life of id of a login; in a race the order that won
// says when.
func (fd *frontDoor) loggedIn(id types.NodeID, in statemodel.Login) {
	// The server takes a client's version from its map requests alone.
	if fd.nodes[id].tc.reported {
		fd.heard(id)
	}

	fd.speaks(id)
	fd.refusal(id, false, refusedLogin)

	if !fd.racing {
		nd := fd.nodes[id]
		nd.life.LoggedIn(fd.defaultExpiry(
			in,
			statemodel.Window{From: nd.tc.triedLogin, To: time.Now()},
		))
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
		fd.neverExpires(nil, types.NodeID(id))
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

// keyEnded has no node log in with key id again, of all that joined with it.
// Whose key it was its record still says.
func (fd *frontDoor) keyEnded(id string) {
	for _, nd := range fd.nodes {
		if nd.keyID == id {
			nd.Key, nd.keyID = "", ""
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
			k.maker, k.makerGone = 0, true
		}
	}
}

// TestTheServerSaysWhenAKeyExpires: of two orders that differ in how well they know when
// a key expires, both fit, and the server knows. One it does not fit stays as it is.
func TestTheServerSaysWhenAKeyExpires(t *testing.T) {
	srv := NewServer(t, WithNodeExpiry(time.Hour))
	sent := time.Now()

	NewClient(t, srv, "n")

	nv := srv.State().ListNodes().At(0)
	at := nv.Expiry().Get()

	for name, tt := range map[string]struct{ in, want statemodel.Window }{
		"a login": {
			in:   statemodel.Window{From: sent, To: at.Add(time.Second)},
			want: statemodel.Window{From: at, To: at},
		},
		"another time": {
			in:   statemodel.Window{From: sent, To: sent},
			want: statemodel.Window{From: sent, To: sent},
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := &frontDoor{srv: srv, expires: time.Hour, nodes: map[types.NodeID]*fdNode{
				nv.ID(): {
					life: statemodel.Life{
						Expiry: statemodel.Expiry{Set: true, At: tt.in},
					},
				},
			}}
			m.w.Topology.Nodes = []policymodel.Node{{ID: nv.ID(), Deadline: sent}}

			m.readsExpiries()
			m.deadlines()

			n := m.w.Topology.Nodes[0]
			assert.Equal(
				t,
				tt.want,
				m.nodes[nv.ID()].life.Expiry.At,
			)
			assert.Equal(
				t,
				fdMicro(tt.want.From),
				fdMicro(n.Deadline),
				"as its life has it",
			)
		})
	}
}
