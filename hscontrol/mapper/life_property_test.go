package mapper

import (
	"time"

	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// What the driver keeps of each node's life ([statemodel.Life]): it tells
// the life what it wrote, and the life says what must follow.

// lifeUnsaid is what this level cannot say of a node.
var lifeUnsaid = map[string]string{
	"Name":    "a hostname reported outside a login moves the name by production, an open decision (PBT.md); an administrator's name is held (named)",
	"Contact": "the driver's contacts are State calls, no client's; what peers are shown is held (Ended)",
	"Health":  "the driver plays the prober: the elections read its marks from the State",
	"CapVer":  "the driver's map requests carry no version: the front door holds it",
}

func (p *pbtWorld) Life(id types.NodeID) *statemodel.Life {
	l := p.life[id]
	if l == nil {
		return nil
	}

	k := p.regkeys[id]
	l.Node, l.Disco, l.Sessions = k.node, k.disco, len(p.conns[id])

	return l
}

// born starts the life of id, which registered on machine since from.
func (p *pbtWorld) born(
	id types.NodeID,
	machine key.MachinePublic,
	from time.Time,
	in statemodel.Login,
) {
	l := &statemodel.Life{
		Machine: machine,
		Unsaid:  lifeUnsaid,
		Created: statemodel.Window{From: from, To: time.Now()},
	}
	l.LoggedIn(in)
	p.life[id] = l
}

// reported tells the life of id what its client reports of itself.
func (p *pbtWorld) reported(id types.NodeID, hi *tailcfg.Hostinfo) {
	if l := p.life[id]; l != nil {
		l.Host = hi.Clone()
	}
}

// expiryWritten tells the life of id of an administrator's expiry, or of
// its expiry cleared.
func (p *pbtWorld) expiryWritten(id types.NodeID, at *time.Time) {
	l := p.life[id]

	switch {
	case l == nil:
	case at != nil:
		l.Expired(statemodel.Window{From: *at, To: *at})
	default:
		l.Expiry = statemodel.Expiry{}
	}
}

// requireExpiry holds the expiry a write left to the life of id, before an
// administrator's write sets the model's over it.
func (p *pbtWorld) requireExpiry(nv types.NodeView) {
	p.t.Helper()

	l := p.life[nv.ID()]
	if l == nil {
		return
	}

	if d := l.Expiry.Diff(nv.Expiry().Clone()); d != "" {
		p.t.Fatalf("n%d's writes left its expiry %s", nv.ID(), d)
	}

	if nv.KeyExpiryDisabled() != l.NoExpiry {
		p.t.Fatalf(
			"n%d's writes left its key expiry off %t, the model %t",
			nv.ID(),
			nv.KeyExpiryDisabled(),
			l.NoExpiry,
		)
	}
}

// userGone tells every life that uid was deleted, with its own keys: a
// node it registered refers to none of them any more.
func (p *pbtWorld) userGone(uid uint) {
	for id, l := range p.life {
		l.UserGone(uid)

		if ri := p.reg[id]; ri.Method == util.RegisterMethodAuthKey &&
			ri.KeyUser == uid &&
			!ri.Tagged {
			l.AuthKey = 0
		}
	}
}
