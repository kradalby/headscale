package statemodel

import (
	"fmt"
	"net/netip"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// Life is what the model holds of a node beside its [policymodel.Node] and
// how it [Joined]: what its registration, its logins, an administrator and
// its client's reports leave of it. A level keeps one for each node and
// tells it what happened; what follows of that is written here alone, from
// the documentation and the SaaS captures.
type Life struct {
	// Machine, Node and Disco are the keys its client registered with.
	Machine key.MachinePublic
	Node    key.NodePublic
	Disco   key.DiscoPublic
	// Host is what its client last reported of itself, whole.
	Host *tailcfg.Hostinfo
	// Name is its MagicDNS label.
	Name string
	// Login is the user whose key or login registered it last (v0
	// Node.createdBy), 0 for none.
	Login uint
	// AuthKey is the key it joined with (v0 Node.authKeyId), 0 for none.
	AuthKey uint64
	// NoExpiry is key expiry turned off, beside the time, which is kept.
	NoExpiry bool
	Expiry   Expiry
	// Created is when it registered first.
	Created Window
	// Contact is when its client was last heard, or its last session
	// ended.
	Contact Window
	// Endpoints are what its client last reported.
	Endpoints []netip.AddrPort
	// Home is the relay region that its client last reported, 0 for not known.
	Home tailcfg.DERPRegionID
	// CapVer is the version its client spoke to the running server, 0
	// for one not heard since it started.
	CapVer tailcfg.CapabilityVersion
	// Sessions are its live map sessions.
	Sessions int
	// Address is where its client connects from.
	Address netip.Addr
	// Unsaid names the facts above the level cannot say, each with why;
	// their judges then hold nothing.
	Unsaid map[string]string
}

// Expiry is the time a node's key expires at: none, or inside At.
type Expiry struct {
	Set bool
	At  Window
	// OrNone: a login in the very instant the key expired may have found it
	// live, and kept the time, or expired, and renewed it: whether that
	// instant is expired is an open decision (PBT.md).
	OrNone bool
}

// ExpiryAt is an expiry at t, none for nil or the zero time.
func ExpiryAt(t *time.Time) Expiry {
	if t == nil || t.IsZero() {
		return Expiry{}
	}

	return Expiry{Set: true, At: Window{From: *t, To: *t}}
}

// Holds reports whether t can be the expiry of e that is set. The server cuts every one
// to the microsecond, so one of now can lie before the request for it.
func (e Expiry) Holds(t time.Time) bool {
	return t.Equal(cut(t)) && !t.Before(cut(e.At.From)) && !t.After(e.At.To)
}

func cut(t time.Time) time.Time { return t.Truncate(time.Microsecond) }

// Diff is how have differs from e, or "".
func (e Expiry) Diff(have *time.Time) string {
	switch {
	case !e.Set && have == nil,
		e.OrNone && have == nil,
		e.Set && have != nil && e.Holds(*have):
		return ""
	case !e.Set:
		return fmt.Sprintf("%v, the model none", have)
	case have == nil:
		return fmt.Sprintf("none, the model between %s and %s", e.At.From, e.At.To)
	}

	return fmt.Sprintf("%s, the model between %s and %s", have, e.At.From, e.At.To)
}

// Login is a login that made or took a node.
type Login struct {
	// User is who it acts for, 0 for a key of no user.
	User uint
	// Key is the auth key it was made with, 0 for a browser's.
	Key uint64
	// WasTagged, Tagged: the node before, false for a new one, and after.
	WasTagged, Tagged bool
	// Expiry is the expiry the login has by itself: an OIDC token's, or the
	// configured default counted from it.
	Expiry Expiry
	// Asked is the expiry its client asks for, none for most.
	Asked Expiry
}

// LoggedIn tells l of a login.
//
//   - The user it acts for is the node's from then on (v0 Node.createdBy;
//     SaaS captures probe-AB to AE).
//   - A key's login refers to the key; a browser login that untags the node
//     refers to none, any other keeps the reference: "the auth key the node
//     joined with" (v0 Node.authKeyId).
//   - The login's expiry replaces the node's, or none does while key expiry
//     is off (CHANGELOG #3930, as SaaS). One that its client asks for counts if it is
//     the earlier, or the only one (testdata/steps/expiry.hujson).
//   - A login that leaves the node tagged turns key expiry off (CHANGELOG
//     #3707: "Tagged nodes register with it off"); any other keeps the
//     switch (#3756).
func (l *Life) LoggedIn(in Login) {
	untagged := in.WasTagged && !in.Tagged

	l.Login = in.User

	switch {
	case in.Key != 0:
		l.AuthKey = in.Key
	case untagged:
		l.AuthKey = 0
	}

	l.Expiry = in.Expiry
	if l.NoExpiry {
		l.Expiry = Expiry{}
	}

	if in.Asked.Set && (!l.Expiry.Set || in.Asked.At.From.Before(l.Expiry.At.From)) {
		l.Expiry = in.Asked
	}

	l.NoExpiry = l.NoExpiry || in.Tagged
}

// Expired tells l of an administrator's expiry or its client's logout: the
// key expires at at, and expiry is on (CHANGELOG #3707: "The v1 expire and
// a client logout turn it on and log the node out").
func (l *Life) Expired(
	at Window,
) {
	l.Expiry, l.NoExpiry = Expiry{Set: true, At: at}, false
}

// NeverExpires tells l that an administrator turned key expiry off, which
// keeps the time (CHANGELOG #3707).
func (l *Life) NeverExpires() { l.NoExpiry = true }

// UserGone tells l that user u was deleted: nobody is known to have
// logged the node in (v0 Node.createdBy: "null ... when the server does not
// know").
func (l *Life) UserGone(u uint) {
	if l.Login == u {
		l.Login = 0
	}
}

// Restarted tells l that the server restarted, which forgets what its
// clients spoke.
func (l *Life) Restarted() { l.CapVer, l.Sessions = 0, 0 }

// says reports whether the level can say fact.
func (l *Life) says(fact string) bool {
	if l == nil {
		return false
	}

	_, un := l.Unsaid[fact]

	return !un
}

// ClaimKeepsEphemeral is that a user's login which untags an ephemeral node
// keeps it ephemeral (CHANGELOG #3930), as SaaS does (probe-EG A2, B2, D2).
const ClaimKeepsEphemeral = true
