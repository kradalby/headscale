package servertest

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
)

// fdApproval is an approved SSH check as the front door saw it: the
// server recorded it between from and to, for a source owned as owner.
// An approval lets a check pass without asking again while it stands:
// inside its check period, over an unchanged policy, for an unexpired
// source with the owner it had (DECISIONS.md, "SSH check approvals
// survive an unchanged policy"; main's `hscontrol/state` and `noise.go`).
// A write that leaves the source expired revokes it; a key that lapses
// by its deadline holds the check only while it is expired, as on main.
type fdApproval struct {
	from, to time.Time
	owner    string
	login    string
	// unknown: a write expired the source now or before, which revokes
	// the approval only if the server's clock is past the expiry at the
	// write; or orders that explain a race alike differ on it. The next poll
	// inside its period tells.
	unknown bool
}

// fdSSHPair is an approval's source and destination.
type fdSSHPair struct{ src, dst types.NodeID }

// sshOwner is who owns n as an approval keeps it: its tags, else its user.
func sshOwner(n policymodel.Node) string {
	if n.Tagged() {
		tags := tagNames(n.Tags)
		slices.Sort(tags)

		return "tags " + strings.Join(tags, ",")
	}

	return fmt.Sprintf("user %d", n.User)
}

// sshApproved records an approval the server made between from and now.
func (fd *frontDoor) sshApproved(src, dst types.NodeID, login string, from time.Time) {
	n, ok := fd.w.Topology.Node(src)
	// An expired source is let in once, and not remembered.
	if !ok || fd.expired(n) {
		return
	}

	if fd.approvals == nil {
		fd.approvals = map[fdSSHPair]fdApproval{}
	}

	shape := "its own node"
	if src != dst {
		shape = "another node"
	}

	fd.run.tally.steps[stepNames[stepSSHCheck]+": approved from "+shape]++
	fd.approvals[fdSSHPair{src, dst}] = fdApproval{
		from:  from,
		to:    time.Now(),
		owner: sshOwner(n),
		login: login,
	}
}

// sshWatch drops the approvals of sources gone.
func (fd *frontDoor) sshWatch() {
	for k := range fd.approvals {
		if _, ok := fd.w.Topology.Node(k.src); !ok {
			delete(fd.approvals, k)
		}
	}
}

// sshExpiring notes e, applied to the model, where it expires a source:
// an expiry now is in doubt, one past drops its approvals.
func (fd *frontDoor) sshExpiring(e policymodel.Edit) {
	switch e := e.(type) {
	case policymodel.SetExpired:
		if e.Expired {
			fd.sshDoubt(e.ID)
		}
	case policymodel.SetDeadline:
		if !e.At.IsZero() && !e.At.After(time.Now()) {
			fd.sshDoubt(e.ID)
		}
	}
}

// sshLapsed leaves in doubt the approvals of id, just written, where its key has ended,
// at its deadline too: any write that the server judges its key by drops them, and
// nothing does while nobody writes.
func (fd *frontDoor) sshLapsed(id types.NodeID) {
	if n, ok := fd.w.Topology.Node(id); ok && fd.expired(n) {
		fd.sshDoubt(id)
	}
}

// sshDoubt leaves id's approvals in doubt.
func (fd *frontDoor) sshDoubt(id types.NodeID) {
	for k, a := range fd.approvals {
		if k.src == id {
			a.unknown = true
			fd.approvals[k] = a
		}
	}
}

// sshEither leaves in doubt what approvals, as good a guess, says otherwise. Of two
// approvals of a pair it keeps the later.
func (fd *frontDoor) sshEither(approvals map[fdSSHPair]fdApproval) {
	either := map[fdSSHPair]fdApproval{}
	maps.Copy(either, approvals)

	for k, a := range fd.approvals {
		if other, both := either[k]; !both || !other.to.After(a.to) {
			either[k] = a
		}
	}

	for k, a := range either {
		was, one := fd.approvals[k]
		other, both := approvals[k]
		a.unknown = !one || !both || was != other || a.unknown
		either[k] = a
	}

	fd.approvals = either
}

// policyWritten notes a policy document the server took: a changed one
// drops every approval.
func (fd *frontDoor) policyWritten(doc string) {
	if doc != fd.policyDoc {
		clear(fd.approvals)

		fd.policyWrites++
	}

	fd.policyDoc = doc
	fd.policyStores++
}

// policyRaced is policyWritten for a write that ran during, beside other
// operations: an approval recorded while it ran may have come on either side
// of it, and is in doubt, not gone. A check that ends after it began asks the
// same.
func (fd *frontDoor) policyRaced(doc string, during statemodel.Window) {
	if doc != fd.policyDoc {
		for k, a := range fd.approvals {
			if a.to.Before(during.From) {
				delete(fd.approvals, k)

				continue
			}

			a.unknown = true
			fd.approvals[k] = a
		}

		fd.policyRace = during
		fd.policyWrites++
	}

	fd.policyDoc = doc
	fd.policyStores++
}

// approvesUnder reports whether the server may note an approval given in at of a check
// that was asked when fd had writes: it is one under the policy of then, and holds for no
// other.
func (fd *frontDoor) approvesUnder(writes int, at statemodel.Window) bool {
	return fd.policyWrites == writes || fd.policyRaces(at)
}

// policyRaces reports whether a policy write that changed the document ran
// during part of at.
func (fd *frontDoor) policyRaces(at statemodel.Window) bool {
	r := fd.policyRace

	return !r.From.IsZero() && !at.From.After(r.To) && !r.From.After(at.To)
}

// sshWant is what a poll, made between p0 and p1, for src logging in to
// dst must answer: "refuse" when no check rule covers it,
// "accept" while an approval stands, "hold" otherwise, "" when the
// clock's or a sweep's position leaves it open.
func (fd *frontDoor) sshWant(
	src, dst types.NodeID,
	g policymodel.SSHGrant,
	p0, p1 time.Time,
) string {
	if !g.Check {
		return "refuse"
	}

	fd.sshWatch()

	a, ok := fd.approvals[fdSSHPair{src, dst}]
	n, _ := fd.w.Topology.Node(src)

	if ok && g.Period > 0 && a.owner != sshOwner(n) {
		fd.run.tally.steps[stepNames[stepSSHCheck]+": approval's source moved owner"]++
	}

	switch {
	case !ok || g.Period == 0 || a.owner != sshOwner(n) || fd.expired(n):
		return "hold"
	case a.unknown:
		return ""
	case p1.Sub(a.from) < g.Period:
		return "accept"
	case p0.Sub(a.to) >= g.Period:
		return "hold"
	}

	return ""
}

// sshPoll polls dst's check of src as login with no auth id, and holds
// the answer to the model's approvals. A held check is rejected and
// followed up, so the step leaves no check open. It returns the answer.
func (fd *frontDoor) sshPoll(
	at string,
	src, dst types.NodeID,
	login, what string,
) *tailcfg.SSHAction {
	nd := fd.nodes[dst]
	g := fd.checkParams(at, src, dst, login)

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	p0 := time.Now()

	action, err := nd.tc.SSHAction(ctx, src, dst, login, "")
	if err != nil {
		fd.t.Fatalf("%s: n%d's %s of n%d as %s: %v", at, src, what, dst, login, err)
	}

	want := fd.sshWant(src, dst, g, p0, time.Now())

	var got string

	switch {
	case action.Accept && action.HoldAndDelegate == "":
		got = "accept"
	case action.HoldAndDelegate != "" && !action.Accept:
		got = "hold"
	case action.Reject:
		got = "refuse"
	}

	// The collector deletes a collectible source, never restores one: a
	// source gone after the poll may have been gone during it, which no
	// check rule then covers (`SSHCheckParams` finds no source).
	if got == "refuse" && want != "refuse" && fd.collectible(src) {
		if _, stored := fd.srv.State().GetNodeByID(src); !stored {
			fd.run.tally.steps[stepNames[stepSSHCheck]+": "+what+" of a collected source"]++

			return action
		}
	}

	if got == "" || (want != "" && got != want) {
		fd.t.Fatalf(
			"%s: n%d's %s of n%d as %s answers %q, the approvals want %q (period %v, approvals %v): %+v",
			at,
			src,
			what,
			dst,
			login,
			got,
			want,
			g.Period,
			fd.approvals,
			action,
		)
	}

	fd.run.tally.steps[fmt.Sprintf("%s: %s %s", stepNames[stepSSHCheck], what, cmp.Or(want, "open"))]++

	pair := fdSSHPair{src, dst}
	if a := fd.approvals[pair]; want == "" && a.unknown && time.Since(a.from) < g.Period {
		if got == "accept" {
			a.unknown = false
			fd.approvals[pair] = a
		} else {
			delete(fd.approvals, pair)
		}
	}

	return action
}

// sshClose rejects the check action holds and follows it up.
func (fd *frontDoor) sshClose(
	at string,
	src, dst types.NodeID,
	login string,
	action *tailcfg.SSHAction,
) {
	if action.HoldAndDelegate == "" {
		return
	}

	hold, err := authIDOfHoldURL(action.HoldAndDelegate)
	if err != nil {
		fd.t.Fatalf(
			"%s: n%d's check of n%d as %s holds no auth id: %v",
			at,
			src,
			dst,
			login,
			err,
		)
	}

	path, body := fd.verdict("reject", hold)
	fd.mustAPI(at, http.MethodPost, path, body, nil)

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	last, err := fd.nodes[dst].tc.SSHAction(ctx, src, dst, login, hold.Raw())
	if err != nil || !last.Reject {
		fd.t.Fatalf(
			"%s: n%d's rejected check of n%d as %s: %+v, %v",
			at,
			src,
			dst,
			login,
			last,
			err,
		)
	}
}

// fdSSHWait is the longest check period a recheck waits out on the
// bubble's clock: every node's timers fire through a wait, so a longer
// one costs the soak more than it finds.
const fdSSHWait = time.Minute

// What runs between an approval and the poll after it.
const (
	sshNothing = iota
	sshWait
	sshRestart
	sshMove
	sshExpire
	sshOwnership
	sshPass
	numSSHBetween
)

var sshBetweenNames = [numSSHBetween]string{
	"nothing",
	"a wait",
	"a restart",
	"the source's owner moving",
	"the source expiring and renewed",
	"an ownership step",
	"time passing",
}

// recheck polls an approved check again, after what the step draws to
// run between: nothing, a wait to half the period or past it on the
// bubble's clock, a restart, the source's owner moving, the source
// expiring and renewed, an ownership step, or time passing.
func (fd *frontDoor) recheck(
	at string,
	p sshPair,
	dst types.NodeID,
	g policymodel.SSHGrant,
) {
	shapes := []int{sshNothing, sshRestart, sshMove, sshExpire, sshOwnership, sshPass}
	between := shapes[uniform(fd.t, len(shapes), "ssh-between")]

	// A period the bubble can wait out is waited out half the time; a
	// source another user's login can claim, which joined through a login,
	// checking a tagged node, which any user's source may reach, moves to
	// another owner two times in three; a source checking another node,
	// whose expiry only its own side clears, expires and is renewed a
	// quarter of the time, unless the collector may have taken it, which
	// leaves both writes out; else the server restarts a fifth of the time.
	d, _ := fd.w.Topology.Node(dst)

	switch {
	case g.Period > 0 && g.Period <= fdSSHWait && rapid.Bool().Draw(fd.t, "ssh-wait"):
		between = sshWait
	case d.Tagged() && uniform(fd.t, 3, "ssh-move") != 0:
		between = sshMove
	case p.src.ID != dst && !fd.collectible(p.src.ID) && uniform(fd.t, 4, "ssh-expire") == 0:
		between = sshExpire
	case uniform(fd.t, 5, "ssh-restart") == 0:
		between = sshRestart
	}

	switch between {
	case sshWait:
		wait := g.Period / 2
		if rapid.Bool().Draw(fd.t, "past") {
			wait = g.Period + time.Second
		}

		time.Sleep(wait) //nolint:forbidigo // the bubble's clock
		fd.model()

		fd.settle(at)
	case sshRestart:
		fd.restart(at, false)
		fd.settle(at)
	case sshMove:
		fd.moveOwner(at, p, dst)
		fd.settle(at)
	case sshExpire:
		// An admin sets the source's expiry in the past and lifts it
		// again: the write that expired it revoked the approval, which
		// the renewal does not bring back.
		ids := map[types.NodeID]types.NodeID{}
		fd.edit(
			at,
			policymodel.SetDeadline{ID: p.src.ID, At: time.Now().Add(-time.Hour)},
			ids,
		)

		for k := range fd.approvals {
			if k.src == p.src.ID {
				delete(fd.approvals, k)
			}
		}

		fd.edit(at, policymodel.SetExpired{ID: p.src.ID}, ids)
		fd.settle(at)
	case sshOwnership:
		fd.ownership(at)
		fd.settle(at)
	case sshPass:
		fd.passStep()
		fd.settle(at)
	}

	fd.run.tally.steps[stepNames[stepSSHCheck]+": recheck after "+sshBetweenNames[between]]++
	fd.repoll(at, fdSSHPair{p.src.ID, dst}, p.login, "recheck")
}

// repoll polls k's check again as login, when both sides are still there
// to poll and be polled for.
func (fd *frontDoor) repoll(at string, k fdSSHPair, login, what string) {
	fd.model()

	src, ok := fd.w.Topology.Node(k.src)
	d, ok2 := fd.w.Topology.Node(k.dst)
	nd := fd.nodes[k.dst]

	if !ok || !ok2 || fd.expired(d) || d.Offline || nd == nil || nd.loggedOut ||
		!nd.tc.Polling() {
		fd.run.tally.steps[stepNames[stepSSHCheck]+": "+what+" (a side gone)"]++

		return
	}

	action := fd.sshPoll(at, src.ID, k.dst, login, what)
	fd.sshClose(at, src.ID, k.dst, login, action)
}

// sshPairs are the pairs of m, in order.
func sshPairs[V any](m map[fdSSHPair]V) []fdSSHPair {
	return slices.SortedFunc(maps.Keys(m), func(a, b fdSSHPair) int {
		return cmp.Or(cmp.Compare(a.src, b.src), cmp.Compare(a.dst, b.dst))
	})
}

// repollApproved polls one approval's check again, a step or more after
// it was made, reporting whether there was one.
func (fd *frontDoor) repollApproved(at string) bool {
	if len(fd.approvals) == 0 {
		return false
	}

	keys := sshPairs(fd.approvals)
	k := keys[uniform(fd.t, len(keys), "approved")]
	fd.repoll(at, k, fd.approvals[k].login, "later poll")

	return true
}

// moveOwner moves the owner of p's source between its approval to dst
// and the recheck. A user's node reaches a user again, the same or
// another, only through tags: an admin tags it, then a login as a drawn
// user takes them off. Mostly the user is another the check still
// covers, so the approval is asked for again, not refused for want of a
// rule.
func (fd *frontDoor) moveOwner(at string, p sshPair, dst types.NodeID) {
	ids := map[types.NodeID]types.NodeID{}
	tally := func(what string) { fd.run.tally.steps[stepNames[stepSSHCheck]+": owner move "+what]++ }

	if p.src.Tagged() {
		if e := policymodel.Retags(fd.w, p.src.ID).Draw(fd.t, "src-owner"); e != nil {
			fd.edit(at, e, ids)
		}

		tally("of a tagged source")

		return
	}

	var defined []int

	for t := range policymodel.Tags {
		if fd.w.Policy.DefinesTag(t) {
			defined = append(defined, t)
		}
	}

	users := fd.w.Topology.Users
	if len(defined) == 0 || len(users) == 0 {
		tally("(no tag to pass through)")

		return
	}

	fd.edit(
		at,
		policymodel.Retag{
			ID:   p.src.ID,
			Tags: []int{defined[uniform(fd.t, len(defined), "src-tag")]},
		},
		ids,
	)

	n, ok := fd.w.Topology.Node(p.src.ID)
	if !ok || !n.Tagged() {
		tally("(not tagged)")

		return
	}

	stillChecked := func() []policymodel.User {
		return slices.DeleteFunc(
			slices.Clone(fd.w.Topology.Users),
			func(u policymodel.User) bool {
				g, _ := policymodel.RefOf(fd.w.Apply(policymodel.Retag{ID: n.ID, User: u.ID})).
					SSH(n.ID, dst, p.login)

				// untag leaves out a login that would add a device instead.
				return !g.Check || u.ID == p.src.User || !fd.claims(n, u)
			},
		)
	}

	// A tailnet of one user has no other to move to: a new one joins,
	// whom a rule for every member covers.
	checked := stillChecked()
	if len(checked) == 0 {
		fd.identityCreate(at)

		users = fd.w.Topology.Users
		checked = stillChecked()
	}

	if len(checked) > 0 && uniform(fd.t, 4, "other-checked-user") != 0 {
		users = checked

		tally("onto another user still checked")
	} else {
		tally(
			fmt.Sprintf(
				"onto a drawn user (another still checked: %t)",
				len(checked) > 0,
			),
		)
	}

	fd.edit(
		at,
		policymodel.Retag{
			ID:   n.ID,
			User: users[uniform(fd.t, len(users), "src-user")].ID,
		},
		ids,
	)
}
