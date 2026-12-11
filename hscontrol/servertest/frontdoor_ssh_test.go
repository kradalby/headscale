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
type fdApproval struct {
	from, to time.Time
	owner    string
	login    string
	// unknown: the source's key came due unswept since, and a write may
	// have renewed it before the sweep revoked the approval.
	unknown bool
	// expired: the source was expired when approved, and is not since
	// renewed. Only an expiry after the approval revokes it, as on main.
	expired bool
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
	if !ok {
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
		from: from, to: time.Now(), owner: sshOwner(n), login: login, expired: n.Expired,
	}
}

// sshWatch drops the approvals of sources gone or expired, and leaves in
// doubt those whose key came due before a sweep applied it.
func (fd *frontDoor) sshWatch() {
	for k, a := range fd.approvals {
		n, ok := fd.w.Topology.Node(k.src)

		switch {
		case !ok || n.Expired && !a.expired:
			delete(fd.approvals, k)
		case !n.Expired && a.expired:
			a.expired = false
			fd.approvals[k] = a
		case fd.expired(n):
			a.unknown = true
			fd.approvals[k] = a
		}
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

// policyWritten notes a policy document the server took: a changed one
// drops every approval.
func (fd *frontDoor) policyWritten(doc string) {
	if doc != fd.policyDoc {
		clear(fd.approvals)
	}

	fd.policyDoc = doc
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

	fd.mustAPI(
		at,
		http.MethodPost,
		"/api/v1/auth/reject",
		map[string]any{"authId": hold.Raw()},
		nil,
	)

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
// bubble's clock.
const fdSSHWait = 24 * time.Hour

// What runs between an approval and the poll after it.
const (
	sshNothing = iota
	sshWait
	sshRestart
	sshMove
	sshOwnership
	sshPass
	numSSHBetween
)

var sshBetweenNames = [numSSHBetween]string{
	"nothing",
	"a wait",
	"a restart",
	"the source's owner moving",
	"an ownership step",
	"time passing",
}

// recheck polls an approved check again, after what the step draws to
// run between: nothing, a wait to half the period or past it on the
// bubble's clock, a restart, the source's owner moving, an ownership
// step, or time passing.
func (fd *frontDoor) recheck(
	at string,
	p sshPair,
	dst types.NodeID,
	g policymodel.SSHGrant,
) {
	shapes := []int{sshNothing, sshRestart, sshMove, sshOwnership, sshPass}
	if fd.sched != nil && g.Period > 0 && g.Period <= fdSSHWait {
		shapes = append(shapes, sshWait)
	}

	between := shapes[uniform(fd.t, len(shapes), "ssh-between")]

	switch between {
	case sshWait:
		wait := g.Period / 2
		if rapid.Bool().Draw(fd.t, "past") {
			wait = g.Period + time.Second
		}

		time.Sleep(wait) //nolint:forbidigo // the bubble's clock
		fd.model()

		// The v2 access token lives an hour; a client mints another.
		fd.v2token = ""
		fd.settle(at)
	case sshRestart:
		fd.restart(at)
		fd.settle(at)
	case sshMove:
		if e := policymodel.Retags(fd.w, p.src.ID).Draw(fd.t, "src-owner"); e != nil {
			fd.edit(at, e, map[types.NodeID]types.NodeID{})
		}

		// A user's node reaches a user again, the same or another, only
		// through tags: a login as a drawn user takes them off. Half the
		// time the user is one the check still covers, so the approval is
		// asked for again, not refused for want of a rule.
		n, ok := fd.w.Topology.Node(p.src.ID)
		if users := fd.w.Topology.Users; ok && !p.src.Tagged() && n.Tagged() &&
			len(users) > 0 {
			if rapid.Bool().Draw(fd.t, "still-checked") {
				users = slices.DeleteFunc(
					slices.Clone(users),
					func(u policymodel.User) bool {
						g, _ := policymodel.RefOf(fd.w.Apply(policymodel.Retag{ID: n.ID, User: u.ID})).
							SSH(n.ID, dst, p.login)

						return !g.Check
					},
				)
			}

			if len(users) > 0 {
				u := users[uniform(fd.t, len(users), "src-user")]
				fd.edit(
					at,
					policymodel.Retag{ID: n.ID, User: u.ID},
					map[types.NodeID]types.NodeID{},
				)
			}
		}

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

// repollApproved polls one approval's check again, a step or more after
// it was made, reporting whether there was one.
func (fd *frontDoor) repollApproved(at string) bool {
	if len(fd.approvals) == 0 {
		return false
	}

	keys := slices.SortedFunc(maps.Keys(fd.approvals), func(a, b fdSSHPair) int {
		if a.src != b.src {
			return int(a.src) - int(b.src) //nolint:gosec // small
		}

		return int(a.dst) - int(b.dst) //nolint:gosec // small
	})
	k := keys[uniform(fd.t, len(keys), "approved")]
	fd.repoll(at, k, fd.approvals[k].login, "later poll")

	return true
}
