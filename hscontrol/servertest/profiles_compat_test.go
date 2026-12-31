package servertest_test

import (
	"context"
	"slices"
	"strings"

	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"tailscale.com/control/controlclient"
	"tailscale.com/tailcfg"
	"tailscale.com/types/persist"
)

// clientProfile is one login profile of Tailscale's client.
type clientProfile struct {
	login persist.Persist
	info  *tailcfg.Hostinfo

	// node and user are what SaaS told the client it is in this profile.
	node tailcfg.NodeID
	user tailcfg.UserID
}

// clientProfiles are a client's login profiles as the recorded client kept
// them.
type clientProfiles struct {
	// stored are the profiles with a login, oldest first. A new one joins them
	// when its login is done.
	stored []*clientProfile

	// current is in use, left the one the recording switches back to.
	current, left *clientProfile

	// fresh is set while the current profile is a new one no login was done in.
	// Tailscale's client did not save it, so a restart goes back to left.
	fresh bool

	// replaced is the login the step's login took the place of, if it did.
	replaced *persist.Persist
}

// keepLogin saves alias's login in its current profile.
func (r *stepReplay) keepLogin(alias string) *clientProfiles {
	ps := r.profiles[alias]
	if ps == nil {
		ps = &clientProfiles{current: &clientProfile{}}
		r.profiles[alias] = ps
	}

	login := r.clients[alias].Persist()
	if login.UserProfile.ID.IsZero() {
		// Sent to a login page, the client's profile stays that of the user it had.
		login.UserProfile = ps.current.login.UserProfile
	}

	ps.current.login = login
	ps.current.info = r.hostinfo[alias]

	return ps
}

// startAgain starts alias's client on the login it had saved.
func (r *stepReplay) startAgain(ctx context.Context, alias string) error {
	cl, ps := r.clients[alias], r.profiles[alias]
	if ps == nil || !ps.fresh {
		return cl.Restart(ctx, r.hostinfo[alias].Clone())
	}

	ps.current, ps.fresh = ps.left, false
	r.hostinfo[alias] = ps.current.info

	return cl.Login(
		ctx,
		ps.current.login,
		"",
		controlclient.LoginDefault,
		r.hostinfo[alias].Clone(),
		nil,
	)
}

// running reports whether SaaS's client was logged in and running.
func running(view testcapture.Node) bool {
	return view.BackendState == "Running" && view.Netmap != nil &&
		view.Netmap.SelfNode.Valid()
}

// settleProfiles gives each login of the step its profile, as profileManager's
// SetPrefs does: that of the same device or user if there is one, and the
// current one otherwise. A logout deletes its profile. What is the same is what
// SaaS said, so headscale's own answer is left for [stepReplay.profileCheck].
func (r *stepReplay) settleProfiles(step testcapture.Step) {
	for _, a := range step.Actions {
		ps := r.profiles[a.Node]
		if ps == nil || a.Kind != "logout" && strings.Join(a.Args, " ") != "logout" {
			continue
		}

		out := ps.current
		ps.stored = slices.DeleteFunc(
			ps.stored,
			func(p *clientProfile) bool { return p == out },
		)
		ps.current, ps.fresh = &clientProfile{}, false
	}

	for alias, view := range step.Captures {
		if r.clients[alias] == nil || !running(view) {
			continue
		}

		ps := r.profiles[alias]
		if ps == nil {
			ps = &clientProfiles{current: &clientProfile{}}
			r.profiles[alias] = ps
		}

		self := view.Netmap.SelfNode
		into := ps.current
		ps.replaced = nil

		var found bool

		ps.stored = slices.DeleteFunc(ps.stored, func(p *clientProfile) bool {
			if p.node != self.ID() && p.user != self.User() {
				return false
			}

			if found {
				return true
			}

			found, into = true, p

			return false
		})

		if into != ps.current {
			old := into.login
			ps.replaced = &old
		} else if !slices.Contains(ps.stored, into) {
			ps.stored = append(ps.stored, into)
		}

		into.node, into.user = self.ID(), self.User()
		ps.current, ps.fresh = into, false
	}
}

// profileCheck holds the IDs headscale gives alias's client to the profiles
// SaaS's IDs led to: the login must match the one it took the place of, and no
// other.
func (r *stepReplay) profileCheck(alias string, view testcapture.Node) (stepCheck, bool) {
	ps := r.profiles[alias]
	if ps == nil || !running(view) || ps.replaced == nil && len(ps.stored) < 2 {
		return stepCheck{}, false
	}

	return stepCheck{alias + "/profile", "its own", func() string {
		now := r.clients[alias].Persist()
		same := func(p persist.Persist) bool {
			return p.NodeID == now.NodeID || p.UserProfile.ID == now.UserProfile.ID
		}

		switch {
		case ps.replaced != nil && !same(*ps.replaced):
			return "a second one"
		case slices.ContainsFunc(ps.stored, func(p *clientProfile) bool {
			return p != ps.current && same(p.login)
		}):
			return "another login's"
		default:
			return "its own"
		}
	}}, true
}
