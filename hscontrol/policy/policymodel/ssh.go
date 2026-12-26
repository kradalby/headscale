package policymodel

import (
	"cmp"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"go4.org/netipx"
	"tailscale.com/tailcfg"
)

// DocSSH is one rule of the ssh section.
type DocSSH struct {
	Action          string
	Src, Dst, Users []string
	CheckPeriod     *string  `json:"checkPeriod"`
	AcceptEnv       []string `json:"acceptEnv"`
}

// SSHCheckPeriodDefault is how long a check rule without checkPeriod
// lets a login stand before asking again (Tailscale's SSH docs: 12 hours).
const SSHCheckPeriodDefault = 12 * time.Hour

// period is the check period rule d sets: the default without
// checkPeriod; always, every login, as zero.
func (d DocSSH) period() (time.Duration, error) {
	switch {
	case d.CheckPeriod == nil:
		return SSHCheckPeriodDefault, nil
	case *d.CheckPeriod == "always":
		return 0, nil
	}

	return time.ParseDuration(*d.CheckPeriod)
}

// refSSH is one ssh rule resolved to addresses.
type refSSH struct {
	src, dst *netipx.IPSet
	// self: autogroup:self is a destination; others: another one is.
	self, others bool
	users, env   []string
	check        bool
	period       time.Duration
}

// addSSH adds rule d; ParseDoc refused a period that does not parse.
// Quirk: the hosted service reads each entry less the whitespace around
// it (ssh-src-leading-whitespace, ssh-dst-trailing-whitespace,
// ssh-tab-in-user).
func (r *Ref) addSSH(d DocSSH) {
	trim := func(l []string) []string {
		out := make([]string, len(l))
		for i, e := range l {
			out[i] = strings.TrimSpace(e)
		}

		return out
	}
	d.Src, d.Dst, d.Users = trim(d.Src), trim(d.Dst), trim(d.Users)

	dsts := slices.DeleteFunc(
		slices.Clone(d.Dst),
		func(t string) bool { return t == selfSel },
	)
	period, _ := d.period()

	r.ssh = append(r.ssh, refSSH{
		src: r.addrs(d.Src, true), dst: r.addrs(dsts, false),
		self: len(dsts) < len(d.Dst), others: len(dsts) > 0,
		users: d.Users, env: d.AcceptEnv, check: d.Action == "check", period: period,
	})
}

// SSHGrant is what the ssh section grants one node logging in to another
// as one login.
type SSHGrant struct {
	// Check: a check rule grants it, which wins over an accept rule
	// wherever either stands: the hosted service sends check rules first
	// (ssh-multi-rule-accept-then-check).
	Check bool
	// Period is the check period of the first check rule granting it.
	Period time.Duration
	// Env is the acceptEnv of the rule the client applies: the first
	// check rule granting it, else the first accept rule
	// (ssh-multi-rule-overlap-conflicting-acceptenv).
	Env []string
}

// SSH is what the ssh section grants node src logging in to node dst as
// login; false for nothing.
func (r *Ref) SSH(srcID, dstID types.NodeID, login string) (SSHGrant, bool) {
	src, ok := r.node(srcID)
	dst, ok2 := r.node(dstID)

	if !ok || !ok2 {
		return SSHGrant{}, false
	}

	var (
		g       SSHGrant
		granted bool
	)

	for _, rl := range r.ssh {
		if !r.sshGrants(rl, src, dst, login) {
			continue
		}

		switch {
		case rl.check && !g.Check:
			g = SSHGrant{Check: true, Period: rl.period, Env: rl.env}
		case !granted:
			g.Env = rl.env
		}

		granted = true
	}

	return g, granted
}

func (r *Ref) sshGrants(rl refSSH, src, dst RefNode, login string) bool {
	if !slices.ContainsFunc(src.Addrs, rl.src.Contains) ||
		!r.sshLogin(rl.users, src, login) {
		return false
	}

	same := src.owner() != 0 && src.owner() == dst.owner()

	switch {
	case rl.self && same:
		// autogroup:self: devices of the source's own user, tagged ones
		// excluded (docs/ref/policy.md).
		return true
	case rl.others && slices.ContainsFunc(dst.Addrs, rl.dst.Contains):
		return true
	case rl.others && slices.ContainsFunc(rl.users, isLocalpart) && slices.ContainsFunc(dst.Addrs, rl.src.Contains):
		// Quirk: a localpart rule lets a source outside its destinations
		// log in to its own user's sources, or a tagged source to itself
		// (ssh-d4, ssh-e6, ssh-f3).
		return same || (dst.tagged() && src.ID == dst.ID)
	}

	return false
}

func isLocalpart(u string) bool { return strings.HasPrefix(u, "localpart:") }

// sshLogin reports whether users let src log in as login: by name,
// autogroup:nonroot any login but root, localpart:*@<domain> the part
// before the @ of the e-mail of a source's user in that domain
// (Tailscale's SSH docs).
func (r *Ref) sshLogin(users []string, src RefNode, login string) bool {
	for _, u := range users {
		domain, lp := strings.CutPrefix(u, "localpart:*@")

		switch {
		case u == "autogroup:nonroot":
			if login != "root" {
				return true
			}
		case lp:
			if local, d, ok := strings.Cut(
				r.email(src.owner()),
				"@",
			); ok && local == login &&
				strings.EqualFold(d, domain) {
				return true
			}
		case u == login:
			return true
		}
	}

	return false
}

func (r *Ref) email(id uint) string {
	if id == 0 {
		return ""
	}

	i := slices.IndexFunc(r.users, func(u User) bool { return u.ID == id })
	if i < 0 {
		return ""
	}

	return r.users[i].Email
}

// SSHServed is what headscale serves for SSH: each node's SSH policy,
// and the check period it resolves when a client calls back for a check.
type SSHServed struct {
	BaseURL     string
	Policy      func(types.NodeID) *tailcfg.SSHPolicy
	CheckParams func(src, dst types.NodeID, login string) (time.Duration, bool)
}

// SSHJudged counts what JudgeSSH held.
type SSHJudged struct {
	Probes, Granted, Checks, Rules int
}

// sshProbeLogins are logins no rule names and that no localpart makes.
var sshProbeLogins = []string{"root", "alice", "headscale-ssh-probe"}

// JudgeSSH holds what s serves to r: each node's rules (JudgeSSHRules),
// and the check period served when a client calls back
// (JudgeCheckParams). It returns the first difference.
func (r *Ref) JudgeSSH(s SSHServed, j *SSHJudged) string {
	nodes := sampleNodes(r.nodes, 10)
	logins := r.sshLogins()

	for _, dst := range nodes {
		pol := s.Policy(dst.ID)
		if pol == nil {
			return fmt.Sprintf(
				"n%d is sent a nil SSH policy, which a client reads as keeping the last one",
				dst.ID,
			)
		}

		if msg := r.judgeRules(s.BaseURL, dst, pol.Rules, nodes, logins, j); msg != "" {
			return msg
		}
	}

	return r.JudgeCheckParams(s.CheckParams)
}

// JudgeCheckParams holds the check period params resolves, for pairs of
// nodes spread across them and each login, to what the policy grants.
func (r *Ref) JudgeCheckParams(
	params func(src, dst types.NodeID, login string) (time.Duration, bool),
) string {
	nodes := sampleNodes(r.nodes, 10)
	logins := r.sshLogins()

	for _, dst := range nodes {
		for _, src := range nodes {
			for _, as := range logins {
				g, _ := r.SSH(src.ID, dst.ID, as)

				period, found := params(src.ID, dst.ID, as)
				if found != g.Check || period != g.Period {
					return fmt.Sprintf(
						"n%d to n%d as %q: the check resolves to (%v, %t), the policy grants (%v, %t)",
						src.ID,
						dst.ID,
						as,
						period,
						found,
						g.Period,
						g.Check,
					)
				}
			}
		}
	}

	return ""
}

// JudgeSSHRules holds the rules node dst is sent to r: their form, and
// the client's first-match decision for every node logging in as each
// login, which must be what the policy grants, as the login asked for.
func (r *Ref) JudgeSSHRules(
	baseURL string,
	dst types.NodeID,
	rules []*tailcfg.SSHRule,
	j *SSHJudged,
) string {
	n, ok := r.node(dst)
	if !ok {
		return fmt.Sprintf("n%d is not in the topology", dst)
	}

	return r.judgeRules(baseURL, n, rules, r.nodes, r.sshLogins(), j)
}

// sshLogins are the probe logins and every user's e-mail local part.
func (r *Ref) sshLogins() []string {
	logins := slices.Clone(sshProbeLogins)

	for _, u := range r.users {
		if local, _, ok := strings.Cut(
			u.Email,
			"@",
		); ok &&
			!slices.Contains(logins, local) {
			logins = append(logins, local)
		}
	}

	return logins
}

func (r *Ref) judgeRules(
	baseURL string,
	dst RefNode,
	rules []*tailcfg.SSHRule,
	srcs []RefNode,
	logins []string,
	j *SSHJudged,
) string {
	known := map[string]bool{}

	for _, n := range r.nodes {
		for _, a := range n.Addrs {
			known[a.String()] = true
		}
	}

	for i, rl := range rules {
		j.Rules++

		if msg := sshWireForm(baseURL, rl, known); msg != "" {
			return fmt.Sprintf("n%d's SSH rule %d: %s", dst.ID, i, msg)
		}
	}

	now := time.Now()

	for _, src := range srcs {
		login := types.TaggedDevices.Name
		if !src.tagged() {
			login = r.userLogin(src.owner())
		}

		for _, as := range logins {
			j.Probes++

			g, ok := r.SSH(src.ID, dst.ID, as)

			want := sshDeny

			switch {
			case ok && g.Check:
				j.Granted++
				j.Checks++
				want = sshCheck
			case ok:
				j.Granted++
				want = sshAccept
			}

			for _, addr := range src.Addrs {
				got, local, rule := sshWireDecision(rules, now, src.ID, addr, login, as)
				if got != want || (got != sshDeny && local != as) {
					return fmt.Sprintf(
						"n%d (%s) to n%d as %q: the client decides %s as %q, the policy grants %s",
						src.ID,
						addr,
						dst.ID,
						as,
						got,
						local,
						want,
					)
				}

				if rule != nil && !slices.Equal(rule.AcceptEnv, g.Env) {
					return fmt.Sprintf(
						"n%d to n%d as %q: the client passes env %q, the policy %q",
						src.ID,
						dst.ID,
						as,
						rule.AcceptEnv,
						g.Env,
					)
				}
			}
		}
	}

	return ""
}

const sshHoldPath = "/machine/ssh/action/$SRC_NODE_ID/to/$DST_NODE_ID?local_user=$LOCAL_USER"

// sshWireForm holds one wire rule to the form the hosted service sends
// (the ssh goldens): accept with every forwarding allowed; check as only
// the hold URL, so the server decides; no expiry; uid 0 never mapped; each
// principal one node's address.
func sshWireForm(baseURL string, rl *tailcfg.SSHRule, known map[string]bool) string {
	accept := tailcfg.SSHAction{
		Accept:                    true,
		AllowAgentForwarding:      true,
		AllowLocalPortForwarding:  true,
		AllowRemotePortForwarding: true,
	}
	check := tailcfg.SSHAction{HoldAndDelegate: baseURL + sshHoldPath}
	// Without a base URL, the path alone.
	if a := rl.Action; baseURL == "" && a != nil &&
		strings.HasSuffix(a.HoldAndDelegate, sshHoldPath) {
		check.HoldAndDelegate = a.HoldAndDelegate
	}

	switch {
	case rl == nil || rl.Action == nil:
		return "no action"
	case !reflect.DeepEqual(*rl.Action, accept) && !reflect.DeepEqual(*rl.Action, check):
		return fmt.Sprintf(
			"action %+v is neither accept %+v nor check %+v",
			*rl.Action,
			accept,
			check,
		)
	case rl.RuleExpires != nil:
		return fmt.Sprintf("expires at %v", rl.RuleExpires)
	case rl.SSHUsers["0"] != "":
		return fmt.Sprintf("maps uid 0 to %q", rl.SSHUsers["0"])
	}

	for _, p := range rl.Principals {
		if p == nil || !reflect.DeepEqual(*p, tailcfg.SSHPrincipal{NodeIP: p.NodeIP}) ||
			!known[p.NodeIP] {
			return fmt.Sprintf("principal %+v is not one node's address", p)
		}
	}

	return ""
}

func (r *Ref) userLogin(id uint) string {
	i := slices.IndexFunc(r.users, func(u User) bool { return u.ID == id })
	if i < 0 {
		return ""
	}

	u := r.users[i]

	return cmp.Or(u.Email, u.Name, u.Provider)
}

// sampleNodes is at most n of nodes, spread across them.
func sampleNodes(nodes []RefNode, n int) []RefNode {
	count := min(len(nodes), n)
	out := make([]RefNode, 0, count)

	for i := range count {
		out = append(out, nodes[i*(len(nodes)-1)/max(1, count-1)])
	}

	return out
}
