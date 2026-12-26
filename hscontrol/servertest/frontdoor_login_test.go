package servertest

import (
	"slices"
	"strconv"

	"github.com/juanfont/headscale/hscontrol/loginmodel"
	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
)

// Logins are a component of the world, whose rule is [loginmodel]'s alone:
// which node of a device a login takes over, and what it leaves of it. The
// front door projects a device onto that model, has it log in there, and lifts
// what came out back.

// loginDevice is the one machine of a projection, and loginIDs what its nodes'
// IDs start at, above the one a new node gets.
const (
	loginDevice = 1
	loginIDs    = 1 << 20
)

// loginWho is user u to the login model.
func loginWho(u uint) loginmodel.Who {
	if u == 0 {
		return loginmodel.Nobody
	}

	return loginmodel.Who("u" + strconv.FormatUint(uint64(u), 10))
}

// loginMaker is who a login with key k acts for: "for a tagged key its maker",
// the server's operator for one that records none. One whose maker was deleted
// takes no node, as one an OAuth client made.
func loginMaker(k *fdKey) loginmodel.Who {
	switch {
	case k.token, k.makerGone:
		return loginmodel.OAuth
	case k.maker == 0 && len(k.tags) > 0:
		return loginmodel.Operator
	}

	return loginWho(k.maker)
}

// loginWorld projects the device machine onto the login model.
func (fd *frontDoor) loginWorld(machine types.NodeID) *loginmodel.World {
	v := policymodel.NewView(fd.w)

	w := loginmodel.NewWorld()
	w.Approval, w.Owners, w.Groups = fd.approval, map[string][]string{}, nil

	for t := range policymodel.Tags {
		if !fd.w.Policy.DefinesTag(t) {
			continue
		}

		owners := []string{}

		for _, u := range fd.w.Topology.Users {
			if v.UserOwnsTag(u.ID, t) {
				owners = append(owners, string(loginWho(u.ID)))
			}
		}

		for o := range policymodel.Tags {
			if v.DeviceOwnsTag(policymodel.Node{Tags: []int{o}}, t) {
				owners = append(owners, policymodel.Tags[o])
			}
		}

		w.Owners[policymodel.Tags[t]] = owners
	}

	for i, n := range fd.w.Topology.Nodes {
		if n.Machine() != machine {
			continue
		}

		nd := fd.nodes[n.ID]
		m := &loginmodel.Node{
			ID:        loginIDs + int(n.ID), //nolint:gosec // small
			Machine:   loginDevice,
			NodeKey:   loginIDs + i,
			User:      loginWho(nd.life.Login),
			Tags:      slices.Sorted(slices.Values(tagNames(n.Tags))),
			Ephemeral: nd.Ephemeral,
			NoExpiry:  nd.life.NoExpiry,
			Approved:  !n.Pending,
			Method:    loginmodel.InBrowser,
		}

		if nd.Method == util.RegisterMethodAuthKey {
			m.Method = loginmodel.WithKey
		}

		if k := fd.authKeys[strconv.FormatUint(nd.life.AuthKey, 10)]; k != nil &&
			nd.life.Login == 0 && m.Method == loginmodel.WithKey {
			m.User = loginMaker(k)
		}

		w.Nodes[m.ID] = m
	}

	return w
}

// loginOutcome is what a login does to a device.
type loginOutcome struct {
	// refused: it changes nothing. id is the node it takes over, 0 for a new
	// one.
	refused bool
	id      types.NodeID
	// What the node is then.
	tags      []int
	ephemeral bool
	method    string
}

// loginOutcome is what a login on machine does: with key k, or in a browser as user
// u, asking for tags.
func (fd *frontDoor) loginOutcome(
	machine types.NodeID,
	u policymodel.User,
	k *fdKey,
	asks []int,
) loginOutcome {
	w := fd.loginWorld(machine)
	l := loginmodel.Login{
		Machine: loginDevice, NodeKey: 1, User: loginWho(u.ID), Tags: tagNames(asks),
	}

	if k != nil {
		l.User, l.Key = loginmodel.Nobody, 1
		w.Keys[1] = &loginmodel.Key{
			ID:        1,
			Maker:     loginMaker(k),
			Tags:      slices.Sorted(slices.Values(tagNames(k.tags))),
			Reusable:  k.reusable,
			Ephemeral: k.ephemeral,
			Used:      k.used,
			Revoked:   k.gone || k.expired(),
		}
	}

	w = l.Apply(w)[0]
	if w.Answers[0].Verdict != loginmodel.LoggedIn {
		return loginOutcome{refused: true}
	}

	for _, n := range w.Nodes {
		if n.NodeKey != l.NodeKey {
			continue
		}

		out := loginOutcome{ephemeral: n.Ephemeral, method: util.RegisterMethodAuthKey}
		if n.ID > loginIDs {
			out.id = types.NodeID(n.ID - loginIDs) //nolint:gosec // small
		}

		for _, tag := range n.Tags {
			out.tags = append(out.tags, slices.Index(policymodel.Tags, tag))
		}

		slices.Sort(out.tags)

		if n.Method == loginmodel.InBrowser {
			out.method = util.RegisterMethodCLI
			if u.OIDC() {
				out.method = util.RegisterMethodOIDC
			}

			// Which browser login registered a user's own node stays.
			if was, ok := fd.w.Topology.Node(out.id); ok && !was.Tagged() {
				out.method = fd.nodes[out.id].Method
			}
		}

		return out
	}

	panic("a login that left no node")
}

// claims reports whether a login in a browser as u on n's device takes n over.
func (fd *frontDoor) claims(n policymodel.Node, u policymodel.User) bool {
	return fd.loginUser(u) && fd.loginOutcome(n.Machine(), u, nil, nil).id == n.ID
}

// keySpeaksFor reports whether a login with n's key on its device takes n over,
// were the key still good for one.
func (fd *frontDoor) keySpeaksFor(n policymodel.Node) bool {
	k := fd.authKeys[fd.nodes[n.ID].keyID]
	if k == nil {
		return false
	}

	good := *k
	good.used, good.gone = false, false

	// A key whose tag is gone is refused, whose node it speaks for or not.
	good.tags = slices.DeleteFunc(
		slices.Clone(k.tags), func(t int) bool { return !fd.w.Policy.DefinesTag(t) },
	)

	return fd.loginOutcome(n.Machine(), policymodel.User{}, &good, nil).id == n.ID
}
