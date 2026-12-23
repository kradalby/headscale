package servertest

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/tools/pbtledger/ledger"
)

// The states the front door met, over the dimensions its bugs lived in:
// each node once a step is judged, each edit on the node it changes, and
// each login on the machine it lands on. Read after a run only: no draw
// asks what is missing.

var (
	yesNo = []string{"no", "yes"}

	fdNodeDims = []ledger.Dim{
		{
			Name:   "owner",
			Values: []string{"user", "tags"},
		},
		{
			Name:   "method",
			Values: []string{"cli", "authkey", "oidc"},
		},
		{
			Name:   "ephemeral",
			Values: yesNo,
		},
		{
			Name:   "key",
			Values: []string{"live", "deadline", "off", "expired", "logged-out"},
		},
		{
			Name:   "session",
			Values: []string{"none", "one", "several"},
		},
		{
			Name:   "waits",
			Values: yesNo,
		},
		{
			Name:   "siblings",
			Values: []string{"0", "1", "2+"},
		},
		{
			Name:   "routes",
			Values: []string{"none", "announced", "approved", "auto"},
		},
	}

	fdOps = []string{
		"Join",
		"Retag",
		"Announce",
		"Withdraw",
		"Approve",
		"Unapprove",
		"SetClient",
		"SetExpired",
		"SetDeadline",
		"SetOnline",
		"SetPending",
	}
)

// fdCells are the ledgers of a run.
type fdCells struct{ nodes, ops, logins ledger.Ledger }

func newFDCells() *fdCells {
	// A session is judged once the step settled: several live on only
	// inside the sessions step.
	none := "a client that logged out holds no node key: it neither polls nor has a deadline"

	return &fdCells{
		nodes: ledger.Ledger{
			Name: "frontdoor-node",
			Dims: fdNodeDims,
			Excused: map[string]string{
				"key=logged-out session=one":     none,
				"key=logged-out session=several": none,
				"ephemeral=yes key=logged-out":   "an ephemeral node is deleted at logout",
			},
		},
		ops: ledger.Ledger{Name: "frontdoor-op", Dims: opDims(), Excused: opExcused()},
		logins: ledger.Ledger{Name: "frontdoor-login", Dims: []ledger.Dim{
			{
				Name:   "how",
				Values: []string{"browser", "browser-tags", "key", "tagged-key"},
			},
			{
				Name:   "own",
				Values: []string{"none", "live", "expired", "logged-out"},
			},
			{
				Name:   "others",
				Values: yesNo,
			},
			{
				Name:   "tagged",
				Values: []string{"0", "1", "2+"},
			},
			{
				Name:   "owns-tags",
				Values: []string{"-", "all", "some", "none"},
			},
			{
				Name:   "presents",
				Values: []string{"nothing", "own", "other", "tagged"},
			},
			{
				Name:   "ephemeral",
				Values: yesNo,
			},
		}, Excused: loginExcused()},
	}
}

// opDims are a node's before an edit; several sessions live only inside the
// sessions step, which edits nothing.
func opDims() []ledger.Dim {
	out := make([]ledger.Dim, 0, 1+len(fdNodeDims))
	out = append(out, ledger.Dim{Name: "op", Values: fdOps})

	for _, d := range fdNodeDims {
		if d.Name == "session" {
			d.Values = d.Values[:2]
		}

		out = append(out, d)
	}

	return out
}

func opExcused() map[string]string {
	out := map[string]string{
		"ephemeral=yes key=logged-out": "an ephemeral node is deleted at logout",
	}

	// A new node: nothing approved, no session, no key expired yet, on a
	// machine of its own or beside others.
	for _, p := range []string{"key=deadline", "key=expired", "key=logged-out", "session=one", "routes=approved", "routes=auto"} {
		out["op=Join "+p] = "a node that just registered"
	}

	// What a client that is gone cannot report.
	for _, op := range []string{"Announce", "Withdraw", "SetClient"} {
		out["op="+op+" key=logged-out"] = "a client that logged out reports nothing"
	}

	out["op=Withdraw routes=none"] = "there is no route to withdraw"
	out["op=Unapprove routes=none"] = "there is no approval to take back"
	out["op=Unapprove routes=announced"] = "there is no approval to take back"

	return out
}

func loginExcused() map[string]string {
	out := map[string]string{
		"own=none presents=own":       "there is no such node",
		"others=no presents=other":    "there is no such node",
		"tagged=0 presents=tagged":    "there is no such node",
		"own=logged-out presents=own": "a client that logged out presents no node key",
		"owns-tags=- presents=tagged": "there is no tagged node",
	}

	for _, n := range []string{"1", "2+"} {
		out["tagged="+n+" owns-tags=-"] = "a tagged node has tags to own"
	}

	for _, o := range []string{"all", "some", "none"} {
		out["tagged=0 owns-tags="+o] = "there is no tagged node"
	}

	return out
}

func (c *fdCells) end(t *testing.T) {
	t.Helper()

	for _, l := range []*ledger.Ledger{&c.nodes, &c.ops, &c.logins} {
		t.Log(l)

		err := l.Save(os.Getenv(ledger.DirEnv))
		if err != nil {
			t.Errorf("saving a ledger: %v", err)
		}
	}
}

func yes(b bool) string { return yesNo[map[bool]int{true: 1}[b]] }

// nodeCell is what node n is in, by the model.
func (fd *frontDoor) nodeCell(n policymodel.Node) []string {
	nd := fd.nodes[n.ID]
	owner := "user"

	if n.Tagged() {
		owner = "tags"
	}

	keyState := "live"

	switch {
	case nd.loggedOut:
		keyState = "logged-out"
	case fd.expired(n):
		keyState = "expired"
	case nd.life.NoExpiry:
		keyState = "off"
	case !n.Deadline.IsZero():
		keyState = "deadline"
	}

	polling := 0

	for _, tc := range append([]*TestClient{nd.tc}, nd.extras...) {
		if tc.Polling() {
			polling++
		}
	}

	siblings := -1

	for _, o := range fd.w.Topology.Nodes {
		if o.Machine() == n.Machine() {
			siblings++
		}
	}

	routes := "none"

	switch {
	case len(n.AutoApproved) > 0:
		routes = "auto"
	case len(n.Approved) > 0:
		routes = "approved"
	case len(n.Announced) > 0:
		routes = "announced"
	}

	return []string{
		owner,
		nd.Method,
		yes(nd.Ephemeral),
		keyState,
		[]string{"none", "one", "several"}[min(polling, 2)],
		yes(n.Pending),
		[]string{"0", "1", "2+"}[max(0, min(siblings, 2))],
		routes,
	}
}

// met notes the state of every node, a step judged.
func (fd *frontDoor) met() {
	for _, n := range fd.w.Topology.Nodes {
		fd.run.cells.nodes.Note(fd.nodeCell(n)...)
	}
}

// metOp notes an edit about to change the model.
func (fd *frontDoor) metOp(e policymodel.Edit) {
	id, ok := named(e)
	if j, join := e.(policymodel.Join); join {
		id, ok = j.Node.ID, true
	}

	n, held := fd.w.Topology.Node(id)
	if !held {
		if j, join := e.(policymodel.Join); join && fd.nodes[id] != nil {
			n, held = j.Node, true
		}
	}

	op := strings.TrimPrefix(fmt.Sprintf("%T", e), "policymodel.")

	if !ok || !held || fd.nodes[id] == nil || !slices.Contains(fdOps, op) {
		return
	}

	cell := fd.nodeCell(n)
	if cell[4] == "several" {
		cell[4] = "one"
	}

	fd.run.cells.ops.Note(append([]string{op}, cell...)...)
}

// metLogin notes a login on machine as user, with its tags asked or a tagged
// key, from node from's client, 0 for a new one.
func (fd *frontDoor) metLogin(how string, machine, from types.NodeID, user uint) {
	own, others, tagged, owns, presents, ephemeral := "none", false, 0, "-", "nothing", false
	has, lacks := false, false
	view := policymodel.NewView(fd.w)

	for _, n := range fd.w.Topology.Nodes {
		nd := fd.nodes[n.ID]
		if machine == 0 || n.Machine() != machine || nd == nil {
			continue
		}

		what := "other"
		ephemeral = ephemeral || nd.Ephemeral

		switch {
		case n.Tagged():
			what = "tagged"
			tagged++

			for _, t := range n.Tags {
				if view.UserOwnsTag(user, t) {
					has = true
				} else {
					lacks = true
				}
			}
		case n.User == user:
			what = "own"
			own = "live"

			if nd.loggedOut {
				own = "logged-out"
			} else if fd.expired(n) {
				own = "expired"
			}
		default:
			others = true
		}

		if n.ID == from && !nd.loggedOut {
			presents = what
		}
	}

	switch {
	case has && lacks:
		owns = "some"
	case has:
		owns = "all"
	case lacks:
		owns = "none"
	}

	fd.run.cells.logins.Note(
		how,
		own,
		yes(others),
		[]string{"0", "1", "2+"}[min(tagged, 2)],
		owns,
		presents,
		yes(ephemeral),
	)
}

// keyHow and joinHow are how a login with nd's key, or a join of kind,
// logs in.
func keyHow(nd *fdNode) string {
	if nd.Tagged {
		return "tagged-key"
	}

	return "key"
}

func joinHow(kind int, n policymodel.Node) string {
	switch {
	case kind == joinLogin || kind == joinLoginTagged:
		return "browser"
	case n.Tagged():
		return "tagged-key"
	}

	return "key"
}
