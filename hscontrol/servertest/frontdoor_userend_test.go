package servertest

import (
	"sync"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"pgregory.net/rapid"
)

// The end of a user is one change for whoever looks: all is there until it is stored, and
// all the nodes then go at once.

var (
	fdUserEndStores = fdMoment{
		name:  "the end of a user is to be stored and memory has all of it",
		point: "db: commit",
		calls: []string{"(*State).DeleteUserIf("},
	}
	// The server has no such moment: they leave memory at once.
	fdNodesGoing = fdMoment{
		name:  "some nodes of a user have left memory and others not",
		point: "state: row deleted",
		calls: []string{"(*State).DeleteUserIf("},
	}
)

// fdUserEndFails is the end of a user that the database refuses at last, as somebody lists the
// nodes and one of them is used: nothing is gone for either.
const fdUserEndFails = "the end of a user fails as one of the nodes is used"

// userEndFails draws such a race.
func (fd *frontDoor) userEndFails() ([]*op, policymodel.Node) {
	if !fd.patient || !fd.comes(12, fdUserEndFails) {
		return nil, policymodel.Node{}
	}

	n, ok := fd.pick(
		"is used as its user ends",
		func(n policymodel.Node, _ *fdNode) bool {
			_, owned := fd.w.Topology.User(n.User)

			return owned && !n.Tagged()
		},
	)
	if !ok {
		return nil, n
	}

	u, _ := fd.w.Topology.User(n.User)
	nd := fd.nodes[n.ID]

	uses := fd.renameOp(n.ID, fd.nodeName("raced node name"))
	if fd.keeps(n) && rapid.Bool().Draw(fd.t, "its client reports") {
		uses = fd.reportOp(n.ID, nd.tc, fd.keys[n.ID].node)
	}

	uses.machine, uses.node = n.Machine(), n.ID
	ends := fd.userEndOp(u, true)

	fd.faults = &fdFaults{fails: true, in: "(*State).DeleteUserIf("}
	fd.faults.writes.Store(1)
	fd.readsAt(&fdUserEndStores, ends)
	fd.run.tally.step(fdUserEndFails + ": " + uses.name)

	return []*op{ends, uses}, n
}

// fdSeveralGo is the end of a user of several nodes as somebody lists the nodes: all of them
// are there or none is.
const fdSeveralGo = "the nodes are listed as the user of several ends"

// severalGo draws such a race.
func (fd *frontDoor) severalGo(at string) ([]*op, policymodel.Node) {
	if !fd.comes(12, fdSeveralGo) {
		return nil, policymodel.Node{}
	}

	n, ok := fd.pick("one of several", func(n policymodel.Node, _ *fdNode) bool {
		_, owned := fd.w.Topology.User(n.User)

		return owned && !n.Tagged() && len(fd.ownedBy(n.User)) > 1
	})
	if !ok {
		return nil, n
	}

	u, _ := fd.w.Topology.User(n.User)
	ends := fd.userEndOp(u, true)
	ops := []*op{ends}

	switch uniform(fd.t, 4, "listed when") {
	case 0:
		fd.readsAt(&fdUserRowsGone, ends)
	case 1:
		fd.readsAt(&fdNodesGoing, ends)
	default:
		// Who is told that the key is gone finds the nodes gone too.
		login := fd.sureLogin(at, n, u).op
		if fd.collectible(n.ID) {
			return nil, n
		}

		login.machine, login.node = n.Machine(), n.ID
		fd.comesAt(&fdUserRowsGone, ends, login, fd.looked.Load)
		fd.looks, ops = login, append(ops, login)
	}

	fd.run.tally.step(fdSeveralGo)

	return ops, n
}

// readsAt has the reads of the race come once first is at the moment m, where it waits for
// them.
func (fd *frontDoor) readsAt(m *fdMoment, first *op) {
	there := make(chan struct{})
	reached := sync.OnceFunc(func() { close(there) })
	fd.looks = &op{name: first.name, over: there}

	run := first.run
	first.run = func() {
		// It may never come there.
		defer reached()

		run()
	}

	fd.waitsAt(m, func() bool {
		reached()
		fd.letGo("the reads come at a moment of it", fd.looked.Load)

		return fd.looked.Load()
	})
}
