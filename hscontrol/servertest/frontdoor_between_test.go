package servertest

import (
	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
)

// A request looks at a node first, and writes or begins a session later. What is answered
// between the two comes before it: it must look again.

var (
	fdIdleFound = fdMoment{
		name:  "the collector found a node idle and has not locked it",
		point: "unlock",
		calls: []string{
			"(*State).DeleteEphemeralNode(", "(*State).ephemeralDeleteCandidate(",
		},
		early: true,
	}
	fdTagsRead = fdMoment{
		name:  "the tags of a node are read to be given and it is not locked",
		point: "state: snapshot read",
		calls: []string{"(*State).setNodeTags("},
		early: true,
	}
	fdMapKeyRead = fdMoment{
		name:  "a map request is let in by its node key",
		point: "state: snapshot read",
		calls: []string{
			"(*noiseServer).PollNetMapHandler(", "(*State).GetNodeByNodeKey(",
		},
		early: true,
	}
)

// fdComesBack is the client of an ephemeral node that comes back as the collector goes for
// the node: one of the two wins, and no client is served whose node then goes.
const fdComesBack = "a client comes back as its node is collected"

// comesBack draws such a race.
func (fd *frontDoor) comesBack(at string) ([]*op, policymodel.Node) {
	if !fd.patient || !fd.comes(12, fdComesBack) {
		return nil, policymodel.Node{}
	}

	n, ok := fd.pick("comes back", func(n policymodel.Node, nd *fdNode) bool {
		return nd.Ephemeral && n.Deadline.IsZero() && fd.keeps(n)
	})
	if !ok {
		return nil, n
	}

	if fd.nodes[n.ID].tc.Polling() {
		fd.setOnline(at, "end", policymodel.SetOnline{ID: n.ID, Online: false})
		fd.quiet(at)
		fd.model()
	}

	n, ok = fd.w.Topology.Node(n.ID)
	if !ok || fd.nodes[n.ID].tc.Polling() {
		return nil, n
	}

	goes := fd.collectorOp(n, new(true))
	back := fd.reconnectOp(n.ID, fd.nodes[n.ID].tc, fd.keys[n.ID].node)
	back.machine, back.node = n.Machine(), n.ID

	if uniform(fd.t, 4, "at whichever moment") > 0 {
		fd.comesAt(&fdIdleFound, goes, back, back.isOver)
	}

	fd.run.tally.step(fdComesBack)

	return []*op{goes, back}, n
}

// fdKeyLeaves is a map request that a login of the same node overtakes, which gives the node
// another node key.
const fdKeyLeaves = "a login overtakes a map request"

// keyLeaves draws such a race.
func (fd *frontDoor) keyLeaves(at string) ([]*op, policymodel.Node) {
	if !fd.comes(12, fdKeyLeaves) {
		return nil, policymodel.Node{}
	}

	n, ok := fd.pick("is overtaken", func(n policymodel.Node, _ *fdNode) bool {
		_, owned := fd.w.Topology.User(n.User)

		return owned && !n.Tagged() && fd.keeps(n)
	})
	if !ok {
		return nil, n
	}

	u, _ := fd.w.Topology.User(n.User)
	tc, k := fd.nodes[n.ID].tc, fd.keys[n.ID].node

	// It may take time, and the collector the node.
	login := fd.sureLogin(at, n, u).op
	if fd.collectible(n.ID) {
		return nil, n
	}

	asks := fd.reportOp(n.ID, tc, k)
	if uniform(fd.t, 3, "it reports") > 0 {
		asks = fd.reconnectOp(n.ID, tc, k)
	}

	for _, o := range []*op{asks, login} {
		o.machine, o.node = n.Machine(), n.ID
	}

	if uniform(fd.t, 4, "at whichever moment") > 0 {
		fd.comesAt(&fdMapKeyRead, asks, login, login.isOver)
	}

	fd.run.tally.step(fdKeyLeaves + ": " + asks.name)

	return []*op{asks, login}, n
}
