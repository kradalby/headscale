package servertest

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
)

// The tags that a device has may be given to it again, in any order, and that changes
// nothing, also of one that has expired and when the policy has lost a tag of them. Any
// other tags must all be the policy's (node-tags-gone capture).

// fdTagsBy is who writes the tags of a device, and through which API.
type fdTagsBy struct {
	name string
	// lost is the answer when the policy does not have a tag of those asked.
	lost int
	// held are the tags of an OAuth client, whose token it then is.
	token bool
	held  []int
}

// tagsBy draws who writes the tags of node id.
func (fd *frontDoor) tagsBy(id types.NodeID) fdTagsBy {
	by := []fdTagsBy{
		{name: "v1", lost: http.StatusBadRequest},
		{name: "v0", lost: http.StatusUnprocessableEntity},
		{name: "v2", lost: http.StatusBadRequest},
		{name: "v2 by a token", lost: http.StatusBadRequest, token: true},
	}[uniform(fd.t, 4, "who gives the tags")]
	if by.token {
		by.held = fd.tagHolder(id)
	}

	return by
}

// gives is by's write of tags onto node id.
func (fd *frontDoor) gives(by fdTagsBy, id types.NodeID, tags []int) func() error {
	body := map[string]any{"tags": tagNames(tags)}
	v2 := fmt.Sprintf("/api/v2/device/%d/tags", id)

	send := func(bearer string) func() error {
		return func() error {
			return fd.apiBearer(bearer, fdTags, http.MethodPost, v2, body, "", false, nil)
		}
	}

	switch {
	case by.token:
		return send(fd.tagToken(by.held))
	case by.name == "v2":
		return send(fd.apiKey)
	case by.name == "v0":
		return func() error {
			return fd.send(http.MethodPut, fmt.Sprintf(v0Nodes+"%d/tags", id), body, nil)
		}
	}

	return func() error {
		return fd.send(
			http.MethodPost,
			fmt.Sprintf("/api/v1/node/%d/tags", id),
			body,
			nil,
		)
	}
}

// takesTags is what by is answered that gives node id the tags.
func (fd *frontDoor) takesTags(by fdTagsBy, id types.NodeID, tags []int) int {
	n, _ := fd.w.Topology.Node(id)

	switch {
	case by.token && fd.v2TagsRefused(id, by.held, tags) != "":
		return http.StatusBadRequest
	case sameTags(tags, n.Tags) ||
		!slices.ContainsFunc(tags, func(t int) bool { return !fd.w.Policy.DefinesTag(t) }):
		return http.StatusOK
	}

	return by.lost
}

// refusesTags reports whether by is refused the tags for what they are, also where node id
// is gone: v0 looks at them first, the others for the node.
func (fd *frontDoor) refusesTags(by fdTagsBy, id types.NodeID, tags []int) bool {
	return fd.nodes[id] != nil || by.name == "v0" &&
		slices.ContainsFunc(tags, func(t int) bool { return !fd.w.Policy.DefinesTag(t) })
}

// TestV0LooksAtTagsBeforeTheNode: a node that is gone is a 404 all the same if the policy
// has each tag.
func TestV0LooksAtTagsBeforeTheNode(t *testing.T) {
	const there, gone types.NodeID = 1, 2

	fd := &frontDoor{nodes: map[types.NodeID]*fdNode{there: {}}}
	fd.w = fd.w.Apply(policymodel.SetTagOwners{Tag: 0, Defined: true})
	require.True(t, fd.w.Policy.DefinesTag(0))
	require.False(t, fd.w.Policy.DefinesTag(1))

	for _, by := range []string{"v0", "v1", "v2"} {
		assert.True(t, fd.refusesTags(fdTagsBy{name: by}, there, []int{1}), by)
		assert.False(t, fd.refusesTags(fdTagsBy{name: by}, gone, []int{0}), by)
		assert.Equal(
			t,
			by == "v0",
			fd.refusesTags(fdTagsBy{name: by}, gone, []int{0, 1}),
			by,
		)
	}
}

// tagsAgain draws a write of the tags that n has, seldom with one of them twice.
func (fd *frontDoor) tagsAgain(n policymodel.Node) []int {
	tags := slices.Clone(n.Tags)
	if rapid.Bool().Draw(fd.t, "the other way round") {
		slices.Reverse(tags)
	}

	if uniform(fd.t, 4, "one of them twice") == 0 {
		tags = append(tags, tags[0])
	}

	return tags
}

// tagsOp gives node id the tags.
func (fd *frontDoor) tagsOp(id types.NodeID, tags []int) *op {
	by := fd.tagsBy(id)
	present := func(m *frontDoor) bool { return m.nodes[id] != nil }

	var o *op

	o = fd.admin(fdTags, fd.gives(by, id, tags), func(m *frontDoor) bool {
		return present(m) && m.takesTags(by, id, tags) == http.StatusOK
	}, func(m *frontDoor, _ statemodel.Window) {
		was, _ := m.w.Topology.Node(id)
		if sameTags(was.Tags, tags) {
			m.counts("the tags it has in a race")

			return
		}

		m.retagged = append(slices.Clone(m.retagged), fdRetagged{was: was, by: o})
		m.refusal(id, false, refusedTagged)
		m.editModel(policymodel.Retag{
			ID: id, Tags: slices.Compact(slices.Sorted(slices.Values(tags))),
		})
	}, refusal{func(m *frontDoor) bool {
		return m.refusesTags(by, id, tags)
	}, by.lost}).stores(fd, id)

	if by.name == "v1" {
		// As main's v1 does, and so v1's contract: it answers 400 for any error of the
		// write, also of a node deleted under it.
		o.orAnswers(func(status int, msg string) bool {
			return status == http.StatusBadRequest &&
				(strings.Contains(msg, "node not found") ||
					strings.Contains(msg, "node no longer exists"))
		}, func(m *frontDoor) bool { return !present(m) })
	}

	return o
}

// losesTag draws a device and the edit that takes a tag that it has from the policy, false
// if there is none.
func (fd *frontDoor) losesTag() (policymodel.Node, policymodel.Edit, bool) {
	var (
		edits []policymodel.Edit
		nodes []policymodel.Node
	)

	for _, n := range fd.w.Topology.Nodes {
		for _, t := range n.Tags {
			// One that a rule names stays.
			e := policymodel.SetTagOwners{Tag: t}
			if fd.w.Policy.DefinesTag(t) && !fd.w.Apply(e).Policy.DefinesTag(t) &&
				fd.writable(e) {
				edits, nodes = append(edits, e), append(nodes, n)
			}
		}
	}

	if len(edits) == 0 {
		return policymodel.Node{}, nil, false
	}

	i := uniform(fd.t, len(edits), "the lost tag")

	return nodes[i], edits[i], true
}

// hasLostTag reports whether the policy lost a tag that n has.
func (fd *frontDoor) hasLostTag(n policymodel.Node) bool {
	return slices.ContainsFunc(
		n.Tags, func(t int) bool { return !fd.w.Policy.DefinesTag(t) },
	)
}

// hasTags picks a node with a tag that the policy lost, or any tagged one.
func (fd *frontDoor) hasTags() (policymodel.Node, bool) {
	n, ok := fd.pick("has a lost tag", func(n policymodel.Node, _ *fdNode) bool {
		return fd.hasLostTag(n)
	})
	if ok {
		return n, true
	}

	return fd.pick("has tags", func(n policymodel.Node, _ *fdNode) bool {
		return n.Tagged()
	})
}

// fdTagsAgain is a device that is given the tags it has while the policy loses one of them,
// or somebody gives it others.
const fdTagsAgain = "tags are given again beside another write"

// tagsMeet draws such a race.
func (fd *frontDoor) tagsMeet(at string) ([]*op, policymodel.Node) {
	if !fd.comes(10, fdTagsAgain) {
		return nil, policymodel.Node{}
	}

	n, e, ok := fd.losesTag()

	var other *op

	policy := uniform(fd.t, 3, "the policy loses the tag") == 0

	switch {
	case ok && policy:
		other = fd.policyWrite(fd.w.Apply(e).Policy)
	case ok:
		// Without the lost one it has other tags, and may not have this one again.
		fd.edit(at, e, nil)
		fd.settle(at)
		fd.model()

		n, ok = fd.w.Topology.Node(n.ID)
		t, defined := fd.definedTag()

		if !ok || !defined {
			return nil, n
		}

		other = fd.tagsOp(n.ID, []int{t})
		other.machine, other.node = n.Machine(), n.ID
	default:
		n, ok = fd.hasTags()
		if !ok {
			return nil, n
		}

		t, defined := fd.definedTag()
		if !defined || uniform(fd.t, 4, "another's tag is any") == 0 {
			t = uniform(fd.t, len(policymodel.Tags), "another's tag")
		}

		other = fd.tagsOp(n.ID, []int{t})
		other.machine, other.node = n.Machine(), n.ID
	}

	again := fd.tagsOp(n.ID, fd.tagsAgain(n))
	again.machine, again.node = n.Machine(), n.ID

	if uniform(fd.t, 4, "at whichever moment") > 0 {
		fd.comesAt(&fdTagsRead, again, other, other.isOver)
	}

	fd.run.tally.step(fdTagsAgain + ": " + other.name)

	return []*op{again, other}, n
}

// givesTagsAgain gives a device the tags that it has, often once the policy has lost one,
// and others that are refused. None of it changes a thing or wakes a client.
func (fd *frontDoor) givesTagsAgain(at string) {
	fd.model()

	if uniform(fd.t, 4, "tags are given again") > 0 {
		return
	}

	if !slices.ContainsFunc(fd.w.Topology.Nodes, fd.hasLostTag) &&
		rapid.Bool().Draw(fd.t, "the policy loses one") {
		if _, e, can := fd.losesTag(); can {
			fd.edit(at, e, nil)
			fd.settle(at)
		}
	}

	n, ok := fd.hasTags()
	if !ok {
		return
	}

	was, _ := fd.srv.State().GetNodeByID(n.ID)
	rev := fd.srv.State().Snapshot().Rev()

	for range rapid.IntRange(1, 3).Draw(fd.t, "gifts") {
		by, tags := fd.tagsBy(n.ID), fd.tagsAgain(n)
		if uniform(fd.t, 3, "with another") == 0 {
			tags = append(tags, uniform(fd.t, len(policymodel.Tags), "another tag"))
		}

		want := fd.takesTags(by, n.ID, tags)

		// Another set of tags is another step's.
		if want == http.StatusOK &&
			!sameTags(slices.Compact(slices.Sorted(slices.Values(tags))), n.Tags) {
			continue
		}

		fd.givesOnce(at, by, n, tags, want)
	}

	now, _ := fd.srv.State().GetNodeByID(n.ID)
	if d := policymodel.JSON(now.AsStruct()); d != policymodel.JSON(was.AsStruct()) {
		fd.t.Fatalf(
			"%s: n%d was given its own tags, and is %s, not %s",
			at,
			n.ID,
			d,
			policymodel.JSON(was.AsStruct()),
		)
	}

	if now := fd.srv.State().Snapshot().Rev(); now != rev {
		fd.t.Fatalf(
			"%s: n%d was given its own tags in %d commits, want none",
			at,
			n.ID,
			now-rev,
		)
	}
}

// givesOnce has by give n the tags, and holds the answer to want.
func (fd *frontDoor) givesOnce(
	at string,
	by fdTagsBy,
	n policymodel.Node,
	tags []int,
	want int,
) {
	err := fd.gives(by, n.ID, tags)()

	got, says := http.StatusOK, ""
	if r, ok := errors.AsType[*fdRefusalError](err); ok {
		got, says = r.status, string(r.msg)
	} else if err != nil {
		fd.t.Fatalf("%s: tags %v onto n%d: %v", at, tagNames(tags), n.ID, err)
	}

	why := ""
	if by.token {
		why = fd.v2TagsRefused(n.ID, by.held, tags)
	}

	if got != want || !strings.Contains(says, why) {
		fd.t.Fatalf(
			"%s: tags %v onto n%d, which has %v, through %s holding %v: %d %s, want %d %s",
			at,
			tagNames(tags),
			n.ID,
			tagNames(n.Tags),
			by.name,
			tagNames(by.held),
			got,
			says,
			want,
			why,
		)
	}

	lost := slices.ContainsFunc(
		n.Tags, func(t int) bool { return !fd.w.Policy.DefinesTag(t) },
	)
	fd.run.tally.step(fmt.Sprintf(
		"tags given again through %s: %d, one lost %t, its own %t",
		by.name,
		got,
		lost,
		sameTags(tags, n.Tags),
	))
}
