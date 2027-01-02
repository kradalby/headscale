package state

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"github.com/juanfont/headscale/hscontrol/graph"
	"github.com/juanfont/headscale/hscontrol/types"
)

var errOutOfDomain = errors.New("a node State would not admit")

// nodeDomain, in a test binary, holds every node a commit writes to what
// State admits: an address, tags or a user but not both, and addresses no
// other node holds. A test that draws a node production refuses then
// fails at its write, whichever test drew it, instead of serving output
// every oracle downstream must learn to tolerate. Outside test binaries
// it is nil and checks nothing.
type nodeDomain struct {
	// holders maps each address of at to its node.
	holders map[netip.Addr]types.NodeID
	at      *nodeMap
}

func newNodeDomain() *nodeDomain {
	if !testing.Testing() {
		return nil
	}

	return &nodeDomain{}
}

// admit checks the nodes that differ between prev and next, prev nil
// meaning none, and on success indexes next.
func (d *nodeDomain) admit(prev, next *nodeMap) error {
	if d == nil {
		return nil
	}

	// A write that bypassed admit leaves the index behind: rebuild it.
	if d.holders == nil || d.at != prev {
		d.holders = map[netip.Addr]types.NodeID{}

		for id, n := range prev.All() {
			for _, a := range n.IPs() {
				d.holders[a] = id
			}
		}
	}

	var ids []types.NodeID

	if prev == nil {
		for id := range next.All() {
			ids = append(ids, id)
		}
	} else {
		ids = graph.Changes(prev, next)
	}

	holders := d.holders
	d.holders, d.at = nil, nil

	for _, id := range ids {
		if n, ok := prev.Get(id); ok {
			for _, a := range n.IPs() {
				if holders[a] == id {
					delete(holders, a)
				}
			}
		}
	}

	for _, id := range ids {
		n, ok := next.Get(id)
		if !ok {
			continue
		}

		switch {
		case len(n.IPs()) == 0:
			return fmt.Errorf("%w: n%d has no address", errOutOfDomain, id)
		case n.IsTagged() && n.UserID != nil:
			return fmt.Errorf(
				"%w: n%d is tagged %v and owned by user %d",
				errOutOfDomain,
				id,
				n.Tags,
				*n.UserID,
			)
		case !n.IsTagged() && n.UserID == nil:
			return fmt.Errorf("%w: n%d has neither tags nor a user", errOutOfDomain, id)
		}

		for _, a := range n.IPs() {
			if h, held := holders[a]; held && h != id {
				return fmt.Errorf(
					"%w: n%d and n%d both hold %s",
					errOutOfDomain,
					h,
					id,
					a,
				)
			}

			holders[a] = id
		}
	}

	d.holders, d.at = holders, next

	return nil
}
