package state

import (
	"maps"
	"slices"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
	"tailscale.com/types/key"
)

// DeviceApproval reports whether a new device waits for an administrator.
func (s *State) DeviceApproval() bool {
	return s.deviceApproval.Load()
}

// SetDeviceApprovalForTesting changes the setting of a running server, which
// otherwise reads it once from its configuration.
func (s *State) SetDeviceApprovalForTesting(on bool) {
	s.deviceApproval.Store(on)
}

// SetNodeApproval approves or unapproves the device node id runs on. Every
// profile of the device takes the decision: the row commits first, then
// memory.
func (s *State) SetNodeApproval(
	id types.NodeID,
	revision string,
	approved bool,
) (types.NodeView, error) {
	node, ok := s.GetNodeByID(id)
	if !ok {
		return types.NodeView{}, nodeWriteRefused(id, ErrNodeNotFound)
	}

	// A registration on the device inherits the decision; it sees this one
	// whole or not at all.
	defer s.lockRegistration(node.MachineKey())()

	// The row is stored before memory has the decision. Every other write that
	// checks a revision holds this from the check until its own is visible.
	unlock, err := s.lockRow(id)
	if err != nil {
		return types.NodeView{}, err
	}
	defer unlock()

	node, ok = s.GetNodeByID(id)
	if !ok {
		return types.NodeView{}, nodeWriteRefused(id, ErrNodeNotFound)
	}

	if revision != "" && node.Revision() != revision {
		return types.NodeView{}, ErrNodeRevisionChanged
	}

	_, err = hsdb.Write(s.deviceDB(), func(tx *gorm.DB) ([]types.NodeID, error) {
		return hsdb.SetDeviceApproved(tx, node.MachineKey(), id, approved)
	})
	if err != nil {
		s.deviceWriteEnded(node.MachineKey(), id, nil, err)

		for _, profile := range s.Snapshot().profiles(node.MachineKey()) {
			s.deviceWriteEnded(node.MachineKey(), profile, nil, err)
		}

		return types.NodeView{}, err
	}

	// The decision comes before a deletion that has the row gone and not yet the node.
	changed := s.publishApproval(node, approved)

	// The decision is made whether the rest can be stored or not.
	if s.isBehind(id) {
		_, err = s.persistNodeLocked(node)
		if err != nil {
			log.Warn().Err(err).EmbedObject(node).
				Msg("could not store what the row of a node lacked before its approval")
		}
	}

	if len(changed) == 0 {
		return node, nil
	}

	log.Info().
		EmbedObject(node).
		Bool(zf.NodeApproved, approved).
		Interface(zf.NodeProfiles, changed).
		Msg("device approval changed")

	// Not looked up again: a delete since then takes the node, but not the
	// decision, which the other profiles of the device keep.
	decided := node.AsStruct()
	decided.Approved = approved

	return decided.View(), nil
}

// admit approves node, and the other profiles of its device, inside its
// registration transaction: an administrator registered it, or it came with a
// pre-approved key.
func (s *State) admit(tx *gorm.DB, node *types.Node) error {
	node.Approved = true

	_, err := hsdb.SetDeviceApproved(tx, node.MachineKey, node.ID, true)

	return err
}

// approvedAsNew is the approval of a node that joins the device of profiles
// without one of its own: a known device keeps its decision, and a new one waits
// when device approval is on. nodes is the moment that decides which profiles
// are left. The caller holds the registration lock of the device, which keeps
// its profiles equal and lets no other join them.
func (s *State) approvedAsNew(
	nodes interface {
		Get(id types.NodeID) (*types.Node, bool)
	},
	profiles []types.NodeID,
) bool {
	for _, id := range profiles {
		if n, ok := nodes.Get(id); ok {
			return n.Approved
		}
	}

	return !s.DeviceApproval()
}

// decideAgain is for a new node of the device of profiles that lost its name to
// another node. It gets one made from base, which a delete of a profile can have
// set free, so its approval is of the same moment, unless its login approves it.
func (s *State) decideAgain(
	base string,
	profiles []types.NodeID,
	approves bool,
) func(nodes *nodeEdit, n *types.Node) {
	return func(nodes *nodeEdit, n *types.Node) {
		n.GivenName = uniqueGivenName(nodes, n.ID, base)
		if !approves {
			n.Approved = s.approvedAsNew(nodes, profiles)
		}
	}
}

// publishApproval gives memory a committed decision on the device of node, in one
// revision, and returns the nodes it was new to. The rows can have it before memory does:
// the outcome of the write that stored it may have stayed unknown.
func (s *State) publishApproval(node types.NodeView, approved bool) []types.NodeID {
	updates := s.approvalUpdates(node.MachineKey(), node.ID(), approved)
	s.world.UpdateNodes(updates)

	return slices.Sorted(maps.Keys(updates))
}

// approvalUpdates are the edits that give memory a decision it lacks on the device
// machine, which node id is on. Every node of the device gets it, not those alone whose
// row has it: one that a deletion took the row of is served until it leaves memory. The
// caller holds the registration lock of the device.
func (s *State) approvalUpdates(
	machine key.MachinePublic,
	id types.NodeID,
	approved bool,
) map[types.NodeID]UpdateNodeFunc {
	snap := s.Snapshot()
	updates := make(map[types.NodeID]UpdateNodeFunc)

	// An empty legacy key identifies no device.
	for _, id := range append([]types.NodeID{id}, snap.profiles(machine)...) {
		if node, ok := snap.GetNode(id); ok && node.Approved() != approved {
			updates[id] = func(n *types.Node) { n.Approved = approved }
		}
	}

	return updates
}
