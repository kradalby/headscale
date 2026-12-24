package state

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// ErrDeviceUnsure is a decision on a device that was not taken, as the database
// may have a login or an earlier decision that the server does not know yet.
var ErrDeviceUnsure = errors.New(
	"a login or an approval of the device may be stored and is not read yet; " +
		"nothing was decided, try again",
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

	// A node whose insert is still on its way would miss the decision.
	if _, lost := s.lostJoins.Load(node.MachineKey()); lost {
		return types.NodeView{}, ErrDeviceUnsure
	}

	// The row is stored before memory has the decision. Every other write that
	// checks a revision holds this from the check until its own is visible.
	unlock, err := s.lockRow(id)
	if err != nil {
		return types.NodeView{}, fmt.Errorf("%w: %w", ErrDeviceUnsure, err)
	}
	defer unlock()

	node, ok = s.GetNodeByID(id)
	if !ok {
		return types.NodeView{}, nodeWriteRefused(id, ErrNodeNotFound)
	}

	if revision != "" && node.Revision() != revision {
		return types.NodeView{}, ErrNodeRevisionChanged
	}

	profiles, err := hsdb.Write(s.db.DB, func(tx *gorm.DB) ([]types.NodeID, error) {
		return hsdb.SetDeviceApproved(tx, node.MachineKey(), id, approved)
	})
	if err != nil {
		s.deviceWriteEnded(node.MachineKey(), id, nil, err)

		return types.NodeView{}, err
	}

	// The last of them was deleted since.
	if len(profiles) == 0 {
		return types.NodeView{}, nodeWriteRefused(id, ErrNodeNotFound)
	}

	changed := s.publishApproval(profiles, approved)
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
// pre-approved key. It returns the profiles that memory must then have so too.
func (s *State) admit(tx *gorm.DB, node *types.Node) ([]types.NodeID, error) {
	node.Approved = true

	return hsdb.SetDeviceApproved(tx, node.MachineKey, node.ID, true)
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

// publishApproval gives memory a committed decision, in one revision, and
// returns the nodes it was new to. The rows can have it before memory does:
// the outcome of the write that stored it may have stayed unknown.
func (s *State) publishApproval(ids []types.NodeID, approved bool) []types.NodeID {
	updates := s.approvalUpdates(ids, approved)
	s.world.UpdateNodes(updates)

	return slices.Sorted(maps.Keys(updates))
}

// approvalUpdates are the edits of ids that give memory a decision it lacks.
func (s *State) approvalUpdates(
	ids []types.NodeID,
	approved bool,
) map[types.NodeID]UpdateNodeFunc {
	snap := s.Snapshot()
	updates := make(map[types.NodeID]UpdateNodeFunc, len(ids))

	for _, id := range ids {
		if node, ok := snap.GetNode(id); ok && node.Approved() != approved {
			updates[id] = func(n *types.Node) { n.Approved = approved }
		}
	}

	return updates
}
