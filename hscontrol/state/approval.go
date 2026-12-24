package state

import (
	"errors"
	"maps"
	"slices"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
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

	profiles, err := hsdb.Write(s.db.DB, func(tx *gorm.DB) ([]types.NodeID, error) {
		return hsdb.SetDeviceApproved(tx, node.MachineKey(), id, approved)
	})
	if err != nil {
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

// admit decides the approval of node inside its registration transaction
// and returns the profiles of the device that change with it.
// approve is an explicit approval: an administrator's registration or a
// pre-approved key. Without one a known device keeps its decision and a new
// one waits when device approval is on.
func (s *State) admit(
	tx *gorm.DB,
	node *types.Node,
	approve bool,
) ([]types.NodeID, error) {
	if approve {
		node.Approved = true

		return hsdb.SetDeviceApproved(tx, node.MachineKey, node.ID, true)
	}

	approved, known, err := hsdb.DeviceApproved(tx, node.MachineKey)
	if err != nil {
		return nil, err
	}

	node.Approved = approved
	if !known {
		node.Approved = !s.DeviceApproval()
	}

	return nil, nil
}

// publishApproval gives memory a committed decision, in one revision, and
// returns the nodes it was new to. The rows can have it before memory does:
// the outcome of the write that stored it may have stayed unknown.
func (s *State) publishApproval(ids []types.NodeID, approved bool) []types.NodeID {
	snap := s.Snapshot()
	updates := make(map[types.NodeID]UpdateNodeFunc, len(ids))

	for _, id := range ids {
		if node, ok := snap.GetNode(id); ok && node.Approved() != approved {
			updates[id] = func(n *types.Node) { n.Approved = approved }
		}
	}

	s.world.UpdateNodes(updates)

	return slices.Sorted(maps.Keys(updates))
}

// publishAdmitted publishes the approval a login gave the other profiles of
// its device, where err is what the login's write returned. A node deleted
// between the commit and its publish leaves them approved in the database;
// any other error rolled the approval back.
func (s *State) publishAdmitted(siblings []types.NodeID, err error) {
	if err == nil || errors.Is(err, ErrNodeNotInNodeStore) {
		s.publishApproval(siblings, true)
	}
}
