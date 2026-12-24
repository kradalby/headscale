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

// admit approves node, and the other profiles of its device, inside its
// registration transaction: an administrator registered it, or it came with a
// pre-approved key. It returns the profiles that memory must then have so too.
func (s *State) admit(tx *gorm.DB, node *types.Node) ([]types.NodeID, error) {
	node.Approved = true

	return hsdb.SetDeviceApproved(tx, node.MachineKey, node.ID, true)
}

// approvedAsNew is the approval of a node that joins on machine without one of
// its own: a known device keeps its decision, and a new one waits when device
// approval is on. The caller holds the registration lock of machine, which keeps
// its profiles equal.
func (s *State) approvedAsNew(snap *Snapshot, machine key.MachinePublic) bool {
	// An empty legacy key identifies no device.
	if !machine.IsZero() {
		if nodes := snap.GetNodesByMachineKey(machine); len(nodes) > 0 {
			return nodes[0].Approved()
		}
	}

	return !s.DeviceApproval()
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
