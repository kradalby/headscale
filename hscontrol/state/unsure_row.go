package state

import (
	"errors"
	"fmt"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"tailscale.com/types/key"
)

// lockRow takes the lock of node id's row, and first gives memory what the row
// holds if a login or a decision on it ended unknown ([hsdb.ErrCommitUnknown]). A write of the
// node as memory has it could otherwise put the old node key back beside what
// else that login stored. While the row cannot be read the node takes no write,
// neither to its row nor in memory, where the login would undo it later.
func (s *State) lockRow(id types.NodeID) (func(), error) {
	unlock := s.rows.lock(id)

	if s.rowUnsure(id) {
		err := s.settleRow(id)
		if err != nil {
			unlock()

			return nil, fmt.Errorf(
				"%w: a login or an approval may be stored, and the row cannot be read: %w",
				hsdb.ErrCommitUnknown,
				err,
			)
		}
	}

	return unlock, nil
}

// deviceWriteEnded marks the rows of machine, and of node id if it is not 0, as
// unsure when err, the end of a login or a decision on the device, says that it
// may be stored. Every profile is marked: one can be deleted while the others
// still lack the decision. The caller holds the registration lock of machine.
func (s *State) deviceWriteEnded(
	machine key.MachinePublic,
	id types.NodeID,
	err error,
) {
	if !errors.Is(err, hsdb.ErrCommitUnknown) {
		return
	}

	if id != 0 {
		s.unsureRows.Store(id, struct{}{})
	}

	for _, profile := range s.Snapshot().profiles(machine) {
		s.unsureRows.Store(profile, struct{}{})
	}
}

// settleDevice gives memory what the unsure rows of machine hold, for a login
// that inherits from them. The caller holds the registration lock of machine,
// and no lock of a row or a node key.
func (s *State) settleDevice(machine key.MachinePublic) error {
	for _, profile := range s.Snapshot().profiles(machine) {
		err := s.settleIfUnsure(profile)
		if err != nil {
			return err
		}
	}

	return nil
}

// settleIfUnsure gives memory what the row of node id holds if that is unsure:
// for a caller that decides on the node before it takes the row. The caller
// holds no row lock.
func (s *State) settleIfUnsure(id types.NodeID) error {
	if !s.rowUnsure(id) {
		return nil
	}

	unlock, err := s.lockRow(id)
	if err != nil {
		return err
	}

	unlock()

	return nil
}

// rowUnsure reports whether the row of node id may hold a login or a
// decision that memory lacks.
func (s *State) rowUnsure(id types.NodeID) bool {
	_, unsure := s.unsureRows.Load(id)

	return unsure
}

// settleRow gives memory the login that the row of node id holds, if it has one,
// and the approval that it gave the device. The rows stay locked in the database
// until memory has them: this waits for a login that is still being stored, and
// keeps a later decision on the device after it.
func (s *State) settleRow(id types.NodeID) error {
	node, ok := s.GetNodeByID(id)
	if !ok {
		s.unsureRows.Delete(id)

		return nil
	}

	return s.db.Write(func(tx *gorm.DB) error {
		var profiles []types.NodeID

		err := tx.Model(&types.Node{}).Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("machine_key = ?", node.MachineKey().String()).
			Order("id").
			Pluck("id", &profiles).Error
		if err != nil {
			return err
		}

		updates := make(map[types.NodeID]UpdateNodeFunc, len(profiles))

		for _, profile := range profiles {
			row, err := hsdb.GetNodeByID(tx, profile)
			if err != nil {
				return err
			}

			updates[profile] = func(n *types.Node) {
				n.Approved = row.Approved
				if profile == id && n.NodeKey != row.NodeKey {
					adoptLogin(n, row)
				}
			}
		}

		s.world.UpdateNodes(updates)
		s.unsureRows.Delete(id)

		return nil
	})
}

// adoptLogin gives n what a login writes, as row holds it. The client's reports
// stay as memory has them.
func adoptLogin(n, row *types.Node) {
	n.NodeKey = row.NodeKey
	n.RegisterMethod = row.RegisterMethod
	n.Tags, n.UserID, n.User = row.Tags, row.UserID, row.User
	n.AuthKeyID, n.AuthKey = row.AuthKeyID, row.AuthKey
	n.CreatedByUserID = row.CreatedByUserID
	n.Expiry, n.KeyExpiryDisabled = row.Expiry, row.KeyExpiryDisabled
	n.Hostname, n.GivenName = row.Hostname, row.GivenName
	n.ApprovedRoutes, n.AutoApprovedRoutes = row.ApprovedRoutes, row.AutoApprovedRoutes
	n.IsOnline = new(n.ShouldBeOnline())
}
