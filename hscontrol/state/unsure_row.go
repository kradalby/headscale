package state

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/cenkalti/backoff/v5"
	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"tailscale.com/types/key"
	"tailscale.com/util/dnsname"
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

// lostLogin is a login that replaced prior by candidate, and whose row may hold
// it. Nil in its place stands for a decision on the device alone.
type lostLogin struct {
	prior, candidate *types.Node
}

// deviceWriteEnded marks the rows of machine, and of node id if it is not 0, as
// unsure when err, the end of a login or a decision on the device, says that it
// may be stored. login is what was to be stored in the row of id, nil for only
// a decision. Every profile is marked: one can be deleted while the others
// still lack the decision. The caller holds the registration lock of machine.
func (s *State) deviceWriteEnded(
	machine key.MachinePublic,
	id types.NodeID,
	login *lostLogin,
	err error,
) {
	if !errors.Is(err, hsdb.ErrCommitUnknown) {
		return
	}

	if id != 0 {
		s.unsureRows.LoadOrStore(id, login)
	}

	for _, profile := range s.Snapshot().profiles(machine) {
		s.unsureRows.LoadOrStore(profile, nil)
	}

	// The login may have created its user (OIDC), which the policy must see.
	s.policyUsersStale.Store(true)
	s.learnLater(machine)
}

// joinEnded is [State.deviceWriteEnded] for the insert of node.
func (s *State) joinEnded(node *types.Node, err error) {
	if errors.Is(err, hsdb.ErrCommitUnknown) {
		s.lostJoins.Store(node.MachineKey, node)
	}

	s.deviceWriteEnded(node.MachineKey, 0, nil, err)
}

// learnLater reads what the database holds of machine as soon as it answers, so
// that a device whose client does not come back is known too.
func (s *State) learnLater(machine key.MachinePublic) {
	if _, running := s.learning.LoadOrStore(machine, struct{}{}); running {
		return
	}

	go func() {
		wait := backoff.NewExponentialBackOff()
		wait.MaxInterval = maxLearnInterval

		// Fails only when the State closes.
		_, _ = backoff.Retry(
			s.closing,
			func() (struct{}, error) {
				// Without the locks of learn: writes of the policy and of users
				// queue behind those, and every login behind them.
				err := s.askDevice(machine)
				if err != nil {
					return struct{}{}, err
				}

				return struct{}{}, s.learn(machine)
			},
			backoff.WithBackOff(wait),
			backoff.WithMaxElapsedTime(0),
		)
	}()
}

// maxLearnInterval bounds how long after the database is back
// [State.learnLater] asks it.
const maxLearnInterval = 10 * time.Second

// maxRowWait bounds how long a read of an unsure row waits for its lock, which
// a login may still hold whose connection broke. The caller can hold locks that
// every login needs.
const maxRowWait = 500 * time.Millisecond

// readRows runs fn, which locks rows, in a transaction. If a lock is not free
// within [maxRowWait] the rows cannot be read.
func (s *State) readRows(fn func(tx *gorm.DB) error) error {
	return s.db.Write(func(tx *gorm.DB) error {
		if tx.Name() == "postgres" {
			err := tx.Exec(
				"SELECT set_config('lock_timeout', ?, true)",
				strconv.FormatInt(maxRowWait.Milliseconds(), 10),
			).Error
			if err != nil {
				return err
			}
		}

		return fn(tx)
	})
}

// askDevice reports whether the database can be read for what is unsure of
// machine. The caller needs no lock.
func (s *State) askDevice(machine key.MachinePublic) error {
	return s.readRows(func(tx *gorm.DB) error {
		if lost, ok := s.lostJoins.Load(machine); ok {
			_, err := joinStored(tx, lost.ID)
			if err != nil {
				return err
			}
		}

		_, err := lockDevice(tx, machine)

		return err
	})
}

func (s *State) learn(machine key.MachinePublic) error {
	defer s.lockRegistration(machine)()

	s.policyMu.RLock()
	defer s.policyMu.RUnlock()

	s.ownersMu.RLock()
	defer s.ownersMu.RUnlock()

	err := s.settleDevice(machine)
	if err != nil {
		return err
	}

	// Only a holder of the registration lock makes a row of the device unsure.
	s.learning.Delete(machine)

	return nil
}

// settleDevice gives memory what the database holds of machine where that is
// unsure, for a login that chooses among its nodes and inherits from them. The
// caller holds the registration lock of machine and ownersMu, and no lock of a
// row or a node key.
func (s *State) settleDevice(machine key.MachinePublic) error {
	err := s.settleJoin(machine)
	if err != nil {
		return err
	}

	for _, profile := range s.Snapshot().profiles(machine) {
		err := s.settleIfUnsure(profile)
		if err != nil {
			return err
		}
	}

	return nil
}

// settleJoin gives memory the node of machine whose insert ended unknown, or
// frees its addresses if it was not stored.
func (s *State) settleJoin(machine key.MachinePublic) error {
	lost, ok := s.lostJoins.Load(machine)
	if !ok {
		return nil
	}

	var row *types.Node

	err := s.readRows(func(tx *gorm.DB) error {
		stored, err := joinStored(tx, lost.ID)
		if err != nil || !stored {
			return err
		}

		rows, err := lockDevice(tx, machine)
		if err != nil {
			return err
		}

		updates := make(map[types.NodeID]UpdateNodeFunc, len(rows))

		for _, r := range rows {
			if r.ID == lost.ID {
				row = r
			} else {
				updates[r.ID] = func(n *types.Node) { n.Approved = r.Approved }
			}
		}

		if row == nil {
			return gorm.ErrRecordNotFound
		}

		node := *row
		node.IsOnline = new(false)
		s.world.PutNewNode(
			node,
			updates,
			// The row has the decision on the device.
			s.decideAgain(dnsname.SanitizeHostname(row.Hostname), nil, true),
		)

		return nil
	})
	// Once memory has the node, only the end of the reads can fail.
	if err != nil && row == nil {
		return fmt.Errorf(
			"%w: a new node may be stored, and its row cannot be read: %w",
			hsdb.ErrCommitUnknown,
			err,
		)
	}

	s.lostJoins.Delete(machine)

	if row == nil {
		s.ipAlloc.FreeIPs(lost.IPs())

		return nil
	}

	unlock, err := s.lockRow(row.ID)
	if err != nil {
		return err
	}
	defer unlock()

	node, ok := s.GetNodeByID(row.ID)
	if !ok {
		return nil
	}

	_, err = s.storeSettled(node, row)
	if errors.Is(err, ErrNodeNotInNodeStore) {
		// Deleted since.
		return nil
	}

	return err
}

// joinStored reports whether the insert of node id is stored. Reading does not
// see one whose COMMIT is still on its way; an insert of the same ID waits for
// it, and is taken back. No other node can have the ID, then or later: it came
// from the sequence, which gives out no value twice, also when the transaction
// that took it is rolled back.
func joinStored(tx *gorm.DB, id types.NodeID) (bool, error) {
	free := tx.Exec("INSERT INTO nodes (id) VALUES (?) ON CONFLICT DO NOTHING", id)
	if free.Error != nil {
		return false, free.Error
	}

	if free.RowsAffected == 0 {
		return true, nil
	}

	return false, tx.Exec("DELETE FROM nodes WHERE id = ?", id).Error
}

// lockDevice returns the nodes of machine as stored. Their rows stay locked
// until the end of tx.
func lockDevice(tx *gorm.DB, machine key.MachinePublic) ([]*types.Node, error) {
	var ids []types.NodeID

	err := tx.Model(&types.Node{}).Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("machine_key = ?", machine.String()).
		Order("id").
		Pluck("id", &ids).Error
	if err != nil {
		return nil, err
	}

	nodes := make([]*types.Node, 0, len(ids))

	for _, id := range ids {
		node, err := hsdb.GetNodeByID(tx, id)
		if err != nil {
			return nil, err
		}

		nodes = append(nodes, node)
	}

	return nodes, nil
}

// nodeKeyTaken reports whether a node of another machine has nodeKey, or may
// have it by a login whose outcome is unknown.
func (s *State) nodeKeyTaken(nodeKey key.NodePublic, machine key.MachinePublic) bool {
	if n, ok := s.Snapshot().GetNodeByNodeKey(nodeKey); ok && n.MachineKey() != machine {
		return true
	}

	taken := func(n *types.Node) bool {
		return n.NodeKey == nodeKey && n.MachineKey != machine
	}

	for _, node := range s.lostJoins.All() {
		if taken(node) {
			return true
		}
	}

	for _, login := range s.unsureRows.All() {
		if login != nil && taken(login.candidate) {
			return true
		}
	}

	return false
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
// keeps a later decision on the device after it. The caller holds the row lock
// of id.
func (s *State) settleRow(id types.NodeID) error {
	node, ok := s.GetNodeByID(id)
	if !ok {
		s.unsureRows.Delete(id)

		return nil
	}

	login, _ := s.unsureRows.Load(id)

	var stored *types.Node

	err := s.readRows(func(tx *gorm.DB) error {
		rows, err := lockDevice(tx, node.MachineKey())
		if err != nil {
			return err
		}

		updates := make(map[types.NodeID]UpdateNodeFunc, len(rows))

		for _, row := range rows {
			updates[row.ID] = func(n *types.Node) { n.Approved = row.Approved }

			if row.ID != id || !login.storedIn(row) {
				continue
			}

			stored = login.asStored(row)
			adopt := s.registered(login.prior, stored)
			updates[id] = func(n *types.Node) {
				adopt(n)

				// Not merged: the key or the user of either login can be
				// deleted since, which the row knows.
				n.AuthKeyID, n.AuthKey = row.AuthKeyID, row.AuthKey
				n.CreatedByUserID = row.CreatedByUserID
			}
		}

		s.world.UpdateNodes(updates)
		s.unsureRows.Delete(id)

		return nil
	})
	// Once memory has the login, only the end of the reads can fail.
	if stored == nil {
		return err
	}

	node, ok = s.GetNodeByID(id)
	if !ok {
		return nil
	}

	_, err = s.storeSettled(node, stored)
	if errors.Is(err, ErrNodeNotInNodeStore) {
		// Deleted: what waits for this row finds that itself.
		return nil
	}

	return err
}

// storedIn reports whether row holds l. The node key of a login is new. A client
// that restarts keeps its own: then nothing is lost unless what it reported is.
func (l *lostLogin) storedIn(row *types.Node) bool {
	return l != nil && row.NodeKey == l.candidate.NodeKey &&
		(l.candidate.NodeKey != l.prior.NodeKey ||
			row.Hostinfo.Equal(l.candidate.Hostinfo))
}

// asStored is l as row holds it: a user or a key can be deleted since. What
// reports change without a write is as the login found it, not as row has it.
func (l *lostLogin) asStored(row *types.Node) *types.Node {
	node := *row
	node.DiscoKey = l.candidate.DiscoKey
	node.Endpoints = l.candidate.Endpoints
	node.LastSeen = l.candidate.LastSeen

	return &node
}
