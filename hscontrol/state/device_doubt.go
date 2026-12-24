package state

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/cenkalti/backoff/v5"
	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/puzpuzpuz/xsync/v4"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"tailscale.com/types/key"
	"tailscale.com/util/dnsname"
)

// ErrDeviceUnsure is a write of a device that was not done, as the database may
// hold an earlier one that memory lacks.
var ErrDeviceUnsure = errors.New(
	"an earlier write of the device may be stored and is not read yet; " +
		"nothing was changed, try again",
)

// deviceDoubt is what the database may hold of a device though memory lacks it:
// the outcome of a write stayed unknown ([hsdb.ErrCommitUnknown]). Until
// [State.settleDevice] ends it, no row of the device is written: a write of a
// node as memory has it could put the old node key back beside what else a login
// stored. It is never changed, only replaced.
type deviceDoubt struct {
	// join is a new node.
	join *types.Node
	// nodes are the nodes that the write was of, with the login it was, or nil
	// for a deletion or a decision on the device.
	nodes map[types.NodeID]*lostLogin
}

// lostLogin is a login that replaced prior by candidate.
type lostLogin struct {
	prior, candidate *types.Node
}

// deviceWriteEnded starts a doubt of machine when err, the end of a write of its
// node id, says that it may be stored. The caller holds the row of the node, and
// for a login the registration lock.
func (s *State) deviceWriteEnded(
	machine key.MachinePublic,
	id types.NodeID,
	login *lostLogin,
	err error,
) {
	if errors.Is(err, hsdb.ErrCommitUnknown) {
		s.doubt(machine, func(d *deviceDoubt) {
			if d.nodes[id] == nil {
				d.nodes[id] = login
			}
		})
	}
}

// joinEnded is [State.deviceWriteEnded] for the insert of node.
func (s *State) joinEnded(node *types.Node, err error) {
	if errors.Is(err, hsdb.ErrCommitUnknown) {
		s.doubt(node.MachineKey, func(d *deviceDoubt) { d.join = node })
	}
}

// doubt adds to the doubt of machine, and has the database asked as soon as it
// answers, so that a device whose client does not come back is known too.
func (s *State) doubt(machine key.MachinePublic, add func(d *deviceDoubt)) {
	// A lost login may have created its user (OIDC), which the policy must see.
	s.policyUsersStale.Store(true)

	var known bool

	s.doubts.Compute(
		machine,
		func(d *deviceDoubt, ok bool) (*deviceDoubt, xsync.ComputeOp) {
			known = ok
			next := &deviceDoubt{nodes: map[types.NodeID]*lostLogin{}}

			if ok {
				next.join = d.join
				maps.Copy(next.nodes, d.nodes)
			}

			add(next)

			return next, xsync.UpdateOp
		},
	)

	if !known {
		go s.learn(machine)
	}
}

// inDoubt reports whether the database may hold more of node id than memory.
func (s *State) inDoubt(id types.NodeID) bool {
	node, ok := s.GetNodeByID(id)
	if !ok {
		return false
	}

	_, unsure := s.doubts.Load(node.MachineKey())

	return unsure
}

// lockRow takes the lock of node id's row, unless its device is in doubt.
func (s *State) lockRow(id types.NodeID) (func(), error) {
	unlock := s.rows.lock(id)

	if s.inDoubt(id) {
		unlock()

		return nil, ErrDeviceUnsure
	}

	return unlock, nil
}

// maxLearnInterval bounds how long after the database is back [State.learn]
// asks it.
const maxLearnInterval = 10 * time.Second

// learn ends the doubt of machine, however long the database is away.
func (s *State) learn(machine key.MachinePublic) {
	if s.beforeLearn != nil {
		s.beforeLearn()
	}

	wait := backoff.NewExponentialBackOff()
	wait.MaxInterval = maxLearnInterval

	// Fails only when the State closes.
	_, _ = backoff.Retry(
		s.closing,
		func() (struct{}, error) { return struct{}{}, s.tryLearn(machine) },
		backoff.WithBackOff(wait),
		backoff.WithMaxElapsedTime(0),
	)
}

var errLearnPanic = errors.New("reading what the database holds of a device panicked")

func (s *State) tryLearn(machine key.MachinePublic) (err error) {
	// No request handler is above this to do it.
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("%w: %v", errLearnPanic, p)
			log.Error().Err(err).Msg("trying again")
		}
	}()

	doubt, ok := s.doubts.Load(machine)
	if !ok {
		return nil
	}

	// First without the locks below: writes of the policy and of users queue
	// behind those, and every login behind them.
	_, err = s.readDevice(machine, doubt)
	if err != nil {
		return err
	}

	defer s.lockRegistration(machine)()

	s.policyMu.RLock()
	defer s.policyMu.RUnlock()

	s.ownersMu.RLock()
	defer s.ownersMu.RUnlock()

	return s.settleDevice(machine)
}

// settleDevice ends the doubt of machine, if there is one: it gives memory what
// the database holds of the device, in one step. The caller holds the
// registration lock of machine and ownersMu, and no lock of a row or a node key.
func (s *State) settleDevice(machine key.MachinePublic) error {
	doubt, ok := s.doubts.Load(machine)
	if !ok {
		return nil
	}

	rows, err := s.readDevice(machine, doubt)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrDeviceUnsure, err)
	}

	// Nothing writes the rows from here on. A login or a decision needs the
	// registration lock, and any other write is refused.
	var (
		joined  *types.Node
		logins  []*types.Node
		updates = make(map[types.NodeID]UpdateNodeFunc, len(rows))
		gone    = slices.Concat(
			slices.Collect(maps.Keys(doubt.nodes)),
			s.Snapshot().profiles(machine),
		)
	)

	for _, row := range rows {
		gone = slices.DeleteFunc(gone, func(id types.NodeID) bool { return id == row.ID })

		if doubt.join != nil && row.ID == doubt.join.ID {
			joined = row

			continue
		}

		updates[row.ID] = func(n *types.Node) { n.Approved = row.Approved }

		if login := doubt.nodes[row.ID]; login.storedIn(row) {
			stored := login.asStored(row)
			logins = append(logins, stored)
			updates[row.ID] = s.settled(login.prior, stored)
		}
	}

	deleted := s.world.settle(joined, updates, gone, s.decideAgain)

	if doubt.join != nil && joined == nil {
		s.ipAlloc.FreeIPs(doubt.join.IPs())
	}

	// Only now: a check of a node key reads the doubts, then the graph.
	s.doubts.Compute(
		machine,
		func(now *deviceDoubt, _ bool) (*deviceDoubt, xsync.ComputeOp) {
			if now == doubt {
				return nil, xsync.DeleteOp
			}

			// A deletion that was under way before the doubt ended unknown.
			next := &deviceDoubt{nodes: map[types.NodeID]*lostLogin{}}
			for id := range now.nodes {
				next.nodes[id] = nil
			}

			return next, xsync.UpdateOp
		},
	)

	for _, node := range deleted {
		s.finishNodeDeletion(node)
	}

	if joined != nil {
		logins = append(logins, joined)
	}

	for _, stored := range logins {
		s.finishSettled(stored)
	}

	if s.stillInDoubt(machine) {
		return ErrDeviceUnsure
	}

	return nil
}

func (s *State) stillInDoubt(machine key.MachinePublic) bool {
	_, unsure := s.doubts.Load(machine)

	return unsure
}

// finishSettled ends the login that its row holds as stored.
func (s *State) finishSettled(stored *types.Node) {
	defer s.rows.lock(stored.ID)()

	node, ok := s.GetNodeByID(stored.ID)
	if !ok {
		return
	}

	// Fails only for a node that was deleted since.
	_, _ = s.storeSettled(node, stored)
}

// settled is [State.registered] for a login that its row holds as stored.
func (s *State) settled(prior, stored *types.Node) UpdateNodeFunc {
	adopt := s.registered(prior, stored)

	return func(n *types.Node) {
		adopt(n)

		// Not merged: the key or the user of either login can be deleted since,
		// which the row knows.
		n.AuthKeyID, n.AuthKey = stored.AuthKeyID, stored.AuthKey
		n.CreatedByUserID = stored.CreatedByUserID
	}
}

// settle gives the graph what [State.settleDevice] found, in one commit: a
// joined node, if not nil, the updates of others, and the end of those gone. It
// returns the nodes that it took out.
func (w *world) settle(
	joined *types.Node,
	updates map[types.NodeID]UpdateNodeFunc,
	gone []types.NodeID,
	again func(string, []types.NodeID, bool) func(*nodeEdit, *types.Node),
) []types.NodeView {
	var deleted []types.NodeView

	w.update(func(nodes *nodeEdit) {
		// A retried batch runs this again.
		deleted = nil

		for id, fn := range updates {
			nodes.update(id, fn)
		}

		for _, id := range gone {
			if n, ok := nodes.Get(id); ok {
				nodes.Delete(id)

				deleted = append(deleted, n.View())
			}
		}

		if joined != nil {
			node := *joined
			node.IsOnline = new(false)
			// The row has the decision on the device.
			nodes.putNew(
				node,
				again(dnsname.SanitizeHostname(joined.Hostname), nil, true),
			)
		}
	})

	return deleted
}

const (
	// settleTimeout bounds a read of the rows of a device, whose caller can
	// hold locks that every login needs. A database that takes seconds for each
	// answer is still read.
	settleTimeout = 20 * time.Second
	// maxRowWait bounds how long that read waits for a row, which a login may
	// still hold whose connection broke.
	maxRowWait = 500 * time.Millisecond
)

// readDevice returns the rows of machine, and of the nodes in doubt, as every
// write that is still on its way leaves them: it waits for those, and fails if
// that takes too long.
func (s *State) readDevice(
	machine key.MachinePublic,
	doubt *deviceDoubt,
) (types.Nodes, error) {
	ctx, cancel := context.WithTimeout(s.closing, settleTimeout)
	defer cancel()

	return hsdb.Read(
		s.db.DB.WithContext(ctx),
		func(tx *gorm.DB) (types.Nodes, error) {
			if tx.Name() == "postgres" {
				// A stricter limit of the administrator stays.
				limit := maxRowWait.Milliseconds()

				err := tx.Exec(
					"SELECT set_config('lock_timeout', ?, true) FROM pg_settings "+
						"WHERE CASE WHEN name = 'lock_timeout' "+
						"THEN setting::int NOT BETWEEN 1 AND ? ELSE false END",
					strconv.FormatInt(limit, 10),
					limit,
				).Error
				if err != nil {
					return nil, err
				}
			}

			// Reading does not see an insert whose COMMIT is still on its way. One
			// of the same ID waits for it, and is rolled back. No other node can
			// have the ID, then or later: the sequence gives out no value twice.
			if doubt.join != nil {
				err := tx.Exec(
					"INSERT INTO nodes (id) VALUES (?) ON CONFLICT DO NOTHING",
					doubt.join.ID,
				).Error
				if err != nil {
					return nil, err
				}
			}

			rows := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Order("id")
			// An empty legacy key identifies no device.
			if machine.IsZero() {
				rows = rows.Where("id IN ?", slices.Collect(maps.Keys(doubt.nodes)))
			} else {
				rows = rows.Where("machine_key = ?", machine.String())
			}

			return hsdb.ListNodes(rows)
		},
	)
}

// nodeKeyTaken reports whether a node of another machine has nodeKey, or may
// have it by a login whose outcome is unknown. A doubt ends after the graph has
// what was stored, so the graph is read last.
func (s *State) nodeKeyTaken(nodeKey key.NodePublic, machine key.MachinePublic) bool {
	for other, doubt := range s.doubts.All() {
		if other == machine {
			continue
		}

		if doubt.join != nil && doubt.join.NodeKey == nodeKey {
			return true
		}

		for _, login := range doubt.nodes {
			if login != nil && login.candidate.NodeKey == nodeKey {
				return true
			}
		}
	}

	n, ok := s.Snapshot().GetNodeByNodeKey(nodeKey)

	return ok && n.MachineKey() != machine
}

// storedIn reports whether row holds l. The node key of a login is new. A client
// that restarts keeps its own: then nothing is lost unless what it reported is.
func (l *lostLogin) storedIn(row *types.Node) bool {
	return l != nil && row.NodeKey == l.candidate.NodeKey &&
		(l.candidate.NodeKey != l.prior.NodeKey ||
			sameStored(row.Hostinfo, l.candidate.Hostinfo))
}

// sameStored compares as the database has them: an empty list is stored as none.
func sameStored(a, b any) bool {
	x, errX := json.Marshal(a)
	y, errY := json.Marshal(b)

	return errX == nil && errY == nil && bytes.Equal(x, y)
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
