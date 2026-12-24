package state

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/cenkalti/backoff/v5"
	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/puzpuzpuz/xsync/v4"
	"github.com/rs/zerolog"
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

// device names what one doubt is about: a machine or, as legacy nodes without a
// machine key have nothing in common, one of those.
type device struct {
	machine key.MachinePublic
	node    types.NodeID
}

func deviceOf(machine key.MachinePublic, id types.NodeID) device {
	if machine.IsZero() {
		return device{node: id}
	}

	return device{machine: machine}
}

// deviceDoubt is what the database may hold of a device though memory lacks it:
// the outcome of a write stayed unknown ([hsdb.ErrCommitUnknown]). Until
// [State.settleDevice] ends it, no row of the device is written: a write of a
// node as memory has it could put the old node key back beside what else a login
// stored. It is never changed, only replaced.
type deviceDoubt struct {
	// join is a new node.
	join *types.Node
	// nodes are the nodes that the write was of, with the node key that it was
	// to give, or the zero key for a deletion or a decision on the device.
	nodes map[types.NodeID]key.NodePublic
}

// deviceWriteEnded starts a doubt of machine when err, the end of a write of its
// node id, says that it may be stored. The caller holds the row of the node, and
// for a login the registration lock.
func (s *State) deviceWriteEnded(
	machine key.MachinePublic,
	id types.NodeID,
	nodeKey key.NodePublic,
	err error,
) {
	if errors.Is(err, hsdb.ErrCommitUnknown) {
		s.doubt(deviceOf(machine, id), func(d *deviceDoubt) {
			if d.nodes[id].IsZero() {
				d.nodes[id] = nodeKey
			}
		})
	}
}

// joinEnded is [State.deviceWriteEnded] for the insert of node.
func (s *State) joinEnded(node *types.Node, err error) {
	if errors.Is(err, hsdb.ErrCommitUnknown) {
		s.doubt(
			device{machine: node.MachineKey},
			func(d *deviceDoubt) { d.join = node },
		)
	}
}

// doubt adds to the doubt of dev, and has the database asked as soon as it
// answers, so that a device whose client does not come back is known too.
func (s *State) doubt(dev device, add func(d *deviceDoubt)) {
	// A lost login may have created its user (OIDC), which the policy must see.
	s.policyUsersStale.Store(true)

	var known bool

	s.doubts.Compute(
		dev,
		func(d *deviceDoubt, ok bool) (*deviceDoubt, xsync.ComputeOp) {
			known = ok
			next := &deviceDoubt{nodes: map[types.NodeID]key.NodePublic{}}

			if ok {
				next.join = d.join
				maps.Copy(next.nodes, d.nodes)
			}

			add(next)

			return next, xsync.UpdateOp
		},
	)

	if !known {
		log.Warn().EmbedObject(dev).
			Msg("the database did not say whether it stored a write of the device: its writes are refused until it is asked again")
		s.learners.Go(func() { s.learn(dev) })
	}
}

func (dev device) MarshalZerologObject(e *zerolog.Event) {
	if dev.machine.IsZero() {
		e.Uint64(zf.NodeID, dev.node.Uint64())
	} else {
		e.Str(zf.MachineKey, dev.machine.ShortString())
	}
}

func (s *State) stillInDoubt(dev device) bool {
	_, unsure := s.doubts.Load(dev)

	return unsure
}

// inDoubt reports whether the database may hold more of node id than memory.
func (s *State) inDoubt(id types.NodeID) bool {
	node, ok := s.GetNodeByID(id)

	return ok && s.stillInDoubt(deviceOf(node.MachineKey(), id))
}

// lockRow takes the lock of node id's row, unless its device is in doubt.
func (s *State) lockRow(id types.NodeID) (func(), error) {
	unlock := s.rows.lock(id)

	if s.inDoubt(id) {
		// What is only in memory, such as the end of a session, is stored later.
		s.rowBehind(id)
		unlock()

		return nil, ErrDeviceUnsure
	}

	return unlock, nil
}

const (
	// maxLearnInterval bounds how long after the database is back
	// [State.learn] asks it.
	maxLearnInterval = 10 * time.Second
	// learnLogInterval is how often it says that the database does not answer.
	learnLogInterval = 5 * time.Minute
)

// learn ends the doubt of dev, however long the database is away.
func (s *State) learn(dev device) {
	if s.beforeLearn != nil {
		s.beforeLearn()
	}

	wait := backoff.NewExponentialBackOff()
	wait.MaxInterval = maxLearnInterval

	var logged time.Time

	// Fails only when the State closes.
	_, _ = backoff.Retry(
		s.closing,
		func() (struct{}, error) { return struct{}{}, s.tryLearn(dev) },
		backoff.WithBackOff(wait),
		backoff.WithMaxElapsedTime(0),
		backoff.WithNotify(func(err error, _ time.Duration) {
			if time.Since(logged) >= learnLogInterval {
				logged = time.Now()

				log.Warn().EmbedObject(dev).Err(err).
					Msg("reading what the database holds of the device: trying again")
			}
		}),
	)
}

// storeDevice writes the rows of dev that lack what memory has: a name, as
// another node took the stored one, or a report that was refused. It is an
// ordinary write, without the locks of [State.settleDevice]. If it fails, the next
// report of the node writes the row.
func (s *State) storeDevice(dev device) {
	defer func() {
		if p := recover(); p != nil {
			log.Error().
				EmbedObject(dev).
				Any("panic", p).
				Msg("storing the nodes of the device")
		}
	}()

	ids := s.Snapshot().profiles(dev.machine)
	if dev.machine.IsZero() {
		ids = []types.NodeID{dev.node}
	}

	for _, id := range ids {
		node, ok := s.GetNodeByID(id)
		if !ok {
			continue
		}

		err := s.persistReport(node)
		if err != nil && !errors.Is(err, ErrNodeNotInNodeStore) {
			log.Error().Err(err).EmbedObject(node).Msg("storing the node")
		}
	}
}

var errLearnPanic = errors.New("reading what the database holds of a device panicked")

func (s *State) tryLearn(dev device) (err error) {
	// No request handler is above this to do it.
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("%w: %v", errLearnPanic, p)
		}
	}()

	err = s.askFirst(dev)
	if err != nil {
		return err
	}

	defer s.lockRegistration(dev.machine)()

	s.policyMu.RLock()
	defer s.policyMu.RUnlock()

	s.ownersMu.RLock()
	defer s.ownersMu.RUnlock()

	return s.settleDevice(dev)
}

// askFirst is the read of [State.settleDevice] without its locks, for a caller
// about to take them: writes of the policy and of users queue behind those, and
// every login behind them, so a database that does not answer is found here.
func (s *State) askFirst(dev device) error {
	doubt, ok := s.doubts.Load(dev)
	if !ok {
		return nil
	}

	_, err := s.readDevice(dev, doubt)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrDeviceUnsure, err)
	}

	return nil
}

// settleDevice ends the doubt of dev, if there is one: it gives memory what the
// database holds of the device, in one step. The caller holds the registration
// lock of the machine and ownersMu, and no lock of a row or a node key.
func (s *State) settleDevice(dev device) error {
	doubt, ok := s.doubts.Load(dev)
	if !ok {
		return nil
	}

	rows, err := s.readDevice(dev, doubt)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrDeviceUnsure, err)
	}

	var (
		joined  *types.Node
		updates = make(map[types.NodeID]UpdateNodeFunc, len(rows))
		gone    = slices.Concat(
			slices.Collect(maps.Keys(doubt.nodes)),
			s.Snapshot().profiles(dev.machine),
		)
	)

	for _, row := range rows {
		gone = slices.DeleteFunc(gone, func(id types.NodeID) bool { return id == row.ID })

		_, written := doubt.nodes[row.ID]

		switch {
		case doubt.join != nil && row.ID == doubt.join.ID:
			joined = row
		case written:
			// Its row was locked until the doubt was there, so no other write of
			// it is under way.
			updates[row.ID] = asStored(row)
		default:
			// A decision needs the registration lock.
			updates[row.ID] = func(n *types.Node) { n.Approved = row.Approved }
		}
	}

	deleted := s.world.settle(joined, updates, gone, s.decideAgain)

	for _, row := range rows {
		// Another node had its name.
		if n, ok := s.GetNodeByID(row.ID); ok && n.GivenName() != row.GivenName {
			s.rowBehind(row.ID)
		}
	}

	if doubt.join != nil && joined == nil {
		s.ipAlloc.FreeIPs(doubt.join.IPs())
	}

	// Before the collector may write the rows: its timer can be spent.
	if timers := s.ephemeralTimers.Load(); timers != nil {
		for _, row := range rows {
			if row.IsEphemeral() {
				timers.Arm(row.ID)
			}
		}
	}

	// Only now: a check of a node key reads the doubts, then the graph.
	_, unsure := s.doubts.Compute(
		dev,
		func(now *deviceDoubt, _ bool) (*deviceDoubt, xsync.ComputeOp) {
			if now == doubt {
				return nil, xsync.DeleteOp
			}

			// A deletion that was under way before the doubt ended unknown.
			next := &deviceDoubt{nodes: map[types.NodeID]key.NodePublic{}}
			for id := range now.nodes {
				next.nodes[id] = key.NodePublic{}
			}

			return next, xsync.UpdateOp
		},
	)

	for _, node := range deleted {
		s.finishNodeDeletion(node)
	}

	if unsure {
		return ErrDeviceUnsure
	}

	// The caller has locks that every login needs.
	s.learners.Go(func() { s.storeDevice(dev) })

	log.Info().EmbedObject(dev).
		Msg("read what the database holds of the device: its writes go on")

	return nil
}

// asStored makes a node what row has, as a restart would, but for what is only
// in memory. A report that the row lacks was refused, so its client sends it
// again.
func asStored(row *types.Node) UpdateNodeFunc {
	return func(n *types.Node) {
		was := *n
		*n = *row

		if was.LastSeen != nil &&
			(n.LastSeen == nil || n.LastSeen.Before(*was.LastSeen)) {
			n.LastSeen = was.LastSeen
		}

		n.ActiveSessions = was.ActiveSessions
		n.SessionEpoch = was.SessionEpoch
		n.SessionStart = was.SessionStart
		n.OfflineSince = was.OfflineSince
		n.ExpiryApplied = was.ExpiryApplied
		n.CapVer = was.CapVer
		n.IsOnline = new(n.ShouldBeOnline())
		n.Unhealthy = was.Unhealthy && len(n.AllApprovedRoutes()) > 0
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

// readDevice returns the rows of dev, and of the nodes in doubt, as every
// write that is still on its way leaves them: it waits for those, and fails if
// that takes too long.
func (s *State) readDevice(dev device, doubt *deviceDoubt) (types.Nodes, error) {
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
			if dev.machine.IsZero() {
				rows = rows.Where("id = ?", dev.node)
			} else {
				rows = rows.Where("machine_key = ?", dev.machine.String())
			}

			return hsdb.ListNodes(rows)
		},
	)
}

// nodeKeyTaken reports whether a node of another machine has nodeKey, or may
// have it by a login whose outcome is unknown. A doubt ends after the graph has
// what was stored, so the graph is read last.
func (s *State) nodeKeyTaken(nodeKey key.NodePublic, machine key.MachinePublic) bool {
	for dev, doubt := range s.doubts.All() {
		if dev.machine == machine {
			continue
		}

		if doubt.join != nil && doubt.join.NodeKey == nodeKey {
			return true
		}

		for _, given := range doubt.nodes {
			if !given.IsZero() && given == nodeKey {
				return true
			}
		}
	}

	if s.betweenKeyReads != nil {
		s.betweenKeyReads()
	}

	n, ok := s.Snapshot().GetNodeByNodeKey(nodeKey)

	return ok && n.MachineKey() != machine
}
