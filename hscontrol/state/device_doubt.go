package state

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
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
	"tailscale.com/util/set"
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
// [State.settleDevice] ends it, no write of the device is taken, and only [State.storeBehind]
// writes rows, of other nodes than the lost write was of: a write of a node as memory has
// it could take back what a login stored. It is never changed, only replaced.
type deviceDoubt struct {
	// join is a new node.
	join *types.Node
	// nodes are the nodes that the write was of, with the login that it was to
	// store, or nil for a deletion or a decision on the device.
	nodes map[types.NodeID]*lostLogin
	// decided is whether memory, and not the rows, has the decision on the device,
	// as the write that was to store it failed.
	decided bool
}

// lostLogin is a login that was to make candidate of prior.
type lostLogin struct {
	prior, candidate *types.Node
}

// stored reports whether row has the login. Nobody else gives a node a new node
// key. For a login under the old one it is the time, which only logins write.
func (l *lostLogin) stored(row *types.Node) bool {
	if l == nil || row.NodeKey != l.candidate.NodeKey {
		return false
	}

	return l.candidate.NodeKey != l.prior.NodeKey ||
		row.UpdatedAt.Equal(l.candidate.UpdatedAt)
}

// deviceWriteEnded starts a doubt of machine when err, the end of a write of its
// node id, says that it may be stored: login, or nil for another write. The
// caller holds the row of the node, and for a login the registration lock.
func (s *State) deviceWriteEnded(
	machine key.MachinePublic,
	id types.NodeID,
	login *lostLogin,
	err error,
) {
	if errors.Is(err, hsdb.ErrCommitUnknown) {
		s.doubt(deviceOf(machine, id), func(d *deviceDoubt) {
			if d.nodes[id] == nil {
				d.nodes[id] = login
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
	// The user of a lost login may be unpublished, and the policy must see it.
	s.policyUsersStale.Store(true)

	var known bool

	s.doubts.Compute(
		dev,
		func(d *deviceDoubt, ok bool) (*deviceDoubt, xsync.ComputeOp) {
			known = ok
			next := &deviceDoubt{nodes: map[types.NodeID]*lostLogin{}}

			if ok {
				next.join, next.decided = d.join, d.decided
				maps.Copy(next.nodes, d.nodes)
			}

			add(next)

			return next, xsync.UpdateOp
		},
	)

	if !known {
		log.Warn().EmbedObject(dev).
			Msg("the database did not say whether it stored a write of the device: its writes are refused until it is asked again")
		s.startLearner(func() { s.learn(dev) })
	}
}

// startLearner runs do beside the caller, unless [State.Close] waits for no more.
func (s *State) startLearner(do func()) {
	s.durableMu.Lock()
	defer s.durableMu.Unlock()

	s.startLearnerLocked(do)
}

// startLearnerLocked is [State.startLearner] for a caller holding durableMu.
func (s *State) startLearnerLocked(do func()) {
	if s.closing.Err() != nil {
		return
	}

	s.learning++

	go func() {
		defer s.learnerEnded()

		do()
	}()
}

func (s *State) learnerEnded() {
	s.durableMu.Lock()
	defer s.durableMu.Unlock()

	s.learning--
	if s.learning == 0 && s.idle != nil {
		close(s.idle)
		s.idle = nil
	}
}

// learned is closed once no learner runs.
func (s *State) learned() <-chan struct{} {
	s.durableMu.Lock()
	defer s.durableMu.Unlock()

	if s.learning == 0 {
		none := make(chan struct{})
		close(none)

		return none
	}

	if s.idle == nil {
		s.idle = make(chan struct{})
	}

	return s.idle
}

func (s *State) endLearners() {
	s.durableMu.Lock()
	defer s.durableMu.Unlock()

	s.closed()
}

const (
	// lastStoreTimeout bounds the last try of [State.Close]: after a full drain a
	// service manager waits little longer.
	lastStoreTimeout = 5 * time.Second
	// endLearnersTimeout is how long it then waits for learners that hang on a lock,
	// which a request that outlived the drain can hold.
	endLearnersTimeout = time.Second
	// lockedRowInterval is how often the last try comes back to a row that is locked.
	lockedRowInterval = 100 * time.Millisecond
)

// storeLast has every learner try once more, then stores the rows that still lack what
// memory has, and ends the learners. No learner runs after it but one that hangs.
func (s *State) storeLast() {
	timeout := time.AfterFunc(s.storeLastFor, s.endLearners)
	defer timeout.Stop()

	err := s.lastTry()
	if err != nil {
		log.Error().Err(err).Msg("the server stops and could not store all")
	}

	s.endLearners()

	select {
	case <-s.learned():
	case <-time.After(endLearnersTimeout):
		log.Warn().Msg("the server stops while a write still waits")
	}
}

func (s *State) lastTry() error {
	select {
	case <-s.closing.Done():
		return nil
	case <-s.learned():
		// Nothing to store or to learn: a row that falls behind has a learner.
		return nil
	default:
	}

	s.stop()

	select {
	case <-s.learned():
	case <-s.closing.Done():
	}

	// The last try of a device can come before the end of a user is known, on which it
	// waits. All at once, as each can wait for a row.
	for dev := range s.doubts.All() {
		s.startLearner(func() {
			_ = notPanicking(func() error { return s.tryLearn(dev) })
		})
	}

	select {
	case <-s.learned():
	case <-s.closing.Done():
	}

	// Now no doubt holds back a row that can be stored.
	stored := make(chan error, 1)

	s.startLearner(func() {
		for {
			err := notPanicking(s.tryStoreRows)
			if !errors.Is(err, errRowLocked) {
				stored <- err

				return
			}

			select {
			case <-time.After(lockedRowInterval):
			case <-s.closing.Done():
				stored <- err

				return
			}
		}
	})

	select {
	case err := <-stored:
		return err
	case <-s.closing.Done():
		return s.closing.Err()
	}
}

// unstored are the nodes of which a restart brings something old back.
func (s *State) unstored() []types.NodeID {
	s.durableMu.Lock()
	lost := s.behind.Clone()
	s.durableMu.Unlock()

	// A decision that was not stored either.
	snap := s.Snapshot()

	for dev, doubt := range s.doubts.All() {
		if doubt.decided {
			lost.Make()
			lost.AddSlice(snap.profiles(dev.machine))
		}
	}

	return slices.Sorted(maps.Keys(lost))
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

// lockRow takes the lock of node id's row, unless its device or the end of its user is in
// doubt.
func (s *State) lockRow(id types.NodeID) (func(), error) {
	unlock := s.rows.lock(id)

	if s.inDoubt(id) || s.leavesWithUser(id) {
		unlock()

		return nil, ErrDeviceUnsure
	}

	return unlock, nil
}

const (
	// maxLearnInterval bounds how long after the database is back
	// [State.learn] asks it.
	maxLearnInterval = 10 * time.Second
	// storeDelay is how long after a failed write [State.storeRows] starts.
	storeDelay = time.Second
	// learnLogInterval is how often it says that the database does not answer.
	learnLogInterval = 5 * time.Minute
)

// learn ends the doubt of dev, however long the database is away.
func (s *State) learn(dev device) {
	if s.beforeLearn != nil {
		s.beforeLearn()
	}

	s.untilAnswered(
		func() error { return s.tryLearn(dev) },
		func(e *zerolog.Event) { e.EmbedObject(dev) },
	)
}

// untilAnswered runs ask until the database answers it, and once more when the State
// closes. It reports whether it was answered. about says in the log what it asks about.
func (s *State) untilAnswered(ask func() error, about func(*zerolog.Event)) bool {
	wait := backoff.NewExponentialBackOff()
	wait.MaxInterval = maxLearnInterval
	// One server asks its own database, so there is no crowd to spread.
	wait.RandomizationFactor = 0

	var logged time.Time

	// Fails only when the State closes.
	_, err := backoff.Retry(
		s.stopping,
		func() (struct{}, error) { return struct{}{}, notPanicking(ask) },
		backoff.WithBackOff(wait),
		backoff.WithMaxElapsedTime(0),
		backoff.WithNotify(func(err error, _ time.Duration) {
			if time.Since(logged) >= learnLogInterval {
				logged = time.Now()

				log.Warn().Func(about).Err(err).
					Msg("could not ask or write the database: trying again")
			}
		}),
	)
	if err == nil {
		return true
	}

	return s.closing.Err() == nil && notPanicking(ask) == nil
}

var errStillBehind = errors.New("rows lack what memory has")

// storeRows writes the rows that lack what memory has ([State.behind]), until
// none does: an administrator who expired a node must not see a restart undo it.
// What failed a write is seldom gone at once, and who retries it comes first.
func (s *State) storeRows() {
	select {
	case <-s.stopping.Done():
		// Beside those who end a doubt, which nobody was answered and which can take
		// all the time of the stop. What waits for a doubt, [State.lastTry] stores.
		_ = notPanicking(s.tryStoreRows)

		return
	case <-time.After(storeDelay):
	}

	s.untilAnswered(
		s.tryStoreRows,
		func(e *zerolog.Event) { e.Str("writing", "nodes") },
	)
}

func (s *State) tryStoreRows() error {
	ctx, cancel := context.WithTimeout(s.closing, settleTimeout)
	defer cancel()

	s.durableMu.Lock()
	// In no order, so that no row that takes all the time keeps out the others.
	// [set.Set.Slice] would sort them.
	behind := slices.Collect(maps.Keys(s.behind))
	s.durableMu.Unlock()

	// Who ends a doubt can hold its device while the database hangs: it keeps out
	// nobody else's row.
	var ids, unsure []types.NodeID

	for _, id := range behind {
		if s.inDoubt(id) {
			unsure = append(unsure, id)
		} else {
			ids = append(ids, id)
		}
	}

	ids = append(ids, unsure...)

	// Another server can have the database since a connection broke, and newer rows.
	err := s.db.HoldLock(ctx)
	if err != nil {
		return fmt.Errorf("storing what rows lack: %w", err)
	}

	var failed, locked error

	for _, id := range ids {
		if ctx.Err() != nil {
			failed = ctx.Err()

			break
		}

		node, ok := s.GetNodeByID(id)
		if !ok {
			s.forgetDurable(id)

			continue
		}

		// Who ends a doubt holds up every login meanwhile: it goes first. At the stop no
		// login comes, and one that hangs would keep out the other rows.
		if s.stopping.Err() == nil {
			s.lockRegistration(node.MachineKey())()
		}

		err := s.storeBehind(s.db.DB.WithContext(ctx), node)

		switch {
		case err == nil || errors.Is(err, ErrNodeNotInNodeStore):
		case errors.Is(err, errRowLocked):
			locked = fmt.Errorf("storing node %d: %w", id, err)
		default:
			failed = fmt.Errorf("storing node %d: %w", id, err)
		}
	}

	if failed != nil || locked != nil {
		return errors.Join(failed, locked)
	}

	s.durableMu.Lock()
	defer s.durableMu.Unlock()

	if len(s.behind) > 0 {
		return errStillBehind
	}

	s.storing = false

	return nil
}

// errRowLocked is a row that somebody has locked. Who stores many rows comes back to it: a
// lost write can keep many locked, for longer than a stop takes.
var errRowLocked = errors.New("the row is locked")

// storeBehind writes the row of node with db, if it lacks something, and does not wait
// for one that is locked: that is [errRowLocked]. A lost write of another node of the
// device does not hold it up, though it can have changed this row too: the node key and
// the approval, which this does not write. A stop can come before the end of the doubt,
// and who made the change was told that it will be stored.
func (s *State) storeBehind(db *gorm.DB, node types.NodeView) error {
	if s.isDurable(node) {
		return nil
	}

	id := node.ID()

	if s.rows.held(id) {
		return errRowLocked
	}

	defer s.rows.lock(id)()

	if doubt, ok := s.doubts.Load(deviceOf(node.MachineKey(), id)); ok {
		if _, lost := doubt.nodes[id]; lost {
			return ErrDeviceUnsure
		}
	}

	if s.leavesWithUser(id) {
		return ErrDeviceUnsure
	}

	_, err := s.writeRowLocked(db, time.Millisecond, node)
	if hsdb.IsLockTimeout(err) {
		return fmt.Errorf("%w: %w", errRowLocked, err)
	}

	return err
}

var errLearnPanic = errors.New("reading what the database holds panicked")

// notPanicking is ask for a learner: no request handler is above it to recover.
func notPanicking(ask func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("%w: %v", errLearnPanic, p)
		}
	}()

	return ask()
}

func (s *State) tryLearn(dev device) error {
	unlock, err := s.lockSettled(dev)
	if err != nil {
		return err
	}

	unlock()
	s.storeDevice(dev)

	return nil
}

// storeDevice stores what the rows of dev lack, once its doubt has ended: at the stop
// the doubt of another device can take all the time before [State.lastTry] stores. What
// fails here is left to [State.storeRows].
func (s *State) storeDevice(dev device) {
	ctx, cancel := context.WithTimeout(s.closing, settleTimeout)
	defer cancel()

	snap := s.Snapshot()

	for _, id := range slices.Concat(snap.profiles(dev.machine), []types.NodeID{dev.node}) {
		node, ok := snap.GetNode(id)
		if ok && s.isBehind(id) && s.db.HoldLock(ctx) == nil {
			_ = s.storeBehind(s.db.DB.WithContext(ctx), node)
		}
	}
}

// lockSettled takes the registration lock of dev's machine, with no doubt left
// of dev, as a login does. Without a doubt it asks the database nothing and
// takes no other lock.
func (s *State) lockSettled(dev device) (func(), error) {
	err := s.askFirst(dev)
	if err != nil {
		return nil, err
	}

	unlock := s.lockRegistration(dev.machine)
	settled := false

	defer func() {
		if !settled {
			unlock()
		}
	}()

	if s.stillInDoubt(dev) {
		s.policyMu.RLock()
		defer s.policyMu.RUnlock()

		s.ownersMu.RLock()
		defer s.ownersMu.RUnlock()

		err = s.settleDevice(dev)
		if err != nil {
			return nil, err
		}
	}

	settled = true

	return unlock, nil
}

// askFirst is the read of [State.settleDevice] without its locks, for a caller
// about to take them: writes of the policy and of users queue behind those, and
// every login behind them, so a database that does not answer is found here.
// So is one that another server has: a decision is stored as in [State.tryStoreRows].
func (s *State) askFirst(dev device) error {
	doubt, ok := s.doubts.Load(dev)
	if !ok {
		return nil
	}

	if doubt.decided {
		db, cancel := s.answering(s.db.DB)
		defer cancel()

		err := s.db.HoldLock(db.Statement.Context)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrDeviceUnsure, err)
		}
	}

	_, _, err := s.readDevice(dev, doubt)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrDeviceUnsure, err)
	}

	return nil
}

// takeKey is update, which leaves the node with the auth key of its row. Every
// change of a key is stored first, so memory never knows better, and a deletion
// can have taken from it the key that the login replaced.
func takeKey(row *types.Node, update UpdateNodeFunc) UpdateNodeFunc {
	return func(n *types.Node) {
		update(n)
		n.AuthKeyID, n.AuthKey = row.AuthKeyID, row.AuthKey
	}
}

// settleDevice ends the doubt of dev, if there is one: it gives memory what the
// database holds of the device, in one step. Of its nodes it changes only what
// the lost write did: a login is published as if it had been answered, on top of
// what reports, a backfill of addresses, or an edit whose own write failed, gave
// memory meanwhile. The caller holds the registration lock of the machine and
// ownersMu, and no lock of a row or a node key.
func (s *State) settleDevice(dev device) error {
	doubt, ok := s.doubts.Load(dev)
	if !ok {
		return nil
	}

	if doubt.decided {
		err := s.storeDecision(dev)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrDeviceUnsure, err)
		}
	}

	rows, orphans, err := s.readDevice(dev, doubt)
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

		login := doubt.nodes[row.ID]

		switch {
		case doubt.join != nil && row.ID == doubt.join.ID:
			joined = row
		case login.stored(row):
			// The row and not the candidate: a user or key that it refers to can
			// be gone since.
			updates[row.ID] = takeKey(row, s.registered(login.prior, row))
		default:
			// A decision and a change of the node key need the registration lock.
			updates[row.ID] = takeKey(
				row,
				func(n *types.Node) {
					n.Approved = row.Approved
					// The lost login can have taken its key.
					loseNodeKey(n, row.NodeKey)
				},
			)
		}
	}

	// The doubt stays until the end of the user is known.
	if slices.ContainsFunc(gone, s.leavesWithUser) {
		return ErrDeviceUnsure
	}

	deleted := s.world.settle(doubt.join, joined, updates, gone, s.decideAgain)

	for _, row := range rows {
		n, ok := s.GetNodeByID(row.ID)
		if !ok {
			continue
		}

		// Another node had its name, or a report announced other routes, or the row
		// names a creator who is gone. The write also gives back the names held for it.
		if n.GivenName() != row.GivenName || !sameApprovals(n, row) ||
			s.world.holdsNameOf(row.ID) || orphans.Contains(row.ID) {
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

	if unsure {
		return ErrDeviceUnsure
	}

	log.Info().EmbedObject(dev).
		Msg("read what the database holds of the device: its writes go on")

	return nil
}

// storeDecision gives the rows of dev the decision that memory has. That the database is
// ours, [State.askFirst] has asked: here, under its caller's locks, nobody may.
func (s *State) storeDecision(dev device) error {
	snap := s.Snapshot()

	for _, id := range snap.profiles(dev.machine) {
		node, ok := snap.GetNode(id)
		if !ok {
			continue
		}

		db, cancel := s.answering(s.deviceDB())
		defer cancel()

		// One profile speaks for all.
		_, err := hsdb.Write(
			db,
			func(tx *gorm.DB) ([]types.NodeID, error) {
				err := boundRowWait(tx)
				if err != nil {
					return nil, err
				}

				return hsdb.SetDeviceApproved(tx, dev.machine, id, node.Approved())
			},
		)
		if err != nil {
			return fmt.Errorf("storing the decision on a device: %w", err)
		}

		return nil
	}

	return nil
}

// settle gives the graph what [State.settleDevice] found, in one commit: a
// joined node, if not nil, as login was to make it, the updates of others, and the
// end of those gone. It returns the nodes that it took out.
func (w *world) settle(
	login, joined *types.Node,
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
			nodes.loginSettled(id)
		}

		for _, id := range gone {
			if n, ok := nodes.Get(id); ok {
				nodes.Delete(id)

				deleted = append(deleted, n.View())
			}
		}

		if login != nil {
			nodes.releaseLogin(login)
		}

		if joined != nil {
			node := *joined
			node.IsOnline = new(false)
			// The row has the decision on the device.
			nodes.putNew(
				&node,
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

// boundRowWait has tx wait for a row no longer than maxRowWait.
func boundRowWait(tx *gorm.DB) error {
	return hsdb.BoundLockWait(tx, maxRowWait)
}

// learnUserDeletion finds out whether del, a deletion whose COMMIT got no answer,
// is stored, however long the database is away, and does the rest of it if so.
// Until then the nodes of the user are served, but no write of them is done.
func (s *State) learnUserDeletion(del *UserDeletion) {
	s.untilAnswered(
		func() error { return s.tryLearnUserDeletion(del) },
		func(e *zerolog.Event) { e.Uint64(zf.UserID, uint64(del.User.ID)) },
	)
}

func (s *State) tryLearnUserDeletion(del *UserDeletion) error {
	db, cancel := s.answering(s.db.DB)
	defer cancel()

	// A deletion on its way has the row locked. Once it has ended the answer
	// stays: no user gets the ID again.
	users, err := hsdb.Read(
		db,
		func(tx *gorm.DB) ([]types.User, error) {
			err := boundRowWait(tx)
			if err != nil {
				return nil, err
			}

			var users []types.User

			err = tx.Clauses(clause.Locking{Strength: "UPDATE"}).
				Find(&users, "id = ?", del.User.ID).Error

			return users, err
		},
	)
	if err != nil {
		return fmt.Errorf("reading a user who may be deleted: %w", err)
	}

	if len(users) > 0 {
		log.Info().Uint64(zf.UserID, uint64(del.User.ID)).Msg("the user was not deleted")

		s.ownersMu.Lock()
		defer s.ownersMu.Unlock()

		s.userEndKnownLocked(del)

		return nil
	}

	s.ownersMu.Lock()

	unlockOwners := sync.OnceFunc(s.ownersMu.Unlock)
	defer unlockOwners()

	// Another deletion can have done it, after this one was not stored: a node that
	// had a new owner by then is still there.
	var kept []types.NodeID

	err = db.Model(&types.Node{}).Pluck("id", &kept).Error
	if err != nil {
		return fmt.Errorf("reading which nodes a deleted user leaves: %w", err)
	}

	rows := set.SetOf(kept)
	ended := *del
	ended.Nodes = slices.DeleteFunc(
		slices.Clone(del.Nodes),
		func(n *types.Node) bool { return rows.Contains(n.ID) },
	)

	s.userEndKnownLocked(del)
	s.userDeleted(&ended, unlockOwners)

	return nil
}

// leavesWithUser reports whether node id leaves with its user if a deletion is stored
// whose COMMIT got no answer. Who finds its row gone then leaves it in memory, or
// it would be gone while the user's other nodes are served: all go in one step, by
// [State.learnUserDeletion]. It stays so only for who holds ownersMu.
func (s *State) leavesWithUser(id types.NodeID) bool {
	return slices.ContainsFunc(s.userEnds(), func(del *UserDeletion) bool {
		return slices.ContainsFunc(
			del.Nodes, func(n *types.Node) bool { return n.ID == id },
		)
	})
}

// userEnds are the deletions of a user whose end is not known. Nobody changes them.
func (s *State) userEnds() []*UserDeletion {
	ends := s.unsureEnds.Load()
	if ends == nil {
		return nil
	}

	return *ends
}

// userEndUnsureLocked begins the doubt of del. The caller holds ownersMu exclusive.
func (s *State) userEndUnsureLocked(del *UserDeletion) {
	s.unsureEnds.Store(new(append(slices.Clone(s.userEnds()), del)))
}

// userEndKnownLocked ends the doubt of del. The caller holds ownersMu exclusive.
func (s *State) userEndKnownLocked(del *UserDeletion) {
	s.unsureEnds.Store(new(slices.DeleteFunc(
		slices.Clone(s.userEnds()), func(d *UserDeletion) bool { return d == del },
	)))
}

// learnUserWrite has the policy read the users once a write of user id, whose
// COMMIT got no answer, has ended.
func (s *State) learnUserWrite(id uint) {
	about := func(e *zerolog.Event) { e.Uint64(zf.UserID, uint64(id)) }

	ended := s.untilAnswered(
		func() error { return s.awaitWrite("users", uint64(id), true) },
		about,
	)
	if !ended {
		return
	}

	// The database now answers with it, which is what writes are checked against.
	s.usersUnsure.Add(-1)
	s.untilAnswered(s.refreshUsers, about)
}

// learnPolicy puts the stored policy in force once a write of row id, whose
// COMMIT got no answer, has ended, as a restart would.
func (s *State) learnPolicy(id uint) {
	s.untilAnswered(
		func() error {
			err := s.awaitWrite("policies", uint64(id), true)
			if err != nil {
				return err
			}

			return s.adoptStoredPolicy()
		},
		func(e *zerolog.Event) { e.Str("reading", "policy") },
	)
}

// learnKeyDeletion finds out whether auth key id is deleted, once a deletion of it
// has ended, however long the database is away. Until then its nodes still name the
// key in memory, which stops no write of them: none writes the reference back.
func (s *State) learnKeyDeletion(id uint64) {
	s.untilAnswered(
		func() error {
			// Its row was there, and none can be inserted without a kind.
			err := s.awaitWrite("credentials", id, false)
			if err != nil {
				return err
			}

			gone, err := s.authKeyGone(id)
			if err != nil {
				return fmt.Errorf("reading an auth key that may be deleted: %w", err)
			}

			if gone {
				s.ownersMu.Lock()
				defer s.ownersMu.Unlock()

				s.forgetAuthKeyLocked(id)
			}

			return nil
		},
		func(e *zerolog.Event) { e.Uint64(zf.AuthKeyID, id) },
	)
}

// settleBackfillLocked ends a backfill whose COMMIT got no answer with lost, and that
// was to leave nodes: now if the database answers, else later. It returns nil if the
// backfill is stored. The caller holds ownersMu and every row.
func (s *State) settleBackfillLocked(nodes types.Nodes, lost error) error {
	snap := s.Snapshot()
	want := make(map[types.NodeID][]netip.Addr)

	for _, n := range nodes {
		held, ok := snap.GetNode(n.ID)
		if ok && slices.Equal(held.IPs(), n.IPs()) {
			continue
		}

		want[n.ID] = n.IPs()
		s.lostIPs.Compute(
			n.ID,
			func(ips []netip.Addr, _ bool) ([]netip.Addr, xsync.ComputeOp) {
				return slices.Concat(ips, n.IPs()), xsync.UpdateOp
			},
		)
	}

	rows, err := s.readLostAddresses()
	if err != nil {
		log.Warn().Err(lost).
			Msg("the database did not say whether it stored the addresses of a backfill: it is asked again")
		s.startLearner(s.learnAddresses)

		return errors.Join(lost, err)
	}

	s.adoptAddressesLocked(rows)

	// It is stored whole or not at all.
	for _, row := range rows {
		if ips, ok := want[row.ID]; ok && slices.Equal(ips, row.IPs()) {
			return nil
		}
	}

	return lost
}

// learnAddresses gives memory the addresses that the rows have after a backfill whose
// COMMIT got no answer, however long the database is away. Until then no write of a
// node touches those of its row.
func (s *State) learnAddresses() {
	if s.beforeLearn != nil {
		s.beforeLearn()
	}

	s.untilAnswered(
		func() error {
			// Without the locks, which a database that does not answer would hold.
			_, err := s.readLostAddresses()
			if err != nil {
				return err
			}

			s.ownersMu.RLock()
			defer s.ownersMu.RUnlock()

			defer s.rows.lockAll()()

			rows, err := s.readLostAddresses()
			if err == nil {
				s.adoptAddressesLocked(rows)
			}

			return err
		},
		func(e *zerolog.Event) { e.Str("reading", "addresses") },
	)
}

// readLostAddresses returns the rows of the nodes in lostIPs, as a write that is still
// on its way leaves them.
func (s *State) readLostAddresses() (types.Nodes, error) {
	ids := slices.Sorted(maps.Keys(maps.Collect(s.lostIPs.All())))
	if len(ids) == 0 {
		return nil, nil
	}

	db, cancel := s.answering(s.db.DB)
	defer cancel()

	rows, err := hsdb.Read(
		db,
		func(tx *gorm.DB) (types.Nodes, error) {
			err := boundRowWait(tx)
			if err != nil {
				return nil, err
			}

			return hsdb.ListNodes(
				tx.Clauses(clause.Locking{Strength: "UPDATE"}).Order("id"),
				ids...,
			)
		},
	)
	if err != nil {
		return nil, fmt.Errorf("reading what a backfill stored: %w", err)
	}

	return rows, nil
}

// adoptAddressesLocked gives memory the addresses of rows, and frees those that a lost
// backfill did not store. A row that is gone is left to [State.finishNodeDeletion]: it
// frees them once, so that no node that has one by then loses it. The caller holds
// ownersMu and every row.
func (s *State) adoptAddressesLocked(rows types.Nodes) {
	snap := s.Snapshot()

	// Copy only the IPs: the database rows lack runtime-only state such as
	// sessions and online status.
	updates := make(map[types.NodeID]UpdateNodeFunc)

	for _, row := range rows {
		lost, _ := s.lostIPs.LoadAndDelete(row.ID)
		s.ipAlloc.FreeIPs(slices.DeleteFunc(lost, func(ip netip.Addr) bool {
			return slices.Contains(row.IPs(), ip)
		}))

		held, ok := snap.GetNode(row.ID)
		if !ok || slices.Equal(held.IPs(), row.IPs()) {
			continue
		}

		updates[row.ID] = func(n *types.Node) { n.IPv4, n.IPv6 = row.IPv4, row.IPv6 }
	}

	s.world.UpdateNodes(updates)
}

// awaitWrite waits, as long as [boundRowWait] lets it, for a write of row id of
// table that is still on its way. inserts says that it may be the insert of the row.
func (s *State) awaitWrite(table string, id uint64, inserts bool) error {
	db, cancel := s.answering(s.db.DB)
	defer cancel()

	_, err := hsdb.Read(
		db,
		func(tx *gorm.DB) (struct{}, error) {
			err := boundRowWait(tx)
			if err != nil {
				return struct{}{}, err
			}

			if inserts {
				err = hsdb.AwaitInsert(tx, table, id)
				if err != nil {
					return struct{}{}, err
				}
			}

			var ids []uint64

			return struct{}{}, tx.Table(table).
				Clauses(clause.Locking{Strength: "UPDATE"}).
				Where("id = ?", id).
				Pluck("id", &ids).
				Error
		},
	)
	if err != nil {
		return fmt.Errorf("waiting for a write of %s: %w", table, err)
	}

	return nil
}

// readDevice returns the rows of dev, and of the nodes in doubt, as every
// write that is still on its way leaves them: it waits for those, and fails if
// that takes too long.
func (s *State) readDevice(
	dev device,
	doubt *deviceDoubt,
) (types.Nodes, set.Set[types.NodeID], error) {
	db, cancel := s.answering(s.db.DB)
	defer cancel()

	orphans := make(set.Set[types.NodeID])

	nodes, err := hsdb.Read(
		db,
		func(tx *gorm.DB) (types.Nodes, error) {
			err := boundRowWait(tx)
			if err != nil {
				return nil, err
			}

			if doubt.join != nil {
				err := hsdb.AwaitInsert(tx, "nodes", doubt.join.ID.Uint64())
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

			nodes, err := hsdb.ListNodes(rows)
			if err != nil {
				return nil, err
			}

			return nodes, forgetGoneCreators(tx, nodes, orphans)
		},
	)

	return nodes, orphans, err
}

// forgetGoneCreators takes from nodes the creators who are deleted, and adds the nodes to
// orphans. A deletion clears the rows that it sees, and nothing has it wait for a login
// of the user that is not stored yet, as created_by_user_id is no foreign key. One whose
// own end is unknown clears the nodes in memory once that is known.
func forgetGoneCreators(
	tx *gorm.DB,
	nodes types.Nodes,
	orphans set.Set[types.NodeID],
) error {
	var creators, there []uint

	for _, n := range nodes {
		if n.CreatedByUserID != nil {
			creators = append(creators, *n.CreatedByUserID)
		}
	}

	if len(creators) == 0 {
		return nil
	}

	err := tx.Model(&types.User{}).Where("id IN ?", creators).Pluck("id", &there).Error
	if err != nil {
		return fmt.Errorf("reading who made the nodes of a device: %w", err)
	}

	for _, n := range nodes {
		if n.CreatedByUserID != nil && !slices.Contains(there, *n.CreatedByUserID) {
			n.CreatedByUserID = nil

			orphans.Add(n.ID)
		}
	}

	return nil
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

		for _, login := range doubt.nodes {
			if login != nil && login.candidate.NodeKey == nodeKey {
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
