package policymodel

import (
	"context"
	"fmt"
	"maps"
	"runtime"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"testing/synctest"
	"time"

	"pgregory.net/rapid"
)

// scheduleSteps bounds the choices one Run draws; past it the longest
// held goes on, so a goroutine that keeps returning to a point cannot spin the
// draws out.
const scheduleSteps = 192

// rankedSteps is the bound of a ranked Run, whose choices are not drawn.
const rankedSteps = 512

// ranksDrawn is how many ranks a ranked Run draws from.
const ranksDrawn = 8

// networkReads is how often in a row every goroutine that is not waiting must
// be read as waiting for the network, before the schedule takes it to wait for
// one it holds: a statement does for a row another transaction has locked. Every
// read stops the world, so of a goroutine found to wait so it is asked once
// ([Schedule.Freed]).
const networkReads = 300

// stuckReads is how often in a row the schedule must find that all wait for the
// network, with nobody held, before it takes them to wait for ever.
const stuckReads = 20

// parkedSteps bounds the point a parked Run stops its goroutine at: about as
// many as a login has.
const parkedSteps = 32

// Schedule orders the goroutines of a [ClockCase] bubble at their yield
// points ([Schedule.Yield], the hook the code under test calls) by draw, never by sleep: while a Run is on, a
// goroutine reaching a point is held there until a draw releases it. The
// bubble's idle moments are the scheduler's steps, so a schedule replays
// and shrinks like any other draw. A goroutine may be held under a lock, as
// after a snapshot is read inside a write: those that wait for the lock count
// as waiting, and as a run ends only once nobody is held, the holder goes on.
type Schedule struct {
	t *rapid.T

	mu   sync.Mutex
	on   bool
	held []hold
	// observing is set while Run's idle observes: its own reads must not
	// hold the goroutine that draws the releases.
	observing bool
	// wake tells a driver waiting for work that a goroutine was held.
	wake chan struct{}
	// stacks is reused by every idle read ([Schedule.settle]); dump is
	// the last.
	stacks []byte
	dump   string
	// ordered is how many of held are in the order that a draw counts in
	// ([Schedule.order]).
	ordered int
	// runs counts the Runs, so the ops of two have other names.
	runs int
	// network are the goroutines of the last idle read that wait for the network,
	// and waiting those found to wait there for one that is held: each with its
	// stack, so another call of the same goroutine is another wait.
	network, waiting map[string]string
	// locked says that one waited for a lock at the last idle moment.
	locked bool
	// reads counts the idle reads.
	reads int

	// Stuck, if set, is called each time that all wait for the network and seem to do
	// so for ever: what they wait for has to come from the test.
	Stuck func()
	// Blocked, if set, is asked each time that all wait for the network, and says that it
	// is so: then Stuck is called at once. How long the reads take until Stuck is called
	// otherwise goes by the load, and what waits can give up first.
	Blocked func() bool
	// Waiting, if set, is how many statements wait for a lock in the database. It is asked
	// before those that wait for the network are taken to wait for one that is held: a
	// loaded database can be slow to answer too.
	Waiting func() int
}

type hold struct {
	point string
	// by names the goroutine held.
	by      string
	release chan struct{}
	// gives is that it goes on after all others ([Schedule.GiveWay]).
	gives bool
}

// NewSchedule is t's schedule. Make it inside the case's bubble.
func NewSchedule(t *rapid.T) *Schedule {
	return &Schedule{t: t, wake: make(chan struct{}, 1)}
}

// On reports whether a Run is on, which has who waits for ever go on ([Schedule.Stuck]).
func (s *Schedule) On() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.on && !s.observing
}

// Yield holds the calling goroutine at point while a Run is on, until a
// draw releases it. At "unlock", where it let go of a lock, it does so only if one waited
// for a lock when all were last idle: that one has it then.
func (s *Schedule) Yield(point string) {
	s.yield(point, false)
}

// GiveWay is Yield for who waits for another to come: only a schedule that draws each step
// has it go on while another can, or an op can start. A run whose ops go on one by one
// would else have it wait in vain.
func (s *Schedule) GiveWay(point string) {
	s.yield(point, true)
}

func (s *Schedule) yield(point string, gives bool) {
	s.mu.Lock()

	if !s.on || s.observing || point == "unlock" && !s.locked {
		s.mu.Unlock()

		return
	}

	h := hold{
		point: point, by: goroutineName(), release: make(chan struct{}), gives: gives,
	}
	s.held = append(s.held, h)
	s.mu.Unlock()

	select {
	case s.wake <- struct{}{}:
	default:
	}

	<-h.release
}

// Freed has the schedule forget who waits for one it holds: what they wait for may
// be free, and their answer on its way.
func (s *Schedule) Freed() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.waiting = nil
}

// waits reports whether all that wait for the network are known to wait for one
// that is held; now, they are from here on.
func (s *Schedule) waits(now bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if now {
		s.waiting = maps.Clone(s.network)

		return true
	}

	for g, stack := range s.network {
		if s.waiting[g] != stack {
			return false
		}
	}

	return true
}

// opDone is an op's end: what it panicked with, if it did.
type opDone struct {
	panicked bool
	value    any
}

// Run runs ops, each on a goroutine of its own, and returns once all
// ended and no goroutine is held. The schedule's on-switch is drawn
// first, so shrinking can turn it off: then the ops start in order, each
// once nobody is held, and the longest held goes on. On, at every idle moment it
// draws whether to start the next op or which held goroutine to release
// to its next point; or, ranked, it draws a rank for each goroutine and op
// once, and the lowest rank goes on whenever it can. Choices drawn one by one
// hardly ever keep one goroutine waiting while another runs through all its
// points, which is what a read overtaken by a whole request takes. Ranks put
// one before another, never inside it. So half of the runs are parked: the ops
// go on one by one, to their ends, but the goroutine at a drawn step, which
// waits there until nothing else can go on. idle, when given, runs at each idle moment: where a
// property observes the system between steps of the interleaving. An op's
// panic, which is how rapid fails, is raised again on the caller's
// goroutine once every op ended.
//
//nolint:gocyclo // one loop, one branch per way it can go on
func (s *Schedule) Run(label string, idle func(), ops ...func()) {
	// Off, no two ops overlap: rarely, as the shrinker finds 0 whatever its share.
	on := rapid.IntRange(0, 7).Draw(s.t, label+": scheduled") > 0

	done := make(chan opDone, len(ops))
	running, next := 0, 0

	s.runs++

	start := func(op func()) {
		running++

		// What an op starts, on whatever goroutine, is told apart by the op.
		name := fmt.Sprintf("run %d op %d", s.runs, next)

		go func() {
			ended := false

			labelGoroutine(name)

			defer func() {
				if !ended {
					done <- opDone{panicked: true, value: recover()}
				}
			}()

			op()

			ended = true

			done <- opDone{}
		}()
	}

	finished := func(d opDone) {
		running--

		if d.panicked {
			panic(d.value)
		}
	}

	// What is still at work, as on a timer that the caller waited for too, is past its
	// points or held at one by the machine's luck.
	s.settle()
	s.Freed()

	s.mu.Lock()
	s.on = true
	s.mu.Unlock()

	// A failure leaves no op running: one would outlive its case and act
	// on what the case tore down.
	defer func() {
		s.off()

		for ; running > 0; running-- {
			<-done
		}
	}()

	steps, limit, stuck := 0, scheduleSteps, 0

	// ranks are the drawn ranks by goroutine; nil when choices are drawn.
	var ranks map[string]int

	// parkAt is the step whose goroutine parks, parked its release.
	parkAt := -1

	var parked chan struct{}

	if on {
		switch rapid.IntRange(0, 3).Draw(s.t, label+": mode") {
		case 0:
		case 1:
			ranks, limit = map[string]int{}, rankedSteps
		default:
			parkAt = rapid.IntRange(0, parkedSteps-1).Draw(s.t, label+": parks at")
			limit = rankedSteps
		}
	}

	rank := func(name string) int {
		r, ok := ranks[name]
		if !ok {
			r = rapid.IntRange(0, ranksDrawn-1).Draw(s.t, label+": rank")
			ranks[name] = r
		}

		return r
	}

	for {
		locked, network := s.settle()

		s.mu.Lock()
		s.locked = locked
		s.mu.Unlock()

		for drained := false; !drained; {
			select {
			case d := <-done:
				finished(d)
			default:
				drained = true
			}
		}

		if idle != nil {
			s.observe(idle)
		}

		held := s.order()

		choices := len(held)
		if next < len(ops) {
			choices++
		}

		if choices == 0 {
			if running == 0 {
				return
			}

			// Nobody it could wait for is held, so the answer comes.
			if network {
				s.Freed()

				// What it lets go may come to be only later, so it is asked again.
				stuck++
				if s.Stuck != nil && (stuck%stuckReads == 0 ||
					s.Blocked != nil && s.Blocked()) {
					s.Stuck()
				}

				continue
			}

			stuck = 0

			// The bubble's clock moves only once nothing waits on a lock;
			// a holder that waits on it never lets go.
			if locked {
				crash(fmt.Sprintf(
					"%s: a goroutine waits on a lock whose holder waits on the clock or another goroutine:\n%s",
					label,
					s.dump,
				))
			}

			// Whatever runs waits on time or on another goroutine;
			// blocking here lets the bubble's clock move.
			select {
			case d := <-done:
				finished(d)
			case <-s.wake:
			}

			continue
		}

		steps++

		stuck = 0

		// Starting the next op is choice 0, so a schedule shrinks toward
		// the ops started first and the held released oldest first.
		var i int

		switch {
		case !on || steps > limit:
			i = oneByOne(held, nil, next < len(ops))
		case parkAt >= 0:
			if parked == nil && len(held) > 0 && steps > parkAt {
				parked = held[0].release

				s.t.Logf("%s: park %s", label, held[0].point)
			}

			i = oneByOne(held, parked, next < len(ops))
		case ranks == nil:
			i = rapid.IntRange(0, choices-1).Draw(s.t, label)
		default:
			var turns []int
			if next < len(ops) {
				turns = append(turns, rank(fmt.Sprintf("op %d", next)))
			}

			for _, h := range held {
				turn := rank(h.by)
				if h.gives {
					turn += ranksDrawn
				}

				turns = append(turns, turn)
			}

			i = slices.Index(turns, slices.Min(turns))
		}

		if next < len(ops) {
			if i == 0 {
				s.t.Logf("%s: start op %d", label, next)
				start(ops[next])
				next++

				continue
			}

			i--
		}

		s.mu.Lock()
		h := s.held[i]
		s.held = append(s.held[:i:i], s.held[i+1:]...)
		s.ordered = len(s.held)
		s.mu.Unlock()

		s.t.Logf(
			"%s: release %s at %s",
			label,
			h.point,
			time.Now().Format(time.RFC3339Nano),
		)
		close(h.release)
	}
}

// oneByOne is the choice of a run whose ops go on one by one: the longest held, then the
// next op, if there is one, then who gives way, and parked last. The next op is choice 0,
// and each held one's index is one more then.
func oneByOne(held []hold, parked chan struct{}, next bool) int {
	i := slices.IndexFunc(held, func(h hold) bool {
		return h.release != parked && !h.gives
	})

	if i < 0 && next {
		return 0
	}

	if i < 0 {
		i = max(0, slices.IndexFunc(held, func(h hold) bool {
			return h.release != parked
		}))
	}

	if next {
		i++
	}

	return i
}

// order is who is held, the longest held first. One release can wake many, and
// which of them comes to its point first is the machine's matter: those held
// since the last draw stand in the order of what they do and for whom, so that
// a draw picks the same one in every run of its seed.
func (s *Schedule) order() []hold {
	s.mu.Lock()
	defer s.mu.Unlock()

	if late := s.held[s.ordered:]; len(late) > 1 {
		doing := map[string]string{}

		for g := range strings.SplitSeq(s.dump, "\n\n") {
			name, _, _ := strings.Cut(g, " [")
			doing[name] = whatItDoes(g)
		}

		slices.SortStableFunc(late, func(a, b hold) int {
			return strings.Compare(doing[a.by], doing[b.by])
		})
	}

	s.ordered = len(s.held)

	return s.held
}

// whatItDoes is a goroutine's stack without what differs from run to run: its
// pprof labels, then each call by its line.
func whatItDoes(stack string) string {
	header, calls, _ := strings.Cut(stack, "\n")
	_, label, _ := strings.Cut(header, "]")

	var b strings.Builder

	b.WriteString(label)

	for line := range strings.Lines(calls) {
		if at, ok := strings.CutPrefix(line, "\t"); ok {
			at, _, _ = strings.Cut(at, " +0x")
			b.WriteString(at)
			b.WriteByte('\n')
		}
	}

	return b.String()
}

// labelGoroutine names whom the calling goroutine works for, and all that it
// starts from here on.
func labelGoroutine(of string) {
	pprof.SetGoroutineLabels(
		pprof.WithLabels(context.Background(), pprof.Labels("of", of)),
	)
}

// crash ends the process with text. An op that waits on a lock for ever cannot be
// ended, nor its bubble, so a failure of the test would wait for them for ever.
func crash(text string) {
	go func() { panic(text) }()

	select {}
}

// goroutineName is the name of the calling goroutine in a stack dump.
func goroutineName() string {
	buf := make([]byte, 64)
	name, _, _ := strings.Cut(string(buf[:runtime.Stack(buf, false)]), " [")

	return name
}

// observe runs idle with the points passing.
func (s *Schedule) observe(idle func()) {
	s.mu.Lock()
	s.observing = true
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.observing = false
		s.mu.Unlock()
	}()

	idle()
}

// settle returns once every other goroutine of the bubble waits: on what
// synctest calls durable, or on a sync lock, which [synctest.Wait] does not
// count as waiting, though a point held under a lock leaves its waiters
// with no way on until a draw releases the holder. locked says some did.
//
// network says that some wait for the network still, and have for a while.
func (s *Schedule) settle() (bool, bool) {
	for reads := 0; ; {
		switch s.idle() {
		case idleDurable:
			// synctest.Wait never returns once a goroutine waits on a
			// lock, so the read is made twice, apart, before it.
			runtime.Gosched()

			if s.idle() != idleDurable {
				continue
			}

			synctest.Wait()

			return false, false
		case idleLocked:
			return true, false
		case idleNetwork:
			reads++

			now := reads == networkReads
			if now && s.Waiting != nil && s.Waiting() < len(s.network) {
				now, reads = false, 0
			}

			if s.waits(now) {
				return false, true
			}
		default:
			reads = 0
		}

		runtime.Gosched()
	}
}

const (
	idleBusy = iota
	idleNetwork
	idleDurable
	idleLocked
)

// idle reads every goroutine's state from the stacks: the bubble's, but
// the caller, are idle when each waits durably or on a sync lock.
func (s *Schedule) idle() int {
	if s.stacks == nil {
		s.stacks = make([]byte, 1<<16)
	}

	s.reads++

	n := runtime.Stack(s.stacks, true)
	for n == len(s.stacks) {
		s.stacks = make([]byte, 2*len(s.stacks))
		n = runtime.Stack(s.stacks, true)
	}

	s.dump = string(s.stacks[:n])

	// The caller's own header comes first and names the bubble.
	headers := strings.Split(s.dump, "\n\n")
	bubble := bubbleOf(headers[0])
	verdict := idleDurable
	s.network = map[string]string{}

	for _, g := range headers[1:] {
		status := g[strings.IndexByte(g, '[')+1:]
		status = status[:strings.IndexAny(status, ",]")]

		switch b := bubbleOf(g); {
		case b == bubble:
		case b == "" && !outsideWait(status):
			// A goroutine leaves its bubble while it helps the collector,
			// so one not waiting as goroutines outside a bubble do may be
			// the bubble's.
			return idleBusy
		default:
			continue
		}

		switch {
		case strings.HasSuffix(status, "(durable)"):
		case status == "sync.Mutex.Lock" || status == "sync.RWMutex.Lock" || status == "sync.RWMutex.RLock":
			verdict = idleLocked
		case status == "IO wait":
			header, stack, _ := strings.Cut(g, "\n")
			name, _, _ := strings.Cut(header, " [")
			s.network[name] = stack
		default:
			return idleBusy
		}
	}

	if len(s.network) > 0 {
		return idleNetwork
	}

	return verdict
}

// outsideWait reports whether status is a wait goroutines outside any
// bubble sit in: on a channel, I/O, a syscall (the signal loop, the CPU
// profiler's writer) or the clock, never on a lock or the collector.
func outsideWait(status string) bool {
	for _, w := range []string{"chan ", "select", "syscall", "IO wait", "sleep", "sync.Cond.Wait", "sync.WaitGroup.Wait", "finalizer wait"} {
		if strings.HasPrefix(status, w) {
			return true
		}
	}

	return false
}

// bubbleOf is the synctest bubble a goroutine's stack header names, "" for
// none.
func bubbleOf(stack string) string {
	header, _, _ := strings.Cut(stack, "\n")

	_, b, ok := strings.Cut(header, "synctest bubble ")
	if !ok {
		return ""
	}

	id, _, _ := strings.Cut(b, "]")

	return id
}

// off lets points pass and releases every held goroutine.
func (s *Schedule) off() {
	s.mu.Lock()
	held := s.held
	s.on, s.held, s.ordered = false, nil, 0
	s.mu.Unlock()

	for _, h := range held {
		close(h.release)
	}
}
