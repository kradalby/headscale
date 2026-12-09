package policymodel

import (
	"sync"
	"testing/synctest"

	"pgregory.net/rapid"
)

// scheduleSteps bounds the choices one Run draws; past it the points pass,
// so a goroutine that keeps returning to a point cannot spin the draws out.
const scheduleSteps = 64

// Schedule orders the goroutines of a [ClockCase] bubble at their yield
// points ([Schedule.Yield], the hook the code under test calls) by draw, never by sleep: while a Run is on, a
// goroutine reaching a point is held there until a draw releases it. The
// bubble's idle moments are the scheduler's steps, so a schedule replays
// and shrinks like any other draw. A point holds no lock, which is what
// lets synctest tell the bubble idle while goroutines are held.
type Schedule struct {
	t *rapid.T

	mu   sync.Mutex
	on   bool
	held []hold
	// wake tells a driver waiting for work that a goroutine was held.
	wake chan struct{}
}

type hold struct {
	point   string
	release chan struct{}
}

// NewSchedule is t's schedule. Make it inside the case's bubble.
func NewSchedule(t *rapid.T) *Schedule {
	return &Schedule{t: t, wake: make(chan struct{}, 1)}
}

// Yield holds the calling goroutine at point while a Run is on, until a
// draw releases it.
func (s *Schedule) Yield(point string) {
	s.mu.Lock()

	if !s.on {
		s.mu.Unlock()

		return
	}

	h := hold{point: point, release: make(chan struct{})}
	s.held = append(s.held, h)
	s.mu.Unlock()

	select {
	case s.wake <- struct{}{}:
	default:
	}

	<-h.release
}

// opDone is an op's end: what it panicked with, if it did.
type opDone struct {
	panicked bool
	value    any
}

// Run runs ops, each on a goroutine of its own, and returns once all
// ended and no goroutine is held. The schedule's on-switch is drawn
// first, so shrinking can turn it off: then the ops start in order, each
// once the bubble is idle, and points pass. On, at every idle moment it
// draws whether to start the next op or which held goroutine to release
// to its next point. idle, when given, runs at each idle moment: where a
// property observes the system between steps of the interleaving. An op's
// panic, which is how rapid fails, is raised again on the caller's
// goroutine once every op ended.
func (s *Schedule) Run(label string, idle func(), ops ...func()) {
	on := rapid.Bool().Draw(s.t, label+": scheduled")

	done := make(chan opDone, len(ops))
	running := 0

	start := func(op func()) {
		running++

		go func() {
			ended := false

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

	s.mu.Lock()
	s.on = on
	s.mu.Unlock()

	// A failure leaves no op running: one would outlive its case and act
	// on what the case tore down.
	defer func() {
		s.off()

		for ; running > 0; running-- {
			<-done
		}
	}()

	next, steps := 0, 0

	for {
		synctest.Wait()

		for drained := false; !drained; {
			select {
			case d := <-done:
				finished(d)
			default:
				drained = true
			}
		}

		if idle != nil {
			idle()
		}

		s.mu.Lock()
		held := s.held
		s.mu.Unlock()

		if !on || steps >= scheduleSteps {
			// off released what was held; the copy above is stale.
			s.off()

			held = nil

			if next < len(ops) {
				start(ops[next])
				next++

				continue
			}
		}

		choices := len(held)
		if next < len(ops) {
			choices++
		}

		if choices == 0 {
			if running == 0 {
				return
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

		// Starting the next op is choice 0, so a schedule shrinks toward
		// the ops started first and the held released oldest first.
		i := rapid.IntRange(0, choices-1).Draw(s.t, label)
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
		s.mu.Unlock()

		s.t.Logf("%s: release %s", label, h.point)
		close(h.release)
	}
}

// off lets points pass and releases every held goroutine.
func (s *Schedule) off() {
	s.mu.Lock()
	held := s.held
	s.on, s.held = false, nil
	s.mu.Unlock()

	for _, h := range held {
		close(h.release)
	}
}
