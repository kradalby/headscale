package policymodel

import (
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// minReachCases is the fewest cases a run draws for its reach to be
// judged.
const minReachCases = 100

// A schedule reaches the orders of two ops' points that interleave them,
// not only the order they start in.
func TestRapidScheduleReachesInterleavings(t *testing.T) {
	orders, cases := map[string]bool{}, 0

	rapid.Check(t, func(rt *rapid.T) {
		cases++

		ClockCase(t, func() {
			s := NewSchedule(rt)

			var (
				mu  sync.Mutex
				got []string
			)

			op := func(name string) func() {
				return func() {
					for _, p := range []string{"1", "2"} {
						s.Yield(name + p)

						mu.Lock()

						got = append(got, name+p)
						mu.Unlock()
					}
				}
			}

			s.Run("ab", nil, op("a"), op("b"))

			if len(got) != 4 {
				rt.Fatalf("ops passed %v", got)
			}

			orders[strings.Join(got, " ")] = true
		})
	})

	// A run of a few cases says nothing of reach: the pull request's
	// soak budget draws two.
	if cases < minReachCases {
		return
	}

	for _, want := range []string{"a1 a2 b1 b2", "a1 b1 a2 b2", "b1 b2 a1 a2"} {
		if !orders[want] {
			t.Errorf("never reached %q; reached %v", want, orders)
		}
	}
}

// Past the step cap a Run lets goroutines still held at a point go, so
// one that keeps returning to a point ends.
func TestRapidScheduleRunsPastStepCap(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		ClockCase(t, func() {
			s := NewSchedule(rt)

			op := func() {
				for range 2 * scheduleSteps {
					s.Yield("p")
				}
			}

			s.Run("cap", nil, op, op)
		})
	})
}

// A goroutine outside the bubble sitting in a syscall, as the signal loop
// and the CPU profiler's writer do for good, is none of the bubble's: the
// schedule settles beside it.
func TestRapidScheduleSettlesBesideOutsideSyscalls(t *testing.T) {
	var fds [2]int

	err := syscall.Pipe(fds[:])
	if err != nil {
		t.Fatal(err)
	}

	read := make(chan struct{})

	go func() {
		defer close(read)

		var b [1]byte

		_, _ = syscall.Read(fds[0], b[:])
	}()

	t.Cleanup(func() {
		_, _ = syscall.Write(fds[1], []byte{0})

		<-read

		_ = syscall.Close(fds[0])
		_ = syscall.Close(fds[1])
	})

	rapid.Check(t, func(rt *rapid.T) {
		ClockCase(t, func() {
			s := NewSchedule(rt)
			op := func() { s.Yield("p") }

			s.Run("beside", nil, op, op)
		})
	})
}

// A failure the idle observation raises leaves no op running: one would
// outlive the case, and act on what the case tore down.
func TestRapidScheduleFailureWaitsForOps(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		ClockCase(t, func() {
			s := NewSchedule(rt)

			var started, ended atomic.Bool

			defer func() {
				r := recover()
				if r != "idle" {
					panic(r)
				}

				if !ended.Load() {
					rt.Fatalf("Run raised its failure with its op still running")
				}
			}()

			s.Run("fail", func() {
				if started.Load() {
					panic("idle")
				}
			}, func() {
				started.Store(true)
				s.Yield("p")
				time.Sleep(time.Minute) //nolint:forbidigo // synctest fake clock
				ended.Store(true)
			})
		})
	})
}

// A point held under a lock leaves the lock's waiters idle to the
// schedule, which synctest alone does not count as waiting: the run goes
// on, and reaches the waiter's op waiting on the holder as well as ending
// before it.
func TestRapidScheduleHoldsPointsUnderLocks(t *testing.T) {
	orders, cases := map[string]bool{}, 0

	rapid.Check(t, func(rt *rapid.T) {
		cases++

		ClockCase(t, func() {
			s := NewSchedule(rt)

			var (
				lock sync.Mutex
				mu   sync.Mutex
				got  []string
			)

			done := func(name string) {
				mu.Lock()

				got = append(got, name)
				mu.Unlock()
			}

			s.Run("locked", nil, func() {
				s.Yield("before the lock")
				lock.Lock()
				s.Yield("under the lock")
				lock.Unlock()
				done("holder")
			}, func() {
				if !lock.TryLock() {
					done("waits")
					lock.Lock()
				}

				lock.Unlock()
				done("waiter")
			})

			orders[strings.Join(got, " ")] = true
		})
	})

	// A run of a few cases says nothing of reach: the pull request's
	// soak budget draws two.
	if cases < minReachCases {
		return
	}

	for _, want := range []string{"waiter holder", "waits holder waiter"} {
		if !orders[want] {
			t.Errorf("never reached %q; reached %v", want, orders)
		}
	}
}
