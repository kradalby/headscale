package policymodel

import (
	"context"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// reachesOrders holds the schedule to reach each order of want: what run, given a
// schedule, reports in turn through its note. The draws are fixed ones, so
// whether it does is no matter of luck.
func reachesOrders(
	t *testing.T,
	run func(s *Schedule, note func(string)),
	want ...string,
) {
	t.Helper()

	order := rapid.Custom(func(rt *rapid.T) string {
		var got []string

		ClockCase(t, func() {
			var mu sync.Mutex

			run(NewSchedule(rt), func(what string) {
				mu.Lock()
				defer mu.Unlock()

				got = append(got, what)
			})
		})

		return strings.Join(got, " ")
	})

	orders := map[string]int{}
	for seed := range 500 {
		orders[order.Example(seed)]++
	}

	for _, w := range want {
		if orders[w] == 0 {
			t.Errorf("never reached %q; reached %v", w, orders)
		}
	}

	t.Log(orders)
}

// A schedule reaches the orders of two ops' points that interleave them,
// not only the order they start in.
func TestScheduleReachesInterleavings(t *testing.T) {
	reachesOrders(t, func(s *Schedule, note func(string)) {
		op := func(name string) func() {
			return func() {
				for _, p := range []string{"1", "2"} {
					s.Yield(name + p)
					note(name + p)
				}
			}
		}

		s.Run("ab", nil, op("a"), op("b"))
	}, "a1 a2 b1 b2", "a1 b1 a2 b2", "b1 b2 a1 a2")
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
func TestScheduleHoldsPointsUnderLocks(t *testing.T) {
	reachesOrders(t, func(s *Schedule, note func(string)) {
		var lock sync.Mutex

		s.Run("locked", nil, func() {
			s.Yield("before the lock")
			lock.Lock()
			s.Yield("under the lock")
			lock.Unlock()
			note("holder")
		}, func() {
			if !lock.TryLock() {
				note("waits")
				lock.Lock()
			}

			lock.Unlock()
			note("waiter")
		})
	}, "waiter holder", "waits holder waiter")
}

// A lock whose holder waits on the clock ends the test with its text: the
// bubble's clock stands still, so neither goroutine can be ended.
func TestScheduleEndsStuckRun(t *testing.T) {
	const child = "HEADSCALE_TEST_STUCK_SCHEDULE"

	if os.Getenv(child) == "" {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()

		//nolint:gosec // this test itself
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$")

		cmd.Env = append(os.Environ(), child+"=1")

		out, err := cmd.CombinedOutput()
		if err == nil || ctx.Err() != nil ||
			!strings.Contains(string(out), "stuck: a goroutine waits on a lock") {
			t.Fatalf("a stuck run ends with %v (%v):\n%s", err, ctx.Err(), out)
		}

		return
	}

	// Something to wait for outside, as a test binary has: without it the
	// runtime itself sees that nothing can go on.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt)

	runs := rapid.Custom(func(rt *rapid.T) bool {
		ClockCase(t, func() {
			var lock sync.Mutex

			op := func() {
				lock.Lock()
				defer lock.Unlock()

				<-time.After(time.Second)
			}

			NewSchedule(rt).Run("stuck", nil, op, op)
		})

		return true
	})

	// Off, a schedule runs one op after the other.
	for seed := range 50 {
		runs.Example(seed)
	}
}
