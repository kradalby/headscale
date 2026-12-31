package policymodel

import (
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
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

// One that waits at a point for another to come meets it in every kind of run, and goes
// on once the other waits for it.
func TestScheduleHasOthersComeFirst(t *testing.T) {
	for seed := range 200 {
		rapid.Custom(func(rt *rapid.T) bool {
			ClockCase(t, func() {
				var (
					s    = NewSchedule(rt)
					mu   sync.Mutex
					came atomic.Bool
				)

				s.Run("ab", nil, func() {
					s.Yield("a1")
					mu.Lock()
					defer mu.Unlock()

					for range 20 {
						s.GiveWay("a waits for b")
					}

					if !came.Load() {
						t.Errorf("seed %d: b did not come", seed)
					}
				}, func() {
					s.Yield("b1")
					came.Store(true)
					mu.Lock()
					defer mu.Unlock()

					s.Yield("b2")
				})
			})

			return true
		}).Example(seed)
	}
}

// The draws alone decide which goroutine goes on, whichever of those that one
// release woke comes to its point first.
func TestScheduleReplays(t *testing.T) {
	order := rapid.Custom(func(rt *rapid.T) string {
		var got []string

		ClockCase(t, func() {
			s := NewSchedule(rt)
			woken := make(chan struct{})

			var (
				mu      sync.Mutex
				workers sync.WaitGroup
			)

			for _, name := range []string{"a", "b", "c", "d", "e"} {
				workers.Go(func() {
					labelGoroutine(name)
					<-woken

					for range rand.IntN(200) { //nolint:gosec // the machine's luck
						runtime.Gosched()
					}

					s.Yield("p")
					mu.Lock()
					defer mu.Unlock()

					got = append(got, name)
				})
			}

			s.Run("race", nil, func() {
				close(woken)
				workers.Wait()
			})
		})

		return strings.Join(got, " ")
	})

	orders := map[string]bool{}

	for seed := range 200 {
		want := order.Example(seed)
		orders[want] = true

		for range 3 {
			if got := order.Example(seed); got != want {
				t.Fatalf("seed %d gives %q, then %q", seed, want, got)
			}
		}
	}

	if len(orders) < 60 {
		t.Errorf("the draws reach %d orders", len(orders))
	}
}

// TestScheduleGivesALockToWhoWaits: who lets go of a lock and asks for it again at once
// does not have it before one that waited for it.
func TestScheduleGivesALockToWhoWaits(t *testing.T) {
	order := rapid.Custom(func(rt *rapid.T) string {
		var got []string

		ClockCase(t, func() {
			s := NewSchedule(rt)

			var mu sync.Mutex

			takes := func(name string, times int) func() {
				return func() {
					for range times {
						mu.Lock()

						got = append(got, name)

						s.Yield("holds")
						mu.Unlock()
						s.Yield("unlock")
					}
				}
			}

			s.Run("race", nil, takes("a", 2), takes("b", 1))
		})

		return strings.Join(got, " ")
	})

	orders := map[string]int{}
	for seed := range 200 {
		orders[order.Example(seed)]++
	}

	// a starts first, and has it twice in a row only if b started later.
	for _, want := range []string{"a b a", "a a b"} {
		if orders[want] == 0 {
			t.Errorf("never reached %q", want)
		}
	}

	for seed := range 200 {
		want := order.Example(seed)
		if got := order.Example(seed); got != want {
			t.Fatalf("seed %d gives %q, then %q", seed, want, got)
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

// Who waits for the network for one the schedule holds, as a statement does for a
// locked row, is found to do so once and not again at every step, and is waited for
// again once what it waits for may be free: then its answer comes before the next
// step.
func TestScheduleFindsWaiterOnce(t *testing.T) {
	const points = 40

	ran := rapid.Custom(func(rt *rapid.T) bool {
		early, reads, waited := false, 0, false

		// The answer takes its time, on a clock outside the bubble.
		ask, wrote := make(chan *os.File, 1), make(chan error, 1)

		go func() {
			b := <-ask

			time.Sleep(time.Millisecond) //nolint:forbidigo // as a server takes

			_, err := b.Write([]byte{0})
			wrote <- err
		}()

		ClockCase(t, func() {
			a, b, err := socketpair()
			if err != nil {
				t.Error(err)

				return
			}

			defer a.Close()
			defer b.Close()

			s := NewSchedule(rt)

			var answered atomic.Bool

			s.Run("row", nil, func() {
				_, err := a.Read(make([]byte, 1))
				if err != nil {
					t.Error(err)
				}

				answered.Store(true)
			}, func() {
				for range points {
					s.Yield("holds the row")
				}

				waited = !answered.Load()

				ask <- b

				s.Freed()

				s.mu.Lock()
				on := s.on
				s.mu.Unlock()

				s.Yield("let go")

				early = on && !answered.Load()
			})

			reads = s.reads
		})

		err := <-wrote
		if err != nil {
			t.Error(err)
		}

		if early {
			t.Error("a step came before the answer")
		}

		if reads > 5*networkReads {
			t.Errorf("%d idle reads for %d points beside one who waits", reads, points)
		}

		return waited
	})

	waited := 0

	for seed := range 50 {
		if ran.Example(seed) {
			waited++
		}
	}

	if waited == 0 {
		t.Error("nobody waited while the points passed")
	}
}

// What a run waits for may come to be only after it was found stuck, before others
// went on or while nobody did: it is found stuck again.
func TestScheduleIsStuckAgain(t *testing.T) {
	ran := rapid.Custom(func(rt *rapid.T) int {
		times := 0

		ClockCase(t, func() {
			a, b, err := socketpair()
			if err != nil {
				t.Error(err)

				return
			}

			defer a.Close()
			defer b.Close()

			read := func() {
				_, err := a.Read(make([]byte, 1))
				if err != nil {
					t.Error(err)
				}
			}

			s := NewSchedule(rt)
			s.Stuck = func() {
				// The first time it has nothing to let go yet.
				if times++; times > 1 {
					_, err := b.Write([]byte{0})
					if err != nil {
						t.Error(err)
					}
				}
			}

			s.Run("stuck", nil, func() {
				read()
				s.Yield("goes on")
				read()
			})
		})

		return times
	})

	for seed := range 5 {
		if times := ran.Example(seed); times != 3 {
			t.Errorf("found stuck %d times, not 3", times)
		}
	}
}

// A run that is said to wait for the test is found stuck at once: not once the machine
// has done so many reads.
func TestScheduleIsBlocked(t *testing.T) {
	ran := rapid.Custom(func(rt *rapid.T) int {
		asked := 0

		ClockCase(t, func() {
			a, b, err := socketpair()
			if err != nil {
				t.Error(err)

				return
			}

			defer a.Close()
			defer b.Close()

			s := NewSchedule(rt)
			s.Blocked = func() bool {
				asked++

				return asked > 1
			}
			s.Stuck = func() {
				_, err := b.Write([]byte{0})
				if err != nil {
					t.Error(err)
				}
			}

			s.Run("blocked", nil, func() {
				_, err := a.Read(make([]byte, 1))
				if err != nil {
					t.Error(err)
				}
			})
		})

		return asked
	})

	for seed := range 5 {
		if asked := ran.Example(seed); asked < 2 || asked >= stuckReads {
			t.Errorf("asked %d times, not at once", asked)
		}
	}
}

// TestScheduleWaitsForASlowDatabase: a statement that waits for no lock is only slow, and
// nobody goes on before its answer.
func TestScheduleWaitsForASlowDatabase(t *testing.T) {
	early := rapid.Custom(func(rt *rapid.T) bool {
		early := false

		ask, wrote := make(chan *os.File, 1), make(chan error, 1)

		go func() {
			b := <-ask

			// Longer than all the reads take after which it would count as waiting.
			time.Sleep(200 * time.Millisecond) //nolint:forbidigo // as a server takes

			_, err := b.Write([]byte{0})
			wrote <- err
		}()

		ClockCase(t, func() {
			a, b, err := socketpair()
			if err != nil {
				t.Error(err)

				return
			}

			defer a.Close()
			defer b.Close()

			var asked, answered atomic.Bool

			s := NewSchedule(rt)
			s.Waiting = func() int { return 0 }

			s.Run("slow", nil, func() {
				asked.Store(true)

				ask <- b

				_, err := a.Read(make([]byte, 1))
				if err != nil {
					t.Error(err)
				}

				answered.Store(true)
			}, func() {
				for range 3 {
					s.Yield("beside it")

					early = early || asked.Load() && !answered.Load()
				}
			})
		})

		err := <-wrote
		if err != nil {
			t.Error(err)
		}

		return early
	})

	for seed := range 10 {
		if early.Example(seed) {
			t.Fatalf("seed %d: another went on while the statement ran", seed)
		}
	}
}

// socketpair are two ends of a connection whose reads wait for the network.
func socketpair() (*os.File, *os.File, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, nil, err
	}

	for _, fd := range fds {
		err = errors.Join(err, syscall.SetNonblock(fd, true))
	}

	//nolint:gosec // file descriptors
	return os.NewFile(uintptr(fds[0]), "a"), os.NewFile(uintptr(fds[1]), "b"), err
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
