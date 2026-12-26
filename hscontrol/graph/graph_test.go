package graph

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestDerivedRecomputesOnlyOnChange(t *testing.T) {
	g := New()
	a := g.NewInput("a", 1, Same[int])
	b := g.NewInput("b", 10, Same[int])

	parityRuns, sumRuns := 0, 0
	parity := NewDerived(g, "parity", Same[int], func(s *Snapshot, _ int) int {
		parityRuns++

		return s.Get(a) % 2
	})
	sum := NewDerived(g, "sum", Same[int], func(s *Snapshot, _ int) int {
		sumRuns++

		return s.Get(parity) + s.Get(b)
	})

	s, err := g.Update(func(*Tx) error { return nil })
	if err != nil {
		t.Fatal(err)
	}

	if got := s.Get(sum); got != 11 || parityRuns != 1 || sumRuns != 1 {
		t.Fatalf("first: sum=%d parity runs=%d sum runs=%d", got, parityRuns, sumRuns)
	}

	// 1 -> 3 keeps the parity: the cutoff skips sum.
	s, _ = g.Update(func(tx *Tx) error { Set(tx, a, 3); return nil })
	if got := s.Get(sum); got != 11 || parityRuns != 2 || sumRuns != 1 {
		t.Fatalf("cutoff: sum=%d parity runs=%d sum runs=%d", got, parityRuns, sumRuns)
	}

	// b feeds only sum.
	s, _ = g.Update(func(tx *Tx) error { Set(tx, b, 20); return nil })
	if got := s.Get(sum); got != 21 || parityRuns != 2 || sumRuns != 2 {
		t.Fatalf("b: sum=%d parity runs=%d sum runs=%d", got, parityRuns, sumRuns)
	}

	rev := s.Rev()

	// Setting an equal value commits nothing.
	s, _ = g.Update(func(tx *Tx) error { Set(tx, b, 20); return nil })
	if s.Rev() != rev {
		t.Fatalf("no-op commit published rev %d, want %d", s.Rev(), rev)
	}
}

// TestUnreadDerivedRecomputes pins that cells are computed at commit, not
// on read: a derived cell nothing reads still costs its computation at
// every commit changing what it read.
func TestUnreadDerivedRecomputes(t *testing.T) {
	g := New()
	a := g.NewInput("a", 1, Same[int])

	runs := 0
	_ = NewDerived(g, "unread", Same[int], func(s *Snapshot, _ int) int {
		runs++

		return s.Get(a)
	})

	_, err := g.Update(func(*Tx) error { return nil })
	if err != nil {
		t.Fatal(err)
	}

	for i := range 3 {
		_, err := g.Update(func(tx *Tx) error { Set(tx, a, 10+i); return nil })
		if err != nil {
			t.Fatal(err)
		}
	}

	if runs != 4 {
		t.Fatalf(
			"unread cell ran %d times over a first and three changing commits, want 4",
			runs,
		)
	}
}

func TestSnapshotsAreImmutable(t *testing.T) {
	g := New()
	a := g.NewInput("a", "x", Same[string])

	old, _ := g.Update(func(tx *Tx) error { return nil })
	_, _ = g.Update(func(tx *Tx) error { Set(tx, a, "y"); return nil })

	if old.Get(a) != "x" || g.Snapshot().Get(a) != "y" {
		t.Fatalf("old=%q latest=%q", old.Get(a), g.Snapshot().Get(a))
	}

	if ChangedAt(old, a) == ChangedAt(g.Snapshot(), a) {
		t.Fatal("change revision did not move")
	}
}

func TestDerivedSeesPrevious(t *testing.T) {
	g := New()
	a := g.NewInput("a", 1, Same[int])
	highest := NewDerived(g, "highest", Same[int], func(s *Snapshot, prev int) int {
		return max(prev, s.Get(a))
	})

	for _, v := range []int{5, 2, 7, 3} {
		_, _ = g.Update(func(tx *Tx) error { Set(tx, a, v); return nil })
	}

	if got := g.Snapshot().Get(highest); got != 7 {
		t.Fatalf("max=%d, want 7", got)
	}
}

func TestDynamicDependencies(t *testing.T) {
	g := New()
	useB := g.NewInput("useB", false, Same[bool])
	a := g.NewInput("a", 1, Same[int])
	b := g.NewInput("b", 2, Same[int])

	runs := 0
	pick := NewDerived(g, "pick", Same[int], func(s *Snapshot, _ int) int {
		runs++

		if s.Get(useB) {
			return s.Get(b)
		}

		return s.Get(a)
	})

	_, _ = g.Update(func(*Tx) error { return nil })
	// b is not read while useB is false.
	_, _ = g.Update(func(tx *Tx) error { Set(tx, b, 3); return nil })

	if runs != 1 {
		t.Fatalf("runs=%d after unread input changed, want 1", runs)
	}

	s, _ := g.Update(func(tx *Tx) error { Set(tx, useB, true); return nil })
	if s.Get(pick) != 3 || runs != 2 {
		t.Fatalf("pick=%d runs=%d", s.Get(pick), runs)
	}
}

var errBoom = errors.New("boom")

func TestAbortedUpdatePublishesNothing(t *testing.T) {
	g := New()
	a := g.NewInput("a", 1, Same[int])
	_, _ = g.Update(func(*Tx) error { return nil })

	_, err := g.Update(func(tx *Tx) error {
		Set(tx, a, 2)

		if Peek(tx, a) != 2 {
			t.Fatal("peek misses staged value")
		}

		return errBoom
	})
	if !errors.Is(err, errBoom) || g.Snapshot().Get(a) != 1 {
		t.Fatalf("err=%v a=%d", err, g.Snapshot().Get(a))
	}
}

// TestPanickingUpdateReleasesTheGraph panics in a compute and checks the
// next update still commits and the panicked one published nothing.
func TestPanickingUpdateReleasesTheGraph(t *testing.T) {
	g := New()
	a := g.NewInput("a", 1, Same[int])
	_ = NewDerived(g, "boom", Same[int], func(s *Snapshot, _ int) int {
		if v := s.Get(a); v != 2 {
			return v
		}

		panic("boom")
	})
	_, _ = g.Update(func(*Tx) error { return nil })

	func() {
		defer func() { _ = recover() }()

		_, _ = g.Update(func(tx *Tx) error { Set(tx, a, 2); return nil })
	}()

	done := make(chan *Snapshot)

	go func() {
		s, _ := g.Update(func(tx *Tx) error { Set(tx, a, 3); return nil })
		done <- s
	}()

	select {
	case s := <-done:
		if s.Get(a) != 3 || s.Rev() != 2 {
			t.Fatalf("a=%d rev=%d, want 3 at rev 2", s.Get(a), s.Rev())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("update after a panicked one never returned")
	}
}

// TestGetPanicsOnAnotherGraphsHandleOfAnotherType reads a cell of another
// type through a handle of another graph: only a type mismatch fails
// loudly. A same-typed foreign handle reads this graph's cell silently
// (TestGetReadsAnotherGraphsHandleOfTheSameType).
func TestGetPanicsOnAnotherGraphsHandleOfAnotherType(t *testing.T) {
	g, other := New(), New()
	_ = g.NewInput("a", "x", Same[string])
	n := other.NewInput("n", 1, Same[int])

	s, _ := g.Update(func(*Tx) error { return nil })

	defer func() {
		if recover() == nil {
			t.Fatal("reading another graph's cell did not panic")
		}
	}()

	s.Get(n)
}

// TestGetReadsAnotherGraphsHandleOfTheSameType pins today's answer for a
// handle of another graph whose cell holds the same type: Get cannot see
// the handle is foreign and reads this graph's cell at its index,
// silently. Only a handle of another type fails the assertion and panics
// (TestGetPanicsOnAnotherGraphsHandleOfAnotherType). The day the package learns to
// tell graphs apart, this pin is the test that changes.
func TestGetReadsAnotherGraphsHandleOfTheSameType(t *testing.T) {
	g, other := New(), New()
	a := g.NewInput("a", 42, Same[int])
	b := other.NewInput("b", 7, Same[int])

	s, err := g.Update(func(*Tx) error { return nil })
	if err != nil {
		t.Fatal(err)
	}

	if got := s.Get(a); got != 42 {
		t.Fatalf("own handle reads %d, want 42", got)
	}

	if got := s.Get(b); got != 42 {
		t.Fatalf(
			"a foreign handle of the same type reads %d, want this graph's cell",
			got,
		)
	}

	if rev := ChangedAt(s, b); rev != s.Rev() {
		t.Fatalf("ChangedAt reads revision %d for a foreign handle", rev)
	}
}

// TestSubscriberWokenAfterStore pins the promise the mapper's hub sits
// on: a subscriber is woken only after the new snapshot is stored, so a
// woken reader never renders the state its commit replaced. The seam
// parks the writer between the store and the wake; a notify-before-store
// bug makes the parked wake-up arrive, or the parked snapshot stay old,
// on every run.
func TestSubscriberWokenAfterStore(t *testing.T) {
	g := New()
	a := g.NewInput("a", 1, Same[int])

	sub := g.Subscribe()

	_, _ = g.Update(func(*Tx) error { return nil }) // rev 1

	<-sub.C // drain the first wake-up

	parked, release := make(chan struct{}), make(chan struct{})

	afterStore = func() {
		parked <- struct{}{}

		<-release
	}
	defer func() { afterStore = nil }()

	done := make(chan *Snapshot, 1)

	go func() {
		s, _ := g.Update(func(tx *Tx) error { Set(tx, a, 2); return nil })
		done <- s
	}()

	select {
	case <-parked:
	case <-time.After(5 * time.Second):
		t.Fatal("writer never reached the seam")
	}

	// The parked commit is already readable: the store precedes the wake.
	s := g.Snapshot()
	if s.Rev() != 2 || s.Get(a) != 2 {
		t.Fatalf(
			"while parked, snapshot holds rev %d a=%d, want rev 2 a=2",
			s.Rev(),
			s.Get(a),
		)
	}

	// No wake-up may arrive while the writer sits between store and notify.
	select {
	case <-sub.C:
		t.Fatal("subscriber woken before the snapshot was stored")
	default:
	}

	close(release)

	select {
	case <-sub.C:
	case <-time.After(5 * time.Second):
		t.Fatal("subscriber never woken after the commit")
	}

	if s := g.Snapshot(); s.Rev() != 2 || s.Get(a) != 2 {
		t.Fatalf(
			"after the wake, snapshot holds rev %d a=%d, want rev 2 a=2",
			s.Rev(),
			s.Get(a),
		)
	}

	if s := <-done; s.Rev() != 2 {
		t.Fatalf("writer returned rev %d, want 2", s.Rev())
	}
}

// TestConcurrentUpdatesAndReaders commits from several writers while
// readers and subscribers come and go: no snapshot may mix revisions of
// its cells, and every subscriber must reach the last commit.
func TestConcurrentUpdatesAndReaders(t *testing.T) {
	g := New()
	a := g.NewInput("a", 0, Same[int])
	double := NewDerived(
		g,
		"double",
		Same[int],
		func(s *Snapshot, _ int) int { return 2 * s.Get(a) },
	)
	triple := NewDerived(g, "triple", Same[int], func(s *Snapshot, _ int) int {
		return s.Get(a) + s.Get(double)
	})

	_, _ = g.Update(func(*Tx) error { return nil })

	const writers, writes = 4, 200

	final := uint64(1 + writers*writes)

	var (
		wg   sync.WaitGroup
		errs = make(chan string, 16)
	)

	for range writers {
		wg.Go(func() {
			for range writes {
				_, _ = g.Update(
					func(tx *Tx) error { Set(tx, a, Peek(tx, a)+1); return nil },
				)
			}
		})
	}

	for range 4 {
		wg.Go(func() {
			sub := g.Subscribe()
			defer sub.Close()

			var last uint64

			for {
				s := g.Snapshot()
				if v := s.Get(a); s.Get(double) != 2*v || s.Get(triple) != 3*v {
					errs <- fmt.Sprintf(
						"rev %d mixes cells: a=%d double=%d triple=%d",
						s.Rev(),
						v,
						s.Get(double),
						s.Get(triple),
					)

					return
				}

				if s.Rev() < last {
					errs <- fmt.Sprintf("rev went back from %d to %d", last, s.Rev())

					return
				}

				if last = s.Rev(); last == final {
					return
				}

				select {
				case <-sub.C:
				case <-time.After(5 * time.Second):
					errs <- fmt.Sprintf("subscriber stuck at rev %d of %d", last, final)

					return
				}
			}
		})
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Error(err)
	}

	if s := g.Snapshot(); s.Rev() != final || s.Get(a) != writers*writes {
		t.Fatalf(
			"rev=%d a=%d, want rev %d a=%d",
			s.Rev(),
			s.Get(a),
			final,
			writers*writes,
		)
	}
}

func TestSubscriptionCoalesces(t *testing.T) {
	g := New()
	a := g.NewInput("a", 0, Same[int])

	sub := g.Subscribe()
	defer sub.Close()

	for i := 1; i <= 3; i++ {
		_, _ = g.Update(func(tx *Tx) error { Set(tx, a, i); return nil })
	}

	<-sub.C

	select {
	case <-sub.C:
		t.Fatal("wake-ups not coalesced")
	default:
	}

	if g.Snapshot().Get(a) != 3 {
		t.Fatal("latest snapshot missing last commit")
	}
}

// fullDiff is the keys whose entry differs between a and b, by comparing
// every key.
func fullDiff(a, b map[int]int) []int {
	var keys []int

	for k, v := range b {
		if ov, ok := a[k]; !ok || ov != v {
			keys = append(keys, k)
		}
	}

	for k := range a {
		if _, ok := b[k]; !ok {
			keys = append(keys, k)
		}
	}

	slices.Sort(keys)

	return keys
}

func toNative[K comparable, V any](m *Map[K, V]) map[K]V {
	out := maps.Collect(m.All())

	return out
}

func sortedUnique(keys []int) []int {
	keys = slices.Clone(keys)
	slices.Sort(keys)

	return slices.Compact(keys)
}

// TestMapChangesMatchFullDiff applies random edits, some net-zero, and
// checks that between any two Maps of the history the changes reported
// equal a full comparison, through the edit log while it reaches and by
// comparison beyond it.
func TestMapChangesMatchFullDiff(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // deterministic test input

	// Long enough to trim the log several times.
	const edits = 6 * mapLog

	history := make([]*Map[int, int], 1, edits+1)
	history[0] = NewMap(Same[int], map[int]int{1: 1, 2: 2})

	for range edits {
		e := history[len(history)-1].Edit()

		for range r.IntN(4) {
			k := r.IntN(20)

			switch r.IntN(3) {
			case 0:
				e.Delete(k)
			case 1:
				v, _ := e.Get(k)
				e.Set(k, v) // net-zero when present
			default:
				e.Set(k, r.IntN(5))
			}
		}

		history = append(history, e.Done())
	}

	misses := 0

	for range 2000 {
		i := r.IntN(len(history))
		j := i + r.IntN(min(len(history)-i, 2*mapLog+40))
		old, cur := history[i], history[j]

		want := fullDiff(toNative(old), toNative(cur))
		if got := Changes(
			old,
			cur,
		); !slices.Equal(sortedUnique(got), want) ||
			len(got) != len(want) {
			t.Fatalf("Changes(%d, %d) = %v, want %v", i, j, got, want)
		}

		if keys, ok := cur.ChangedSince(old); ok {
			// The log may name keys that changed back; never fewer.
			for _, k := range want {
				if !slices.Contains(keys, k) {
					t.Fatalf("ChangedSince(%d, %d) misses %d", i, j, k)
				}
			}
		} else {
			misses++

			// Done skips edits that change nothing, so the log is counted
			// in distinct Maps.
			if distinctEdits(history[i:j+1]) <= mapLog {
				t.Fatalf("ChangedSince(%d, %d) did not reach back", i, j)
			}
		}
	}

	if misses == 0 {
		t.Fatal("test sanity: some reads must fall outside a trimmed log")
	}
}

// distinctEdits counts the Maps in h that differ from the one before.
func distinctEdits[K comparable, V any](h []*Map[K, V]) int {
	n := 0

	for i := 1; i < len(h); i++ {
		if h[i] != h[i-1] {
			n++
		}
	}

	return n
}

func TestMapEditFromOlderMapStaysCorrect(t *testing.T) {
	base := NewMap(Same[int], map[int]int{1: 1})

	e := base.Edit()
	e.Set(2, 2)
	a := e.Done()

	e = base.Edit()
	e.Set(3, 3)
	b := e.Done()

	// a and b both come from base; neither is in the other's log.
	if _, ok := b.ChangedSince(a); ok {
		t.Fatal("sibling edits must not read as a lineage")
	}

	if got := sortedUnique(Changes(a, b)); !slices.Equal(got, []int{2, 3}) {
		t.Fatalf("Changes(a, b) = %v", got)
	}
}

func TestMapNetZeroEditReturnsSameMap(t *testing.T) {
	m := NewMap(Same[int], map[int]int{1: 1})

	e := m.Edit()
	e.Set(1, 2)
	e.Set(1, 1)
	e.Delete(9)

	if e.Done() != m {
		t.Fatal("an edit that changes nothing must return the same Map")
	}
}

// TestGroupByMatchesRebuild drives random edits through GroupBy and
// checks each result equals computing it from scratch.
func TestGroupByMatchesRebuild(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4)) //nolint:gosec // deterministic test input

	// Some values name enough groups to take the set lookup.
	groups := func(k, v int) []int {
		g := []int{v % 4, k % 2 * 10}
		if v%3 == 0 {
			for i := range 20 {
				g = append(g, 100+v%4*20+i)
			}
		}

		return g
	}
	// groups reads v only modulo 12.
	sameGroups := func(a, b int) bool { return a%12 == b%12 }

	in := NewMap(Same[int], map[int]int{})

	var grouped, skipping Grouped[int, int, int]

	for step := range 500 {
		e := in.Edit()

		for range 1 + r.IntN(3) {
			if r.IntN(4) == 0 {
				e.Delete(r.IntN(30))
			} else {
				e.Set(r.IntN(30), r.IntN(36))
			}
		}

		in = e.Done()

		// Skip a step now and then so the operators catch up over
		// several edits.
		if r.IntN(3) == 0 {
			continue
		}

		grouped = GroupBy(grouped, in, groups, nil)
		skipping = GroupBy(skipping, in, groups, sameGroups)

		wantGroups := map[int][]int{}

		for k, v := range toNative(in) {
			for _, g := range groups(k, v) {
				wantGroups[g] = append(wantGroups[g], k)
			}
		}

		for g, keys := range wantGroups {
			wantGroups[g] = sortedUnique(keys)
		}

		if got := toNative(
			grouped.Groups,
		); !maps.EqualFunc(
			got,
			wantGroups,
			slices.Equal[[]int],
		) {
			t.Fatalf("step %d: GroupBy = %v, want %v", step, got, wantGroups)
		}

		if got := toNative(
			skipping.Groups,
		); !maps.EqualFunc(
			got,
			wantGroups,
			slices.Equal[[]int],
		) {
			t.Fatalf(
				"step %d: GroupBy with sameGroups = %v, want %v",
				step,
				got,
				wantGroups,
			)
		}
	}
}

func TestGroupByPreservesMembershipSnapshots(t *testing.T) {
	groups := func(_ int, v int) []int { return []int{v % 2, v % 2, 2} }
	in := NewMap(Same[int], map[int]int{3: 0, 1: 0, 2: 1})
	initial := GroupBy(Grouped[int, int, int]{}, in, groups, nil)

	want := map[int][]int{0: {1, 3}, 1: {2}, 2: {1, 2, 3}}
	if got := toNative(initial.Groups); !maps.EqualFunc(got, want, slices.Equal[[]int]) {
		t.Fatalf("initial groups = %v, want %v", got, want)
	}

	e := in.Edit()
	e.Set(1, 1)
	e.Delete(2)
	e.Delete(3)
	e.Set(4, 0)
	next := GroupBy(initial, e.Done(), groups, nil)

	wantNext := map[int][]int{0: {4}, 1: {1}, 2: {1, 4}}
	if got := toNative(next.Groups); !maps.EqualFunc(got, wantNext, slices.Equal[[]int]) {
		t.Fatalf("changed groups = %v, want %v", got, wantNext)
	}

	if got := toNative(initial.Groups); !maps.EqualFunc(got, want, slices.Equal[[]int]) {
		t.Fatalf("old groups changed to %v, want %v", got, want)
	}

	e = next.In.Edit()
	e.Set(1, 3)

	cutoff := GroupBy(next, e.Done(), func(int, int) []int {
		t.Fatal("sameGroups must skip groupsOf")

		return nil
	}, func(a, b int) bool { return a%2 == b%2 })
	if cutoff.Groups != next.Groups || cutoff.In == next.In {
		t.Fatal("sameGroups must advance the input without changing groups")
	}

	empty := GroupBy(next, NewMap(Same[int], map[int]int{}), groups, nil)
	if empty.Groups.Len() != 0 {
		t.Fatalf("deleted all members, groups = %v", toNative(empty.Groups))
	}

	if got := toNative(next.Groups); !maps.EqualFunc(got, wantNext, slices.Equal[[]int]) {
		t.Fatalf("deleted members changed old groups to %v, want %v", got, wantNext)
	}
}

func TestGroupByEmptyInput(t *testing.T) {
	groups := func(int, int) []int {
		t.Fatal("empty input must not call groupsOf")

		return nil
	}
	for _, in := range []*Map[int, int]{nil, NewMap[int, int](Same[int], nil)} {
		initial := GroupBy(Grouped[int, int, int]{}, in, groups, nil)
		if initial.In != in || initial.Groups == nil || initial.Groups.Len() != 0 {
			t.Fatal("empty input must produce empty groups")
		}

		if next := GroupBy(initial, in, groups, nil); next.Groups != initial.Groups {
			t.Fatal("unchanged empty input must preserve groups")
		}
	}
}

func BenchmarkGroupBy(b *testing.B) {
	for _, size := range []int{100, 1000, 10000} {
		b.Run(fmt.Sprintf("keys=%d", size), func(b *testing.B) {
			entries := make(map[int]int, size)
			for k := range size {
				entries[k] = 0
			}

			in := NewMap(Same[int], entries)
			groups := func(_ int, v int) []int { return []int{v} }
			initial := GroupBy(Grouped[int, int, int]{}, in, groups, nil)
			one := in.Edit()
			one.Set(0, 1)

			bulk := in.Edit()
			for k := range size {
				bulk.Set(k, 1)
			}

			for _, scenario := range []struct {
				name string
				prev Grouped[int, int, int]
				in   *Map[int, int]
			}{
				{"initial", Grouped[int, int, int]{}, in},
				{"one-member", initial, one.Done()},
				{"all-members", initial, bulk.Done()},
			} {
				b.Run(scenario.name, func(b *testing.B) {
					b.ReportAllocs()

					for b.Loop() {
						result := GroupBy(scenario.prev, scenario.in, groups, nil)
						runtime.KeepAlive(result)
					}
				})
			}
		})
	}
}

// TestUpdateCheckedRefusalPublishesNothing refuses a built snapshot: the
// graph must keep its last one, wake no subscriber, and return the error.
func TestUpdateCheckedRefusalPublishesNothing(t *testing.T) {
	g := New()
	a := g.NewInput("a", 1, Same[int])
	double := NewDerived(
		g,
		"double",
		Same[int],
		func(s *Snapshot, _ int) int { return 2 * s.Get(a) },
	)

	before, _ := g.Update(func(*Tx) error { return nil })

	sub := g.Subscribe()
	defer sub.Close()

	_, err := g.UpdateChecked(
		func(tx *Tx) error { Set(tx, a, 5); return nil },
		func(next *Snapshot) error {
			if next.Get(double) != 10 {
				t.Fatal("check must see the built snapshot")
			}

			if g.Snapshot() == next {
				t.Fatal("check must run before the snapshot is stored, or readers see it")
			}

			return errBoom
		},
	)
	if !errors.Is(err, errBoom) {
		t.Fatalf("err = %v, want the check's", err)
	}

	if g.Snapshot() != before || g.Snapshot().Get(a) != 1 {
		t.Fatal("a refused snapshot must not be published")
	}

	select {
	case <-sub.C:
		t.Fatal("a refused snapshot must wake nobody")
	default:
	}

	next, err := g.Update(func(tx *Tx) error { Set(tx, a, 7); return nil })
	if err != nil || next.Rev() != before.Rev()+1 || next.Get(double) != 14 {
		t.Fatalf(
			"the update after a refusal must build on the published snapshot: rev %d, double %d",
			next.Rev(),
			next.Get(double),
		)
	}

	_, err = g.UpdateChecked(func(*Tx) error { return nil }, func(*Snapshot) error {
		t.Fatal("a transaction changing nothing must not be checked")

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	func() {
		defer func() { _ = recover() }()

		_, _ = g.UpdateChecked(
			func(tx *Tx) error { Set(tx, a, 9); return nil },
			func(*Snapshot) error { panic("check") },
		)
	}()

	if g.Snapshot() != next {
		t.Fatal("a panicking check must publish nothing")
	}

	_, err = g.Update(func(tx *Tx) error { Set(tx, a, 9); return nil })
	if err != nil {
		t.Fatalf("the graph must stay usable after a panicking check: %v", err)
	}
}

// TestMapCursorAnswersChangedSince pins that a Cursor stands in for its Map
// as the old side of ChangedSince, edits ahead or none, and holds no entries.
func TestMapCursorAnswersChangedSince(t *testing.T) {
	base := NewMap(Same[int], map[int]int{1: 1, 2: 2})
	cur := base.Cursor()

	if cur.Len() != 0 {
		t.Fatalf("cursor holds %d entries", cur.Len())
	}

	if keys, ok := base.ChangedSince(cur); !ok || len(keys) != 0 {
		t.Fatalf("unchanged map from its cursor = %v, %t", keys, ok)
	}

	e := base.Edit()
	e.Set(3, 3)
	next := e.Done()

	want, _ := next.ChangedSince(base)

	got, ok := next.ChangedSince(cur)
	if !ok || !slices.Equal(got, want) {
		t.Fatalf("ChangedSince(cursor) = %v, %t; want %v", got, ok, want)
	}

	e = base.Edit()
	e.Set(4, 4)

	if _, ok := e.Done().ChangedSince(next.Cursor()); ok {
		t.Fatal("a sibling's cursor must not read as a lineage")
	}
}

// TestInitialValuesReleaseAfterPublication checks that a cell's initial
// value outlives a refused first update, so the retry still starts from
// it, but is not kept once a snapshot is published and replaced.
func TestInitialValuesReleaseAfterPublication(t *testing.T) {
	type payload struct{ _ [1 << 16]byte }

	g := New()
	// The graph must outlive the check, or it is collected whole.
	defer runtime.KeepAlive(g)

	boot := &payload{}
	released := make(chan struct{})
	runtime.AddCleanup(boot, func(c chan struct{}) { close(c) }, released)

	in := g.NewInput("in", boot, Same[*payload])

	_, err := g.UpdateChecked(
		func(*Tx) error { return nil },
		func(*Snapshot) error { return errBoom },
	)
	if !errors.Is(err, errBoom) {
		t.Fatalf("first update: %v, want the refusal", err)
	}

	snap, err := g.Update(func(*Tx) error { return nil })
	if err != nil || snap.Get(in) == nil {
		t.Fatalf("the retry must start from the initial value: %v", err)
	}

	_, err = g.Update(func(tx *Tx) error {
		Set(tx, in, &payload{})

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	snap = nil
	_ = snap

	deadline := time.After(5 * time.Second)

	for {
		runtime.GC()

		select {
		case <-released:
			return
		case <-deadline:
			t.Fatal("the graph retains the replaced initial value")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestMapChangesDirectParent(t *testing.T) {
	comparisons := 0
	base := NewMap(
		func(a, b int) bool { comparisons++; return a == b },
		map[int]int{1: 1, 2: 2, 4: 4},
	)
	e := base.Edit()
	e.Set(1, 10)
	e.Set(1, 11)
	e.Delete(2)
	e.Set(3, 3)
	e.Set(4, 40)
	e.Set(4, 4)
	e.Set(5, 5)
	e.Delete(5)
	next := e.Done()
	comparisons = 0

	got := Changes(base, next)
	if !slices.Equal(sortedUnique(got), []int{1, 2, 3}) || len(got) != 3 {
		t.Fatalf("Changes = %v, want [1 2 3]", got)
	}

	if comparisons != 0 {
		t.Fatalf("direct edit rechecked %d values", comparisons)
	}
	// A caller owns its result; changing it must not corrupt the shared log.
	got[0] = 99

	if keys, ok := next.ChangedSince(
		base,
	); !ok ||
		!slices.Equal(sortedUnique(keys), []int{1, 2, 3}) {
		t.Fatalf("mutated log = %v, %t", keys, ok)
	}

	if v, ok := base.Get(1); !ok || v != 1 {
		t.Fatalf("retained base = %d, %t", v, ok)
	}
	// Coalescing can restore a value or cancel an earlier addition.
	e = next.Edit()
	e.Set(1, 1)
	e.Delete(3)

	later := e.Done()
	if keys := Changes(base, later); !slices.Equal(keys, []int{2}) {
		t.Fatalf("coalesced Changes = %v, want [2]", keys)
	}
}

func TestMapChangesEmptyAndCursor(t *testing.T) {
	var absent *Map[int, int]

	empty := NewMap[int, int](Same[int], nil)
	zero := new(Map[int, int])
	base := NewMap(Same[int], map[int]int{1: 1, 2: 2})
	e := base.Edit()
	e.Delete(1)
	e.Set(2, 20)
	e.Set(3, 3)

	next := e.Done()
	for _, tc := range []struct {
		name      string
		old, next *Map[int, int]
		want      []int
	}{
		{"nil", absent, absent, nil},
		{"same", base, base, nil},
		{"empty", empty, empty, nil},
		{"zero", zero, zero, nil},
		{"nil_to_empty", absent, empty, nil},
		{"nil_to_map", absent, base, []int{1, 2}},
		{"map_to_nil", base, absent, []int{1, 2}},
		// Cursor is only a ChangedSince token; other reads see an empty map.
		{"cursor", base.Cursor(), next, []int{2, 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Changes(
				tc.old,
				tc.next,
			); !slices.Equal(
				sortedUnique(got),
				tc.want,
			) {
				t.Fatalf("Changes = %v, want %v", got, tc.want)
			}
		})
	}
}

func BenchmarkMapChanges(b *testing.B) {
	for _, size := range []int{100, 1000, 10000} {
		entries := make(map[int]int, size)
		for k := range size {
			entries[k] = k
		}

		base := NewMap(Same[int], entries)
		for _, delta := range []int{1, 10, size / 2} {
			e := base.Edit()
			for k := range delta {
				e.Set(k, -1)
			}

			direct := e.Done()
			e = direct.Edit()
			e.Set(size, size)
			coalesced := e.Done()

			fallback := NewMap(Same[int], toNative(direct))
			for _, tc := range []struct {
				name      string
				old, next *Map[int, int]
				want      int
			}{
				{"direct", base, direct, delta},
				{"coalesced", base, coalesced, delta + 1},
				{"fallback", base, fallback, delta},
			} {
				b.Run(
					fmt.Sprintf("nodes=%d/delta=%d/%s", size, delta, tc.name),
					func(b *testing.B) {
						b.ReportAllocs()

						for b.Loop() {
							if got := Changes(tc.old, tc.next); len(got) != tc.want {
								b.Fatal(len(got))
							}
						}
					},
				)
			}
		}

		for _, tc := range []struct {
			name string
			m    *Map[int, int]
		}{{"same", base}, {"nil", nil}} {
			b.Run(fmt.Sprintf("nodes=%d/%s", size, tc.name), func(b *testing.B) {
				b.ReportAllocs()

				for b.Loop() {
					if got := Changes(tc.m, tc.m); len(got) != 0 {
						b.Fatal(got)
					}
				}
			})
		}
	}
}

// TestGroupByListsHoldNoSpareRoom pins group lists at their length: they
// are copied on every edit and shared once published, and readers keep
// them (a peer view kept for an offline node), so spare capacity would
// be pinned with them.
func TestGroupByListsHoldNoSpareRoom(t *testing.T) {
	in := NewMap[int, int](
		func(a, b int) bool { return a == b },
		map[int]int{1: 0, 2: 0, 3: 0},
	)
	byGroup := func(_ int, g int) []int { return []int{g} }

	grouped := GroupBy(Grouped[int, int, int]{}, in, byGroup, nil)

	for k := 4; k < 40; k++ {
		e := in.Edit()
		e.Set(k, 0)

		// Some commits move several keys into the group at once.
		if k%3 == 0 {
			e.Set(-k, 0)
		}

		if k%5 == 0 {
			e.Delete(k - 1)
		}

		in = e.Done()
		grouped = GroupBy(grouped, in, byGroup, nil)

		if keys, _ := grouped.Groups.Get(0); cap(keys) != len(keys) {
			t.Fatalf("after key %d: %d keys in an array of %d", k, len(keys), cap(keys))
		}
	}
}

// TestMapEditCostFollowsTheEditNotTheMap holds the Map's cost promise
// where no machine load can touch it: an edit allocates the paths it
// replaces — O(k log n) — never the Map's size, and a bigger Map adds only
// its depth. A structural-sharing bug turns these counts into the size of
// the Map.
func TestMapEditCostFollowsTheEditNotTheMap(t *testing.T) {
	build := func(n int) *Map[int, int] {
		entries := make(map[int]int, n)
		for i := range n {
			entries[i] = i
		}

		return NewMap(Same[int], entries)
	}

	small, big := build(16), build(1<<16)

	oneSmall := testing.AllocsPerRun(200, func() {
		e := small.Edit()
		e.Set(0, -1)
		_ = e.Done()
	})

	oneBig := testing.AllocsPerRun(200, func() {
		e := big.Edit()
		e.Set(0, -1)
		_ = e.Done()
	})

	// A whole-map copy of 65536 entries allocates as many times; one
	// path of its tree is a handful.
	if oneBig > 32 {
		t.Fatalf("a one-key edit of 65536 entries allocates %.0f times", oneBig)
	}

	if oneBig > oneSmall+8 {
		t.Fatalf(
			"a one-key edit allocates %.0f times on 65536 entries, %.0f on 16; the depth of the tree must be all the size adds",
			oneBig,
			oneSmall,
		)
	}

	sixteen := testing.AllocsPerRun(200, func() {
		e := big.Edit()
		for i := range 16 {
			e.Set(i, -i)
		}

		_ = e.Done()
	})

	if sixteen > 16*oneBig {
		t.Fatalf(
			"an edit of 16 keys allocates %.0f times, over 16 times the %.0f of one",
			sixteen,
			oneBig,
		)
	}
}

// TestMapLogStaysBounded holds the Map's memory promise for the edit log:
// a chain grows to twice mapLog, then its older half is dropped, so a
// lineage however long holds at most 2*mapLog edits, and the half kept is
// the newest one.
func TestMapLogStaysBounded(t *testing.T) {
	m := NewMap(Same[int], map[int]int{})

	// ids[i] is the id of the Map edit i started from; version i+1's log
	// entry for edit i+1 records ids[i].
	ids := make([]uint64, 0, 3*mapLog)

	for i := range 3 * mapLog {
		base := m
		e := base.Edit()
		e.Set(i, 1)
		m = e.Done()

		ids = append(ids, base.id)

		if m.log.depth > 2*mapLog {
			t.Fatalf("edit %d holds a log of depth %d", i+1, m.log.depth)
		}

		if i+1 == 2*mapLog && m.log.depth != 2*mapLog {
			t.Fatalf(
				"edit %d holds a log of depth %d, want exactly 2*mapLog before the trim",
				i+1,
				m.log.depth,
			)
		}

		if i+1 == 2*mapLog+1 && m.log.depth != mapLog {
			t.Fatalf(
				"edit %d holds a log of depth %d, want the older half dropped to mapLog",
				i+1,
				m.log.depth,
			)
		}

		// Past the first trim the chain must reach mapLog back, never
		// less, and hold exactly its depth in entries, the newest ones.
		chain := 0

		for e := m.log; e != nil; e = e.prev {
			if want := ids[i-chain]; e.from != want {
				t.Fatalf(
					"edit %d: entry %d of the log names edit %d",
					i+1,
					chain,
					i-chain,
				)
			}

			chain++
		}

		if chain != m.log.depth {
			t.Fatalf(
				"edit %d: the log holds %d entries, its depth says %d",
				i+1,
				chain,
				m.log.depth,
			)
		}

		if i+1 > 2*mapLog && m.log.depth < mapLog {
			t.Fatalf("edit %d holds a log of depth %d, short of mapLog", i+1, m.log.depth)
		}
	}
}

// TestCursorPinsNoEntries holds the Cursor's memory promise at its root:
// the token holds neither entries nor a log, so a reader keeping one pins
// nothing of the Map it stands for.
func TestCursorPinsNoEntries(t *testing.T) {
	m := NewMap(Same[int], map[int]int{1: 1, 2: 2})

	e := m.Edit()
	e.Set(3, 3)
	next := e.Done()

	if cur := next.Cursor(); cur.items != nil || cur.log != nil {
		t.Fatal("a cursor holds what it must only stand for")
	}
}

// TestMapOfNonIntegerKeys holds the hasher's promise — any comparable
// key, hashed the way the runtime's maps do — against the integer keys
// every other test uses: a string and a struct key go through the whole
// Map API, edits, cursors and log included.
func TestMapOfNonIntegerKeys(t *testing.T) {
	base := NewMap(Same[int], map[string]int{"a": 1, "b": 2})

	e := base.Edit()
	e.Set("c", 3)
	e.Delete("b")
	e.Set("a", 10)
	next := e.Done()

	if got, ok := next.Get("a"); !ok || got != 10 {
		t.Fatalf(`Get("a") = %d, %t`, got, ok)
	}

	if _, ok := next.Get("b"); ok {
		t.Fatal(`deleted "b" still there`)
	}

	if next.Len() != 2 {
		t.Fatalf("Len = %d", next.Len())
	}

	keys, _ := next.ChangedSince(base)
	slices.Sort(keys)

	if !slices.Equal(keys, []string{"a", "b", "c"}) {
		t.Fatalf("ChangedSince = %v", keys)
	}

	if keys, _ := next.ChangedSince(
		base.Cursor(),
	); !slices.Equal(
		slices.Sorted(slices.Values(keys)),
		[]string{"a", "b", "c"},
	) {
		t.Fatalf("ChangedSince from a cursor = %v", keys)
	}

	sorted := func(keys []string) []string {
		out := slices.Clone(keys)
		slices.Sort(out)

		return out
	}

	if got := sorted(Changes(base, next)); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("Changes = %v", got)
	}

	type point struct{ x, y int }

	pbase := NewMap(Same[int], map[point]int{{1, 2}: 1})
	pe := pbase.Edit()
	pe.Set(point{3, 4}, 2)
	pnext := pe.Done()

	if keys, _ := pnext.ChangedSince(pbase); !slices.Equal(keys, []point{{3, 4}}) {
		t.Fatalf("ChangedSince of struct keys = %v", keys)
	}

	if got, ok := pnext.Get(point{1, 2}); !ok || got != 1 {
		t.Fatalf("Get of a struct key = %d, %t", got, ok)
	}
}

// BenchmarkGroupByEdit moves one key into a group of n: one copy of the
// group's list, at its length, is what the edit should cost.
func BenchmarkGroupByEdit(b *testing.B) {
	byGroup := func(_ int, g int) []int { return []int{g} }

	for _, n := range []int{6, 101, 1002, 10002} {
		b.Run(fmt.Sprintf("len=%d", n), func(b *testing.B) {
			m := make(map[int]int, n)
			for i := range n {
				m[2*i] = 0
			}

			in := NewMap[int, int](func(a, b int) bool { return a == b }, m)
			grouped := GroupBy(Grouped[int, int, int]{}, in, byGroup, nil)

			e := in.Edit()
			e.Set(1, 0)
			next := e.Done()

			b.ReportAllocs()

			for b.Loop() {
				GroupBy(grouped, next, byGroup, nil)
			}
		})
	}
}
