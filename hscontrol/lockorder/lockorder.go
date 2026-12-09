// Package lockorder holds, in test binaries, every goroutine to the lock
// order `DECISIONS.md` documents ("Lock order"), and to its rule that no I/O
// runs under the graph lock or a leaf lock. A lock taken out of order is a deadlock some
// schedule reaches; the witness reports it on the first sequence that takes
// the two, without needing that schedule. Outside test binaries it does
// nothing.
package lockorder

import (
	"bytes"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Rank is a named lock's place in the order, outermost first.
type Rank interface{ rank() int }

// The named locks, outermost first. A holder may skip any; it may take a
// lock only of a later rank than every lock it holds, so none twice.
type (
	Registration struct{}
	Policy       struct{}
	Owners       struct{}
	SingleUseKey struct{}
	UserUpdate   struct{}
	Users        struct{}
	Admission    struct{}
	Rows         struct{}
	NodeKey      struct{}
	Graph        struct{}
	// Leaf is every lock under which nothing else is taken.
	Leaf struct{}
)

func (Registration) rank() int { return 1 }
func (Policy) rank() int       { return 2 }
func (Owners) rank() int       { return 3 }
func (SingleUseKey) rank() int { return 4 }
func (UserUpdate) rank() int   { return 5 }
func (Users) rank() int        { return 6 }
func (Admission) rank() int    { return 7 }
func (Rows) rank() int         { return 8 }
func (NodeKey) rank() int      { return 9 }
func (Graph) rank() int        { return 10 }
func (Leaf) rank() int         { return 11 }

var names = [...]string{
	"",
	"registration",
	"policyMu",
	"ownersMu",
	"single-use key",
	"userUpdateMu",
	"usersMu",
	"admission",
	"rows",
	"NodeKey claim",
	"graph",
	"a leaf lock",
}

var on = testing.Testing()

var w struct {
	mu   sync.Mutex
	held map[uint64][]int
	n    int
	// last is the latest violation, for the failure message: a shrunk
	// case's own.
	last string
}

// Acquire records that the calling goroutine is about to take a lock of
// rank R. Call it before the lock, so an inversion is reported rather than
// waited on.
func Acquire[R Rank]() {
	var r R

	acquire(r.rank(), true)
}

// acquire records rank r held by the calling goroutine, checked against
// what it holds unless it was taken without waiting.
func acquire(r int, check bool) {
	if !on {
		return
	}

	g := gid()

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.held == nil {
		w.held = map[uint64][]int{}
	}

	for _, h := range w.held[g] {
		if check && h >= r {
			violate(fmt.Sprintf("%s taken while holding %s", names[r], names[h]))

			break
		}
	}

	w.held[g] = append(w.held[g], r)
}

// Release records that the calling goroutine let go of a lock of rank R.
func Release[R Rank]() {
	if !on {
		return
	}

	var r R

	g := gid()

	w.mu.Lock()
	defer w.mu.Unlock()

	h := w.held[g]
	for i, v := range slices.Backward(h) {
		if v == r.rank() {
			h = append(h[:i:i], h[i+1:]...)

			break
		}
	}

	if len(h) == 0 {
		delete(w.held, g)
	} else {
		w.held[g] = h
	}
}

// IO records that the calling goroutine does I/O, what naming it; under
// the graph lock or a leaf lock that is a violation: every node write, or
// every holder of the leaf, waits on it.
func IO(what string) {
	if !on {
		return
	}

	g := gid()

	w.mu.Lock()
	defer w.mu.Unlock()

	for _, h := range w.held[g] {
		if h >= (Graph{}).rank() {
			violate(fmt.Sprintf("%s while holding %s", what, names[h]))

			return
		}
	}
}

// Violations is how many lock-order or I/O violations the process saw, and
// the latest of them.
func Violations() (int, string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	return w.n, w.last
}

// violate counts v, with the stack that made it. Under w.mu.
func violate(v string) {
	w.n++
	w.last = v + "\n" + callers()
}

func callers() string {
	pc := make([]uintptr, 32)
	n := runtime.Callers(4, pc)
	frames := runtime.CallersFrames(pc[:n])

	var b strings.Builder

	for {
		f, more := frames.Next()
		if !strings.Contains(f.Function, "/lockorder.") {
			fmt.Fprintf(&b, "\t%s\n\t\t%s:%d\n", f.Function, f.File, f.Line)
		}

		if !more {
			return b.String()
		}
	}
}

// gid is the calling goroutine's ID, read from its stack header.
func gid() uint64 {
	var buf [64]byte

	b := buf[:runtime.Stack(buf[:], false)]
	b = bytes.TrimPrefix(b, []byte("goroutine "))
	n, _ := strconv.ParseUint(string(b[:bytes.IndexByte(b, ' ')]), 10, 64)

	return n
}

// Mutex is a [sync.Mutex] of rank R.
type Mutex[R Rank] struct{ mu sync.Mutex }

func (m *Mutex[R]) Lock() { Acquire[R](); m.mu.Lock() }

func (m *Mutex[R]) Unlock() { m.mu.Unlock(); Release[R]() }

// TryLock takes no part in the order: it never waits.
func (m *Mutex[R]) TryLock() bool { return tried[R](m.mu.TryLock()) }

// RWMutex is a [sync.RWMutex] of rank R.
type RWMutex[R Rank] struct{ mu sync.RWMutex }

func (m *RWMutex[R]) Lock() { Acquire[R](); m.mu.Lock() }

func (m *RWMutex[R]) Unlock() { m.mu.Unlock(); Release[R]() }

func (m *RWMutex[R]) RLock() { Acquire[R](); m.mu.RLock() }

func (m *RWMutex[R]) RUnlock() { m.mu.RUnlock(); Release[R]() }

// TryLock and TryRLock take no part in the order: they never wait.
func (m *RWMutex[R]) TryLock() bool { return tried[R](m.mu.TryLock()) }

func (m *RWMutex[R]) TryRLock() bool { return tried[R](m.mu.TryRLock()) }

func tried[R Rank](ok bool) bool {
	var r R
	if ok {
		acquire(r.rank(), false)
	}

	return ok
}

// Elsewhere runs f on a goroutine of its own and waits for it: a test's
// stand-in for another goroutine acting while the caller holds its locks,
// such as a database hook interposing a concurrent write. f's panic is
// raised again on the caller's goroutine.
func Elsewhere(f func()) {
	var p any

	done := make(chan struct{})

	go func() {
		defer close(done)
		defer func() { p = recover() }()

		f()
	}()

	<-done

	if p != nil {
		panic(p)
	}
}

// RLocker is m's read side as a [sync.Locker].
func (m *RWMutex[R]) RLocker() sync.Locker { return rlocker[R]{m} }

type rlocker[R Rank] struct{ m *RWMutex[R] }

func (r rlocker[R]) Lock()   { r.m.RLock() }
func (r rlocker[R]) Unlock() { r.m.RUnlock() }
