package lockorder

import (
	"sync"
	"testing"
)

func TestWitness(t *testing.T) {
	var (
		policy Mutex[Policy]
		owners RWMutex[Owners]
		graph  Mutex[Graph]
	)

	// under runs inner holding l.
	under := func(l sync.Locker, inner func()) func() {
		return func() {
			l.Lock()
			defer l.Unlock()

			inner()
		}
	}
	none := func() {}

	tests := []struct {
		name string
		run  func()
		bad  bool
	}{
		{
			"in order",
			under(&policy, under(owners.RLocker(), none)),
			false,
		},
		{
			"skipping",
			under(&policy, under(&graph, none)),
			false,
		},
		{
			"inverted",
			under(&owners, under(&policy, none)),
			true,
		},
		{
			"twice",
			under(owners.RLocker(), under(owners.RLocker(), none)),
			true,
		},
		{
			"I/O under the graph",
			under(&graph, func() { IO("a write") }),
			true,
		},
		{
			"I/O under others",
			under(&policy, func() { IO("a write") }),
			false,
		},
		{
			"another goroutine",
			under(&owners, func() { Elsewhere(under(&policy, none)) }),
			false,
		},
		{
			"a try never waits",
			under(&owners, func() {
				if policy.TryLock() {
					policy.Unlock()
				}
			}),
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before, _ := Violations()

			tt.run()

			after, last := Violations()
			if got := after > before; got != tt.bad {
				t.Fatalf("violation %t, want %t: %s", got, tt.bad, last)
			}
		})
	}
}
