package policymodel

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"testing"
	"testing/synctest"
	"time"
)

// ClockStart is where ClockCase starts the clock: past the fixed instant
// expired nodes expired at, which a synctest bubble, starting in 2000, is
// not.
var ClockStart = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// ClockCase runs f, one case of a property drawing ClockScenarios, in a
// synctest bubble of its own whose clock reads ClockStart, so a scenario's
// clock is the system's and passes only when a level moves it. A bubble
// per case rather than one around rapid.Check keeps rapid's budget and
// shrink deadline on the real clock.
//
// A panic in f, which is how rapid fails a case or rejects a draw, is
// raised again on the caller's goroutine. rapid tells failures apart by
// where they were raised, which is now here: a rejected draw is raised
// from a line of its own, so the shrinker never takes one for the failure
// it shrinks; failures all share one, so it may trade one for another.
func ClockCase(t *testing.T, f func()) {
	t.Helper()

	var (
		raised any
		failed bool
	)

	synctest.Test(t, func(t *testing.T) {
		ClockTo(ClockStart)

		defer func() {
			if raised = recover(); raised != nil {
				failed = true
			}

			// Raised again below, a crash would name this file alone.
			if _, crash := raised.(runtime.Error); crash {
				t.Logf("%v\n%s", raised, debug.Stack())
			}
		}()

		f()
	})

	if !failed {
		return
	}

	// Not redundant: rapid's shrinker takes a case raising from the
	// failure's line for the failure, so a rejected draw needs a line
	// of its own. invalidData is unexported, hence the name.
	if fmt.Sprintf("%T", raised) == "rapid.invalidData" {
		panic(raised)
	}

	panic(raised)
}

// ClockTo moves a ClockCase bubble's clock on to now, which a level does
// before committing a world whose Now is now; the zero now, a world
// without a clock, leaves it.
func ClockTo(now time.Time) {
	if !now.IsZero() {
		time.Sleep(time.Until(now)) //nolint:forbidigo // synctest fake clock
	}
}
