package policymodel

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
)

// Floor is the fewest of cases a shape drawn at rate must turn up in: the
// binomial mean less four deviations, which a run meets but once in tens
// of thousands while its draws keep the rate. Zero, which judges nothing,
// where a run is too short to say. It is counted on the cases a run drew,
// not on the budget asked: rapid stops at its deadline.
func Floor(cases int, rate float64) int {
	n := float64(cases)

	return max(0, int(math.Ceil(n*rate-4*math.Sqrt(n*rate*(1-rate)))))
}

// ShapeTally counts, for one property, the [Required] shapes the scenarios
// it judged held. Safe for concurrent use.
type ShapeTally struct {
	mu        sync.Mutex
	scenarios int
	n         map[string]int
}

// Add counts the shapes sc holds.
func (s *ShapeTally) Add(sc Scenario) {
	names := Classify(sc, Required)

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.n == nil {
		s.n = map[string]int{}
	}

	s.scenarios++

	for _, n := range names {
		s.n[n]++
	}
}

// Require fails tb for each shape under its [Floor] at its Min, then logs
// as [ShapeTally.Log]: a property drawing its scenarios as [TestCoverage]
// does must meet them as often.
func (s *ShapeTally) Require(tb testing.TB, what string) {
	tb.Helper()

	s.mu.Lock()
	for _, sh := range Required {
		if c, floor := s.n[sh.Name], Floor(s.scenarios, sh.Min); c < floor {
			tb.Errorf(
				"%s: %s in %d of %d scenarios, under %d",
				what,
				sh.Name,
				c,
				s.scenarios,
				floor,
			)
		}
	}
	s.mu.Unlock()

	s.Log(tb, what)
}

// Log logs what was reached and, by name, what was not.
func (s *ShapeTally) Log(tb testing.TB, what string) {
	tb.Helper()

	s.mu.Lock()
	defer s.mu.Unlock()

	var hit, missed []string

	for _, sh := range Required {
		if c := s.n[sh.Name]; c > 0 {
			hit = append(hit, fmt.Sprintf("%s=%d", sh.Name, c))
		} else {
			missed = append(missed, sh.Name)
		}
	}

	tb.Logf("%s: shapes over %d scenarios: %s", what, s.scenarios, strings.Join(hit, " "))
	tb.Logf("%s: shapes never reached: %v", what, missed)
}
