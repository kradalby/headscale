package graph

import (
	"testing"

	"github.com/juanfont/headscale/hscontrol/rapidfuzz"
	"pgregory.net/rapid"
)

// FuzzGraphHistories holds commits and subscribers to the from-scratch model:
// [graphCase] is within [subscriptionsCase].
func FuzzGraphHistories(f *testing.F) {
	rapidfuzz.Seed(f)
	f.Fuzz(func(t *testing.T, in []byte) {
		rapidfuzz.Run(t, in, func(t *rapid.T) { subscriptionsCase(t, tally{}) })
	})
}

func FuzzMapHistories(f *testing.F) {
	rapidfuzz.Seed(f)
	f.Fuzz(func(t *testing.T, in []byte) {
		rapidfuzz.Run(t, in, func(t *rapid.T) { mapHistoryCase(t, tally{}) })
	})
}

func FuzzGroupBy(f *testing.F) {
	rapidfuzz.Seed(f)
	f.Fuzz(func(t *testing.T, in []byte) {
		rapidfuzz.Run(t, in, func(t *rapid.T) { groupByCase(t, tally{}) })
	})
}

func TestFuzzCasesAreWhole(t *testing.T) {
	t.Parallel()

	for _, prop := range []func(*rapid.T, tally){
		subscriptionsCase,
		mapHistoryCase,
		groupByCase,
	} {
		rapidfuzz.RequireWhole(t, func(t *rapid.T) { prop(t, tally{}) })
	}
}
