// Package rapidfuzz runs a rapid property as a fuzz target, both under go
// test and under libFuzzer as OSS-Fuzz builds it.
package rapidfuzz

import (
	"fmt"
	"math/rand/v2"
	"path"
	"runtime"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// pad is the zero words appended to every input: more than a case needs to
// finish. A zero word is the simplest draw and ends a list, so an input that
// runs out still makes a whole case.
const pad = 4096

// Run runs prop on the draws in makes: eight bytes a draw, then zeros. It
// reports whether the case was whole, not ended by a rejected draw.
//
// rapid.MakeFuzz alone does not survive libFuzzer: go-118-fuzz-build does
// not catch the SkipNow it answers a rejected draw with, and every failure
// has rapid's stack, which ClusterFuzz takes for one bug. So a rejected
// draw ends the case here, and a failure is raised again under the name of
// the function that called Fatal: a judge calls it itself, or shares a name.
//
// A target calls it from a function literal in its f.Fuzz, which is all
// OSS-Fuzz's coverage build can read.
func Run(t *testing.T, in []byte, prop func(*rapid.T)) bool {
	t.Helper()

	at, whole := "", true

	if raised := contain(t, in, watch(prop, &at, &whole)); raised != nil {
		panic(at)
	}

	return whole
}

// RequireWhole fails t if prop does not finish the empty input and some of
// [Seeds]: a target whose every case ends early passes and tests nothing.
func RequireWhole(t *testing.T, prop func(*rapid.T)) {
	t.Helper()

	const some = 8

	for i, in := range append([][]byte{nil}, Seeds()[:some]...) {
		if !Run(t, in, prop) {
			t.Errorf("a rejected draw ended the case of input %d", i)
		}
	}
}

// contain returns what the case panicked with. Only libFuzzer's testing.T
// panics on Fatal; go test's ends the goroutine, and nothing returns.
//
//nolint:nonamedreturns // set by the recover
func contain(t *testing.T, in []byte, prop func(*rapid.T)) (raised any) {
	t.Helper()

	defer func() { raised = recover() }()

	rapid.MakeFuzz(prop)(t, append(slices.Clip(in), make([]byte, 8*pad)...))

	return nil
}

// watch is prop with rejected draws ending the case, which clears whole, and
// at set to the function a failing case failed in.
func watch(prop func(*rapid.T), at *string, whole *bool) func(*rapid.T) {
	return func(t *rapid.T) {
		*at = "failed outside a Fatal"

		defer func() {
			raised := recover()
			if raised == nil {
				return
			}

			// Unexported, hence the name.
			if fmt.Sprintf("%T", raised) == "rapid.invalidData" {
				*whole = false

				return
			}

			*at = raiser()
			t.Logf("failed in %s", *at)
			panic(raised)
		}()

		prop(t)
	}
}

// raiser names the function that raised the panic being recovered. Without
// its line, which would make the same bug a new one after each edit.
func raiser() string {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(0, pcs)])
	raised := false

	for {
		f, more := frames.Next()

		switch {
		case f.Function == "runtime.gopanic":
			raised = true
		case raised && !strings.HasPrefix(f.Function, "runtime.") &&
			!strings.HasPrefix(f.Function, "pgregory.net/rapid."):
			return path.Base(f.Function)
		}

		if !more {
			return "unknown"
		}
	}
}

// Seed adds [Seeds] to f. From nothing a fuzzer builds up large cases too
// slowly to meet a bug that needs one.
func Seed(f *testing.F) {
	f.Helper()

	for _, in := range Seeds() {
		f.Add(in)
	}
}

// Seeds are inputs to start a target from, the same ones each time. Random
// bytes serve every target: with the zeros Run adds, any input is a case.
func Seeds() [][]byte {
	const (
		count = 32
		words = 2048
	)

	src := rand.NewChaCha8([32]byte{})
	out := make([][]byte, count)

	for i := range out {
		out[i] = make([]byte, 8*words)
		_, _ = src.Read(out[i])
	}

	return out
}
