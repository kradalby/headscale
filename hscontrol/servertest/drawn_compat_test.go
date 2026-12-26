package servertest_test

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/stretchr/testify/require"
)

const (
	slowAnswer = "SLOW_ANSWER: SaaS took so long to refuse a key nobody made that the client asked again; " +
		"which answer is the first differs"
	switchWorks = "SWITCH_WORKS: headscale keeps the admin's expiry switch working on purpose"
)

// drawnDiffers are the checks where headscale differs from Tailscale, and why.
// The replay goes on after them.
var drawnDiffers = map[string]string{
	"draw-147/draw-147-14-relogin/dr-3/outcome":               slowAnswer,
	"draw-181/draw-181-10-admin-tags/dr-2/expiry-switch":      switchWorks,
	"draw-181/draw-181-11-join/dr-2/expiry-switch":            switchWorks,
	"draw-181/draw-181-12-set-hostname/dr-2/expiry-switch":    switchWorks,
	"draw-181/draw-181-13-relogin/dr-2/expiry-switch":         switchWorks,
	"draw-181/draw-181-14-admin-routes/dr-2/expiry-switch":    switchWorks,
	"draw-181/draw-181-16-admin-tags/dr-2/expiry-switch":      switchWorks,
	"draw-181/draw-181-18-relogin/dr-2/expiry-switch":         switchWorks,
	"draw-181/draw-181-15-admin-routes/dr-2/expiry-switch":    switchWorks,
	"draw-181/draw-181-17-advertise/dr-2/expiry-switch":       switchWorks,
	"draw-115/draw-115-18-relogin/dr-1/addresses":             addressesBack,
	"draw-146/draw-146-15-relogin/dr-1/outcome":               slowAnswer,
	"draw-147/draw-147-12-relogin/dr-3/addresses":             addressesBack,
	"draw-152/draw-152-18-relogin/dr-2/addresses":             addressesBack,
	"draw-153/draw-153-07-relogin/dr-1/addresses":             addressesBack,
	"draw-160/draw-160-16-relogin/dr-1/addresses":             addressesBack,
	"draw-164/draw-164-07-relogin/dr-1/outcome":               slowAnswer,
	"draw-181/draw-181-09-admin-expiry-on/dr-2/expiry-switch": switchWorks,
	"draw-184/draw-184-15-relogin/dr-1/addresses":             addressesBack,
	"draw-201/draw-201-07-relogin/dr-1/addresses":             addressesBack,
	"draw-207/draw-207-17-relogin/dr-1/addresses":             addressesBack,
	"draw-210/draw-210-05-relogin/dr-1/addresses":             addressesBack,
	"draw-220/draw-220-16-relogin/dr-3/addresses":             addressesBack,
	"draw-228/draw-228-04-relogin/dr-1/addresses":             addressesBack,
	"draw-4/draw-4-05-relogin/dr-1/addresses":                 addressesBack,
	"draw-8/draw-8-18-relogin/dr-1/addresses":                 addressesBack,
}

// drawnAddressesBack are the logins, by capture, step and machine, that get the
// addresses of a deleted device back that was not the machine's oldest. The
// addresses check knows the oldest only.
var drawnAddressesBack = map[string]bool{
	"draw-7/draw-7-06-relogin/dr-1": true,
}

// drawnCaptures are all the draw-* captures.
func drawnCaptures(t *testing.T) []string {
	t.Helper()

	files, err := filepath.Glob("testdata/steps/draw-*.hujson")
	require.NoError(t, err)
	require.NotEmpty(t, files)

	ids := make([]string, len(files))
	for i, f := range files {
		ids[i] = strings.TrimSuffix(filepath.Base(f), ".hujson")
	}

	return ids
}

// addrPairs pairs recorded addresses with headscale's, in both directions.
type addrPairs struct {
	toHS, toSaaS map[netip.Addr]netip.Addr
}

// pairAddrs adds the addresses of every device listed now to the pairs, and
// tells whether they still are one to one. A pair changes only for a new device
// of a step whose addresses are in [drawnDiffers] or [drawnAddressesBack].
func (run *reauthRun) pairAddrs(
	step string,
	devices []saasDevice,
	at time.Time,
) (*addrPairs, string) {
	pairs := &addrPairs{maps.Clone(run.addrs.toHS), maps.Clone(run.addrs.toSaaS)}

	var wrong []string

	for _, alias := range slices.Sorted(maps.Keys(run.r.clients)) {
		want, got := saasDeviceViews(run.c, devices, alias, at), run.r.hsViews(alias)
		if len(want) != len(got) {
			wrong = append(
				wrong,
				fmt.Sprintf("%s: %d devices, not %d", alias, len(got), len(want)),
			)

			continue
		}

		_, listed := run.skips[run.c.TestID+"/"+step+"/"+alias+"/addresses"]
		listed = listed || drawnAddressesBack[run.c.TestID+"/"+step+"/"+alias]

		for i := range want {
			_, had := run.saasPrev[want[i].id]
			a, b := slices.Clone(want[i].ips), slices.Clone(got[i].ips)
			slices.SortFunc(a, netip.Addr.Compare)
			slices.SortFunc(b, netip.Addr.Compare)

			if len(a) != len(b) {
				wrong = append(wrong, fmt.Sprintf("%s: %v for %v", want[i].id, b, a))

				continue
			}

			for j := range a {
				if a[j].Is4() != b[j].Is4() ||
					cmp.Or(pairs.toSaaS[b[j]], a[j]) != a[j] ||
					cmp.Or(pairs.toHS[a[j]], b[j]) != b[j] && (had || !listed) {
					wrong = append(
						wrong,
						fmt.Sprintf("%s: %v for %v", want[i].id, b[j], a[j]),
					)
				}

				pairs.toHS[a[j]], pairs.toSaaS[b[j]] = b[j], a[j]
			}
		}
	}

	if len(wrong) > 0 {
		return pairs, strings.Join(wrong, "; ")
	}

	return pairs, "one to one"
}

func TestDrawnHistories(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob("testdata/steps/draw-*.hujson")
	require.NoError(t, err)
	require.NotEmpty(t, files)

	for _, f := range files {
		t.Run(strings.TrimSuffix(filepath.Base(f), ".hujson"), func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) { runDrawnHistory(t, f) })
		})
	}
}

func runDrawnHistory(t *testing.T, file string) {
	t.Helper()

	c, err := testcapture.Read(file)
	require.NoError(t, err)

	run := newReauthRun(t, c, false)
	run.addrs = &addrPairs{
		map[netip.Addr]netip.Addr{},
		map[netip.Addr]netip.Addr{},
	}

	for k, reason := range drawnDiffers {
		if !strings.HasPrefix(k, c.TestID+"/") {
			continue
		}

		run.skips[k] = reason
		if reason == addressesBack {
			run.headscale[k] = "new: IPv4 fresh, IPv6 fresh, node key reused"
		}
	}

	for i, step := range c.Steps {
		if step.Name == "teardown" {
			break
		}

		// A rename to a taken name: the recording ends there, its
		// answer still counts.
		renameRefused := step.Result == "setup-failed" &&
			strings.Contains(step.Note, "admin-name") &&
			strings.Contains(step.Note, "status 400")

		if !renameRefused &&
			!slices.Contains(
				[]string{"observed", "expected-refusal"},
				step.Result,
			) {
			t.Logf("ENDS %s: %s: %s", step.Name, step.Result, step.Note)

			break
		}

		run.step(t, step)

		if t.Failed() {
			t.Fatalf("FIRST %s (%d of %d)", step.Name, i, len(c.Steps))
		}
	}

	for k := range run.skips {
		if strings.HasPrefix(k, c.TestID+"/") && !run.evaluated[k] {
			t.Errorf("entry %q names no check", k)
		}
	}

	run.r.requireAnswered(t)
}
