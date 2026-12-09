package state

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"testing"

	"github.com/juanfont/headscale/hscontrol/lockorder"
)

// AuditLines holds the policy audit's log lines, so a test can name the
// step whose commit an audit disagreed with; the failure count alone says
// only that one did.
type AuditLines struct {
	mu    sync.Mutex
	lines []auditLine
}

type auditLine struct {
	Message string `json:"message"`
	Error   string `json:"error"`
	Diff    string `json:"diff"`
}

// Write keeps p if it is an audit line, and passes every line on to stderr,
// where it went before a test tapped the log.
func (a *AuditLines) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("policy audit")) {
		l := auditLine{Message: string(p)}
		_ = json.Unmarshal(p, &l)

		a.mu.Lock()
		a.lines = append(a.lines, l)
		a.mu.Unlock()
	}

	return os.Stderr.Write(p)
}

// Take forgets the lines logged so far: what a failed case logged after its
// failure is not the next case's.
func (a *AuditLines) Take() {
	if a == nil {
		return
	}

	a.mu.Lock()
	a.lines = nil
	a.mu.Unlock()
}

// Judge returns the first line logged since the last Judge or Take, or "":
// no audit line is a known false alarm.
func (a *AuditLines) Judge() string {
	if a == nil {
		return ""
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if len(a.lines) == 0 {
		return ""
	}

	l := a.lines[0]
	a.lines = nil

	return fmt.Sprintf("%s: %s%s", l.Message, l.Error, l.Diff)
}

// WatchAudits holds t to the policy audit: t fails if the audit failure
// count grew while it ran. With the audit on, tap is given the writer
// that collects its lines, for the rest of t, as the package's tests route
// their log; off, nothing is collected and the result is nil, which
// judges nothing.
func WatchAudits(tb testing.TB, tap func(testing.TB, io.Writer)) *AuditLines {
	tb.Helper()

	RequireAuditClean(tb)

	if !PolicyAudit() {
		return nil
	}

	a := &AuditLines{}
	tap(tb, a)

	return a
}

// RequireAuditClean fails t if the policy audit, when on, disagreed with
// anything served while t ran, or if a lock was taken out of order or I/O
// ran under the graph lock ([lockorder]). Test constructors register it,
// so no test that builds a world can forget either; the counters are the
// process's, so a parallel test's violation fails this one too, and is
// still one.
func RequireAuditClean(t AuditT) {
	t.Helper()

	failures := PolicyAuditFailures()
	locks, _ := lockorder.Violations()

	t.Cleanup(func() {
		if n := PolicyAuditFailures() - failures; n > 0 {
			t.Fatalf("the policy audit disagreed %d times with what was served", n)
		}

		if n, last := lockorder.Violations(); n > locks {
			t.Fatalf("locks were taken out of order %d times, latest: %s", n-locks, last)
		}
	})
}

// AuditT is what *testing.T and *rapid.T share that [RequireAuditClean]
// needs: a rapid case fails, and shrinks, on its own audit.
type AuditT interface {
	Helper()
	Cleanup(f func())
	Fatalf(format string, args ...any)
}

// RunAudited runs m's tests for a TestMain and fails the binary if the
// policy audit or the lock witness objected in any of them, also where no
// test registered [RequireAuditClean].
func RunAudited(m *testing.M) int {
	code := m.Run()
	if n := PolicyAuditFailures(); n > 0 && code == 0 {
		fmt.Fprintf(
			os.Stderr,
			"FAIL: the policy audit disagreed %d times with what was served\n",
			n,
		)

		return 1
	}

	if n, last := lockorder.Violations(); n > 0 && code == 0 {
		fmt.Fprintf(
			os.Stderr,
			"FAIL: locks were taken out of order %d times, latest: %s\n",
			n,
			last,
		)

		return 1
	}

	return code
}
