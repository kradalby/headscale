package policymodel

import "os"

// MemDir is a new directory for a case's databases, on a memory
// filesystem where there is one, removed when the case ends. A property
// judging what a server serves, or a crash as a copy of what was
// committed, needs no disk: on one, the fsync of every commit is most of
// a case's time.
func MemDir(t interface {
	Helper()
	Cleanup(f func())
	Fatal(args ...any)
},
) string {
	t.Helper()

	dir, err := os.MkdirTemp("/dev/shm", "pbt")
	if err != nil {
		dir, err = os.MkdirTemp("", "pbt")
	}

	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	return dir
}
