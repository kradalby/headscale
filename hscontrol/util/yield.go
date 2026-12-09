package util

import "sync/atomic"

var yieldHook atomic.Pointer[func(string)]

// Yield marks a point where a goroutine holds no lock another one waits
// for, so a test scheduler may hold it there to order it against other
// goroutines. Without a scheduler it does nothing.
func Yield(point string) {
	if h := yieldHook.Load(); h != nil {
		(*h)(point)
	}
}

// SetYield makes every [Yield] call f until the returned func removes
// it. Tests only: the hook is the process's.
func SetYield(f func(point string)) func() {
	yieldHook.Store(&f)

	return func() { yieldHook.Store(nil) }
}
