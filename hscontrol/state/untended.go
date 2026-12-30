package state

import "fmt"

// UntendedForTest names a node that the server, at rest, has let go of what it keeps
// for it, or "": an address of its own that the next login could get too, or the timer
// that deletes it, if it is ephemeral and has no session. Neither shows at once: the
// pool hands a free address out again only once it wraps, and the end of a session or a
// restart arms the timer after all.
func (s *State) UntendedForTest() string {
	timers := s.ephemeralTimers.Load()

	for _, node := range s.ListNodes().All() {
		for _, ip := range node.IPs() {
			if !s.ipAlloc.InUseForTesting(ip) {
				return fmt.Sprintf(
					"n%d has %s, which is free for the next login",
					node.ID(),
					ip,
				)
			}
		}

		if timers != nil && node.IsEphemeral() && node.ActiveSessions() == 0 &&
			!timers.Armed(node.ID()) {
			return fmt.Sprintf(
				"ephemeral n%d has no session, and no timer deletes it",
				node.ID(),
			)
		}
	}

	return ""
}
