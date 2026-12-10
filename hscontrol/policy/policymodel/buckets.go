package policymodel

// buckets counts, at the reference's call sites, how many of each input
// it reads were none, one or many. A shape names a feature; a bucket names
// an input the oracle consumes, so a multiplicity the generators starve
// shows whatever feature would make it. A diagnostic: one reference at a
// time, never shared between goroutines.
type buckets map[string]*[3]int

func (b buckets) note(site string, n int) {
	if b == nil {
		return
	}

	c := b[site]
	if c == nil {
		c = &[3]int{}
		b[site] = c
	}

	c[min(n, 2)]++
}
