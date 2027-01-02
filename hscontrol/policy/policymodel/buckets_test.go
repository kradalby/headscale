package policymodel

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// bucketNames are none, one and many.
var bucketNames = [3]string{"none", "one", "many"}

// boundaries are the buckets of each input the reference reads that drawn
// worlds must reach: the ones a world can hold at all. An election runs
// only for a peer among its candidates, so never over none.
var boundaries = map[string][]int{
	"routers electing a route":            {1, 2},
	"via tags electing a route":           {1, 2},
	"via routers electing a route":        {1, 2},
	"via rules steering a viewer's route": {0, 1, 2},
}

// TestBoundaryBuckets reads what every viewer is served of every peer's
// routes in drawn worlds and fails when an input the reference reads
// comes as none, one or many in under one world in a hundred: a starved
// multiplicity, whichever feature would make it. The worlds are drawn
// with their swarms, which is what lets a rare combination reach a
// share; the floor judges those draws only. Run with -v for the table.
func TestBoundaryBuckets(t *testing.T) {
	t.Parallel()

	const worlds = 1000

	reached := map[string]*[3]int{}

	for i := range worlds {
		w := Worlds().Example(i)
		r := RefOf(w)
		r.tally = buckets{}

		for _, v := range w.Topology.Nodes {
			for _, p := range w.Topology.Nodes {
				r.ServedRoutes(v.ID, p.ID)
			}
		}

		for site, c := range r.tally {
			if reached[site] == nil {
				reached[site] = &[3]int{}
			}

			for b, n := range c {
				if n > 0 {
					reached[site][b]++
				}
			}
		}
	}

	var table strings.Builder

	for _, site := range slices.Sorted(maps.Keys(boundaries)) {
		c := reached[site]
		if c == nil {
			c = &[3]int{}
		}

		fmt.Fprintf(&table, "%-40s none %4d  one %4d  many %4d\n", site, c[0], c[1], c[2])

		for _, b := range boundaries[site] {
			if c[b]*100 < worlds {
				t.Errorf(
					"%s: %s in %d of %d worlds, under one in a hundred",
					site,
					bucketNames[b],
					c[b],
					worlds,
				)
			}
		}
	}

	t.Logf("worlds out of %d reaching each bucket:\n%s", worlds, table.String())
}
