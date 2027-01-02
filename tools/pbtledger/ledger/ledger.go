// Package ledger counts which states a property test met, over dimensions it
// declares, and says which it never did. A property notes a state once a
// case is judged; no generator may read a ledger, or it would steer.
package ledger

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// DirEnv names the directory the ledgers of a run are saved in.
const DirEnv = "HEADSCALE_PBT_LEDGER"

// Dim is a dimension of a state and every value it takes.
type Dim struct {
	Name   string
	Values []string
}

// Ledger counts states: one value of each dimension.
type Ledger struct {
	Name string
	Dims []Dim
	// Excused says why no history reaches a pair of values, as
	// "dim=value dim=value" in the order of Dims.
	Excused map[string]string
	// Cells counts the states met, values joined by a space.
	Cells map[string]int

	mu sync.Mutex
}

// Note counts a state. It panics on a value its dimension does not declare:
// the declaration is what never-met is said of.
func (l *Ledger) Note(values ...string) {
	if len(values) != len(l.Dims) {
		panic(
			fmt.Sprintf(
				"ledger %s: %d values for %d dimensions",
				l.Name,
				len(values),
				len(l.Dims),
			),
		)
	}

	for i, v := range values {
		if !slices.Contains(l.Dims[i].Values, v) {
			panic(fmt.Sprintf("ledger %s: %s has no value %q", l.Name, l.Dims[i].Name, v))
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.Cells == nil {
		l.Cells = map[string]int{}
	}

	l.Cells[strings.Join(values, " ")]++
}

// Save writes l into dir under a name of its own, nothing for no dir.
func (l *Ledger) Save(dir string) error {
	if dir == "" {
		return nil
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	b, err := json.Marshal(l)
	if err != nil {
		return err
	}

	f, err := os.CreateTemp(dir, l.Name+"-*.json")
	if err != nil {
		return err
	}

	_, err = f.Write(b)
	if err != nil {
		return err
	}

	return f.Close()
}

// Load merges the ledgers saved in dir, by name.
func Load(dir string) ([]*Ledger, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}

	byName := map[string]*Ledger{}

	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}

		var l Ledger

		err = json.Unmarshal(b, &l)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}

		m := byName[l.Name]
		if m == nil {
			byName[l.Name] = &l

			continue
		}

		// The latest declaration stands; counts add up.
		for c, n := range l.Cells {
			if m.Cells == nil {
				m.Cells = map[string]int{}
			}

			m.Cells[c] += n
		}
	}

	return slices.SortedFunc(
		maps.Values(byName),
		func(a, b *Ledger) int { return strings.Compare(a.Name, b.Name) },
	), nil
}

// Reach is what a ledger met.
type Reach struct {
	Visits, Cells int
	// Values are the values of a dimension never met, Pairs the pairs of
	// values of two never met together and not excused, both as
	// "dim=value"; Stale the excused pairs that were met.
	Values, Pairs, Stale []string
	// AllPairs is how many pairs are not excused.
	AllPairs int
}

// Reach reads l.
func (l *Ledger) Reach() Reach {
	l.mu.Lock()
	defer l.mu.Unlock()

	single, pair := map[string]bool{}, map[string]bool{}
	r := Reach{Cells: len(l.Cells)}

	name := func(i int, v string) string { return l.Dims[i].Name + "=" + v }

	for c, n := range l.Cells {
		r.Visits += n
		vs := strings.Split(c, " ")

		for i := range vs {
			single[name(i, vs[i])] = true

			for j := i + 1; j < len(vs); j++ {
				pair[name(i, vs[i])+" "+name(j, vs[j])] = true
			}
		}
	}

	for i, d := range l.Dims {
		for _, v := range d.Values {
			if !single[name(i, v)] {
				r.Values = append(r.Values, name(i, v))
			}

			for j := i + 1; j < len(l.Dims); j++ {
				for _, u := range l.Dims[j].Values {
					p := name(i, v) + " " + name(j, u)
					_, excused := l.Excused[p]

					switch {
					case excused && pair[p]:
						r.Stale = append(r.Stale, p)
					case excused:
					default:
						r.AllPairs++

						if !pair[p] {
							r.Pairs = append(r.Pairs, p)
						}
					}
				}
			}
		}
	}

	return r
}

// String says what l met and never did.
func (l *Ledger) String() string {
	r := l.Reach()

	return fmt.Sprintf(
		"ledger %s: %d states over %d visits; pairs of values met %d of %d; values never met %v; pairs never met %v; excused and met %v",
		l.Name,
		r.Cells,
		r.Visits,
		r.AllPairs-len(r.Pairs),
		r.AllPairs,
		r.Values,
		r.Pairs,
		r.Stale,
	)
}
