package ledger

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReach(t *testing.T) {
	made := func() *Ledger {
		return &Ledger{
			Name:    "x",
			Dims:    []Dim{{"a", []string{"0", "1"}}, {"b", []string{"0", "1", "2"}}},
			Excused: map[string]string{"a=0 b=2": "never", "a=1 b=1": "never"},
		}
	}

	dir := t.TempDir()

	for _, c := range [][]string{{"0", "0"}, {"0", "0"}, {"1", "1"}} {
		l := made()
		l.Note(c...)
		require.NoError(t, l.Save(dir))
	}

	ls, err := Load(dir)
	require.NoError(t, err)
	require.Len(t, ls, 1)

	assert.Equal(
		t,
		Reach{
			Visits: 3, Cells: 2, AllPairs: 4,
			Values: []string{"b=2"},
			Pairs:  []string{"a=0 b=1", "a=1 b=0", "a=1 b=2"},
			Stale:  []string{"a=1 b=1"},
		},
		ls[0].Reach(),
	)

	assert.Panics(t, func() { made().Note("2", "0") }, "an undeclared value")
}
