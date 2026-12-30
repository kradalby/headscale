package statemodel

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// TestAnExpiryIsCutToTheMicrosecond: the expiry of a node is what was asked for, cut, and
// one of now is not before it was asked for but for what was cut.
func TestAnExpiryIsCutToTheMicrosecond(t *testing.T) {
	const step = time.Microsecond

	whole := time.Date(2030, 1, 2, 3, 4, 5, 123456000, time.UTC)
	asked := whole.Add(789)
	e := Expiry{Set: true, At: Window{From: asked, To: asked.Add(step)}}

	for _, tt := range []struct {
		name string
		at   time.Time
		want bool
	}{
		{"cut", whole, true},
		{"cut, when it was answered", whole.Add(step), true},
		{"not cut", asked, false},
		{"before it was asked for", whole.Add(-step), false},
		{"after it was answered", whole.Add(2 * step), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, e.Holds(tt.at))
			assert.Equal(t, tt.want, e.Diff(&tt.at) == "")
		})
	}
}
