package policymodel

import "testing"

func TestFloor(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		cases int
		rate  float64
		want  int
	}{
		{0, 0.5, 0},
		{2, 0.5, 0},
		{100, 0.006, 0},
		{100, 0.3, 12},
		{1000, 0.3, 243},
		{1000, 1, 1000},
	} {
		if got := Floor(tc.cases, tc.rate); got != tc.want {
			t.Errorf("Floor(%d, %v) = %d, want %d", tc.cases, tc.rate, got, tc.want)
		}
	}
}
