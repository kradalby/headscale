package tscompat

import (
	"maps"
	"strings"
	"testing"

	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/stretchr/testify/require"
)

func TestMatrixIDsUnique(t *testing.T) {
	seen := make(map[string]bool)

	for _, a := range Matrix {
		for _, f := range a.Features {
			require.NotEmpty(t, f.ID)
			require.False(t, seen[f.ID], "duplicate ID %s", f.ID)
			seen[f.ID] = true
		}
	}
}

// TestMatrixRowsComplete: a row that is not plainly supported says why,
// and so does a row nothing can detect.
func TestMatrixRowsComplete(t *testing.T) {
	for _, a := range Matrix {
		for _, f := range a.Features {
			require.NotEmpty(t, f.Name, f.ID)
			require.NotEmpty(t, f.Tailscale, f.ID)
			require.NotZero(t, f.Status, f.ID)
			require.NotZero(t, f.Import, f.ID)
			require.NotEqual(
				t,
				Unverified,
				f.Status,
				"%s: only the sweep is unverified",
				f.ID,
			)

			if f.Status != Supported || f.Uses == nil && f.Set == nil {
				require.NotEmpty(t, f.Note, "%s needs a Note", f.ID)
			}
		}
	}
}

// TestMatrixExamples keeps the Status of the policy rows true to the code:
// Headscale's own check must take every Example, or refuse it with the
// row's Refusal. A row whose feature Headscale gains fails here until it
// is flipped.
func TestMatrixExamples(t *testing.T) {
	for _, a := range Matrix {
		for _, f := range a.Features {
			if strings.HasPrefix(f.ID, "policy.") {
				require.NotEmpty(t, f.Example, "%s: a policy row needs an Example", f.ID)
			}

			if f.Example == "" {
				continue
			}

			t.Run(f.ID, func(t *testing.T) {
				require.Equal(
					t,
					f.Refusal != nil,
					f.Import == Blocks,
					"a refused policy blocks the import, and only that",
				)

				err := policyv2.CheckPolicy([]byte(f.Example))
				if f.Refusal == nil {
					require.NoError(t, err)

					return
				}

				require.ErrorIs(t, err, f.Refusal)
			})
		}
	}
}

// TestMatrixDetectors: every detector finds its feature in a snapshot that
// uses it, the row's Example or its entry in triggers, and nothing in an
// empty one. What a detector must not find in a real tailnet,
// TestVerifyLive holds.
func TestMatrixDetectors(t *testing.T) {
	all := make(map[string]Snapshot)

	for _, m := range []map[string]Snapshot{
		deviceTriggers,
		userTriggers,
		dnsTriggers,
		settingTriggers,
		keyTriggers,
		integrationTriggers,
	} {
		maps.Copy(all, m)
	}

	server := defaults(t)

	for _, a := range Matrix {
		for _, f := range a.Features {
			if f.Uses == nil && f.Set == nil {
				require.NotContains(
					t,
					all,
					f.ID,
					"%s has a trigger but no detector",
					f.ID,
				)

				continue
			}

			t.Run(f.ID, func(t *testing.T) {
				s, ok := all[f.ID]
				if !ok {
					require.NotEmpty(t, f.Example, "no trigger for %s", f.ID)

					s = Snapshot{Policy: f.Example}
				}

				require.NotEmpty(t, f.uses(&s, server), "the trigger is not found")
				require.Empty(t, f.uses(&Snapshot{}, server), "an empty tailnet is found")
			})
		}
	}
}
