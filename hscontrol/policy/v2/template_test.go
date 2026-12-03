package v2

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTemplatesKeptAcrossEdits checks what a document edit keeps: each
// grant it leaves alone, by identity, while the selector table stays; a
// host's prefix is not part of any grant's template; a new selector
// starts over.
func TestTemplatesKeptAcrossEdits(t *testing.T) {
	t.Parallel()

	const base = `{"hosts": {"lan": "10.0.0.0/24"}, "tagOwners": {"tag:a": ["alice@"]}, "acls": [
		{"action": "accept", "src": ["alice@"], "dst": ["tag:a:22"]},
		{"action": "accept", "src": ["lan"], "dst": ["tag:a:80"]},
		{"action": "accept", "src": ["alice@"], "dst": ["tag:a:443"]}]}`

	selectors := func(prev *Selectors, src string) *Selectors {
		s, err := NewSelectors(prev, []byte(src))
		require.NoError(t, err)

		return s
	}

	s0 := selectors(nil, base)
	t0 := BuildTemplates(nil, s0)
	require.NoError(t, AuditTemplates(t0))
	assert.Same(t, t0, BuildTemplates(t0, s0), "the same selectors keep the templates")

	t.Run("port edit", func(t *testing.T) {
		t.Parallel()

		s1 := selectors(s0, replaceOnceString(base, "tag:a:443", "tag:a:8443"))
		require.Same(t, s0.Table(), s1.Table())

		t1 := BuildTemplates(t0, s1)
		require.NoError(t, AuditTemplates(t1))
		assert.Same(t, t0.grants[0], t1.grants[0])
		assert.Same(t, t0.grants[1], t1.grants[1])
		assert.NotSame(t, t0.grants[2], t1.grants[2])
	})

	t.Run("reorder", func(t *testing.T) {
		t.Parallel()

		s1 := selectors(
			s0,
			`{"hosts": {"lan": "10.0.0.0/24"}, "tagOwners": {"tag:a": ["alice@"]}, "acls": [
			{"action": "accept", "src": ["alice@"], "dst": ["tag:a:443"]},
			{"action": "accept", "src": ["alice@"], "dst": ["tag:a:22"]},
			{"action": "accept", "src": ["lan"], "dst": ["tag:a:80"]}]}`,
		)

		t1 := BuildTemplates(t0, s1)
		require.NoError(t, AuditTemplates(t1))
		assert.Same(t, t0.grants[2], t1.grants[0])
		assert.Same(t, t0.grants[0], t1.grants[1])
	})

	t.Run("host prefix", func(t *testing.T) {
		t.Parallel()

		s1 := selectors(s0, replaceOnceString(base, "10.0.0.0/24", "10.9.0.0/24"))
		require.Same(t, s0.Table(), s1.Table())

		t1 := BuildTemplates(t0, s1)
		require.NoError(t, AuditTemplates(t1))
		assert.Same(
			t,
			t0.grants[1],
			t1.grants[1],
			"the grant names the host, not its prefix",
		)

		lan, _ := s1.Table().Lookup("lan")
		assert.Equal(t, []string{"10.9.0.0/24"}, t1.literals[lan.ID].res.Strings())
	})

	t.Run("new selector", func(t *testing.T) {
		t.Parallel()

		s1 := selectors(
			s0,
			replaceOnceString(base, `"src": ["lan"]`, `"src": ["lan", "bob@"]`),
		)
		require.NotSame(t, s0.Table(), s1.Table())

		t1 := BuildTemplates(t0, s1)
		require.NoError(t, AuditTemplates(t1))
		assert.NotSame(t, t0.grants[0], t1.grants[0], "selector IDs of another table")
	})
}

func replaceOnceString(s, old, replacement string) string {
	if strings.Count(s, old) != 1 {
		panic(old + " is not in the document once")
	}

	return strings.Replace(s, old, replacement, 1)
}
