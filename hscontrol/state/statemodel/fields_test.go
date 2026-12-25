package statemodel

import (
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
)

// TestEveryFieldIsJudged fails when a field is added to what headscale
// stores or serves and nothing here says who judges it: a rule, another
// judge, that it stays empty, or why nobody does.
func TestEveryFieldIsJudged(t *testing.T) {
	t.Parallel()

	for name, f := range map[string]interface {
		Unjudged() ([]string, []string)
	}{
		"types.Node": &nodeFields, "types.Node row": &rowFields, "types.User": &userFields,
		"types.User row": &rowUserFields, "types.Credential row": &rowKeyFields,
		"tailcfg.Node": &entryFields, "tailcfg.MapResponse": &mapFields, "tailcfg.DNSConfig": &dnsFields,
	} {
		unjudged, stale := f.Unjudged()
		assert.Empty(t, unjudged, "%s: fields nobody judges", name)
		assert.Empty(t, stale, "%s: judged fields it does not have", name)
	}
}

// TestRowJudgeSeesEveryColumn holds the row judge to objecting to any column
// that differs from the node in memory, or says nothing, and each looseness to
// being one.
func TestRowJudgeSeesEveryColumn(t *testing.T) {
	t.Parallel()

	at := time.Unix(2000, 0)
	offline := &types.Node{ID: 1, LastSeen: &at, OfflineSince: &at}
	online := &types.Node{ID: 1, LastSeen: &at, IsOnline: new(true), ActiveSessions: 1}
	loose := slices.Collect(maps.Keys(rowFields.Loose))

	for name, n := range map[string]*types.Node{"offline": offline, "online": online} {
		row := *n
		assert.Empty(t, rowDiff(&row, n), name)
		assert.ElementsMatch(t, runtimeOnly(), rowFields.Blind(&row, n, time.Now()), name)
	}

	for _, f := range loose {
		row := *online
		Perturb(reflect.ValueOf(&row).Elem().FieldByName(f))
		assert.Empty(t, rowDiff(&row, online), "another %s, which is said to pass", f)
	}
}

// TestRowJudgeSeesWhatANodeHangsOn holds the row judge to objecting to any column of
// a node's user, its key and the key's user that differs from the copy in memory.
func TestRowJudgeSeesWhatANodeHangsOn(t *testing.T) {
	t.Parallel()

	at := time.Unix(2000, 0)
	u := &types.User{Name: "erin"}
	u.ID, u.CreatedAt = 3, at

	k := &types.Credential{ID: 7, User: u, UserID: &u.ID, CreatedAt: &at}
	n := &types.Node{ID: 1, User: u, AuthKey: k}

	assert.Empty(t, rowDiff(&types.Node{ID: 1, User: u, AuthKey: k}, n))
	assert.Empty(t, rowUserFields.Blind(u, u, time.Now()))
	assert.Empty(t, rowKeyFields.Blind(k, k, time.Now()))

	other := *k
	other.CreatedByUserID = new(uint)

	assert.NotEmpty(t, rowDiff(&types.Node{ID: 1, User: u, AuthKey: &other}, n))
	assert.NotEmpty(t, rowDiff(&types.Node{ID: 1, User: u}, n))
	assert.NotEmpty(t, rowDiff(&types.Node{ID: 1, AuthKey: k}, n))
}

// TestUserJudgeSeesEveryField holds the user judge to objecting to any
// field that differs from the model.
func TestUserJudgeSeesEveryField(t *testing.T) {
	t.Parallel()

	u := &types.User{
		Name:          "erin",
		Email:         "erin@example.com",
		DisplayName:   "Erin",
		Provider:      "oidc",
		ProfilePicURL: "https://x",
	}
	u.ID, u.CreatedAt = 3, time.Unix(1, 0)
	u.ProviderIdentifier.String = "https://idp/3"
	built := *u

	w := userWant{built: &built, now: time.Now()}
	assert.Empty(t, userFields.Diff(u, w))
	assert.Empty(t, userFields.Blind(u, w, w.now))
}

func runtimeOnly() []string {
	var out []string

	for _, f := range reflect.VisibleFields(reflect.TypeFor[types.Node]()) {
		if f.Tag.Get("gorm") == "-" {
			out = append(out, f.Name)
		}
	}

	return out
}
