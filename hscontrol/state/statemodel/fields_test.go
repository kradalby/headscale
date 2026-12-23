package statemodel

import (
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
		"tailcfg.Node": &entryFields, "tailcfg.MapResponse": &mapFields, "tailcfg.DNSConfig": &dnsFields,
	} {
		unjudged, stale := f.Unjudged()
		assert.Empty(t, unjudged, "%s: fields nobody judges", name)
		assert.Empty(t, stale, "%s: judged fields it does not have", name)
	}
}

// TestRowJudgeSeesEveryColumn holds the row judge to objecting to any
// column that differs from the node in memory.
func TestRowJudgeSeesEveryColumn(t *testing.T) {
	t.Parallel()

	n := &types.Node{
		ID:           1,
		LastSeen:     new(time.Unix(2000, 0)),
		OfflineSince: new(time.Unix(2000, 0)),
	}

	for _, f := range reflect.VisibleFields(reflect.TypeFor[types.Node]()) {
		if _, open := rowFields.Open[f.Name]; open ||
			slices.Contains(runtimeOnly(), f.Name) {
			continue
		}

		row := *n
		Perturb(reflect.ValueOf(&row).Elem().FieldByName(f.Name))
		assert.NotEmpty(t, rowDiff(&row, n), "a row with another %s passes", f.Name)
	}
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
