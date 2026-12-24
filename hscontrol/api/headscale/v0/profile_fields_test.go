package apiv0

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// The raw client can send members the typed CLI cannot express: any field,
// under its own name or a spelling that differs in case, with any value. The
// answer names each member that is wrong, once, as it was sent; a member under
// another spelling is one the API does not know, whatever it holds.
//
// Bound: a reason is held to a substring.
//
//nolint:gocyclo // one branch per shape of body and kind of wrong value
func TestRapidUserFieldTypes(t *testing.T) {
	b, api, auth := usersAPI(t)
	alice := b.State.CreateUserForTest("alice")
	path := Prefix + "/users"
	userPath := path + "/" + strconv.FormatUint(uint64(alice.ID), 10)

	name, token, ok := strings.Cut(auth, ": ")
	if !ok {
		t.Fatal("fixture header malformed")
	}

	send := func(method, uri, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(
			t.Context(),
			method,
			uri,
			strings.NewReader(body),
		)
		req.Header.Set(name, token)

		if method == http.MethodPatch {
			req.Header.Set("Content-Type", "application/merge-patch+json")
		} else {
			req.Header.Set("Content-Type", "application/json")
		}

		rec := httptest.NewRecorder()
		api.Adapter().ServeHTTP(rec, req)

		return rec
	}

	holder := send(
		http.MethodPost,
		path,
		`{"name":"holder","email":"holder@example.org"}`,
	)
	if holder.Code != http.StatusCreated {
		t.Fatalf("create holder: HTTP %d", holder.Code)
	}

	before := send(http.MethodGet, path, "")
	if before.Code != 200 {
		t.Fatalf("list control: status %d", before.Code)
	}

	// userFields are the fields of a user's body: the longest text each
	// takes, a valid value and one that is not, with what the answer says of
	// it, and spellings that differ in case.
	userFields := []struct {
		name, valid, invalid, reason string
		limit                        int
		aliases                      []string
	}{
		{
			"name",
			`"spare"`,
			`"-bad"`,
			"username",
			254,
			[]string{"Name", "NAME"},
		},
		{
			"displayName",
			`"Spare"`,
			"",
			"",
			128,
			[]string{"DisplayName", "displayname"},
		},
		{
			"email",
			`"a@b.example"`,
			`"bad"`,
			"email",
			254,
			[]string{"Email", "eMail"},
		},
		{
			"profilePicUrl",
			`"https://a.io/p"`,
			`"rel"`,
			"url",
			2048,
			[]string{"profilePicURL"},
		},
	}

	type member struct {
		name, value string
		invalid     bool
	}

	var root, domain, wrongType, unknown, multi, conflicts int

	rapid.Check(t, func(rt *rapid.T) {
		method, uri := http.MethodPost, path
		if rapid.Bool().Draw(rt, "update") {
			method, uri = http.MethodPatch, userPath
		}

		var (
			want []string
			body string
		)

		status, code := http.StatusUnprocessableEntity, CodeInvalidField
		reasons := map[string]string{}

		switch rapid.IntRange(0, 9).Draw(rt, "shape") {
		case 0:
			body = rapid.SampledFrom([]string{"null", "[]", "3", `"record"`}).
				Draw(rt, "non-object")
			want = []string{"body"}
			root++
		case 1, 2:
			status = http.StatusConflict

			if rapid.Bool().Draw(rt, "occupied email") {
				body = `{"name":"spare","email":"holder@example.org"}`
				code = CodeEmailTaken
			} else {
				body = `{"name":"holder"}`
				code = CodeNameTaken
			}

			conflicts++
		default:
			var members []member

			for _, f := range userFields {
				spellings := []string{f.name}
				if !rapid.Bool().Draw(rt, f.name) &&
					(f.name != "name" || method == http.MethodPatch) {
					spellings = nil
				}

				for _, alias := range f.aliases {
					if rapid.IntRange(0, 5).Draw(rt, alias) == 1 {
						spellings = append(spellings, alias)
						unknown++
					}
				}

				for _, as := range spellings {
					m := member{as, f.valid, as != f.name}

					switch rapid.IntRange(0, 5).Draw(rt, "value of "+as) {
					case 1:
						m.value, m.invalid = rapid.SampledFrom([]string{"4", "true", "[]", "{}", "null"}).
							Draw(rt, "wrong type"),
							true
						wrongType++
					case 2:
						m.value, m.invalid = strconv.Quote(
							strings.Repeat("x", f.limit+1),
						), true
					case 3:
						if f.invalid != "" {
							m.value, m.invalid = f.invalid, true
							if as == f.name {
								reasons["body."+as] = f.reason
							}
						}
					}

					members = append(members, m)
				}
			}

			if rapid.IntRange(0, 2).Draw(rt, "unknown member") == 1 {
				word := rapid.SampledFrom([]string{"FutureValue", "7", "bad.name", "a/b"}).
					Draw(rt, "spelling")
				members = append(members, member{word, `"spare"`, true})
				unknown++
			}

			// At least one is wrong, or the user changes.
			if !slices.ContainsFunc(members, func(m member) bool { return m.invalid }) {
				members = slices.DeleteFunc(
					members,
					func(m member) bool { return m.name == "displayName" },
				)
				members = append(members, member{"displayName", "4", true})
				wrongType++
			}

			members = rapid.Permutation(members).Draw(rt, "members")

			words := make([]string, 0, len(members))
			for _, m := range members {
				words = append(words, strconv.Quote(m.name)+":"+m.value)
				if m.invalid {
					want = append(want, "body."+m.name)
				}
			}

			if len(reasons) > 0 {
				domain++
			}

			if len(want) > 1 {
				multi++
			}

			body = "{" + strings.Join(words, ",") + "}"
		}

		res := send(method, uri, body)

		var prob Problem

		err := json.Unmarshal(res.Body.Bytes(), &prob)
		if err != nil {
			fatalf(rt, "%v", err)
		}

		if res.Code != status || prob.Status != status || prob.Code != code {
			fatalf(
				rt,
				"%s %s: wire=%d body=%d code=%s",
				method,
				body,
				res.Code,
				prob.Status,
				prob.Code,
			)
		}

		got := locations(prob)
		slices.Sort(got)
		slices.Sort(want)

		if !slices.Equal(got, want) {
			fatalf(rt, "%s %s: locations %q, want %q", method, body, got, want)
		}

		for _, item := range prob.Errors {
			if reason := reasons[item.Location]; reason != "" &&
				!strings.Contains(strings.ToLower(item.Message), reason) {
				fatalf(
					rt,
					"%s %s: diagnostic for %s omits %s: %s",
					method,
					body,
					item.Location,
					reason,
					item.Message,
				)
			}
		}

		after := send(http.MethodGet, path, "")
		if after.Code != 200 || after.Body.String() != before.Body.String() {
			fatalf(rt, "%s %s changed the user list", method, body)
		}
	})
	t.Logf(
		"model classes nonobject=%d domain-with-type=%d wrong-member-type=%d unknown-spelling=%d several-fields=%d occupied-identities=%d",
		root,
		domain,
		wrongType,
		unknown,
		multi,
		conflicts,
	)
}
