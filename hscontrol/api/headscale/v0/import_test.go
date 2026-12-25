package apiv0

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

const importPolicy = `{
	"tagOwners": {"tag:server": ["alice@"]},
	"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
}`

// importBody is a body that imports alice with a laptop and a tagged
// server; change edits it before it is sent.
func importBody(t *testing.T, change func(body map[string]any)) string {
	t.Helper()

	node := func(name string, n int) map[string]any {
		return map[string]any{
			"id":                "",
			"stableId":          "",
			"machineKey":        key.NewMachine().Public().String(),
			"nodeKey":           key.NewNode().Public().String(),
			"name":              name,
			"hostname":          name,
			"ipv4":              "100.64.0." + strconv.Itoa(n),
			"ipv6":              "fd7a:115c:a1e0::" + strconv.Itoa(n),
			"user":              "alice",
			"tags":              []string{},
			"approvedRoutes":    []string{},
			"keyExpiryDisabled": false,
			"created":           "2024-01-02T03:04:05Z",
			"approved":          true,
		}
	}

	// The laptop keeps an ID shaped like Tailscale's; the server gets one.
	laptop := node("laptop", 1)
	laptop["id"] = "4867598326464975"

	server := node("server", 2)
	server["user"] = ""
	server["tags"] = []string{"tag:server"}
	server["approvedRoutes"] = []string{"0.0.0.0/0"}

	body := map[string]any{
		"users": []map[string]any{{
			"name":          "alice",
			"displayName":   "Alice",
			"email":         "alice@example.com",
			"profilePicUrl": "",
		}},
		"policy": importPolicy,
		"nodes": []map[string]any{
			laptop,
			server,
		},
	}

	if change != nil {
		change(body)
	}

	b, err := json.Marshal(body)
	require.NoError(t, err)

	return string(b)
}

func nodeOf(body map[string]any, i int) map[string]any {
	nodes, _ := body["nodes"].([]map[string]any)

	return nodes[i]
}

func decodeImport(t *testing.T, code int, raw []byte) ImportResult {
	t.Helper()

	require.Equal(t, http.StatusOK, code, string(raw))

	var res ImportResult
	require.NoError(t, json.Unmarshal(raw, &res))

	return res
}

func TestImportTailnet(t *testing.T) {
	b, api, auth := policyAPI(t)
	body := importBody(t, nil)

	rec := postJSON(api, Prefix+"/import?dryRun=true", auth, body)
	require.Equal(
		t,
		ImportResult{
			DryRun:    true,
			Users:     []ImportedUser{{Name: "alice", Created: true}},
			PolicySet: true,
			Nodes:     []NodeReference{{Name: "laptop"}, {Name: "server"}},
		},
		decodeImport(t, rec.Code, rec.Body.Bytes()),
	)
	require.Zero(t, b.State.ListNodes().Len(), "a dry run writes nothing")

	rec = postJSON(api, Prefix+"/import", auth, body)
	res := decodeImport(t, rec.Code, rec.Body.Bytes())
	require.False(t, res.DryRun)
	require.True(t, res.PolicySet)
	require.True(t, res.Users[0].Created)
	require.NotEmpty(t, res.Users[0].ID)
	require.Equal(t, "4867598326464975", res.Nodes[0].ID)

	rec = api.Get(Prefix+"/nodes/"+res.Nodes[1].ID, auth)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var server Node
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &server))
	require.Equal(t, "server", server.Name)
	require.Equal(t, []string{"100.64.0.2", "fd7a:115c:a1e0::2"}, server.Addresses)
	require.Equal(t, []string{"tag:server"}, server.Owner.Tags)
	require.Equal(t, []string{"0.0.0.0/0"}, server.EnabledRoutes, "as given")
}

func TestImportTailnetRefusesTokens(t *testing.T) {
	b, api, _ := policyAPI(t)

	_, client, err := b.State.CreateOAuthClient(
		[]string{"all"},
		[]string{"tag:server"},
		"",
		nil,
	)
	require.NoError(t, err)

	token, _, err := b.State.MintAccessToken(
		client.ClientID,
		[]string{"all"},
		[]string{"tag:server"},
		new(time.Now().Add(time.Hour)),
	)
	require.NoError(t, err)

	rec := postJSON(
		api,
		Prefix+"/import?dryRun=true",
		"Authorization: Bearer "+token,
		importBody(t, nil),
	)
	p := decodeProblem(t, rec, CodeForbidden)
	require.Equal(t, "token_cannot_import", p.Details["rule"])
}

func TestImportTailnetProviderID(t *testing.T) {
	b, api, auth := policyAPI(t)

	rec := postJSON(api, Prefix+"/import", auth, importBody(t, func(body map[string]any) {
		users, _ := body["users"].([]map[string]any)
		users[0]["providerId"] = "https://idp.example.com/auth0|alice"
	}))
	res := decodeImport(t, rec.Code, rec.Body.Bytes())

	// Stored as a login stores it, so the login finds the user.
	claims := types.OIDCClaims{Iss: "https://idp.example.com", Sub: "auth0|alice"}
	u, err := b.State.GetUserByOIDCIdentifier(claims.Identifier())
	require.NoError(t, err)
	require.Equal(t, res.Users[0].ID, strconv.FormatUint(uint64(u.ID), 10))
}

func TestImportTailnetFieldErrors(t *testing.T) {
	_, api, auth := policyAPI(t)

	tests := []struct {
		name   string
		change func(body map[string]any)
		want   []FieldError
	}{
		{
			name: "id",
			change: func(body map[string]any) {
				nodeOf(body, 0)["id"] = "nL1Yo8ZY1f11CNTRL"
				nodeOf(body, 1)["id"] = "9223372036854775808"
			},
			want: []FieldError{
				{Location: "body.nodes[0].id", Message: "is not a node ID"},
				{Location: "body.nodes[1].id", Message: "is not a node ID"},
			},
		},
		{
			// The database could hand out no ID after it.
			name: "id at the end of the IDs",
			change: func(body map[string]any) {
				nodeOf(body, 0)["id"] = "4611686018427387904"
				nodeOf(body, 1)["id"] = "9223372036854775807"
			},
			want: []FieldError{
				{
					Location: "body.nodes[1].id",
					Message:  "is too high: it would leave no IDs for the nodes after it",
				},
			},
		},
		{
			name: "stable id",
			change: func(body map[string]any) {
				// Would answer for the node of that ID.
				nodeOf(body, 0)["stableId"] = "42"
				nodeOf(body, 1)["stableId"] = "n/1"
			},
			want: []FieldError{
				{
					Location: "body.nodes[0].stableId",
					Message:  "is not a stable ID: letters and digits, with a letter among them",
				},
				{
					Location: "body.nodes[1].stableId",
					Message:  "is not a stable ID: letters and digits, with a letter among them",
				},
			},
		},
		{
			name: "keys",
			change: func(body map[string]any) {
				nodeOf(body, 0)["machineKey"] = "mkey:00"
				nodeOf(body, 1)["nodeKey"] = key.NodePublic{}.String()
			},
			want: []FieldError{
				{
					Location: "body.nodes[0].machineKey",
					Message:  "is not a machine key, mkey: and 64 hex digits, that is not zero",
				},
				{
					Location: "body.nodes[1].nodeKey",
					Message:  "is not a node key, nodekey: and 64 hex digits, that is not zero",
				},
			},
		},
		{
			name: "addresses",
			change: func(body map[string]any) {
				nodeOf(body, 0)["ipv4"] = "100.64.0.300"
				nodeOf(body, 1)["ipv4"], nodeOf(body, 1)["ipv6"] = "", ""
			},
			want: []FieldError{
				{
					Location: "body.nodes[0].ipv4",
					Message:  "is not an IPv4 address",
				},
				{
					Location: "body.nodes[1].ipv4",
					Message:  "is empty, and so is ipv6; a node needs an address",
				},
			},
		},
		{
			name: "owner",
			change: func(body map[string]any) {
				nodeOf(body, 0)["user"] = "Alice"
				nodeOf(body, 1)["user"] = "alice"
			},
			want: []FieldError{
				{
					Location: "body.nodes[0].user",
					Message:  "names no user of users",
				},
				{
					Location: "body.nodes[1].user",
					Message:  "is set with tags, or neither is; a node is owned by one user or by tags",
				},
			},
		},
		{
			name: "held twice",
			change: func(body map[string]any) {
				nodeOf(body, 1)["id"] = nodeOf(body, 0)["id"]
				nodeOf(body, 1)["machineKey"] = nodeOf(body, 0)["machineKey"]
				nodeOf(body, 1)["name"] = "laptop"
			},
			want: []FieldError{
				{
					Location: "body.nodes[1].id",
					Message:  "is also nodes[0].id",
				},
				{
					Location: "body.nodes[1].machineKey",
					Message:  "is also nodes[0].machineKey",
				},
				{
					Location: "body.nodes[1].name",
					Message:  "is also nodes[0].name",
				},
			},
		},
		{
			name: "times past the year 9999 in UTC",
			change: func(body map[string]any) {
				nodeOf(body, 0)["created"] = "9999-12-31T23:59:59-01:00"
				nodeOf(body, 0)["expiry"] = "9999-12-31T23:59:59-01:00"
			},
			want: []FieldError{
				{
					Location: "body.nodes[0].expiry",
					Message:  "is not a time between the years 0 and 9999",
				},
				{
					Location: "body.nodes[0].created",
					Message:  "is not a time between the years 0 and 9999",
				},
			},
		},
		{
			name: "null for an optional field",
			change: func(body map[string]any) {
				body["policy"] = nil
				nodeOf(body, 0)["announcedRoutes"] = nil
			},
			want: []FieldError{
				{
					Location: "body.policy",
					Message:  "cannot be null; leave the field out",
				},
				{
					Location: "body.nodes[0].announcedRoutes",
					Message:  "cannot be null; leave the field out",
				},
			},
		},
		{
			name: "held twice in another spelling",
			change: func(body map[string]any) {
				nk, _ := nodeOf(body, 0)["nodeKey"].(string)
				nodeOf(body, 1)["nodeKey"] = "nodekey:" + strings.ToUpper(
					strings.TrimPrefix(nk, "nodekey:"),
				)
				nodeOf(body, 1)["ipv6"] = "fd7a:115c:a1e0:0:0:0:0:1"
			},
			want: []FieldError{
				{
					Location: "body.nodes[1].ipv6",
					Message:  "is also nodes[0].ipv6",
				},
				{
					Location: "body.nodes[1].nodeKey",
					Message:  "is also nodes[0].nodeKey",
				},
			},
		},
		{
			name: "name, tag and route",
			change: func(body map[string]any) {
				nodeOf(body, 0)["name"] = "Laptop"
				nodeOf(body, 1)["tags"] = []string{"server"}
				nodeOf(body, 1)["approvedRoutes"] = []string{"10.0.0.1/24"}
				nodeOf(body, 1)["announcedRoutes"] = []string{"10.0.0.0/33"}
			},
			want: []FieldError{
				{
					Location: "body.nodes[0].name",
					Message:  "has a capital letter; a name is lower case",
				},
				{
					Location: "body.nodes[1].tags[0]",
					Message:  "is not a tag, tag: and a name",
				},
				{
					Location: "body.nodes[1].approvedRoutes[0]",
					Message:  "is not an IP prefix with no host bits",
				},
				{
					Location: "body.nodes[1].announcedRoutes[0]",
					Message:  "is not an IP prefix with no host bits",
				},
			},
		},
		{
			name: "users",
			change: func(body map[string]any) {
				body["users"] = []map[string]any{
					{
						"name":          "alice",
						"displayName":   "",
						"email":         "nope",
						"profilePicUrl": "",
					},
					{
						"name":          "ALICE",
						"displayName":   "",
						"email":         "",
						"profilePicUrl": "ftp://x",
					},
				}
			},
			want: []FieldError{
				{
					Location: "body.users[0].email",
					Message:  "is not one email address",
				},
				{
					Location: "body.users[1].profilePicUrl",
					Message:  "is not an absolute http or https URL with a host and no user info",
				},
				{
					Location: "body.users[1].name",
					Message:  "is also the name, email or providerId of users[0]",
				},
			},
		},
		{
			name: "an email twice, and as a name",
			change: func(body map[string]any) {
				user := func(name, email string) map[string]any {
					return map[string]any{
						"name":          name,
						"displayName":   "",
						"email":         email,
						"profilePicUrl": "",
					}
				}
				body["users"] = []map[string]any{
					user("alice", "a@example.com"),
					user("bob", "A@example.com"),
					user("a@example.com", ""),
				}
			},
			want: []FieldError{
				{
					Location: "body.users[1].email",
					Message:  "is also the name, email or providerId of users[0]",
				},
				{
					Location: "body.users[2].name",
					Message:  "is also the name, email or providerId of users[0]",
				},
			},
		},
		{
			name: "hostname of too many bytes",
			change: func(body map[string]any) {
				nodeOf(body, 0)["hostname"] = strings.Repeat("é", 255)
			},
			want: []FieldError{{
				Location: "body.nodes[0].hostname",
				Message:  "is longer than 255 bytes",
			}},
		},
		{
			name: "provider identifiers",
			change: func(body map[string]any) {
				user := func(name, id string) map[string]any {
					return map[string]any{
						"name":          name,
						"displayName":   "",
						"email":         "",
						"profilePicUrl": "",
						"providerId":    id,
					}
				}
				body["users"] = []map[string]any{
					user("alice", "https://idp.example.com/a|b"),
					user("bob", "https://idp.example.com/a//b"),
					// The same one once stored.
					user("carol", "https://idp.example.com/a%7Cb"),
				}
			},
			want: []FieldError{
				{
					Location: "body.users[1].providerId",
					Message:  notProviderID,
				},
				{
					Location: "body.users[2].providerId",
					Message:  "is also the name, email or providerId of users[0]",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := importBody(t, tt.change)
			rec := postJSON(api, Prefix+"/import", auth, body)
			p := decodeProblem(t, rec, CodeInvalidField)

			if diff := cmp.Diff(tt.want, p.Errors); diff != "" {
				t.Errorf("errors (-want +got):\n%s", diff)
			}

			// A client sees them without the server.
			checked, err := CheckImport([]byte(body))
			require.NoError(t, err)
			require.ElementsMatch(t, tt.want, checked)
		})
	}
}

func TestImportTailnetRefused(t *testing.T) {
	b, api, auth := policyAPI(t)

	bob, _, err := b.State.CreateLocalUser(types.User{Name: "bob"})
	require.NoError(t, err)

	pak, err := b.State.CreatePreAuthKey(bob.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	held, _, err := b.State.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "laptop"},
		},
		key.NewMachine().Public(),
	)
	require.NoError(t, err)

	// The laptop sits at the ID and the addresses bob's laptop took first.
	body := importBody(t, func(body map[string]any) {
		nodeOf(body, 0)["id"] = strconv.FormatUint(held.ID().Uint64(), 10)
		nodeOf(body, 1)["tags"] = []string{"tag:nope"}
	})

	for _, query := range []string{"?dryRun=true", ""} {
		rec := postJSON(api, Prefix+"/import"+query, auth, body)
		p := decodeProblem(t, rec, CodeImportRefused)

		holder := map[string]any{
			"kind": "node",
			"id":   strconv.FormatUint(held.ID().Uint64(), 10),
			"name": "laptop",
		}
		require.Equal(
			t,
			[]any{
				map[string]any{
					"location": "body.nodes[0].id",
					"reason":   "idInUse",
					"holder":   holder,
				},
				map[string]any{
					"location": "body.nodes[0].ipv4",
					"reason":   "addressInUse",
					"holder":   holder,
				},
				map[string]any{
					"location": "body.nodes[0].ipv6",
					"reason":   "addressInUse",
					"holder":   holder,
				},
				map[string]any{
					"location": "body.nodes[0].name",
					"reason":   "nameTaken",
					"holder":   holder,
				},
				map[string]any{
					"location": "body.nodes[1].tags[0]",
					"reason":   "tagNotInPolicy",
					"holder":   nil,
				},
			},
			p.Details["refusals"],
		)
	}

	users, err := b.State.ListAllUsers()
	require.NoError(t, err)
	require.Len(t, users, 1, "alice was not created")
}

func TestImportTailnetPolicyProblems(t *testing.T) {
	t.Run("invalid", func(t *testing.T) {
		_, api, auth := policyAPI(t)

		rec := postJSON(
			api,
			Prefix+"/import",
			auth,
			importBody(t, func(body map[string]any) {
				body["policy"] = `{"acls": [`
			}),
		)
		p := decodeProblem(t, rec, CodePolicyInvalid)
		require.NotEmpty(t, p.Details["policyErrors"])
	})

	t.Run("file mode", func(t *testing.T) {
		_, api, auth := policyAPI(t, func(cfg *types.Config) {
			cfg.Policy = types.PolicyConfig{Mode: types.PolicyModeFile}
		})

		rec := postJSON(api, Prefix+"/import?dryRun=true", auth, importBody(t, nil))
		p := decodeProblem(t, rec, CodePolicyReadOnly)
		require.Empty(t, p.Details["path"])

		// Without the policy the import goes through; the tag then needs a
		// policy that names it, which file mode has none of here.
		rec = postJSON(
			api,
			Prefix+"/import?dryRun=true",
			auth,
			importBody(t, func(body map[string]any) {
				delete(body, "policy")
			}),
		)
		p = decodeProblem(t, rec, CodeImportRefused)
		require.Len(t, p.Details["refusals"], 1)
	})
}

var errReplyLost = errors.New("injected lost reply")

// An import that fails once committed is told apart from one that wrote
// nothing: the client must not send it again before a restart.
func TestImportTailnetUnsettled(t *testing.T) {
	b, api, auth := policyAPI(t)

	b.State.SetImportCommittedHookForTesting(func() error { return errReplyLost })

	// The first, and any other until a restart, a dry run too.
	for _, query := range []string{"", "", "?dryRun=true"} {
		rec := postJSON(api, Prefix+"/import"+query, auth, importBody(t, nil))
		require.Equal(t, http.StatusInternalServerError, rec.Code)
		p := decodeProblem(t, rec, CodeImportUnsettled)
		require.Contains(t, p.Detail, "Restart Headscale")
	}
}

// An announcedRoutes left out judges a node as announcing its approved
// routes; an empty one as announcing none; a given one as it reads. An
// approval is taken as it reads too.
func TestImportBodyAnnouncedRoutes(t *testing.T) {
	b := ImportBody{Nodes: []ImportNodeBody{
		{
			ApprovedRoutes: []string{"10.0.0.0/24"},
		},
		{
			ApprovedRoutes:  []string{"10.0.0.0/24"},
			AnnouncedRoutes: Optional[[]string]{Set: true, Value: []string{}},
		},
		{
			ApprovedRoutes:  []string{"::/0"},
			AnnouncedRoutes: Optional[[]string]{Set: true, Value: []string{"::/0"}},
		},
	}}

	imp := b.toImport()
	require.Nil(t, imp.Nodes[0].AnnouncedRoutes)
	require.NotNil(t, imp.Nodes[1].AnnouncedRoutes)
	require.Empty(t, imp.Nodes[1].AnnouncedRoutes)
	require.Equal(
		t,
		[]netip.Prefix{netip.MustParsePrefix("::/0")},
		imp.Nodes[2].AnnouncedRoutes,
		"an announced exit route is its family alone",
	)
	require.Equal(
		t,
		[]netip.Prefix{netip.MustParsePrefix("::/0")},
		imp.Nodes[2].ApprovedRoutes,
		"no approval the other server did not give",
	)
}

// A null is refused as one, by the server and by a client that checks first.
func TestImportNullProviderID(t *testing.T) {
	_, api, auth := policyAPI(t)

	body := importBody(t, func(body map[string]any) {
		users, ok := body["users"].([]map[string]any)
		require.True(t, ok)

		users[0]["providerId"] = nil
	})

	p := decodeProblem(
		t,
		postJSON(api, Prefix+"/import", auth, body),
		CodeInvalidField,
	)
	require.Len(t, p.Errors, 1)

	errs, err := CheckImport([]byte(body))
	require.NoError(t, err)
	require.Equal(t, p.Errors, errs)
}

// TestImportManyTags: a node may have as many tags as an edit gives it.
func TestImportManyTags(t *testing.T) {
	for n, ok := range map[int]bool{256: true, 257: false} {
		tags := make([]string, n)
		for i := range tags {
			tags[i] = "tag:t" + strconv.Itoa(i)
		}

		errs, err := CheckImport([]byte(importBody(t, func(body map[string]any) {
			nodeOf(body, 1)["tags"] = tags
		})))
		require.NoError(t, err)
		require.Equal(t, ok, len(errs) == 0, "%d: %+v", n, errs)
	}
}
