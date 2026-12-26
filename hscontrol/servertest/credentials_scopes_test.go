package servertest

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	apiv0 "github.com/juanfont/headscale/hscontrol/api/headscale/v0"
	apiv2 "github.com/juanfont/headscale/hscontrol/api/v2"
	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"pgregory.net/rapid"
)

// What a credential may do is one rule, grants, over the scopes of Tailscale's API. A
// client is held to it for its tokens, a token for every request it makes and for the
// scopes of the clients it makes; an API key has every scope.

const (
	scopeAll       = "all"
	scopeAuthKeys  = "auth_keys"
	scopeOAuthKeys = "oauth_keys"
	scopeDevices   = "devices:core"
	scopeSettings  = "feature_settings"
	scopeRead      = ":read"
)

// scopes are those of Tailscale's API that the server knows, each with a read-only one
// beside it.
var scopes = []string{
	scopeAll, scopeAuthKeys, scopeOAuthKeys, scopeDevices, scopeSettings,
	"devices:routes", "devices:posture_attributes", "policy_file", "users",
}

// grants reports whether scopes held allow want: a scope allows itself and its reads,
// "all" everything, and "all:read" every read.
func grants(held []string, want string) bool {
	return slices.ContainsFunc(held, func(h string) bool {
		return h == want || h == scopeAll || h+scopeRead == want ||
			h == scopeAll+scopeRead && strings.HasSuffix(want, scopeRead)
	})
}

// scopesDraw draws the scopes of a client or a token: all of them as often as a few.
func scopesDraw(t *rapid.T) []string {
	if rapid.Bool().Draw(t, "every scope") {
		return []string{scopeAll}
	}

	some := make([]string, rapid.IntRange(1, 3).Draw(t, "scopes"))
	for i := range some {
		some[i] = scopes[uniform(t, len(scopes), "scope")]
		// Who makes clients of some scopes is what a scope too many is for.
		if i == 0 && rapid.Bool().Draw(t, "makes clients") {
			some[i] = scopeOAuthKeys
		}

		if uniform(t, 3, "a read scope") == 0 {
			some[i] += scopeRead
		}
	}

	slices.Sort(some)

	return slices.Compact(some)
}

// makesTagged are those of given that make tagged keys and nodes, so that who has them
// needs tags.
func makesTagged(given []string) []string {
	return slices.DeleteFunc(
		slices.Clone(given),
		func(s string) bool { return s != scopeAuthKeys && s != scopeDevices },
	)
}

// lacks is what v2, or v0, answers x, which is valid, for a request that needs scope
// want: OK if x has it. v2 says of a write that x may only read that it is not allowed,
// and of all else that nothing is there (apiv2_oauth_scopes_test.go, against Tailscale's
// own clients).
func (x *cred) lacks(want string, v2 bool) credRefusal {
	switch {
	case grants(x.scopes, want):
		return credRefusal{http.StatusOK, ""}
	case !v2:
		return credRefusal{
			http.StatusForbidden,
			"The token lacks the scopes " + want + ".",
		}
	case !strings.HasSuffix(want, scopeRead) && grants(x.scopes, want+scopeRead):
		return credRefusal{
			http.StatusForbidden,
			"calling actor does not have enough permissions",
		}
	}

	return credRefusal{http.StatusNotFound, `"not found"`}
}

// lacksToMake is [cred.lacks] for a v2 key of a kind, which one endpoint makes: a token
// that may make neither kind and read one is told so.
func (x *cred) lacksToMake(want string) credRefusal {
	refusal := x.lacks(want, true)

	if refusal.status == http.StatusNotFound &&
		!grants(x.scopes, scopeAuthKeys) && !grants(x.scopes, scopeOAuthKeys) {
		for _, kind := range []string{scopeAuthKeys, scopeOAuthKeys} {
			if other := x.lacks(kind, true); other.status == http.StatusForbidden {
				return other
			}
		}
	}

	return refusal
}

// scopedReads are the reads of v0 and v2 that need a scope, and nothing else.
var scopedReads = []struct {
	path, scope string
	v2          bool
}{
	{"/api/headscale/v0/users", "users:read", false},
	{"/api/headscale/v0/nodes", "devices:core:read", false},
	{"/api/headscale/v0/tags", "devices:core:read", false},
	{"/api/headscale/v0/policy", "policy_file:read", false},
	{"/api/headscale/v0/api-keys", "all:read", false},
	{"/api/headscale/v0/auth-keys", "auth_keys:read", false},
	{"/api/headscale/v0/oauth-clients", "oauth_keys:read", false},
	{"/api/v2/tailnet/-/users", "users:read", true},
	{"/api/v2/tailnet/-/devices", "devices:core:read", true},
	{"/api/v2/tailnet/-/acl", "policy_file:read", true},
	{"/api/v2/tailnet/-/settings", "feature_settings:read", true},
}

// caller draws who makes a request: the administrator, an API key or a token.
func (c *credCase) caller() *cred {
	by := c.any("caller", func(x *cred) bool {
		return x.kind == credAPIKey || x.kind == credToken
	})
	if by == nil || uniform(c.t, 4, "the administrator") == 0 {
		return &cred{
			kind: credAPIKey, id: "of the administrator", secret: c.apiKey,
			scopes: []string{scopeAll},
		}
	}

	return by
}

// calls makes a request as x, holds the answer to want, what an answer to a valid
// credential is, and reports whether it was let through.
func (c *credCase) calls(
	x *cred, what string, want credRefusal, method, path string, body, out any,
) bool {
	from := time.Now()

	if x.state(from) != "valid" {
		want = credRefusal{http.StatusUnauthorized, ""}
	}

	status, msg := c.call(x.secret, method, path, body, out)

	if status != want.status && (want.status != http.StatusOK || status/100 != 2) ||
		!strings.Contains(string(msg), want.says) {
		c.t.Fatalf(
			"%s: %s of scopes %v and tags %v, %s: %d %s, want %d %s",
			c.at,
			x,
			x.scopes,
			tagNames(x.tags),
			what,
			status,
			msg,
			want.status,
			want.says,
		)
	}

	if x.kind == credAPIKey && want.status != http.StatusUnauthorized {
		x.sees(from)
	}

	return want.status == http.StatusOK
}

// reaches has a credential ask for other settings, or a token make every read there is:
// each is let through by its scopes alone.
func (c *credCase) reaches() {
	by := c.any("reader", func(x *cred) bool { return x.kind == credToken })
	if by == nil || uniform(c.t, 3, "settings") == 0 {
		c.changesSettings(c.caller())

		return
	}

	for _, r := range scopedReads {
		want := by.lacks(r.scope, r.v2)
		c.calls(by, "reads "+r.path, want, http.MethodGet, r.path, nil, nil)
		c.met[fmt.Sprintf("reads %s: %d", r.path, want.status)]++
	}
}

// settings are what v2 says of the server: what its configuration says of devices, keys
// and certificates, and of all else that it is off, for no setting is changed there.
func (fd *frontDoor) settings() apiv2.TailnetSettings {
	return apiv2.TailnetSettings{
		ACLsExternallyManagedOn:                fd.policyFile != "",
		DevicesApprovalOn:                      fd.approval,
		DevicesKeyDurationDays:                 int(fd.expires / (24 * time.Hour)),
		HTTPSEnabled:                           fd.magicDNS,
		UsersRoleAllowedToJoinExternalTailnets: "none",
		RouteSelection:                         "active-passive-failover",
	}
}

const settingsPath = "/api/v2/tailnet/-/settings"

// changesSettings has by write settings. A write of what they are is taken, as
// Terraform sends every setting it knows, and one that changes any is refused.
func (c *credCase) changesSettings(by *cred) {
	have := map[string]any{}

	b, err := json.Marshal(c.settings())
	if err != nil {
		c.t.Fatal(err)
	}

	err = json.Unmarshal(b, &have)
	if err != nil {
		c.t.Fatal(err)
	}

	want, patch := by.lacks(scopeSettings, true), map[string]any{}

	for _, field := range slices.Sorted(maps.Keys(have)) {
		switch uniform(c.t, 4, "setting") {
		case 0:
			patch[field] = have[field]
		case 1:
			patch[field] = nil
		}
	}

	if rapid.Bool().Draw(c.t, "another value") {
		fields := slices.Sorted(maps.Keys(have))
		field := fields[uniform(c.t, len(fields), "changed setting")]

		if uniform(c.t, 4, "a setting of no server") == 0 {
			field = "ofNoServer"
		}

		switch v := have[field].(type) {
		case bool:
			patch[field] = !v
		case float64:
			patch[field] = v + 1
		case string:
			patch[field] = v + "x"
		default:
			patch[field] = true
		}

		if want.status == http.StatusOK {
			want = credRefusal{http.StatusNotImplemented, "not supported"}
		}
	}

	var got json.RawMessage

	if c.calls(
		by,
		fmt.Sprintf("writes the settings %v", patch),
		want,
		http.MethodPatch,
		settingsPath,
		patch,
		&got,
	) {
		if d := sameJSON("settings", got, c.settings()); d != "" {
			c.t.Fatalf("%s: a write that changes nothing answers %s", c.at, d)
		}
	}

	c.met[fmt.Sprintf("writes settings: %d", want.status)]++
}

// clientRefused is the answer to by for a client of the scopes and tags given: first what
// by may not do, then what the scopes need, then what by has none of to give.
func (c *credCase) clientRefused(
	by *cred,
	given []string,
	tags []int,
	v2 bool,
) credRefusal {
	lacks := by.lacks(scopeOAuthKeys, v2)
	if v2 {
		lacks = by.lacksToMake(scopeOAuthKeys)
	}

	missing := slices.DeleteFunc(
		slices.Clone(given),
		func(s string) bool { return grants(by.scopes, s) },
	)

	switch {
	case lacks.status != http.StatusOK:
		return lacks
	case len(makesTagged(given)) > 0 && len(tags) == 0 && v2:
		return credRefusal{http.StatusBadRequest, "tags are required when scopes include"}
	case len(makesTagged(given)) > 0 && len(tags) == 0:
		return credRefusal{http.StatusUnprocessableEntity, `"scope_requires_tags"`}
	case len(missing) > 0 && v2:
		return credRefusal{
			http.StatusForbidden,
			fmt.Sprintf("actor cannot set scopes: %v", missing),
		}
	case len(missing) > 0:
		return credRefusal{http.StatusForbidden, `"token_must_hold_scopes"`}
	}

	return c.refuses(by, tags, v2, lacks)
}

// makesClient has by make an OAuth client that gives tags.
func (c *credCase) makesClient(by *cred, tags []int, v2 bool) {
	// Who may make clients, and not of every scope, is seldom drawn among all.
	some := c.any("maker of some scopes", func(x *cred) bool {
		return x.kind == credToken && x.state(time.Now()) == "valid" &&
			grants(x.scopes, scopeOAuthKeys) && !grants(x.scopes, scopeAll)
	})
	if some != nil && rapid.Bool().Draw(c.t, "made with some scopes") {
		by = some
	}

	x := &cred{
		kind: credClient, scopes: scopesDraw(c.t),
		tags:  slices.Compact(slices.Sorted(slices.Values(tags))),
		maker: by.user, byToken: by.kind == credToken,
		about: rapid.SampledFrom([]string{"", "ci", `"Ünï" & <co>`}).
			Draw(c.t, "description"),
	}
	given := x.scopes

	// Its scopes may be those of its maker, which every maker may give.
	if len(by.scopes) > 0 && uniform(c.t, 3, "its own scopes") == 0 {
		x.scopes, given = by.scopes, by.scopes
	}

	path, body := "/api/headscale/v0/oauth-clients", map[string]any{
		"scopes": given, "tags": tagNames(tags), "description": x.about,
	}
	if v2 {
		path, body["keyType"] = "/api/v2/tailnet/-/keys", "client"
	}

	var made struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}

	want, from := c.clientRefused(by, given, tags, v2), time.Now()
	what := fmt.Sprintf("makes in v2 %t a client of %v and %v", v2, given, tagNames(tags))
	c.met[fmt.Sprintf(
		"a client made in v2 %t: %d, tags held %d, asked %d",
		v2,
		want.status,
		len(by.tags),
		len(tags),
	)]++

	if !c.calls(by, what, want, http.MethodPost, path, body, &made) {
		return
	}

	x.id, x.secret = made.ID, made.Key
	x.made = statemodel.Window{From: from, To: time.Now()}
	c.creds = append(c.creds, x)
	c.met["made: "+credKinds[credClient]]++
}

var v0ClientFields = statemodel.Fields[*apiv0.OAuthClient, credWant]{
	Rules: []statemodel.Rule[*apiv0.OAuthClient, credWant]{
		rule(func(a *apiv0.OAuthClient, w credWant) string {
			return join(
				sameJSON("id", a.ID, w.id),
				sameJSON("description", a.Description, w.about),
				sameJSON("scopes", a.Scopes, w.scopes),
				sameJSON("tags", a.Tags, tagNames(w.tags)),
				sameJSON("state", a.State, w.state(w.asked)),
			)
		}, "ID", "Description", "Scopes", "Tags", "State"),
		rule(func(a *apiv0.OAuthClient, w credWant) string {
			if w.by == nil {
				return sameJSON("createdBy", a.CreatedBy, nil)
			}

			return sameJSON("createdBy", a.CreatedBy, apiv0.UserReference{
				ID: uid(w.by.ID), LoginName: loginName(*w.by),
			})
		}, "CreatedBy"),
		rule(func(a *apiv0.OAuthClient, w credWant) string {
			return within("created", a.Created, w.made)
		}, "Created"),
		rule(func(a *apiv0.OAuthClient, w credWant) string {
			return w.ended(a.Revoked, a.Removal)
		}, "Revoked", "Removal"),
	},
}

var v2ClientFields = statemodel.Fields[*apiv2.Key, credWant]{
	Rules: []statemodel.Rule[*apiv2.Key, credWant]{
		rule(func(a *apiv2.Key, w credWant) string {
			user := ""
			if w.by != nil {
				user = uid(w.by.ID)
			}

			return join(
				sameJSON("id", a.ID, w.id),
				sameJSON("keyType", a.KeyType, "client"),
				sameJSON("description", a.Description, w.about),
				sameJSON("scopes", a.Scopes, w.scopes),
				sameJSON("tags", append([]string{}, a.Tags...), tagNames(w.tags)),
				sameJSON("userId", a.UserID, user),
				sameJSON("invalid", a.Invalid, w.isRevoked()),
			)
		}, "ID", "KeyType", "Description", "Scopes", "Tags", "UserID", "Invalid"),
		rule(func(a *apiv2.Key, w credWant) string {
			return within("created", &a.Created, w.made)
		}, "Created"),
		rule(func(a *apiv2.Key, w credWant) string {
			if !w.isRevoked() {
				return sameJSON("revoked", a.Revoked, nil)
			}

			return within("revoked", a.Revoked, w.revokedIn())
		}, "Revoked"),
	},
	// A client does not expire, and only the answer to its creation has the secret.
	Empty: []string{"Key", "ExpirySeconds", "Expires", "Capabilities"},
}

// clientWant is what the client x is held to at now.
func (c *credCase) clientWant(x *cred, now time.Time) credWant {
	want := credWant{cred: x, asked: now, kept: c.retention}

	// A client outlives the user whose key made it, and names it no more.
	if u, ok := c.w.Topology.User(x.maker); ok && x.maker != 0 {
		want.by = &u
	}

	return want
}

// judgeV2Client holds what v2 says of client x to the model.
func (c *credCase) judgeV2Client(x *cred) {
	now := time.Now()

	var a apiv2.Key

	status, msg := c.call(
		c.apiKey,
		http.MethodGet,
		"/api/v2/tailnet/-/keys/"+x.id,
		nil,
		&a,
	)

	if _, may := c.removed(x, time.Now()); may && status == http.StatusNotFound {
		return
	}

	if d := v2ClientFields.Diff(&a, c.clientWant(x, now)); status/100 != 2 || d != "" {
		c.t.Fatalf("%s: v2 answers %s: %d %s: %s", c.at, x, status, d, msg)
	}
}

// tokenSays holds what a token of the scopes and tags held is told of itself.
func tokenSays(scope, given string, held []string, tags []int) string {
	want := ""
	if grants(held, scopeAuthKeys) || grants(held, scopeDevices) ||
		grants(held, scopeOAuthKeys) {
		want = strings.Join(tagNames(slices.Sorted(slices.Values(tags))), " ")
	}

	told := strings.Fields(given)
	slices.SortFunc(told, func(a, b string) int {
		return slices.Index(policymodel.Tags, a) - slices.Index(policymodel.Tags, b)
	})

	return join(
		sameJSON("scope", slices.Sorted(slices.Values(strings.Fields(scope))), held),
		sameJSON("tags", strings.Join(told, " "), want),
	)
}
