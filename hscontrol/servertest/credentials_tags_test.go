package servertest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
)

// What a holder of tags may give is one rule, [policymodel.View.MayNotGive]. An OAuth
// client is held to it for its tokens, a token for the auth keys, the clients and the
// tags of nodes it makes, and an auth key for the tags a node asks for as it joins.

// lets is what x can do for a machine that asks for the tags, or for none: its state,
// but an auth key also needs a policy that has its tags and lets it give those.
func (c *credCase) lets(x *cred, asks []int) string {
	state := x.state(time.Now())
	if state != "valid" || x.kind != credAuthKey {
		return state
	}

	switch {
	case len(c.undefined(x.tags)) > 0:
		return "of a tag that is gone"
	case len(c.keyMayNotGive(x, asks)) > 0:
		return "asked for others' tags"
	}

	return state
}

// keyMayNotGive are the tags of asks that auth key x, or its user, may not give.
func (c *credCase) keyMayNotGive(x *cred, asks []int) []int {
	v := policymodel.NewView(c.w)
	if len(x.tags) > 0 {
		return v.MayNotGive(x.tags, asks)
	}

	return slices.DeleteFunc(
		slices.Clone(asks),
		func(t int) bool { return v.UserOwnsTag(x.user, t) },
	)
}

// undefined are the tags of tags that the policy does not have.
func (c *credCase) undefined(tags []int) []int {
	return slices.DeleteFunc(slices.Clone(tags), c.w.Policy.DefinesTag)
}

// owners has the policy let a tag of the case give another, or lose one.
func (c *credCase) owners() {
	var held []int
	if by := c.any(
		"the giver",
		func(x *cred) bool { return len(x.tags) > 0 },
	); by != nil {
		held = by.tags
	}

	w := c.w

	// One that owns a tag that owns another gives only the first.
	for range rapid.IntRange(1, 3).Draw(c.t, "tags given") {
		e := policymodel.NewView(w).DrawGiver(c.t, held)
		if uniform(c.t, 6, "the tag is gone") == 0 {
			e.Owners, e.Defined = nil, false
		}

		w = w.Apply(e)
	}

	c.setPolicy(w.Policy)
	c.met["policy"]++
}

// joinAsking has a machine join with auth key x and ask for tags. A refused one leaves
// the key as it was.
func (c *credCase) joinAsking(x *cred) {
	asks := policymodel.NewView(c.w).DrawGive(c.t, x.tags)
	state, not := c.lets(x, asks), c.keyMayNotGive(x, asks)
	u := c.join(x, asks)

	if state == "asked for others' tags" &&
		!strings.Contains(u.why, tagsNotPermitted(not)) {
		c.t.Fatalf(
			"%s: %s of %v joins and asks for %v: %q, want %q",
			c.at,
			x,
			tagNames(x.tags),
			tagNames(asks),
			u.why,
			tagsNotPermitted(not),
		)
	}

	c.used(x, state, u)

	want := asks
	if len(asks) == 0 {
		want = x.tags
	}

	if u.in && !sameTags(u.tags, want) {
		c.t.Fatalf(
			"%s: a node that joined with %s and asked for %v has %v, not %v",
			c.at,
			x,
			tagNames(asks),
			tagNames(u.tags),
			tagNames(want),
		)
	}
}

// TestEveryJoinIsTimed: a key has the time of its first use, whichever way it is used.
func TestEveryJoinIsTimed(t *testing.T) {
	srv := NewServer(t)
	user := srv.CreateUser(t, "alice")

	for name, use := range map[string]func(*credCase, *cred){
		"a join":                    func(c *credCase, x *cred) { c.used(x, c.lets(x, nil), c.use(x)) },
		"a join that asks for tags": (*credCase).joinAsking,
	} {
		t.Run(name, func(t *testing.T) {
			rapid.Check(t, func(rt *rapid.T) {
				c := &credCase{
					frontDoor: &frontDoor{
						t:   rt,
						tb:  &caseTB{T: t, rt: rt, ctx: t.Context()},
						srv: srv,
					},
					met:      map[string]int{},
					nodeTags: map[types.NodeID][]int{},
				}
				x := &cred{
					kind:   credAuthKey,
					user:   user.ID,
					secret: srv.CreatePreAuthKey(t, types.UserID(user.ID)),
				}
				from := time.Now()

				use(c, x)

				if x.used {
					require.False(rt, x.firstUse.From.Before(from))
					require.False(rt, x.firstUse.To.Before(x.firstUse.From))
				}
			})
		})
	}
}

func sameTags(a, b []int) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// gives has clients narrow tokens, and tokens give tags to what they make.
func (c *credCase) gives() {
	ways := []func(*cred, []int, bool){c.givesKey, c.makesClient}
	if !c.beside {
		ways = append(ways, c.givesNode)
	}

	for range rapid.IntRange(1, 4).Draw(c.t, "gifts") {
		ended := uniform(c.t, 8, "a giver that ended too") == 0

		by := c.any("giver", func(x *cred) bool {
			return (x.kind == credClient || x.kind == credToken) &&
				(ended || x.state(time.Now()) == "valid")
		})
		if by == nil {
			c.mintOf(credClient)

			continue
		}

		asked := policymodel.NewView(c.w).DrawGive(c.t, by.tags)

		if by.kind == credClient {
			c.narrows(by, asked)

			continue
		}

		c.knows(by)
		ways[uniform(c.t, len(ways), "gives to")](
			by,
			asked,
			rapid.Bool().Draw(c.t, "in v2"),
		)
	}
}

// narrows has client x ask for a token of the tags asked, and of all its scopes or a few.
// One that holds no tags and has every scope may ask for any.
func (c *credCase) narrows(x *cred, asked []int) {
	var not []int
	if len(x.tags) > 0 || !slices.Contains(x.scopes, scopeAll) {
		not = policymodel.NewView(c.w).MayNotGive(x.tags, asked)
	}

	var narrow []string
	if rapid.Bool().Draw(c.t, "asks for scopes") {
		narrow = scopesDraw(c.t)
	}

	more := slices.DeleteFunc(
		slices.Clone(narrow),
		func(s string) bool { return grants(x.scopes, s) },
	)
	state := x.state(time.Now())

	switch {
	case state != "valid":
	case len(more) > 0:
		state = "asked for more scopes"
	case len(not) > 0:
		state = "asked for others' tags"
	}

	u := c.trade(x, asked, narrow)

	if state == "asked for more scopes" &&
		(!strings.Contains(u.why, `"invalid_scope"`) ||
			!strings.Contains(u.why, "scope "+more[0]+" is not granted")) {
		c.t.Fatalf(
			"%s: %s of %v trades for a token of %v: %s, want %q",
			c.at,
			x,
			x.scopes,
			narrow,
			u.why,
			more[0],
		)
	}

	if state == "asked for others' tags" &&
		(!strings.Contains(u.why, `"invalid_target"`) ||
			!strings.Contains(u.why, tagsNotPermitted(not))) {
		c.t.Fatalf(
			"%s: %s of %v trades for a token of %v: %s, want %q",
			c.at,
			x,
			tagNames(x.tags),
			tagNames(asked),
			u.why,
			tagsNotPermitted(not),
		)
	}

	c.used(x, state, u)
}

// knows holds what the server tells token x of itself to the tags it holds, and those
// they own.
func (c *credCase) knows(x *cred) {
	if x.state(time.Now()) != "valid" {
		return
	}

	var me struct {
		Authorization struct {
			Scopes []string `json:"scopes"`
			Tags   []string `json:"tags"`
		} `json:"authorization"`
	}

	status, msg := c.call(
		x.secret,
		http.MethodGet,
		"/api/headscale/v0/me",
		nil,
		&me,
	)

	v, want := policymodel.NewView(c.w), []string{}

	for t, name := range policymodel.Tags {
		if v.TagsOwnTag(x.tags, t) {
			want = append(want, name)
		}
	}

	may := slices.Sorted(slices.Values(me.Authorization.Scopes))

	if status != http.StatusOK || !slices.Equal(me.Authorization.Tags, want) ||
		!slices.Equal(may, x.scopes) {
		c.t.Fatalf(
			"%s: token %s of %v may give %v, and do %v: %d %s",
			c.at,
			x,
			tagNames(x.tags),
			want,
			x.scopes,
			status,
			msg,
		)
	}
}

// v0Nodes is where v0 has the nodes.
const v0Nodes = "/api/headscale/v0/nodes/"

// credRefusal is the answer to a credential that asks for something: OK, or the status
// and a part of the body.
type credRefusal struct {
	status int
	says   string
}

// refuses is what v2, or v0, answers x that gives the tags asked with the scopes for it
// or not, as lacks says: v2 looks for tags the policy does not have first, and v0 last.
// An API key gives any tag.
func (c *credCase) refuses(x *cred, asked []int, v2 bool, lacks credRefusal) credRefusal {
	gone := c.undefined(asked)

	var not []int
	if x.kind != credAPIKey {
		not = policymodel.NewView(c.w).MayNotGive(x.tags, asked)
	}

	switch {
	case lacks.status != http.StatusOK:
		return lacks
	case v2 && len(gone) > 0:
		return credRefusal{http.StatusBadRequest, tagsNotPermitted(gone)}
	case v2 && len(not) > 0:
		return credRefusal{http.StatusBadRequest, tagsNotPermitted(not)}
	case len(not) > 0:
		return credRefusal{http.StatusForbidden, `"token_must_own_tags"`}
	case len(gone) > 0:
		return credRefusal{http.StatusUnprocessableEntity, `"tags_not_permitted"`}
	}

	return credRefusal{http.StatusOK, ""}
}

// given makes the request of token x to give what the tags asked, holds the answer to
// want, and reports whether it was let through.
func (c *credCase) given(
	x *cred, what string, v2 bool, asked []int, want credRefusal,
	path string, body, out any,
) bool {
	method := http.MethodPost
	if strings.HasPrefix(path, v0Nodes) {
		method = http.MethodPut
	}

	c.met[fmt.Sprintf(
		"given to %s in v2 %t: %d, tags held %d, asked %d",
		what,
		v2,
		want.status,
		len(x.tags),
		len(asked),
	)]++

	return c.calls(
		x,
		fmt.Sprintf("gives %s the tags %v", what, tagNames(asked)),
		want,
		method,
		path,
		body,
		out,
	)
}

// givesKey has token by make an auth key.
func (c *credCase) givesKey(by *cred, asked []int, v2 bool) {
	if len(asked) == 0 {
		asked = []int{uniform(c.t, len(policymodel.Tags), "a tag")}
	}

	// Its own tags, one of them twice, are not its own tags.
	if v2 && sameTags(asked, by.tags) && uniform(c.t, 4, "a tag twice") == 0 {
		asked = append(asked, asked[0])
	}

	life := rapid.SampledFrom([]time.Duration{
		time.Minute, time.Hour, 24 * time.Hour,
	}).Draw(c.t, "life")
	x := &cred{
		kind: credAuthKey, byToken: true,
		tags:      slices.Compact(slices.Sorted(slices.Values(asked))),
		reusable:  rapid.Bool().Draw(c.t, "reusable"),
		ephemeral: rapid.Bool().Draw(c.t, "ephemeral"),
	}

	from := time.Now()

	path, body := "/api/headscale/v0/auth-keys", map[string]any{
		"expiry": from.Add(life), "tags": tagNames(asked),
		"reusable": x.reusable, "ephemeral": x.ephemeral,
	}
	if v2 {
		path, body = "/api/v2/tailnet/-/keys", map[string]any{
			"expirySeconds": int(life.Seconds()),
			"capabilities": map[string]any{"devices": map[string]any{
				"create": map[string]any{
					"reusable":  x.reusable,
					"ephemeral": x.ephemeral,
					"tags":      tagNames(asked),
				},
			}},
		}
	}

	lacks := by.lacks(scopeAuthKeys, false)
	if v2 {
		lacks = by.lacksToMake(scopeAuthKeys)
	}

	var made struct {
		ID      string    `json:"id"`
		Prefix  string    `json:"prefix"`
		Key     string    `json:"key"`
		Expiry  time.Time `json:"expiry"`
		Expires time.Time `json:"expires"`
	}

	if !c.given(
		by,
		"an auth key",
		v2,
		asked,
		c.refuses(by, asked, v2, lacks),
		path,
		body,
		&made,
	) {
		return
	}

	x.id, x.prefix, x.secret = made.ID, made.Prefix, made.Key
	x.made = statemodel.Window{From: from, To: time.Now()}

	x.expiry = made.Expiry
	if v2 {
		x.expiry = made.Expires
	}

	if d := within("expiry", &x.expiry, statemodel.Window{
		From: x.made.From.Add(life), To: x.made.To.Add(life),
	}); d != "" {
		c.t.Fatalf("%s: a key a token made for %s: %s", c.at, life, d)
	}

	if !c.beside {
		c.creds = append(c.creds, x)

		return
	}

	c.authKeys[x.id] = &fdKey{
		token: true, reusable: x.reusable, ephemeral: x.ephemeral, secret: x.secret,
		tags: x.tags, expiry: x.expiry, made: x.made,
	}
}

// givesNode has token by set the tags of a node that joined. v2 lets a set through that
// the node has, and then asks for the tags it has before those asked; v0 asks for them
// last, and lets no set through unasked.
func (c *credCase) givesNode(by *cred, asked []int, v2 bool) {
	// The collector may be at a node whose time came at this very instant.
	synctest.Wait()

	k := c.any("the key of a node", func(x *cred) bool {
		c.collected(x)

		return len(x.nodes) > 0
	})
	if k == nil {
		c.mintOf(credAuthKey)

		k = c.any("a key", func(x *cred) bool {
			return x.kind == credAuthKey && c.lets(x, nil) == "valid"
		})
		if k == nil {
			return
		}

		c.used(k, "valid", c.use(k))
	}

	id := k.nodes[uniform(c.t, len(k.nodes), "node")]
	has := c.nodeTags[id]

	if len(asked) == 0 || rapid.IntRange(0, 5).Draw(c.t, "the tags it has") == 5 {
		asked = has
	}

	// No tags are another question.
	if len(asked) == 0 {
		return
	}

	not, take := policymodel.NewView(c.w).MayNotGive(by.tags, has),
		policymodel.NewView(c.w).MayNotTake(by.tags, has)
	lacks := by.lacks(scopeDevices, v2)
	want := c.refuses(by, asked, v2, lacks)

	switch {
	case lacks.status != http.StatusOK:
	case v2 && sameTags(asked, has):
		want = credRefusal{http.StatusOK, ""}
	case v2 && len(take) > 0:
		want = credRefusal{
			http.StatusBadRequest,
			"cannot remove current tags: " + tagsNotPermitted(take),
		}
	case v2 && len(c.undefined(asked)) > 0:
		// Which of the two reasons it names no recording says.
		want.says = ""
	case !v2 && sameTags(asked, has) && want.status == http.StatusUnprocessableEntity:
		// The policy has lost one of them, and the node keeps it.
		want = credRefusal{http.StatusOK, ""}
	case !v2 && want.status == http.StatusOK && len(not) > 0:
		want = credRefusal{http.StatusForbidden, `"token_must_own_tags"`}
	}

	path := fmt.Sprintf(v0Nodes+"%d/tags", id)
	if v2 {
		path = fmt.Sprintf("/api/v2/device/%d/tags", id)
	}

	if c.given(
		by,
		"a node",
		v2,
		asked,
		want,
		path,
		map[string]any{"tags": tagNames(asked)},
		nil,
	) {
		c.nodeTags[id] = slices.Sorted(slices.Values(asked))
	}

	// The request moved the clock, and the timer of the node may have run out at that.
	synctest.Wait()
	c.collected(k)

	if !slices.Contains(k.nodes, id) {
		return
	}

	var got struct {
		Tags json.RawMessage `json:"tags"`
	}

	c.must(http.MethodGet, fmt.Sprintf("/api/v2/device/%d", id), nil, &got)

	if d := sameJSON("tags", got.Tags, tagNames(c.nodeTags[id])); d != "" {
		c.t.Fatalf("%s: n%d: %s", c.at, id, d)
	}
}
