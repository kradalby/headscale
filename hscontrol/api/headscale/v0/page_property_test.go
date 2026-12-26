package apiv0

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/humatest"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"pgregory.net/rapid"
)

// pagingWorld is what the test told the server; every list's oracle is
// derived from it by the rules the OpenAPI document states.
type pagingWorld struct {
	users    map[uint64]pagingUser
	nodes    map[uint64]pagingOwned
	authKeys map[uint64]pagingOwned
	apiKeys  map[uint64]uint64 // owner; 0 is none
	clients  map[string]int    // rank in the order made
	policy   []string
}

type pagingUser struct{ name, email string }

// pagingOwned is a node or an auth key: one user, or tags (user 0). A node
// may be waiting for device approval.
type pagingOwned struct {
	user    uint64
	tags    []string
	waiting bool
}

func (o pagingOwned) has(tag string) bool { return slices.Contains(o.tags, tag) }

// pagedList is one paginated list operation as documented. rows is the
// whole list for the filters given, in the documented order; order is nil
// where no order is documented.
type pagedList struct {
	path    string
	member  string // the JSON member of the rows
	key     string // the member naming a row
	filters map[string]func(w *pagingWorld) []string
	rows    func(w *pagingWorld, f url.Values) []string
	order   func(w *pagingWorld, a, b string) int
	// remove takes a row out of the list; nil where a row stays listed.
	remove func(rt *rapid.T, c *pagingCase, key string)
}

func byID(_ *pagingWorld, a, b string) int {
	x, _ := strconv.ParseUint(a, 10, 64)
	y, _ := strconv.ParseUint(b, 10, 64)

	return cmp.Compare(x, y)
}

func ids[V any](m map[uint64]V, keep func(V) bool) []string {
	out := []string{}

	for _, id := range slices.Sorted(maps.Keys(m)) {
		if keep(m[id]) {
			out = append(out, strconv.FormatUint(id, 10))
		}
	}

	return out
}

// absent is a filter value no row has.
const absent = "999999"

func userIDs(w *pagingWorld) []string {
	return append(ids(w.users, func(pagingUser) bool { return true }), absent)
}

func allTags(w *pagingWorld) []string {
	tags := append(slices.Clone(w.policy), "tag:absent")
	for _, o := range w.nodes {
		tags = append(tags, o.tags...)
	}

	for _, o := range w.authKeys {
		tags = append(tags, o.tags...)
	}

	slices.Sort(tags)

	return slices.Compact(tags)
}

// texts is a text of every user, and one no user has.
func texts(w *pagingWorld, none string, text func(pagingUser) string) []string {
	out := make([]string, 0, len(w.users)+1)

	out = append(out, none)

	for _, u := range w.users {
		if t := text(u); t != "" {
			out = append(out, t)
		}
	}

	slices.Sort(out)

	return slices.Compact(out)
}

// filterID is a filter of an ID: "" when absent, else the ID.
func filterID(f url.Values, name string) uint64 {
	id, _ := strconv.ParseUint(f.Get(name), 10, 64)
	return id
}

// ownedBy is the documented user, tag and approval filter of nodes and auth
// keys: a tagged row never matches a user, and every filter must match.
func ownedBy(f url.Values) func(pagingOwned) bool {
	return func(o pagingOwned) bool {
		if f.Has("approved") && f.Get("approved") != strconv.FormatBool(!o.waiting) {
			return false
		}

		if f.Has("user") && (o.user == 0 || o.user != filterID(f, "user")) {
			return false
		}

		return !f.Has("tag") || o.has(f.Get("tag"))
	}
}

// pagedLists are the paginated lists of v0, as its OpenAPI document
// describes them.
var pagedLists = []pagedList{
	{
		path:   "/nodes",
		member: "nodes",
		key:    "id",
		filters: map[string]func(*pagingWorld) []string{
			"user":     userIDs,
			"tag":      allTags,
			"approved": func(*pagingWorld) []string { return []string{"true", "false"} },
		},
		rows: func(w *pagingWorld, f url.Values) []string {
			return ids(w.nodes, ownedBy(f))
		},
		order:  byID,
		remove: func(_ *rapid.T, c *pagingCase, k string) { c.deleteNode(parseID(k)) },
	},
	{
		path:   "/users",
		member: "users",
		key:    "id",
		filters: map[string]func(*pagingWorld) []string{
			"name": func(w *pagingWorld) []string {
				return texts(w, "nobody", func(u pagingUser) string { return u.name })
			},
			"email": func(w *pagingWorld) []string {
				return texts(
					w,
					"nobody@example.com",
					func(u pagingUser) string { return u.email },
				)
			},
		},
		rows: func(w *pagingWorld, f url.Values) []string {
			return ids(w.users, func(u pagingUser) bool {
				return (!f.Has("name") || u.name == f.Get("name")) &&
					(!f.Has("email") || u.email == f.Get("email"))
			})
		},
		order:  byID,
		remove: func(rt *rapid.T, c *pagingCase, k string) { c.deleteUser(rt, parseID(k)) },
	},
	{
		path:   "/auth-keys",
		member: "authKeys",
		key:    "id",
		filters: map[string]func(*pagingWorld) []string{
			"user": userIDs,
			"tag":  allTags,
		},
		rows: func(w *pagingWorld, f url.Values) []string {
			return ids(w.authKeys, ownedBy(f))
		},
		order:  byID,
		remove: func(_ *rapid.T, c *pagingCase, k string) { c.removeAuthKey(parseID(k)) },
	},
	{
		path:    "/api-keys",
		member:  "apiKeys",
		key:     "id",
		filters: map[string]func(*pagingWorld) []string{"user": userIDs},
		rows: func(w *pagingWorld, f url.Values) []string {
			return ids(w.apiKeys, func(owner uint64) bool {
				return !f.Has("user") || owner == filterID(f, "user")
			})
		},
		order: byID,
	},
	{
		path:   "/oauth-clients",
		member: "oauthClients",
		key:    "id",
		rows: func(w *pagingWorld, _ url.Values) []string {
			out := slices.Collect(maps.Keys(w.clients))
			slices.SortFunc(
				out,
				func(a, b string) int { return cmp.Compare(w.clients[a], w.clients[b]) },
			)

			return out
		},
		order: func(w *pagingWorld, a, b string) int { return cmp.Compare(w.clients[a], w.clients[b]) },
	},
	{
		path:   "/tags",
		member: "tags",
		key:    "tag",
		filters: map[string]func(*pagingWorld) []string{
			"node": func(w *pagingWorld) []string {
				return append(
					ids(w.nodes, func(pagingOwned) bool { return true }),
					absent,
				)
			},
		},
		rows: func(w *pagingWorld, f url.Values) []string {
			var tags []string

			if f.Has("node") {
				tags = slices.Clone(w.nodes[filterID(f, "node")].tags)
			} else {
				tags = slices.Clone(w.policy)
				for _, o := range w.nodes {
					tags = append(tags, o.tags...)
				}
			}

			slices.Sort(tags)

			return append([]string{}, slices.Compact(tags)...)
		},
		order:  func(_ *pagingWorld, a, b string) int { return strings.Compare(a, b) },
		remove: func(rt *rapid.T, c *pagingCase, k string) { c.removeTag(rt, k) },
	},
}

// pagingCase is one case's server, credentials and model.
type pagingCase struct {
	b    Backend
	api  humatest.TestAPI
	auth string
	w    *pagingWorld
	n    int // names drawn so far
	// tokens are the tokens the server sent, with the list and the filters
	// each was made for.
	tokens []sentToken
	// epoch counts restarts: each makes a new page key.
	epoch int
}

type sentToken struct {
	token string
	list  pagedList
	f     url.Values
	rows  []string // the list when the token was sent
	epoch int
}

var (
	pagingNames  = []string{"alice", "bob", "carol", "dave"}
	pagingEmails = []string{"alice@example.com", "bob@example.com", "eve@example.com"}
	// Long tags share starts: a tag is not bounded, and a page may end on
	// one.
	pagingStems = []string{
		"tag:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"tag:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab",
	}
)

func suffix(rt *rapid.T) string {
	if n := rapid.IntRange(0, 40).Draw(rt, "suffix"); n > 0 {
		return strconv.Itoa(n)
	}

	return ""
}

func drawTagName(rt *rapid.T) string {
	if rapid.Bool().Draw(rt, "long tag") {
		return rapid.SampledFrom(pagingStems).Draw(rt, "stem") +
			rapid.StringMatching(`[a-z0-9]{0,3}`).Draw(rt, "suffix")
	}

	return "tag:" + rapid.StringMatching(`[a-z][a-z0-9-]{0,3}`).Draw(rt, "tag")
}

func drawSubset(rt *rapid.T, from []string, label string) []string {
	if len(from) == 0 {
		return nil
	}

	out := rapid.SliceOfNDistinct(rapid.SampledFrom(from), 1, len(from), rapid.ID).
		Draw(rt, label)
	slices.Sort(out)

	return out
}

func drawKey[V any](rt *rapid.T, m map[uint64]V, label string) (uint64, bool) {
	if len(m) == 0 {
		return 0, false
	}

	return rapid.SampledFrom(slices.Sorted(maps.Keys(m))).Draw(rt, label), true
}

var inADay = time.Now().Add(24 * time.Hour)

type pagingWrite struct {
	name  string
	write func(rt *rapid.T, c *pagingCase)
}

func (w pagingWrite) base() int {
	if strings.HasPrefix(w.name, "create ") {
		return 3
	}

	return 1
}

// pagingWrites is the alphabet of writes: each draws its arguments, writes
// through State, and records in the model what the server accepted.
var pagingWrites = []pagingWrite{
	{
		name: "create user",
		write: func(rt *rapid.T, c *pagingCase) {
			// A few names recur, so a name filter keeps some users of many.
			u := types.User{
				Name: rapid.SampledFrom(pagingNames).Draw(rt, "name") + suffix(rt),
			}
			if rapid.Bool().Draw(rt, "has email") {
				u.Email = suffix(rt) + rapid.SampledFrom(pagingEmails).Draw(rt, "email")
			}

			// Users of a provider may share a name.
			if rapid.Bool().Draw(rt, "oidc") {
				c.n++
				u.Provider = util.RegisterMethodOIDC
				u.ProviderIdentifier = sql.NullString{
					String: "/sub" + strconv.Itoa(c.n),
					Valid:  true,
				}
			}

			made, err := c.b.State.CreateUser(u)
			if err == nil {
				c.w.users[uint64(made.ID)] = pagingUser{made.Name, made.Email}
			}
		},
	},
	{
		name: "delete user",
		write: func(rt *rapid.T, c *pagingCase) {
			id, ok := drawKey(rt, c.w.users, "user")
			if !ok {
				return
			}

			c.deleteUser(rt, id)
		},
	},
	{
		name: "create node",
		write: func(rt *rapid.T, c *pagingCase) {
			id, ok := drawKey(rt, c.w.users, "owner")
			if !ok {
				return
			}

			u, err := c.b.State.GetUserByID(types.UserID(id))
			if err != nil {
				return
			}

			c.n++
			n := c.b.State.CreateRegisteredNodeForTest(u, "node"+strconv.Itoa(c.n))
			n.CreatedByUserID = new(u.ID)
			c.b.State.PutNodeInStoreForTest(*n)

			// The model decides the device's approval, not the fixture:
			// written as an admin's decision, so the store and the
			// database agree.
			approved := rapid.Bool().Draw(rt, "approved")

			_, err = c.b.State.SetNodeApproval(n.ID, "", approved)
			if err != nil {
				fatalf(rt, "node %d approval %t: %v", n.ID, approved, err)
			}

			c.w.nodes[uint64(n.ID)] = pagingOwned{user: id, waiting: !approved}
			// The node joined with a key of its owner.
			c.w.authKeys[*n.AuthKeyID] = pagingOwned{user: id}
		},
	},
	{
		name: "tag node",
		write: func(rt *rapid.T, c *pagingCase) {
			id, ok := drawKey(rt, c.w.nodes, "node")
			if !ok || len(c.w.policy) == 0 {
				return
			}

			tags := drawSubset(rt, c.w.policy, "tags")

			_, err := c.b.State.SetNodeTags(types.NodeID(id), tags)
			if err == nil {
				c.w.nodes[id] = pagingOwned{tags: tags, waiting: c.w.nodes[id].waiting}
			}
		},
	},
	{
		name: "set approval",
		write: func(rt *rapid.T, c *pagingCase) {
			id, ok := drawKey(rt, c.w.nodes, "node")
			if !ok {
				return
			}

			approved := rapid.Bool().Draw(rt, "approved")

			// Each node here is its own device, so the decision is its alone.
			_, err := c.b.State.SetNodeApproval(types.NodeID(id), "", approved)
			if err == nil {
				o := c.w.nodes[id]
				o.waiting = !approved
				c.w.nodes[id] = o
			}
		},
	},
	{
		name: "delete node",
		write: func(rt *rapid.T, c *pagingCase) {
			id, ok := drawKey(rt, c.w.nodes, "node")
			if !ok {
				return
			}

			c.deleteNode(id)
		},
	},
	{
		name: "create auth key",
		write: func(rt *rapid.T, c *pagingCase) {
			var (
				o    pagingOwned
				user *types.UserID
			)

			id, ok := drawKey(rt, c.w.users, "owner")

			switch {
			case ok && rapid.Bool().Draw(rt, "for a user"):
				o.user, user = id, new(types.UserID(id))
			case len(c.w.policy) > 0:
				o.tags = drawSubset(rt, c.w.policy, "tags")

				// The legacy APIs store a tagged key's maker as its user; it
				// owns nothing.
				if ok && rapid.Bool().Draw(rt, "made by a user") {
					user = new(types.UserID(id))
				}
			default:
				return
			}

			k, err := c.b.State.CreatePreAuthKey(
				user,
				rapid.Bool().Draw(rt, "reusable"),
				false,
				&inADay,
				o.tags,
			)
			if err == nil {
				c.w.authKeys[k.ID] = o
			}
		},
	},
	{
		name: "revoke auth key",
		write: func(rt *rapid.T, c *pagingCase) {
			// A revoked key stays listed.
			if id, ok := drawKey(rt, c.w.authKeys, "key"); ok {
				_ = c.b.State.RevokePreAuthKey(id)
			}
		},
	},
	{
		name: "remove auth key",
		write: func(rt *rapid.T, c *pagingCase) {
			if id, ok := drawKey(rt, c.w.authKeys, "key"); ok {
				c.removeAuthKey(id)
			}
		},
	},
	{
		name: "create API key",
		write: func(rt *rapid.T, c *pagingCase) {
			var owner uint64
			if id, ok := drawKey(
				rt,
				c.w.users,
				"owner",
			); ok &&
				rapid.Bool().Draw(rt, "owned") {
				owner = id
			}

			k := db.NewAPIKey{Expiration: &inADay}
			if owner != 0 {
				k.Owner = new(types.UserID(owner))
			}

			made, _, err := c.b.State.CreateAPIKeyFrom(k)
			if err == nil {
				c.w.apiKeys[made.ID] = owner
			}
		},
	},
	{
		name: "revoke API key",
		write: func(rt *rapid.T, c *pagingCase) {
			// A revoked key stays listed; the test's own key is never drawn.
			keys := maps.Clone(c.w.apiKeys)
			delete(keys, slices.Min(slices.Collect(maps.Keys(keys))))

			if id, ok := drawKey(rt, keys, "key"); ok {
				_ = c.b.State.RevokeAPIKey(id)
			}
		},
	},
	{
		name: "create OAuth client",
		write: func(rt *rapid.T, c *pagingCase) {
			tags := drawSubset(rt, c.w.policy, "tags")

			_, cl, err := c.b.State.CreateOAuthClient(
				[]string{"auth_keys"},
				tags,
				"",
				nil,
			)
			if err == nil {
				c.w.clients[cl.ClientID] = len(c.w.clients)
			}
		},
	},
	{
		name: "revoke OAuth client",
		write: func(rt *rapid.T, c *pagingCase) {
			// A revoked client stays listed. Client IDs are random: drawn by rank.
			ids := slices.SortedFunc(maps.Keys(c.w.clients), func(a, b string) int {
				return cmp.Compare(c.w.clients[a], c.w.clients[b])
			})
			if len(ids) > 0 {
				_ = c.b.State.RevokeOAuthClient(
					rapid.SampledFrom(ids).Draw(rt, "client"),
				)
			}
		},
	},
	{
		name: "write policy",
		write: func(rt *rapid.T, c *pagingCase) {
			// An edit: some tags stay, so a walk over tags has rows that
			// outlive the tag its page ended on.
			tags := rapid.SliceOfNDistinct(rapid.Custom(drawTagName), 0, 12, rapid.ID).
				Draw(rt, "tagOwners")
			if rapid.Bool().Draw(rt, "keep some") {
				tags = append(tags, drawSubset(rt, c.w.policy, "kept")...)
				slices.Sort(tags)
				tags = slices.Compact(tags)
			}

			c.setPolicy(rt, tags)
		},
	},
}

func (c *pagingCase) setPolicy(rt *rapid.T, tags []string) {
	owners := map[string][]string{}
	for _, t := range tags {
		owners[t] = []string{}
	}

	pol, err := json.Marshal(map[string]any{
		"tagOwners": owners,
		"acls": []any{
			map[string]any{
				"action": "accept",
				"src":    []string{"*"},
				"dst":    []string{"*:*"},
			},
		},
	})
	if err != nil {
		fatalf(rt, "%v", err)
	}

	_, _, err = c.b.State.UpdatePolicy(pol)
	if err == nil {
		slices.Sort(tags)
		c.w.policy = tags
	}
}

func (c *pagingCase) deleteUser(rt *rapid.T, id uint64) {
	withNodes := rapid.Bool().Draw(rt, "with nodes")

	_, err := c.b.State.DeleteUserIf(types.UserID(id), withNodes, false, "")
	if err != nil {
		return
	}

	delete(c.w.users, id)

	if withNodes {
		maps.DeleteFunc(
			c.w.nodes,
			func(_ uint64, o pagingOwned) bool { return o.user == id },
		)
	}

	maps.DeleteFunc(
		c.w.authKeys,
		func(_ uint64, o pagingOwned) bool { return o.user == id },
	)
	maps.DeleteFunc(
		c.w.apiKeys,
		func(_ uint64, owner uint64) bool { return owner == id },
	)
}

func (c *pagingCase) deleteNode(id uint64) {
	nv, found := c.b.State.GetNodeByID(types.NodeID(id))
	if found && c.b.State.DeleteNode(nv) == nil {
		delete(c.w.nodes, id)
	}
}

func (c *pagingCase) removeAuthKey(id uint64) {
	if c.b.State.DeletePreAuthKey(id) == nil {
		delete(c.w.authKeys, id)
	}
}

// removeTag takes a tag off every node, deleting a node it was the last
// tag of, and out of the policy.
func (c *pagingCase) removeTag(rt *rapid.T, tag string) {
	isTag := func(t string) bool { return t == tag }

	for _, id := range slices.Sorted(maps.Keys(c.w.nodes)) {
		o := c.w.nodes[id]
		if !slices.Contains(o.tags, tag) {
			continue
		}

		rest := slices.DeleteFunc(slices.Clone(o.tags), isTag)
		if len(rest) == 0 {
			c.deleteNode(id)

			continue
		}

		_, err := c.b.State.SetNodeTags(types.NodeID(id), rest)
		if err == nil {
			c.w.nodes[id] = pagingOwned{tags: rest, waiting: o.waiting}
		}
	}

	c.setPolicy(rt, slices.DeleteFunc(slices.Clone(c.w.policy), isTag))
}

func parseID(key string) uint64 {
	id, _ := strconv.ParseUint(key, 10, 64)

	return id
}

// write applies one write of the alphabet, weighed by the case's weights
// (swarm testing: a case leans on some writes, so a long list of one kind
// is as likely as a mixed one).
func (c *pagingCase) write(rt *rapid.T, weights []int) {
	// A fleet grows: a create weighs three times a delete or a change.
	weigh := func(i int) int { return weights[i] * pagingWrites[i].base() }

	total := 0
	for i := range weights {
		total += weigh(i)
	}

	i := 0
	for r := rapid.IntRange(0, total-1).Draw(rt, "write"); r >= weigh(i); i++ {
		r -= weigh(i)
	}

	pagingWrites[i].write(rt, c)
}

// page is one answer of a list: the rows' names, and the token, nil when
// the answer has none.
type listPage struct {
	keys []string
	next *string
}

func (c *pagingCase) get(l pagedList, q url.Values) (int, []byte) {
	rec := c.api.Get(Prefix+l.path+"?"+q.Encode(), c.auth)
	return rec.Code, rec.Body.Bytes()
}

// fetch reads a page; every token the walk was sent is good until a restart.
func (c *pagingCase) fetch(rt *rapid.T, l pagedList, q url.Values) listPage {
	code, body := c.get(l, q)
	if code != http.StatusOK {
		fatalf(rt, "GET %s?%s: %d %s", l.path, q.Encode(), code, body)
	}

	var raw map[string]json.RawMessage

	var rows []map[string]json.RawMessage

	if json.Unmarshal(body, &raw) != nil ||
		json.Unmarshal(raw[l.member], &rows) != nil {
		fatalf(rt, "GET %s: undecodable %s", l.path, body)
	}

	var pg listPage

	for _, row := range rows {
		var k string
		if json.Unmarshal(row[l.key], &k) != nil {
			fatalf(rt, "GET %s: a row without %s: %s", l.path, l.key, body)
		}

		pg.keys = append(pg.keys, k)
	}

	if t, ok := raw["nextPageToken"]; ok {
		pg.next = new(string)
		if json.Unmarshal(t, pg.next) != nil || *pg.next == "" {
			fatalf(rt, "GET %s: nextPageToken is present but no token: %s", l.path, t)
		}
	}

	return pg
}

// pageTokenAlphabet is every character of a token: base64url and the dot.
const pageTokenAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_."

// probe sends a token drawn from those the server sent, or one of them
// changed, to a list with filters drawn anew. Only a token this server
// made for that list and those filters is accepted, else the answer is
// invalid_page_token, a token from before a restart too, whatever the list
// holds now.
func (c *pagingCase) probe(rt *rapid.T, s *pagingStats) {
	if len(c.tokens) == 0 {
		return
	}

	// Half the time the token just sent, so every list is probed as often
	// as it is walked.
	sent := c.tokens[len(c.tokens)-1]
	if rapid.Bool().Draw(rt, "an older token") {
		sent = rapid.SampledFrom(c.tokens).Draw(rt, "probe token")
	}

	token := sent.token

	switch rapid.IntRange(0, 3).Draw(rt, "probe change") {
	case 1: // a character replaced
		i := rapid.IntRange(0, len(token)-1).Draw(rt, "at")
		ch := rapid.SampledFrom([]byte(pageTokenAlphabet)).Draw(rt, "with")
		token = token[:i] + string(ch) + token[i+1:]
	case 2: // cut
		token = token[:rapid.IntRange(1, len(token)-1).Draw(rt, "cut at")]
	case 3: // not one
		token = rapid.StringMatching(`[A-Za-z0-9._~-]{1,40}`).Draw(rt, "garbage")
	}

	// The token goes to any list with any filters, to its own list with
	// filters drawn anew, or, half the time, with its own filters but one
	// changed: the token closest to valid.
	l, f := drawList(rt, "probe list"), url.Values{}

	switch rapid.IntRange(0, 3).Draw(rt, "probe target") {
	case 0:
		f = c.drawFilters(rt, l)
	case 1:
		l = sent.list
		f = c.drawFilters(rt, l)
	default:
		l, f = sent.list, maps.Clone(sent.f)
		names := slices.Sorted(maps.Keys(l.filters))
		// Changing a filter the token was made with is the subtle case.
		if set := slices.DeleteFunc(slices.Clone(names), func(n string) bool {
			return !f.Has(n)
		}); len(set) > 0 && rapid.Bool().Draw(rt, "a set filter") {
			names = set
		}

		if len(names) > 0 {
			name := rapid.SampledFrom(names).Draw(rt, "changed filter")
			if f.Has(name) && rapid.Bool().Draw(rt, "drop it") {
				f.Del(name)
			} else {
				f.Set(name, rapid.SampledFrom(l.filters[name](c.w)).Draw(rt, name))
			}
		}
	}

	i := slices.IndexFunc(c.tokens, func(s sentToken) bool {
		return s.token == token && s.list.path == l.path &&
			s.f.Encode() == f.Encode() &&
			s.epoch == c.epoch
	})

	q := maps.Clone(f)
	q.Set("pageToken", token)

	if rapid.Bool().Draw(rt, "probe size") {
		q.Set("pageSize", strconv.Itoa(rapid.IntRange(1, 1000).Draw(rt, "size")))
	}

	code, body := c.get(l, q)
	refused := isProblem(body, CodeInvalidPageToken, code)

	switch {
	case i >= 0 && code == http.StatusOK:
		s.accepted++
	case i >= 0:
		fatalf(
			rt,
			"a token made for this list and filters is refused: %s?%s: %d %s",
			l.path,
			q.Encode(),
			code,
			body,
		)
	case refused:
		s.refused++
	default:
		fatalf(
			rt,
			"a token not made for this list and filters is not refused as invalid_page_token: %s?%s: %d %s",
			l.path,
			q.Encode(),
			code,
			body,
		)
	}
}

func isProblem(body []byte, want Code, status int) bool {
	var p Problem

	return json.Unmarshal(body, &p) == nil && p.Code == want &&
		status == codes[want].status
}

// caseTB is the outer test as one case uses it: what the case starts ends
// with the case, failures are rapid's so it shrinks them, logs are dropped.
type caseTB struct {
	*testing.T

	rt       *rapid.T
	cleanups []func()
}

func (c *caseTB) Cleanup(
	f func(),
) {
	c.cleanups = append(c.cleanups, f)
}
func (c *caseTB) Helper()             {}
func (c *caseTB) Log(...any)          {}
func (c *caseTB) Logf(string, ...any) {}
func (c *caseTB) FailNow()            { c.rt.FailNow() }

// A failure reads the same on replay, so Rapid can shrink it: the text is
// fixed and the values go to the log.
func (c *caseTB) Errorf(format string, args ...any) {
	c.rt.Logf(format, args...)
	c.rt.Fail()
}

func (c *caseTB) Fatalf(format string, args ...any) { fatalf(c.rt, format, args...) }

func (c *caseTB) Fatal(args ...any) {
	c.rt.Log(args...)
	c.rt.Fatal("fatal")
}

func (c *caseTB) TempDir() string {
	d, err := os.MkdirTemp("", "paging-")
	if err != nil {
		fatalf(c.rt, "temp dir: %v", err)
	}

	c.Cleanup(func() { _ = os.RemoveAll(d) })

	return d
}

func (c *caseTB) close() {
	for _, f := range slices.Backward(c.cleanups) {
		f()
	}
}

// pagingStats counts the classes the property met.
type pagingStats struct {
	walks, quiet, moved, restarted, paged, exact, oversize, defaults, refused, accepted, badSize int
	lists                                                                                        map[string]int
}

func (s *pagingStats) count(path string, pages, n, rows int, byDefault bool) {
	s.walks++
	s.lists[path]++

	if pages > 1 {
		s.paged++
	}

	if n > 0 && n%rows == 0 {
		s.exact++
	}

	if rows > n {
		s.oversize++
	}

	if byDefault {
		s.defaults++
	}
}

// Bound: a restart changes only the page key, not the State; OAuth clients
// are never removed, only revoked.
//
// Judged as documented: every page but the last holds pageSize rows and a
// token, the last none; a walk returns the list for its filters, each row
// once, in the documented order; only a token this server sent for the
// list and filters is accepted. With writes between pages, every row is
// one the list holds at its read, and a walk of an ordered list keeps its
// order; which rows a walk owes then, and whether its token may be
// refused, is open.
func TestRapidPagedListsWalk(t *testing.T) {
	covered := map[string]bool{}
	for _, l := range pagedLists {
		covered[Prefix+l.path] = true
	}

	// Every list that pages is judged here.
	for path, item := range newTestAPI(t, newBackend(t)).OpenAPI().Paths {
		if item.Get == nil {
			continue
		}

		for _, p := range item.Get.Parameters {
			if p.Name == "pageToken" && !covered[path] {
				t.Errorf("GET %s pages and is not in pagedLists", path)
			}
		}
	}

	// Each case draws the page key, so a case replays alike.
	old := pageKey

	t.Cleanup(func() { pageKey = old })

	s := pagingStats{lists: map[string]int{}}

	rapid.Check(t, func(rt *rapid.T) {
		tb := &caseTB{T: t, rt: rt}
		defer tb.close()

		b := newBackend(tb)
		c := &pagingCase{
			b:   b,
			api: newTestAPI(tb, b),
			w: &pagingWorld{
				users: map[uint64]pagingUser{}, nodes: map[uint64]pagingOwned{},
				authKeys: map[uint64]pagingOwned{}, apiKeys: map[uint64]uint64{},
				clients: map[string]int{},
			},
		}

		c.restart(rt)

		own, secret, err := b.State.CreateAPIKeyFrom(db.NewAPIKey{Expiration: &inADay})
		if err != nil {
			fatalf(rt, "%v", err)
		}

		c.auth = "Authorization: Bearer " + secret
		c.w.apiKeys[own.ID] = 0

		weights := rapid.SliceOfN(rapid.IntRange(1, 4), len(pagingWrites), len(pagingWrites)).
			Draw(rt, "weights")

		// Rapid leans small inside a range: the scale spreads fleets from empty to
		// some hundred rows.
		setup := 60*rapid.IntRange(0, 3).
			Draw(rt, "scale") +
			rapid.IntRange(0, 60).
				Draw(rt, "writes")
		for range setup {
			c.write(rt, weights)
		}

		for range rapid.IntRange(1, 10).Draw(rt, "walks") {
			c.walk(rt, weights, &s)
		}
	})
	t.Logf(
		"model classes walks=%d quiet=%d moved=%d paged=%d exact-multiple=%d size-over-list=%d default-size=%d "+
			"probes-refused=%d probes-accepted=%d size-refused=%d restarted=%d by-list=%v",
		s.walks,
		s.quiet,
		s.moved,
		s.paged,
		s.exact,
		s.oversize,
		s.defaults,
		s.refused,
		s.accepted,
		s.badSize,
		s.restarted,
		s.lists,
	)
}

func (c *pagingCase) restart(rt *rapid.T) {
	pageKey = rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(rt, "page key")
	c.epoch++
}

func drawList(rt *rapid.T, label string) pagedList {
	return pagedLists[rapid.IntRange(0, len(pagedLists)-1).Draw(rt, label)]
}

func (c *pagingCase) drawFilters(rt *rapid.T, l pagedList) url.Values {
	f := url.Values{}

	for _, name := range slices.Sorted(maps.Keys(l.filters)) {
		if !rapid.Bool().Draw(rt, "filter "+name) {
			continue
		}

		// Half the time a value some row holds, so a filter often keeps a
		// few rows among many.
		pool := l.filters[name](c.w)
		if held := slices.DeleteFunc(slices.Clone(pool), func(v string) bool {
			return len(l.rows(c.w, url.Values{name: {v}})) == 0
		}); len(held) > 0 && rapid.Bool().Draw(rt, "held "+name) {
			pool = held
		}

		f.Set(name, rapid.SampledFrom(pool).Draw(rt, name))
	}

	return f
}

// judgePage holds one page, read at now, to the documented rules; walk
// ends with its rows, and owed holds the rows there for the whole walk.
func judgePage(
	rt *rapid.T,
	w *pagingWorld,
	l pagedList,
	q url.Values,
	pg listPage,
	now, owed, walk []string,
	rows int,
) {
	if len(pg.keys) > rows || (pg.next != nil && len(pg.keys) != rows) {
		fatalf(
			rt,
			"GET %s?%s: %d rows, token %v, pageSize %d: a page with a token holds pageSize rows, any page at most",
			l.path,
			q.Encode(),
			len(pg.keys),
			pg.next != nil,
			rows,
		)
	}

	for _, k := range pg.keys {
		if !slices.Contains(now, k) {
			fatalf(
				rt,
				"GET %s?%s: row %s is not in the list %v",
				l.path,
				q.Encode(),
				k,
				now,
			)
		}
	}

	if l.order != nil {
		for i := 1; i < len(walk); i++ {
			if l.order(w, walk[i-1], walk[i]) >= 0 {
				fatalf(
					rt,
					"GET %s?%s: the walk %v is not in the documented order",
					l.path,
					q.Encode(),
					walk,
				)
			}
		}

		// No token is the last page: nothing owed follows it. A row made
		// meanwhile may come or not.
		if pg.next == nil && len(walk) > 0 {
			last := walk[len(walk)-1]
			if i := slices.IndexFunc(
				owed,
				func(k string) bool { return l.order(w, k, last) > 0 },
			); i >= 0 {
				fatalf(
					rt,
					"GET %s?%s: no token, but %s follows %s in %v",
					l.path,
					q.Encode(),
					owed[i],
					last,
					now,
				)
			}
		}
	}
}

func (c *pagingCase) walk(rt *rapid.T, weights []int, s *pagingStats) {
	l := drawList(rt, "list")
	f := c.drawFilters(rt, l)

	if rapid.Bool().Draw(rt, "probe") {
		c.probe(rt, s)
	}

	start := l.rows(c.w, f)
	n := len(start)

	// Sizes around the list's length, both ends of the range, any size,
	// and the default.
	size := rapid.OneOf(
		rapid.IntRange(1, max(n-1, 1)),
		rapid.IntRange(1, n+2),
		rapid.SampledFrom([]int{1, max(n-1, 1), max(n, 1), n + 1, 1000}),
		rapid.IntRange(1, 1000),
		rapid.Just(0),
	).Draw(rt, "page size")

	param, rows := "", 25
	if size != 0 {
		param, rows = strconv.Itoa(size), size
	}

	// A size out of range is refused before any page is read.
	if rapid.IntRange(0, 9).Draw(rt, "size out of range") == 0 {
		bad := rapid.SampledFrom([]int{0, -1, 1001, 1 << 20}).Draw(rt, "bad size")
		q := maps.Clone(f)
		q.Set("pageSize", strconv.Itoa(bad))

		if code, body := c.get(l, q); !isProblem(body, CodeInvalidField, code) {
			fatalf(
				rt,
				"pageSize=%d is not refused as invalid_field: %d %s",
				bad,
				code,
				body,
			)
		}

		s.badSize++
	}

	// Writes between pages, up to a budget, so a walk ends.
	budget := rapid.IntRange(0, 20).Draw(rt, "write budget")
	bound := n + 12*budget + 1

	var (
		walk  []string
		pages []listPage
		moved bool
		token string
		// The rows there for the whole walk, so far.
		survivors = slices.Clone(start)
		epoch     = c.epoch
	)

	for {
		q := maps.Clone(f)
		if param != "" {
			q.Set("pageSize", param)
		}

		if token != "" {
			q.Set("pageToken", token)
		}

		// A token from before a restart is refused; the client starts again.
		if token != "" && epoch != c.epoch {
			if code, body := c.get(l, q); !isProblem(body, CodeInvalidPageToken, code) {
				fatalf(
					rt,
					"a token from before a restart is not refused as invalid_page_token: %s?%s: %d %s",
					l.path,
					q.Encode(),
					code,
					body,
				)
			}

			s.restarted++

			return
		}

		now := l.rows(c.w, f)

		pg := c.fetch(rt, l, q)

		pages = append(pages, pg)

		walk = append(walk, pg.keys...)
		judgePage(rt, c.w, l, q, pg, now, survivors, walk, rows)

		if pg.next == nil {
			break
		}

		c.tokens = append(c.tokens, sentToken{*pg.next, l, f, now, c.epoch})

		// A page with a token holds a row; a write adds at most a policy's tags.
		if len(pages) > bound {
			fatalf(rt, "GET %s: the walk does not end", l.path)
		}

		if rapid.Bool().Draw(rt, "probe") {
			c.probe(rt, s)
		}

		if budget > 0 {
			before := l.rows(c.w, f)
			k := rapid.IntRange(0, min(budget, 3)).Draw(rt, "writes")
			budget -= k

			// The row the page ended on goes: the token's key is gone.
			if l.remove != nil && len(pg.keys) > 0 &&
				rapid.IntRange(0, 3).Draw(rt, "remove cursor") == 0 {
				l.remove(rt, c, pg.keys[len(pg.keys)-1])
			}

			for range k {
				c.write(rt, weights)
			}

			after := l.rows(c.w, f)
			moved = moved || !slices.Equal(before, after)
			// A survivor is in the list throughout: after every write.
			survivors = slices.DeleteFunc(survivors, func(k string) bool {
				return !slices.Contains(after, k)
			})
		}

		// A restart: the server's page key is all a restart changes for a token.
		if rapid.IntRange(0, 19).Draw(rt, "restart") == 0 {
			c.restart(rt)
		}

		token = *pg.next
	}

	s.count(l.path, len(pages), n, rows, param == "")

	if moved {
		// A row there for the whole walk comes exactly once; a row made or
		// removed meanwhile may come or not. Order is judged per page.
		s.moved++

		for _, k := range survivors {
			if n := len(
				walk,
			) - len(
				slices.DeleteFunc(
					slices.Clone(walk),
					func(w string) bool { return w == k },
				),
			); n != 1 {
				fatalf(
					rt,
					"GET %s%v: %q, there for the whole walk, came %d times: %v",
					l.path,
					f,
					k,
					n,
					walk,
				)
			}
		}

		return
	}

	s.quiet++

	// A token means more rows follow; the list did not move, so the next
	// page holds some.
	for i := 1; i < len(pages); i++ {
		if len(pages[i].keys) == 0 {
			fatalf(rt, "GET %s: page %d is empty after a token: %v", l.path, i, start)
		}
	}

	got, want := slices.Clone(walk), start
	if l.order == nil {
		slices.Sort(got)

		want = slices.Sorted(slices.Values(want))
	}

	if !slices.Equal(got, want) {
		fatalf(
			rt,
			"GET %s?%s pageSize=%d: the walk %v is not the list %v",
			l.path,
			f.Encode(),
			rows,
			walk,
			start,
		)
	}
}
