package servertest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	apiv0 "github.com/juanfont/headscale/hscontrol/api/headscale/v0"
	apiv1 "github.com/juanfont/headscale/hscontrol/api/v1"
	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// Every kind of credential, and every way it stops working: its time comes, an
// administrator or the credential itself ends it through one of the APIs, a
// single-use key is spent, its owner or its client goes. The model below is
// what the v0 reference says a client sees of each (docs/ref/api).

// credKind is a kind of credential.
type credKind int

const (
	credAuthKey credKind = iota
	credAPIKey
	credClient
	credToken
)

var credKinds = []string{"auth key", "API key", "OAuth client", "access token"}

// v0Path is where v0 has the record; a token has none.
//
//nolint:gosec // paths, no credentials
var v0Path = map[credKind]string{
	credAuthKey: "/api/headscale/v0/auth-keys/",
	credAPIKey:  "/api/headscale/v0/api-keys/",
	credClient:  "/api/headscale/v0/oauth-clients/",
}

// credLists are the rows of a v0 list of each kind.
var credLists = map[credKind]string{
	credAuthKey: "authKeys", credAPIKey: "apiKeys", credClient: "oauthClients",
}

// credScope is what a credential needs to end one of a kind.
var credScope = map[credKind]string{
	credAuthKey: scopeAuthKeys, credAPIKey: scopeAll, credClient: scopeOAuthKeys,
}

// cred is one credential as the model has it.
type cred struct {
	kind               credKind
	id, prefix, secret string
	// user owns it, 0 for none: it goes with the user.
	user uint
	// tags are what an auth key gives, and what a client or a token holds.
	tags []int
	// scopes are what an API key, a client or a token may do, sorted.
	scopes []string
	// expiry is when it stops working, zero for never.
	expiry time.Time
	// revoked is the time an end landed, between the two; gone that its record
	// was removed at once.
	revoked [2]time.Time
	gone    bool

	reusable, ephemeral, used bool
	// preapproved is an auth key's, about its or a client's; maker owns the API key
	// that made it, 0 for none, and byToken is set on one that a token made.
	preapproved bool
	about       string
	maker       uint
	byToken     bool
	// made is when it was made, firstUse when a node first joined with it,
	// expired when an administrator had it expire.
	made, firstUse, expired statemodel.Window
	// seen are the times an API key's last use may be recorded as.
	seen []statemodel.Window
	// nodes are the nodes that joined with an auth key, which keep its record;
	// freed is when the last one went, between the two.
	nodes []types.NodeID
	freed [2]time.Time
	// client is the client that made a token.
	client *cred
}

func (c *cred) String() string { return credKinds[c.kind] + " " + c.id }

func (c *cred) isRevoked() bool { return !c.revoked[0].IsZero() }

// state is what the credential can do at now: "revoked wins over used, which
// wins over expired" (v0 AuthKeyState).
func (c *cred) state(now time.Time) string {
	switch {
	case c.gone:
		return "gone"
	case c.isRevoked():
		return "revoked"
	case c.client != nil && c.client.state(now) != "valid":
		return "revoked"
	case c.used && !c.reusable:
		return "used"
	// "When the key stops working": a node's key works at its last instant,
	// and so does a credential. The server keeps that instant to the microsecond.
	case !c.expiry.IsZero() && fdMicro(c.expiry).Before(now):
		return "expired"
	}

	return "valid"
}

// end revokes c in the window from to now; a second revoke changes nothing.
func (c *cred) end(from time.Time) {
	if !c.isRevoked() {
		c.revoked = [2]time.Time{from, time.Now()}
	}
}

// credCase is one case: a server, its credentials, and the model of them.
type credCase struct {
	*frontDoor

	creds []*cred
	// retention keeps a revoked record; the server looks once an hour from
	// booted on.
	retention time.Duration
	booted    time.Time
	last      time.Time
	met       map[string]int
	// nodeTags are the tags of the nodes that joined.
	nodeTags map[types.NodeID][]int
	// beside is set in a history of the front door, which makes the auth keys
	// itself and runs no hourly job.
	beside bool
}

// credentialsStep makes, uses and ends API keys and OAuth clients between the
// other steps: the pieces of [TestRapidCredentialsEnd] in a whole world.
func (fd *frontDoor) credentialsStep() {
	fd.run.tally.steps[stepNames[stepCredentials]]++

	if fd.creds == nil {
		fd.creds = &credCase{
			frontDoor: fd,
			retention: fd.srv.cfg.Credentials.RevokedRetention,
			met:       fd.run.tally.steps,
			beside:    true,
		}
	}

	c := fd.creds
	c.widowed()

	for range rapid.IntRange(1, 4).Draw(fd.t, "credential ops") {
		if len(c.creds) == 0 {
			c.mint()

			continue
		}

		x := c.creds[uniform(fd.t, len(c.creds), "credential")]

		switch uniform(fd.t, 6, "credential op") {
		case 0:
			c.mint()
		case 1:
			c.used(x, c.lets(x, nil), c.use(x))
		case 2:
			c.end(x)
		case 3:
			c.race(x)
		case 4:
			c.gives()
		case 5:
			c.reaches()
		}
	}

	c.judge()
}

// widowed takes the credentials whose user is gone.
func (c *credCase) widowed() {
	for _, x := range c.creds {
		if _, there := c.w.Topology.User(x.user); x.user != 0 && !there {
			x.gone = true
		}
	}
}

// TestRapidCredentialsEnd holds every credential, from its creation to the
// removal of its record, to what the API says of its states: who it lets in,
// what a read shows, which lists hold it.
func TestRapidCredentialsEnd(t *testing.T) {
	line, err := pollLoopLine()
	if err != nil {
		t.Fatal(err)
	}

	run := &fdRun{
		tally: newFDTally(), loopLine: line, cells: newFDCells(), seen: map[string]bool{},
	}
	met := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		policymodel.ClockCase(t, func() {
			tb := &caseTB{T: t, rt: rt}
			defer tb.end()

			ctx, cancel := context.WithCancel(context.Background())
			tb.ctx = ctx
			tb.Cleanup(cancel)

			opts := policymodel.DrawOptions(rt)
			fd := newFrontDoor(rt, tb, run, opts)
			fd.v2 = false

			start := policymodel.Worlds().Draw(rt, "start")
			start.Topology.Nodes = nil

			c := &credCase{
				frontDoor: fd,
				retention: rapid.SampledFrom([]time.Duration{
					0, time.Minute, time.Hour, 150 * time.Minute, 24 * time.Hour,
				}).Draw(rt, "retention"),
				met:      met,
				nodeTags: map[types.NodeID][]int{},
			}

			fd.boot(opts, false, WithRevokedRetention(c.retention))

			c.booted = time.Now()
			c.last = c.booted
			// A bubble has no network.
			fd.srv.cfg.AutoUpdate.CheckClientVersions = false
			fd.srv.cfg.DERP.RefreshInterval = 0
			fd.srv.App.StartTasksForTest(tb)
			fd.begin(start)

			for i := range rapid.IntRange(1, 25).Draw(rt, "steps") {
				c.at = fmt.Sprintf("step %d", i+1)
				c.step()
				c.judge()
			}
		})
	})

	t.Log(met)
}

func (c *credCase) step() {
	if len(c.creds) == 0 {
		c.mint()

		return
	}

	x := c.creds[uniform(c.t, len(c.creds), "credential")]

	switch rapid.SampledFrom([]string{
		"mint",
		"mint",
		"use",
		"use",
		"use",
		"end",
		"end",
		"wait",
		"wait",
		"race",
		"gives",
		"gives",
		"reaches",
		"policy",
		"node",
		"user",
	}).Draw(c.t, "op") {
	case "mint":
		c.mint()
	case "use":
		if x.kind == credAuthKey && rapid.Bool().Draw(c.t, "asks for tags") {
			c.joinAsking(x)

			return
		}

		c.used(x, c.lets(x, nil), c.use(x))
	case "gives":
		c.gives()
	case "reaches":
		c.reaches()
	case "policy":
		c.owners()
	case "end":
		c.end(x)
	case "wait":
		c.wait(x)
	case "race":
		c.race(x)
	case "node":
		c.deleteNode(x)
	case "user":
		c.deleteUser()
	}
}

// call makes a request with bearer and answers the status; out takes a 2xx
// body. A real clock moves on between two requests, so this one's does.
func (c *credCase) call(bearer, method, path string, body, out any) (int, []byte) {
	defer time.Sleep(time.Millisecond) //nolint:forbidigo // synctest fake clock

	var (
		r     io.Reader
		ctype = "application/json"
	)

	switch b := body.(type) {
	case nil:
	case url.Values:
		r, ctype = strings.NewReader(b.Encode()), "application/x-www-form-urlencoded"
	default:
		j, err := json.Marshal(b)
		if err != nil {
			c.t.Fatal(err)
		}

		r = bytes.NewReader(j)
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, method, c.srv.URL+path, r)
	if err != nil {
		c.t.Fatal(err)
	}

	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	if r != nil {
		req.Header.Set("Content-Type", ctype)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()

	msg, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatal(err)
	}

	if resp.StatusCode/100 == 5 && resp.StatusCode != http.StatusNotImplemented {
		c.t.Fatalf("%s: %s %s: %d: %s", c.at, method, path, resp.StatusCode, msg)
	}

	if out != nil && resp.StatusCode/100 == 2 {
		err := json.Unmarshal(msg, out)
		if err != nil {
			c.t.Fatalf("%s: %s %s: %v: %s", c.at, method, path, err, msg)
		}
	}

	return resp.StatusCode, msg
}

// must is call as the case's own administrator, which is let in.
func (c *credCase) must(method, path string, body, out any) {
	if status, msg := c.call(c.apiKey, method, path, body, out); status/100 != 2 {
		c.t.Fatalf("%s: %s %s: %d: %s", c.at, method, path, status, msg)
	}
}

// mint makes a credential of any kind, an access token of any client.
func (c *credCase) mint() {
	c.mintOf(credKind(rapid.IntRange(0, int(credToken)).Draw(c.t, "kind")))
}

// mintOf makes a credential of the kind, or none where the case has nobody for it.
func (c *credCase) mintOf(kind credKind) {
	x := &cred{kind: kind}
	now := time.Now()
	lives := []time.Duration{
		time.Minute, time.Hour, 90 * time.Minute, 24 * time.Hour, 365 * 24 * time.Hour,
	}

	if c.beside {
		// A case of the front door lasts minutes.
		lives = append(lives, time.Second, 10*time.Second)

		if kind == credAuthKey {
			kind, x.kind = credAPIKey, credAPIKey
		}
	}

	life := rapid.SampledFrom(lives).Draw(c.t, "life")

	var made struct {
		ID     string `json:"id"`
		Prefix string `json:"prefix"`
		Key    string `json:"key"`
	}

	t, defined := c.definedTag()

	switch kind {
	case credAuthKey:
		x.expiry = now.Add(life)
		x.reusable = rapid.Bool().Draw(c.t, "reusable")
		x.ephemeral = rapid.Bool().Draw(c.t, "ephemeral")
		x.preapproved = rapid.Bool().Draw(c.t, "preapproved")
		x.about = rapid.SampledFrom([]string{"", "ci", `"Ünï" & <co>`}).
			Draw(c.t, "description")
		body := map[string]any{
			"expiry": x.expiry, "reusable": x.reusable, "ephemeral": x.ephemeral,
			"preapproved": x.preapproved, "description": x.about,
		}

		us := c.w.Topology.Users

		switch {
		case defined && (len(us) == 0 || rapid.Bool().Draw(c.t, "tagged")):
			x.tags = c.keyTagsDraw(t)
			body["tags"] = tagNames(x.tags)
		case len(us) == 0:
			return
		default:
			x.user = us[uniform(c.t, len(us), "owner")].ID
			body["userId"] = strconv.FormatUint(uint64(x.user), 10)
		}

		// Who makes the key is not who owns it.
		bearer := c.apiKey

		by := c.any("maker", func(x *cred) bool {
			return x.kind == credAPIKey && x.state(now) == "valid"
		})
		if by != nil && rapid.Bool().Draw(c.t, "made with a key of the case") {
			bearer, x.maker = by.secret, by.user
		} else {
			by = nil
		}

		status, msg := c.call(
			bearer,
			http.MethodPost,
			"/api/headscale/v0/auth-keys",
			body,
			&made,
		)
		if status/100 != 2 {
			c.t.Fatalf("%s: an auth key made by %v: %d: %s", c.at, by, status, msg)
		}

		if by != nil {
			by.sees(now)
		}
	case credAPIKey:
		x.expiry, x.scopes = now.Add(life), []string{scopeAll}
		body := map[string]any{"expiry": x.expiry}

		if us := c.w.Topology.Users; len(us) > 0 && rapid.Bool().Draw(c.t, "owned") {
			x.user = us[uniform(c.t, len(us), "owner")].ID
			body["userId"] = strconv.FormatUint(uint64(x.user), 10)
		}

		c.must(http.MethodPost, "/api/headscale/v0/api-keys", body, &made)
	case credClient:
		var tags []int
		if defined && uniform(c.t, 4, "a client without tags") > 0 {
			tags = c.keyTagsDraw(t)
		}

		c.makesClient(c.caller(), tags, rapid.Bool().Draw(c.t, "in v2"))

		return
	case credToken:
		if x := c.any(
			"client",
			func(x *cred) bool { return x.kind == credClient },
		); x != nil {
			c.used(x, c.lets(x, nil), c.use(x))
		}

		return
	}

	x.id, x.prefix, x.secret = made.ID, made.Prefix, made.Key
	x.made = statemodel.Window{From: now, To: time.Now()}
	c.creds = append(c.creds, x)
	c.met["made: "+credKinds[kind]]++
}

// any draws a credential ok accepts, nil for none.
func (c *credCase) any(label string, ok func(*cred) bool) *cred {
	var can []*cred

	for _, x := range c.creds {
		if ok(x) {
			can = append(can, x)
		}
	}

	if len(can) == 0 {
		return nil
	}

	return can[uniform(c.t, len(can), label)]
}

// credUse is what using a credential did.
type credUse struct {
	in   bool
	why  string
	node types.NodeID
	// token is what a client's secret was traded for.
	token string
	// tags are what the token holds, or those of the node; scopes the token's.
	tags   []int
	scopes []string
	at     time.Time
	client *TestClient
	// from and to are when the use began and ended.
	from, to time.Time
}

// timed does use and notes when it began and ended. Every way to use a credential
// goes through it: the judges ask for no time that a use does not have.
func timed(use func() credUse) credUse {
	from := time.Now()
	u := use()
	u.from, u.to = from, time.Now()

	return u
}

// use does with x what it is for. It draws nothing and is safe beside
// another request.
func (c *credCase) use(x *cred) credUse {
	return timed(func() credUse { return c.useOf(x) })
}

func (c *credCase) useOf(x *cred) credUse {
	switch x.kind {
	case credAuthKey:
		return c.join(x, nil)
	case credClient:
		return c.trade(x, nil, nil)
	case credAPIKey, credToken:
		// Whatever the scopes.
		status, msg := c.call(
			x.secret,
			http.MethodGet,
			"/api/headscale/v0/me",
			nil,
			nil,
		)

		return credUse{
			in:  status == http.StatusOK,
			why: strings.TrimSpace(fmt.Sprintf("%d %s", status, msg)),
		}
	}

	return credUse{}
}

// trade has client x ask for a token that holds the tags asked and may do what the scopes
// asked allow, or for none, which is all of its own.
func (c *credCase) trade(x *cred, asked []int, narrow []string) credUse {
	return timed(func() credUse { return c.tradeOf(x, asked, narrow) })
}

func (c *credCase) tradeOf(x *cred, asked []int, narrow []string) credUse {
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Scope       string `json:"scope"`
		Tags        string `json:"tags"`
	}

	form := url.Values{
		"grant_type": {"client_credentials"}, "client_secret": {x.secret},
	}
	holds, may := x.tags, x.scopes

	if len(asked) > 0 {
		form.Set("tags", strings.Join(tagNames(asked), " "))
		holds = asked
	}

	if len(narrow) > 0 {
		form.Set("scope", strings.Join(narrow, " "))
		may = narrow
	}

	at := time.Now()
	status, msg := c.call("", http.MethodPost, "/api/v2/oauth/token", form, &tok)

	if d := tokenSays(
		tok.Scope,
		tok.Tags,
		may,
		holds,
	); status == http.StatusOK &&
		d != "" {
		c.t.Fatalf("%s: %s gives a token that says %s", c.at, x, d)
	}

	return credUse{
		in:     status == http.StatusOK,
		why:    fmt.Sprintf("%d %s", status, msg),
		token:  tok.AccessToken,
		tags:   holds,
		scopes: may,
		at:     at.Add(time.Duration(tok.ExpiresIn) * time.Second),
	}
}

// join has a new machine join with auth key x, and ask for tags, or none.
func (c *credCase) join(x *cred, asks []int) credUse {
	return timed(func() credUse { return c.joinOf(x, asks) })
}

func (c *credCase) joinOf(x *cred, asks []int) credUse {
	defer time.Sleep(time.Millisecond) //nolint:forbidigo // synctest fake clock

	tc, err := TryNewClient(
		c.tb,
		c.srv,
		"joins",
		WithAuthKey(x.secret),
		WithUnknownClient(),
		WithUser(&types.User{}),
		WithoutNetmapHistory(),
		WithoutPoll(),
		WithMachineOf(&TestClient{machineKey: key.NewMachine()}),
		WithHostinfo(&tailcfg.Hostinfo{
			Hostname:     "joins",
			BackendLogID: "joins",
			RequestTags:  tagNames(asks),
		}),
	)
	if err != nil {
		return credUse{why: err.Error(), client: tc}
	}

	nv, ok := c.srv.State().GetNodeByNodeKey(tc.Persist().PrivateNodeKey.Public())
	if !ok {
		return credUse{why: "let in without a node", client: tc}
	}

	tags := make([]int, 0, nv.Tags().Len())
	for _, t := range nv.Tags().All() {
		tags = append(tags, slices.Index(policymodel.Tags, t))
	}

	return credUse{in: true, node: nv.ID(), client: tc, tags: tags}
}

// used holds a use of x in state to what the state lets in, and takes what it
// made.
func (c *credCase) used(x *cred, state string, u credUse) {
	c.met[fmt.Sprintf("used: %s, %s", credKinds[x.kind], state)]++

	if u.in != (state == "valid") {
		c.t.Fatalf(
			"%s: %s is %s, and its use is let in %t: %s",
			c.at,
			x,
			state,
			u.in,
			u.why,
		)
	}

	c.effect(x, u)
}

// effect takes what a use made.
func (c *credCase) effect(x *cred, u credUse) {
	if u.client != nil {
		u.client.cleanupOnce()
	}

	switch {
	case !u.in:
	case x.kind == credAuthKey:
		if !x.used {
			x.firstUse = statemodel.Window{From: u.from, To: u.to}
		}

		x.used = true
		x.nodes = append(x.nodes, u.node)
		c.nodeTags[u.node] = u.tags
	case x.kind == credAPIKey:
		x.seesWithin(u.from, u.to)
	case x.kind == credClient:
		c.creds = append(c.creds, &cred{
			kind: credToken, id: "of " + x.id, secret: u.token, client: x, expiry: u.at,
			tags: u.tags, scopes: u.scopes,
		})
		c.met["made: "+credKinds[credToken]]++
	}
}

// credEnd is a way to end a credential: the request, and what it makes of the
// model.
type credEnd struct {
	name, method, path string
	body               any
	do                 func(x *cred, from time.Time)
}

// ends are the ways the APIs end x.
func (c *credCase) ends(x *cred) []credEnd {
	revoke := func(x *cred, from time.Time) { x.end(from) }
	expire := func(x *cred, from time.Time) {
		// One that has ended keeps its end.
		if !x.expiry.IsZero() && !x.expiry.After(from) {
			return
		}

		x.expiry = time.Now().Add(-time.Nanosecond)
		x.expired = statemodel.Window{From: from, To: time.Now()}
	}

	if x.kind == credToken {
		return nil
	}

	out := []credEnd{{"v0 delete", http.MethodDelete, v0Path[x.kind] + x.id, nil, revoke}}

	switch x.kind {
	case credAuthKey:
		out = append(
			out,
			credEnd{
				"v2 delete",
				http.MethodDelete,
				"/api/v2/tailnet/-/keys/" + x.id,
				nil,
				revoke,
			},
			credEnd{
				"v1 expire", http.MethodPost, "/api/v1/preauthkey/expire",
				map[string]any{"id": x.id},
				expire,
			},
			// CHANGELOG: deleting an ephemeral key a node refers to revokes
			// it, and the record stays; any other key is removed.
			credEnd{
				"v1 delete", http.MethodDelete, "/api/v1/preauthkey?id=" + x.id, nil,
				func(x *cred, from time.Time) {
					kept := x.ephemeral && len(x.nodes) > 0

					// The collector takes the last node on either side of it.
					if c.collected(x) {
						status, _ := c.call(
							c.apiKey,
							http.MethodGet,
							v0Path[x.kind]+x.id,
							nil,
							nil,
						)
						kept = status == http.StatusOK
					}

					if kept {
						x.end(from)
					} else {
						x.gone = true
					}
				},
			},
		)
	case credAPIKey:
		out = append(
			out,
			credEnd{
				"v1 expire", http.MethodPost, "/api/v1/apikey/expire",
				map[string]any{"id": x.id},
				expire,
			},
			credEnd{
				"v1 delete", http.MethodDelete, "/api/v1/apikey/" + x.prefix, nil,
				func(x *cred, _ time.Time) { x.gone = true },
			},
		)
	case credClient, credToken:
	}

	return out
}

// end ends x, as the administrator or with a credential of the case, x itself
// too ("a key can revoke itself").
func (c *credCase) end(x *cred) {
	ends := c.ends(x)
	if len(ends) == 0 {
		return
	}

	e := ends[uniform(c.t, len(ends), "end")]
	bearer, by := c.apiKey, (*cred)(nil)

	if rapid.IntRange(0, 2).Draw(c.t, "ended by a credential") == 2 {
		by = c.any("by", func(x *cred) bool {
			return x.kind == credAPIKey ||
				x.kind == credToken && strings.HasPrefix(e.name, "v0")
		})
		if by != nil {
			bearer = by.secret
		}
	}

	from := time.Now()
	status, msg := c.call(bearer, e.method, e.path, e.body, nil)

	want := http.StatusOK

	switch {
	case by != nil && by.state(from) != "valid":
		want = http.StatusUnauthorized
	case by != nil && !grants(by.scopes, credScope[x.kind]):
		want = http.StatusForbidden
	case x.gone:
		want = http.StatusNotFound
	}

	if status != want && (want != http.StatusOK || status/100 != 2) {
		c.t.Fatalf(
			"%s: %s of %s by %v: %d, not %d: %s",
			c.at,
			e.name,
			x,
			by,
			status,
			want,
			msg,
		)
	}

	if by != nil && by.kind == credAPIKey && want != http.StatusUnauthorized {
		by.sees(from)
	}

	c.met[fmt.Sprintf("ended: %s, %s: %d", credKinds[x.kind], e.name, want)]++

	if want == http.StatusOK {
		e.do(x, from)
	}
}

// wait moves the clock: to just before, at or after a time that matters to x,
// or by a while.
func (c *credCase) wait(x *cred) {
	var marks []time.Time
	if !x.expiry.IsZero() {
		marks = append(marks, x.expiry)
	}

	if x.isRevoked() && c.retention > 0 {
		marks = append(
			marks,
			x.revoked[1].Add(c.retention),
			x.revoked[1].Add(c.retention+time.Hour),
		)
	}

	d := rapid.SampledFrom([]time.Duration{
		time.Second, 10 * time.Minute, time.Hour, 3 * time.Hour,
	}).Draw(c.t, "a while")

	if len(marks) > 0 && rapid.Bool().Draw(c.t, "to a mark") {
		d = time.Until(
			marks[uniform(c.t, len(marks), "mark")],
		) + rapid.SampledFrom([]time.Duration{
			-time.Second, 0, time.Millisecond, time.Second, time.Minute,
		}).
			Draw(c.t, "off the mark")
	}

	// The tasks look every few seconds: a year of them is too many to run.
	if d > 0 && d < 72*time.Hour {
		time.Sleep(d) //nolint:forbidigo // synctest fake clock
	}

	c.met["waited"]++
}

// race uses x while it is ended, or used by another machine. Each answer must
// be one an order gives: the end always lands, and a use is let in only if the
// credential was valid before it; two uses of a single-use key, one.
func (c *credCase) race(x *cred) {
	state := c.lets(x, nil)
	from := time.Now()

	var uses [2]credUse

	if ends := c.ends(x); len(ends) > 0 && rapid.Bool().Draw(c.t, "use beside an end") {
		e := ends[uniform(c.t, len(ends), "end")]

		var (
			status              int
			used, ended         atomic.Bool
			usedFirst, endFirst bool
		)

		ops := []func(){
			func() {
				endFirst = ended.Load()
				uses[0] = c.use(x)

				used.Store(true)
			},
			func() {
				usedFirst = used.Load()
				status, _ = c.call(c.apiKey, e.method, e.path, e.body, nil)

				ended.Store(true)
			},
		}
		if rapid.Bool().Draw(c.t, "end leads") {
			slices.Reverse(ops)
		}

		c.concurrently(c.at+": use × "+e.name, nil, ops...)

		if (status/100 == 2) == x.gone {
			c.t.Fatalf("%s: %s of %s beside its use: %d", c.at, e.name, x, status)
		}

		// An answer the one had before the other was asked orders them.
		if uses[0].in && (state != "valid" || endFirst) ||
			!uses[0].in && state == "valid" && usedFirst {
			c.t.Fatalf(
				"%s: %s was %s, and its use beside its %s (answered before %t, after %t) is let in %t: %s",
				c.at,
				x,
				state,
				e.name,
				endFirst,
				usedFirst,
				uses[0].in,
				uses[0].why,
			)
		}

		c.met[fmt.Sprintf(
			"raced: %s, %s × use, let in %t",
			credKinds[x.kind],
			e.name,
			uses[0].in,
		)]++

		// A removal of the key a node joined with first leaves it none; the
		// record of an ephemeral one stays only when the node came first.
		c.effect(x, uses[0])

		if status/100 == 2 {
			e.do(x, from)
		}

		return
	}

	c.concurrently(c.at+": use × use", nil,
		func() { uses[0] = c.use(x) },
		func() { uses[1] = c.use(x) },
	)

	in := 0

	for _, u := range uses {
		if u.in {
			in++
		}
	}

	want := 0
	if state == "valid" {
		want = 2
		if x.kind == credAuthKey && !x.reusable {
			want = 1
		}
	}

	if in != want {
		c.t.Fatalf(
			"%s: %s is %s, and of two uses at once %d are let in, not %d: %s; %s",
			c.at,
			x,
			state,
			in,
			want,
			uses[0].why,
			uses[1].why,
		)
	}

	c.met[fmt.Sprintf("raced: %s, use × use, %d let in", credKinds[x.kind], in)]++

	for _, u := range uses {
		c.effect(x, u)
	}
}

// deleteNode deletes a node that joined with x, which no longer keeps its
// record.
func (c *credCase) deleteNode(x *cred) {
	// The collector may be at a node whose time came at this very instant.
	synctest.Wait()
	c.collected(x)

	if len(x.nodes) == 0 {
		return
	}

	i := uniform(c.t, len(x.nodes), "node")
	c.must(
		http.MethodDelete,
		fmt.Sprintf("/api/headscale/v0/nodes/%d", x.nodes[i]),
		nil,
		nil,
	)
	x.nodes = slices.Delete(x.nodes, i, i+1)
	x.freed = [2]time.Time{c.last, time.Now()}
	c.met["node deleted"]++
}

// deleteUser deletes a user no node is left of; its own keys go with it, and
// tagged keys, clients and what nobody owns stay.
func (c *credCase) deleteUser() {
	us := c.w.Topology.Users
	if len(us) < 2 {
		return
	}

	u := us[uniform(c.t, len(us), "deleted user")]

	for _, x := range c.creds {
		if x.user == u.ID && len(x.nodes) > 0 {
			return
		}
	}

	c.must(http.MethodDelete, fmt.Sprintf("/api/headscale/v0/users/%d", u.ID), nil, nil)

	c.w.Topology.Users = slices.DeleteFunc(
		slices.Clone(us),
		func(o policymodel.User) bool { return o.ID == u.ID },
	)

	for _, x := range c.creds {
		if x.user == u.ID {
			x.gone = true
		}

		if x.maker == u.ID {
			x.maker = 0
		}
	}

	c.met["user deleted"]++
}

// credSlack is how far the server's clock reads may lie from the case's: each
// request moves the clock a millisecond.
const credSlack = 100 * time.Millisecond

// removed says of a revoked record whether the hourly job has taken it by
// now: must it be gone, and may it be.
func (c *credCase) removed(x *cred, now time.Time) (bool, bool) {
	if !x.isRevoked() || c.retention <= 0 || len(x.nodes) > 0 || c.beside {
		return false, false
	}

	must, may := false, false
	from, to := x.revoked[0].Add(c.retention), x.revoked[1].Add(c.retention)

	if x.freed[0].After(from) {
		from = x.freed[0]
	}

	if x.freed[1].After(to) {
		to = x.freed[1]
	}

	// Only a run since the last look can have taken a record seen then.
	for tick := c.booted.Add(time.Hour); tick.Before(now.Add(credSlack)); tick = tick.Add(time.Hour) {
		if tick.Before(c.last.Add(-credSlack)) {
			continue
		}

		must = must || tick.Add(credSlack).Before(now) &&
			tick.After(c.last.Add(credSlack)) &&
			to.Add(credSlack).Before(tick)
		may = may || from.Add(-credSlack).Before(tick)
	}

	return must, may
}

// v0Cred is what v0 shows of any of the credentials.
type v0Cred struct {
	ID      string          `json:"id"`
	State   string          `json:"state"`
	Used    bool            `json:"used"`
	Expiry  *time.Time      `json:"expiry"`
	Revoked *time.Time      `json:"revoked"`
	Removal json.RawMessage `json:"removal"`
}

// judge reads every credential, and the lists that hold it.
func (c *credCase) judge() {
	first := time.Now()

	c.widowed()

	for _, x := range c.creds {
		c.collected(x)

		if x.kind != credToken && !x.gone {
			c.judgeRecord(x)
		}
	}

	c.last = first
	c.judgeLists()
}

// collected takes from x the nodes the collector took, which are the ephemeral
// ones; the front door judges when it may. It reports whether the last went. It
// asks the database, as every answer about a credential does: memory shows a node
// a moment longer.
func (c *credCase) collected(x *cred) bool {
	held := len(x.nodes)
	if x.ephemeral {
		x.nodes = slices.DeleteFunc(x.nodes, func(id types.NodeID) bool {
			nodes, err := c.srv.State().DB().ListNodes(id)
			if err != nil {
				c.t.Fatalf("%s: n%d in the database: %v", c.at, id, err)
			}

			return len(nodes) == 0
		})
	}

	if len(x.nodes) < held {
		x.freed = [2]time.Time{c.last, time.Now()}
	}

	return held > 0 && len(x.nodes) == 0
}

func (c *credCase) judgeRecord(x *cred) {
	var got v0Cred

	// Each request moves the clock, and a state may turn at any instant.
	now := time.Now()

	status, msg := c.call(c.apiKey, http.MethodGet, v0Path[x.kind]+x.id, nil, &got)

	// The collector took its last node on either side of the answer.
	if c.collected(x) {
		got, now = v0Cred{}, time.Now()
		status, msg = c.call(c.apiKey, http.MethodGet, v0Path[x.kind]+x.id, nil, &got)
	}

	must, may := c.removed(x, now)

	switch {
	case status == http.StatusNotFound && may:
		x.gone = true
		c.met["removed: "+credKinds[x.kind]]++

		return
	case status != http.StatusOK || must:
		c.t.Fatalf(
			"%s: %s, revoked at %s and kept %s, must be removed %t, may %t: %d %s",
			c.at,
			x,
			x.revoked[1],
			c.retention,
			must,
			may,
			status,
			msg,
		)
	}

	want := x.state(now)
	// A client has no state: its record says when it was revoked.
	if x.kind == credClient {
		got.State = "valid"
		if got.Revoked != nil {
			got.State = "revoked"
		}
	}

	if got.State != want {
		c.t.Fatalf("%s: %s is %s, and v0 says %s: %s", c.at, x, want, got.State, msg)
	}

	if got.Used != x.used {
		c.t.Fatalf("%s: %s: used %t, and v0 says %s", c.at, x, x.used, msg)
	}

	if x.isRevoked() != (got.Revoked != nil) {
		c.t.Fatalf("%s: %s: revoked %t, and v0 says %s", c.at, x, x.isRevoked(), msg)
	}

	if x.isRevoked() && (got.Revoked.Before(x.revoked[0].Add(-credSlack)) ||
		got.Revoked.After(x.revoked[1].Add(credSlack))) {
		c.t.Fatalf("%s: %s was revoked by %s, and v0 says %s", c.at, x, x.revoked[1], msg)
	}

	// "When the server removes the revoked record; null while it is kept".
	var removal *time.Time

	err := json.Unmarshal(got.Removal, &removal)
	if err != nil {
		c.t.Fatalf("%s: %s: removal: %v: %s", c.at, x, err, msg)
	}

	c.judgeFields(x, msg, now)

	goes := x.isRevoked() && c.retention > 0 && len(x.nodes) == 0
	if goes != (removal != nil) || goes && !removal.Equal(got.Revoked.Add(c.retention)) {
		c.t.Fatalf(
			"%s: %s goes %t, %s after its end, and v0 says %s",
			c.at,
			x,
			goes,
			c.retention,
			msg,
		)
	}
}

// lastSeenEvery is how often a use of an API key is recorded: "a use within a
// minute of the last is not written" (v0 APIKey.lastSeen).
const lastSeenEvery = time.Minute

// sees notes a use of the API key x from from to now.
func (x *cred) sees(from time.Time) { x.seesWithin(from, time.Now()) }

func (x *cred) seesWithin(from, to time.Time) {
	use := statemodel.Window{From: from, To: to}
	if len(x.seen) == 0 {
		x.seen = []statemodel.Window{use}

		return
	}

	var may []statemodel.Window

	for _, last := range x.seen {
		if from.Sub(last.To) < lastSeenEvery {
			may = append(may, last)
		}

		if to.Sub(last.From) >= lastSeenEvery && !slices.Contains(may, use) {
			may = append(may, use)
		}
	}

	x.seen = may
}

// credWant is what v0 and v1 are to say of an API key, asked at asked.
type credWant struct {
	*cred

	owner *apiv0.Owner
	// by is who made an OAuth client, nil for nobody who is still there.
	by    *policymodel.User
	asked time.Time
	kept  time.Duration
}

func (w credWant) revokedIn() statemodel.Window {
	return statemodel.Window{From: w.revoked[0], To: w.revoked[1]}
}

// ended is how have the times of the end and of the removal of the record differ, or "".
func (w credWant) ended(revoked, removal *time.Time) string {
	if !w.isRevoked() {
		return join(
			sameJSON("revoked", revoked, nil),
			sameJSON("removal", removal, nil),
		)
	}

	d := within("revoked", revoked, w.revokedIn())
	if w.kept == 0 || revoked == nil {
		return join(d, sameJSON("removal", removal, nil))
	}

	return join(d, sameJSON("removal", removal, fdMicro(revoked.Add(w.kept))))
}

// lastSeen is how have differs from the uses, or "".
func (w credWant) lastSeen(have *time.Time) string {
	if len(w.seen) == 0 && have == nil || slices.ContainsFunc(
		w.seen, func(s statemodel.Window) bool { return within("", have, s) == "" },
	) {
		return ""
	}

	return fmt.Sprintf("lastSeen %v, the model %v", have, w.seen)
}

// expires is how have differs from when the key expires, or "".
func (w credWant) expires(have *time.Time) string {
	if !w.expired.From.IsZero() {
		return within("expiry", have, w.expired)
	}

	return sameJSON("expiry", have, fdMicro(w.expiry))
}

var v0APIKeyFields = statemodel.Fields[*apiv0.APIKey, credWant]{
	Rules: []statemodel.Rule[*apiv0.APIKey, credWant]{
		{
			Fields: []string{"ID", "Prefix"},
			Diff: func(a *apiv0.APIKey, w credWant) string {
				return join(
					sameJSON("id", a.ID, w.id),
					sameJSON("prefix", a.Prefix, w.prefix),
				)
			},
		},
		{
			Fields: []string{"Owner"},
			Diff: func(a *apiv0.APIKey, w credWant) string {
				if w.owner == nil {
					return sameJSON("owner", a.Owner, nil)
				}

				return sameJSON("owner", a.Owner, w.owner)
			},
		},
		{
			Fields: []string{"State"},
			Diff: func(a *apiv0.APIKey, w credWant) string {
				return sameJSON("state", a.State, w.state(w.asked))
			},
		},
		{
			Fields: []string{"Expiry"},
			Diff:   func(a *apiv0.APIKey, w credWant) string { return w.expires(a.Expiry) },
		},
		{
			Fields: []string{"Created"},
			Diff: func(a *apiv0.APIKey, w credWant) string {
				return within("created", a.Created, w.made)
			},
		},
		{
			Fields: []string{"LastSeen"},
			Diff:   func(a *apiv0.APIKey, w credWant) string { return w.lastSeen(a.LastSeen) },
		},
		{
			Fields: []string{"Revoked", "Removal"},
			Diff: func(a *apiv0.APIKey, w credWant) string {
				return w.ended(a.Revoked, a.Removal)
			},
		},
	},
}

// judgeFields holds every field of msg, v0's record of x asked for at now.
func (c *credCase) judgeFields(x *cred, msg []byte, now time.Time) {
	own, _ := c.w.Topology.User(x.user)

	// Whether the judges look at every field is asked once a run, and of a
	// record the present is no right answer for.
	asks := !c.run.seen[credKinds[x.kind]] &&
		!slices.ContainsFunc(
			append(
				[]statemodel.Window{
					x.made, x.firstUse, x.expired, {To: x.revoked[1]},
				},
				x.seen...,
			),
			func(w statemodel.Window) bool { return !w.To.Before(now) },
		)

	var (
		d     string
		blind []string
	)

	switch x.kind {
	case credAPIKey:
		var a apiv0.APIKey

		err := json.Unmarshal(msg, &a)
		if err != nil {
			c.t.Fatalf("%s: %s: %v: %s", c.at, x, err, msg)
		}

		want := c.apiKeyWant(x, now)
		d = v0APIKeyFields.Diff(&a, want)

		if asks {
			blind = v0APIKeyFields.Blind(&a, want, now)
		}
	case credAuthKey:
		var a apiv0.AuthKey

		err := json.Unmarshal(msg, &a)
		if err != nil {
			c.t.Fatalf("%s: %s: %v: %s", c.at, x, err, msg)
		}

		want := apiKey{
			id: x.id, own: own, about: x.about, asked: now, expired: x.expired,
			referred: len(x.nodes) > 0, kept: c.retention,
			k: &fdKey{
				secret: x.secret, reusable: x.reusable, ephemeral: x.ephemeral,
				preapproved: x.preapproved, used: x.used, expiry: x.expiry, made: x.made,
				firstUse: x.firstUse, tags: x.tags, token: x.byToken,
				revoked: statemodel.Window{From: x.revoked[0], To: x.revoked[1]},
			},
		}
		if by, ok := c.w.Topology.User(x.maker); ok && x.maker != 0 {
			want.by = &apiv0.UserReference{
				ID: strconv.FormatUint(uint64(by.ID), 10), LoginName: loginName(by),
			}
		}

		d = apiKeyFields.Diff(&a, want)

		if asks {
			blind = apiKeyFields.Blind(&a, want, now)
		}
	case credClient:
		var a apiv0.OAuthClient

		err := json.Unmarshal(msg, &a)
		if err != nil {
			c.t.Fatalf("%s: %s: %v: %s", c.at, x, err, msg)
		}

		want := c.clientWant(x, now)
		d = v0ClientFields.Diff(&a, want)

		if asks {
			blind = v0ClientFields.Blind(&a, want, now)
		}

		c.judgeV2Client(x)
	case credToken:
		return
	}

	if d != "" {
		c.t.Fatalf("%s: v0 answers %s: %s", c.at, x, d)
	}

	if asks {
		c.sees(credKinds[x.kind], blind)
	}
}

// apiKeyWant is what the API key x is held to at now.
func (c *credCase) apiKeyWant(x *cred, now time.Time) credWant {
	want := credWant{cred: x, asked: now, kept: c.retention}

	if u, ok := c.w.Topology.User(x.user); ok && x.user != 0 {
		o := wantOwner(nil, u)
		want.owner = &apiv0.Owner{User: o.User, Tags: []string{}}
	}

	return want
}

// judgeV1APIKeys holds v1's list of API keys to the model.
func (c *credCase) judgeV1APIKeys() {
	var page struct {
		APIKeys []apiv1.ApiKey `json:"apiKeys"`
	}

	now := time.Now()

	c.must(http.MethodGet, "/api/v1/apikey", nil, &page)

	for _, a := range page.APIKeys {
		i := slices.IndexFunc(c.creds, func(x *cred) bool {
			return x.kind == credAPIKey && x.id == a.ID
		})
		if i < 0 {
			continue
		}

		w := c.apiKeyWant(c.creds[i], now)

		d := join(
			w.expires(a.Expiration),
			within("createdAt", a.CreatedAt, w.made),
			w.lastSeen(a.LastSeen),
		)
		if !strings.Contains(a.Prefix, w.prefix) {
			d = join(d, fmt.Sprintf("prefix %q without %q", a.Prefix, w.prefix))
		}

		if d != "" {
			c.t.Fatalf("%s: v1 answers %s: %s", c.at, w.cred, d)
		}

		c.met["v1 API keys read"]++
	}
}

// judgeLists holds the lists to the model: v0's hold every record, v2's the
// auth keys that work ("No listing holds a spent, expired or revoked key").
func (c *credCase) judgeLists() {
	c.judgeV1APIKeys()

	for _, kind := range []credKind{credAuthKey, credAPIKey, credClient} {
		// The front door judges its auth keys, and makes clients of its own.
		if c.beside && kind != credAPIKey {
			continue
		}

		list := strings.Trim(strings.TrimPrefix(v0Path[kind], "/api/headscale/v0"), "/")
		all := c.pages(c.at, list, func(path string, out any) {
			c.must(http.MethodGet, path, nil, out)
		})

		var page map[string][]v0Cred

		err := json.Unmarshal(all, &page)
		if err != nil {
			c.t.Fatalf("%s: v0 lists %ss: %v", c.at, credKinds[kind], err)
		}

		c.sameIDs(
			"v0",
			kind,
			page[credLists[kind]],
			func(x *cred) bool { return !x.gone },
		)
	}

	if c.beside {
		return
	}

	var page struct {
		Keys []v0Cred `json:"keys"`
	}

	now := time.Now()

	c.must(http.MethodGet, "/api/v2/tailnet/-/keys?all=true", nil, &page)

	// The list holds OAuth clients too, which it names by their own IDs.
	page.Keys = slices.DeleteFunc(page.Keys, func(k v0Cred) bool {
		return !slices.ContainsFunc(
			c.creds,
			func(x *cred) bool { return x.kind == credAuthKey && x.id == k.ID },
		)
	})
	c.sameIDs(
		"v2",
		credAuthKey,
		page.Keys,
		func(x *cred) bool { return x.state(now) == "valid" },
	)
}

func (c *credCase) sameIDs(
	api string,
	kind credKind,
	rows []v0Cred,
	in func(*cred) bool,
) {
	var got, want []string

	for _, r := range rows {
		got = append(got, r.ID)
	}

	for _, x := range c.creds {
		if x.kind == kind && in(x) {
			want = append(want, x.id)
		}
	}

	slices.Sort(got)
	slices.Sort(want)

	// The case's own API key is the first made.
	if kind == credAPIKey {
		got = slices.DeleteFunc(got, func(id string) bool { return id == c.ownKey() })
	}

	if !slices.Equal(got, want) {
		c.t.Fatalf(
			"%s: %s lists the %ss %v, not %v",
			c.at,
			api,
			credKinds[kind],
			got,
			want,
		)
	}
}

// ownKey is the ID of the key the case itself uses.
func (c *credCase) ownKey() string {
	k, err := c.srv.State().AuthenticateAPIKey(c.apiKey)
	if err != nil {
		c.t.Fatalf("%s: the case's own API key: %v", c.at, err)
	}

	return strconv.FormatUint(k.ID, 10)
}
