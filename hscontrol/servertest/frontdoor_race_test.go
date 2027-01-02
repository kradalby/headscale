package servertest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"tailscale.com/types/key"
)

// fdReadKind is a GET of nodes on one API version: a list, or one node.
type fdReadKind struct {
	name, path string
	// one reads the node alone; list is the JSON key of the list.
	one  bool
	list string
	// expiry is the JSON key of a node's expiry; off, of the switch that
	// turns it off where the expiry shows beside it.
	expiry, off string
	v2          bool
}

var fdReads = []fdReadKind{
	{
		name:   "v0 list",
		path:   "/api/headscale/v0/nodes?pageSize=1000",
		list:   "nodes",
		expiry: "expiry",
	},
	{
		name:   "v0 node",
		path:   "/api/headscale/v0/nodes/%d",
		one:    true,
		expiry: "expiry",
	},
	{
		name:   "v1 list",
		path:   "/api/v1/node",
		list:   "nodes",
		expiry: "expiry",
	},
	{
		name:   "v1 node",
		path:   "/api/v1/node/%d",
		one:    true,
		list:   "node",
		expiry: "expiry",
	},
	{
		name:   "v2 list",
		path:   "/api/v2/tailnet/-/devices",
		list:   "devices",
		expiry: "expires",
		off:    "keyExpiryDisabled",
		v2:     true,
	},
	{
		name:   "v2 device",
		path:   "/api/v2/device/%d",
		one:    true,
		expiry: "expires",
		off:    "keyExpiryDisabled",
		v2:     true,
	},
}

// tells reports whether kind shows what o did to each node, also while o is under way. v1
// knows no approval, and v0 waits for the end of a user.
func (kind fdReadKind) tells(o *op) bool {
	return !kind.one && (o.name != fdDecision || !strings.HasPrefix(kind.name, "v1")) &&
		(o.name != fdUserEndsNodes || !strings.HasPrefix(kind.name, "v0"))
}

// fdRead is what one read showed: what it said of each node listed; for a read
// of one node, of that node or none.
type fdRead struct {
	kind  fdReadKind
	id    types.NodeID
	at    time.Time
	nodes map[types.NodeID]fdShown
}

// fdShown is what an API says of a node that a write may change, by what it is
// about; an API that does not say something leaves it out.
type fdShown map[string]string

// ownedByTags is the owner of a node its tags own.
func ownedByTags(tags []string) string {
	return "tags " + strings.Join(slices.Sorted(slices.Values(tags)), " ")
}

// shownBy reads what row, a node as kind has it, says.
func (kind fdReadKind) shownBy(row map[string]any, domain string) fdShown {
	texts := func(v any) []string {
		list, _ := v.([]any)
		out := make([]string, 0, len(list))

		for _, e := range list {
			out = append(out, fmt.Sprint(e))
		}

		return slices.Sorted(slices.Values(out))
	}

	s := fdShown{"node key": fmt.Sprint(row["nodeKey"])}

	switch version, _, _ := strings.Cut(kind.name, " "); version {
	case "v0":
		s["name"] = fmt.Sprint(row["name"])
		s["approved"] = fmt.Sprint(row["approved"])
		s["ephemeral"] = fmt.Sprint(row["ephemeral"])
		s["method"] = fmt.Sprint(row["registerMethod"])
		s["enabled"] = fmt.Sprint(texts(row["enabledRoutes"]))
		s["announced"] = fmt.Sprint(texts(row["advertisedRoutes"]))

		owner, _ := row["owner"].(map[string]any)
		if user, ok := owner["user"].(map[string]any); ok {
			s["owner"] = fmt.Sprintf("user %v %v", user["id"], user["name"])
		} else {
			s["owner"] = ownedByTags(texts(owner["tags"]))
		}
	case "v1":
		s["name"] = fmt.Sprint(row["givenName"])
		s["ephemeral"] = fmt.Sprint(row["ephemeral"])
		s["method"] = map[string]string{
			"REGISTER_METHOD_AUTH_KEY": "authKey", "REGISTER_METHOD_OIDC": "oidc",
			"REGISTER_METHOD_CLI": "cli",
		}[fmt.Sprint(row["registerMethod"])]
		s["enabled"] = fmt.Sprint(texts(row["approvedRoutes"]))
		s["announced"] = fmt.Sprint(texts(row["availableRoutes"]))

		user, _ := row["user"].(map[string]any)
		s["owner"] = fmt.Sprintf("user %v %v", user["id"], user["name"])

		if tags := texts(row["tags"]); len(tags) > 0 {
			s["owner"] = ownedByTags(tags)
		}
	case "v2":
		s["name"] = fmt.Sprint(row["name"])
		if domain != "" {
			s["name"] = strings.TrimSuffix(s["name"], "."+domain)
		}

		s["approved"] = fmt.Sprint(row["authorized"])
		s["ephemeral"] = fmt.Sprint(row["isEphemeral"])
		s["key expiry off"] = fmt.Sprint(row["keyExpiryDisabled"])
		s["login name"] = fmt.Sprint(row["user"])

		// Left out unless asked for (`?fields=all`), and when there are none.
		for what, field := range map[string]string{
			"enabled": "enabledRoutes", "announced": "advertisedRoutes",
		} {
			if v, said := row[field]; said {
				s[what] = fmt.Sprint(texts(v))
			}
		}

		if tags := texts(row["tags"]); len(tags) > 0 {
			s["owner"] = ownedByTags(tags)
			delete(s, "login name")
		}
	}

	return s
}

// shows is what the model has of node n, asked at at, in the words of
// [fdReadKind.shownBy].
func (fd *frontDoor) shows(n policymodel.Node, at time.Time) fdShown {
	nd := fd.nodes[n.ID]

	routes := func(rs []int) string {
		out := make([]string, 0, len(rs))
		for _, r := range rs {
			out = append(out, policymodel.Prefixes[r].String())
		}

		return fmt.Sprint(slices.Sorted(slices.Values(out)))
	}

	s := fdShown{
		"name":           nd.name,
		"approved":       strconv.FormatBool(!n.Pending),
		"ephemeral":      strconv.FormatBool(nd.Ephemeral),
		"key expiry off": strconv.FormatBool(nd.life.NoExpiry),
		"enabled":        routes(n.Approved),
		"announced":      routes(n.Announced),
		"method":         nd.Method,
		"expired":        strconv.FormatBool(n.Expired || n.Due(at)),
	}

	if nd.Method == util.RegisterMethodAuthKey {
		s["method"] = "authKey"
	}

	// A login that was told nothing took the node under a key nobody knows.
	if !nd.unknownKey {
		s["node key"] = fd.keys[n.ID].node.String()
	}

	if n.Tagged() {
		s["owner"] = ownedByTags(tagNames(n.Tags))
	} else {
		u, _ := fd.w.Topology.User(n.User)
		s["owner"] = fmt.Sprintf("user %d %s", u.ID, u.Name)
		s["login name"] = loginName(u)
	}

	return s
}

// readDiffers is how r differs from this model, or "". collected are the nodes
// the collector took meanwhile, which a read may show or not.
func (fd *frontDoor) readDiffers(r *fdRead, collected map[types.NodeID]bool) string {
	left := maps.Clone(r.nodes)

	for _, n := range fd.w.Topology.Nodes {
		if r.kind.one && n.ID != r.id {
			continue
		}

		have, shown := left[n.ID]
		delete(left, n.ID)

		if !shown {
			if collected[n.ID] {
				continue
			}

			return fmt.Sprintf("%s shows no n%d", r.kind.name, n.ID)
		}

		want := fd.shows(n, r.at)
		for _, what := range slices.Sorted(maps.Keys(have)) {
			if what == "node key" && fd.nodes[n.ID].madeKey && !fd.anyKey(have[what]) {
				continue
			}

			if w, said := want[what]; said && have[what] != w {
				return fmt.Sprintf(
					"%s shows n%d with %s %s, not %s",
					r.kind.name,
					n.ID,
					what,
					have[what],
					w,
				)
			}
		}
	}

	for id := range left {
		return fmt.Sprintf("%s shows n%d", r.kind.name, id)
	}

	return ""
}

// anyKey reports whether a node of this model has the node key that k says, or a client
// ever sent it.
func (fd *frontDoor) anyKey(k string) bool {
	var sent key.NodePublic

	err := sent.UnmarshalText([]byte(k))
	if err != nil {
		return true
	}

	for tc := range fd.racers {
		if slices.ContainsFunc(
			tc.RegisterAttempts(),
			func(r testcapture.RegisterAttempt) bool { return r.NodeKey == sent.ShortString() },
		) {
			return true
		}
	}

	return slices.ContainsFunc(fd.w.Topology.Nodes, func(n policymodel.Node) bool {
		return fd.keys[n.ID].node.String() == k
	})
}

// read GETs kind; a read of one node reads id.
func (fd *frontDoor) read(kind fdReadKind, id types.NodeID) (fdRead, error) {
	path := kind.path
	if kind.one {
		path = fmt.Sprintf(path, id)
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fd.srv.URL+path, nil)
	if err != nil {
		fd.t.Fatalf("%s: %v", kind.name, err)
	}

	bearer := fd.apiKey
	if kind.v2 {
		// One that races has it from its draw.
		if !fd.racing {
			fd.v2Token()
		}

		bearer = fd.v2token.access
	}

	req.Header.Set("Authorization", "Bearer "+bearer)

	resp, err := fd.http.Do(req)
	if err != nil {
		return fdRead{}, err
	}
	defer resp.Body.Close()

	msg, err := io.ReadAll(resp.Body)
	if err != nil {
		return fdRead{}, err
	}

	domain := ""
	if fd.magicDNS {
		domain = fdBaseDomain
	}

	now := time.Now()
	out := fdRead{kind: kind, id: id, at: now, nodes: map[types.NodeID]fdShown{}}

	err = fd.answer(http.MethodGet, path, resp.StatusCode, msg)

	switch {
	case kind.one && refused(err) && resp.StatusCode == http.StatusNotFound:
		return out, nil
	case fd.racing && fd.faults != nil && fd.faults.unread.Load() &&
		(resp.StatusCode/100 == 5 || errors.Is(err, errReadFails)):
		return fdRead{}, err
	case err != nil:
		fd.t.Fatalf("%s: a read is refused: %v", kind.name, err)
	}

	var rows []map[string]any

	switch {
	case kind.one && kind.list != "":
		var body map[string]map[string]any

		err = json.Unmarshal(msg, &body)
		rows = []map[string]any{body[kind.list]}
	case kind.one:
		var body map[string]any

		err = json.Unmarshal(msg, &body)
		rows = []map[string]any{body}
	default:
		var body map[string][]map[string]any

		err = json.Unmarshal(msg, &body)
		rows = body[kind.list]
	}

	if err != nil {
		fd.t.Fatalf("%s: %v: %s", kind.name, err, msg)
	}

	for _, row := range rows {
		s, _ := row["id"].(string)

		nid, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			fd.t.Fatalf("%s: a node's id %q: %v", kind.name, s, err)
		}

		if _, dup := out.nodes[types.NodeID(nid)]; dup {
			fd.t.Fatalf("%s lists n%d twice: %s", kind.name, nid, msg)
		}

		expired := false

		if e, ok := row[kind.expiry].(string); ok && row[kind.off] != true {
			t, err := time.Parse(time.RFC3339Nano, e)
			if err != nil {
				fd.t.Fatalf("%s: n%d's expiry %q: %v", kind.name, nid, e, err)
			}

			expired = !t.After(now)
		}

		shown := kind.shownBy(row, domain)
		shown["expired"] = strconv.FormatBool(expired)
		out.nodes[types.NodeID(nid)] = shown
	}

	return out, nil
}

// A race left 10.0.0.0/24's routers expired or waiting for approval: the
// admin's expiry of an expired router with a live session made it, at the
// write's instant, the oldest available one, and its deletion then handed
// the route to the lowest healthy router. The history saw neither commit,
// so the route is the history's to say; a waiting device serves none.
func TestStrandWaitingDeviceServesNoRoute(t *testing.T) {
	r := slices.Index(policymodel.Prefixes, netip.MustParsePrefix("10.0.0.0/24"))
	router := func(id types.NodeID) policymodel.Node {
		return policymodel.Node{ID: id, Announced: []int{r}, Approved: []int{r}}
	}

	expired, waiting := router(2), router(4)
	expired.Expired, expired.Offline = true, true
	waiting.Pending = true

	fd := &frontDoor{unheld: map[netip.Prefix]bool{}}
	fd.w.Topology.Nodes = []policymodel.Node{expired, waiting}

	fd.strand()

	if !fd.unheld[policymodel.Prefixes[r]] {
		t.Fatalf("10.0.0.0/24 judged with no router able to take it: %v", fd.unheld)
	}
}

// TestAReadMayShowTheKeyTheServerMade: the node key that the server gives a node whose
// key a login took is not told to the model, so a read may show one that no node has,
// and none that another has.
func TestAReadMayShowTheKeyTheServerMade(t *testing.T) {
	const id, other types.NodeID = 7, 8

	own, others := key.NewNode().Public(), key.NewNode().Public()

	for _, tt := range []struct {
		name   string
		made   bool
		shown  key.NodePublic
		differ bool
	}{
		{"its own", false, own, false},
		{"one that nobody has", false, key.NewNode().Public(), true},
		{"the one the server made", true, key.NewNode().Public(), false},
		{"another node's", true, others, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fd := &frontDoor{
				keys: map[types.NodeID]fdKeys{id: {node: own}, other: {node: others}},
				nodes: map[types.NodeID]*fdNode{
					id:    {madeKey: tt.made},
					other: {},
				},
			}
			fd.w.Topology.Nodes = []policymodel.Node{{ID: id}, {ID: other}}

			r := &fdRead{id: id, nodes: map[types.NodeID]fdShown{
				id: {"node key": tt.shown.String()},
			}}
			r.kind.one = true

			assert.Equal(t, tt.differ, fd.readDiffers(r, nil) != "")
		})
	}
}
