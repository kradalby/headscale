package servertest

import (
	"context"
	"encoding/json"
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
)

// keepCollected takes from w, an order drawn from the world before the
// race, the nodes but id the collector took from the model meanwhile: the
// quiet after a race moves the clock.
func (fd *frontDoor) keepCollected(
	w policymodel.World,
	id types.NodeID,
) policymodel.World {
	for _, n := range w.Topology.Nodes {
		if _, held := fd.w.Topology.Node(
			n.ID,
		); !held && n.ID != id &&
			fd.nodes[n.ID] == nil {
			w = w.Apply(policymodel.Leave{ID: n.ID})
		}
	}

	return w
}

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

// fdRead is what one read showed: each node listed and whether it was
// expired when read; for a read of one node, that node or none.
type fdRead struct {
	kind  fdReadKind
	id    types.NodeID
	nodes map[types.NodeID]bool
}

// read GETs kind; a read of one node reads id.
func (fd *frontDoor) read(kind fdReadKind, id types.NodeID) fdRead {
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
		bearer = fd.v2token
	}

	req.Header.Set("Authorization", "Bearer "+bearer)

	resp, err := fd.http.Do(req)
	if err != nil {
		fd.t.Fatalf("%s: %v", kind.name, err)
	}
	defer resp.Body.Close()

	msg, err := io.ReadAll(resp.Body)
	if err != nil {
		fd.t.Fatalf("%s: %v", kind.name, err)
	}

	now := time.Now()
	out := fdRead{kind: kind, id: id, nodes: map[types.NodeID]bool{}}

	err = fd.answer(http.MethodGet, path, resp.StatusCode, msg)

	switch {
	case kind.one && refused(err) && resp.StatusCode == http.StatusNotFound:
		return out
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

		out.nodes[types.NodeID(nid)] = expired
	}

	return out
}

// judgeRead holds a read to the worlds the race passed through: it shows
// one of them.
func (fd *frontDoor) judgeRead(at string, r fdRead, seen []policymodel.World) {
	shown := func(w policymodel.World) map[types.NodeID]bool {
		m := map[types.NodeID]bool{}

		for _, n := range w.Topology.Nodes {
			if !r.kind.one || n.ID == r.id {
				m[n.ID] = n.Expired
			}
		}

		return m
	}

	for _, w := range seen {
		if maps.Equal(shown(w), r.nodes) {
			fd.run.tally.steps["race read: "+r.kind.name]++

			return
		}
	}

	var want []string
	for _, w := range seen {
		want = append(want, fmt.Sprint(shown(w)))
	}

	fd.t.Fatalf(
		"%s: %s showed %v, which no order of the race passed through: %s",
		at,
		r.kind.name,
		r.nodes,
		strings.Join(slices.Compact(want), " "),
	)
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
