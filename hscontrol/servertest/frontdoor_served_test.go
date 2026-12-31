package servertest

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
)

// What a server serves beside its nodes: the extra DNS records of a file it watches, and
// the DERP map it reads again now and then, which the policy changes. Nobody asks for a
// change of these through an API, and every client is to have it.

// serves are the records and the DERP map a server was last given: a start has those
// of its configuration alone, and it configures no records here.
type serves struct {
	records []tailcfg.DNSRecord
	relays  *tailcfg.DERPMap
}

// recordsDraw draws the content of a file of extra records, and whether a server takes
// it: it keeps what it has over one that is wrong.
func recordsDraw(t *rapid.T) ([]tailcfg.DNSRecord, bool) {
	records, good := policymodel.ExtraRecords(t)

	// A file says nothing twice: the server reads it as a set.
	var once []tailcfg.DNSRecord

	for _, r := range records {
		if !slices.Contains(once, r) {
			once = append(once, r)
		}
	}

	return once, good
}

// relayRegions are the regions that sources of a DERP map draw from: 900 is the
// server's own, and a policy may add from 900 to 999.
var relayRegions = []tailcfg.DERPRegionID{900, 901, 902}

// regionDraw draws region id of a DERP map as source has it.
func regionDraw(t *rapid.T, id tailcfg.DERPRegionID, source string) *tailcfg.DERPRegion {
	nodes := make([]*tailcfg.DERPNode, rapid.IntRange(1, 2).Draw(t, "relays"))
	for i := range nodes {
		nodes[i] = &tailcfg.DERPNode{
			Name: fmt.Sprintf("%d%c", id, 'a'+i), RegionID: id,
			HostName: "127.0.0.1", DERPPort: -1,
		}
	}

	return &tailcfg.DERPRegion{
		RegionID: id, RegionCode: source, RegionName: fmt.Sprintf("%s %d", source, id),
		NoMeasureNoHome: rapid.Bool().Draw(t, "no home"), Nodes: nodes,
	}
}

// refreshDraw draws what the sources of own, the DERP map of the configuration, hold at
// a later refresh: regions come, change and go.
func refreshDraw(t *rapid.T, own *tailcfg.DERPMap) *tailcfg.DERPMap {
	dm := own.Clone()

	for _, id := range relayRegions {
		switch rapid.IntRange(0, 2).Draw(t, "refreshed region") {
		case 1:
			dm.Regions[id] = regionDraw(t, id, "refreshed")
		case 2:
			// A client needs one.
			if id != relayRegions[0] {
				delete(dm.Regions, id)
			}
		}
	}

	if rapid.Bool().Draw(t, "scores") {
		dm.HomeParams = &tailcfg.DERPHomeParams{
			RegionScore: map[tailcfg.DERPRegionID]float64{relayRegions[0]: 0.5},
		}
	}

	return dm
}

// policyRelaysDraw draws the derpMap of a policy: a region or more, others taken away,
// or all of the configuration's. Of those one mostly is a region of server which the
// policy does not name: it goes by that alone.
func policyRelaysDraw(t *rapid.T, server *tailcfg.DERPMap) *tailcfg.DERPMap {
	omits := rapid.IntRange(0, 3).Draw(t, "omits the default regions") == 3
	dm := &tailcfg.DERPMap{
		Regions:            map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{},
		OmitDefaultRegions: omits,
	}

	names := slices.Clone(relayRegions)

	if omits && uniform(t, 4, "it names every region") > 0 {
		has := slices.Sorted(maps.Keys(server.Regions))
		left := has[uniform(t, len(has), "the region it leaves out")]
		names = slices.DeleteFunc(
			names,
			func(id tailcfg.DERPRegionID) bool { return id == left },
		)
	}

	own := rapid.SampledFrom(names).Draw(t, "the policy's region")

	for _, id := range names {
		switch kind := rapid.IntRange(0, 3).Draw(t, "region of the policy"); {
		case id == own, kind == 1:
			dm.Regions[id] = regionDraw(t, id, "policy")
		case kind >= 2:
			dm.Regions[id] = nil
		}
	}

	return dm
}

// servedRelays is the DERP map clients are to have (docs/ref/derp.md, "Customize the
// DERP map in the policy"): that of the server, without its regions where the policy
// omits them, and with those of the policy added, replaced and removed.
func servedRelays(server, policy *tailcfg.DERPMap) *tailcfg.DERPMap {
	dm := server.Clone()
	if policy == nil {
		return dm
	}

	if policy.OmitDefaultRegions {
		clear(dm.Regions)
	}

	for id, region := range policy.Regions {
		if region == nil {
			delete(dm.Regions, id)
		} else {
			dm.Regions[id] = region
		}
	}

	return dm
}

// derpMap is the DERP map in force.
func (fd *frontDoor) derpMap() *tailcfg.DERPMap {
	return servedRelays(fd.given.relays, fd.policyRelays)
}

// recordsOp is the server's watcher of its file of extra records seeing a change.
func (fd *frontDoor) recordsOp() *op {
	records, good := recordsDraw(fd.t)

	if len(fd.given.records) > 0 && rapid.Bool().Draw(fd.t, "no more records") {
		records, good = nil, true
	}

	o := &op{name: "extra records", all: true, run: func() {
		if good {
			fd.srv.State().SetExtraRecords(records)
		}
	}}
	o.apply = func(m *frontDoor) func(*frontDoor) string {
		if good {
			m.given.records = records
		}

		return func(*frontDoor) string { return "" }
	}

	return o
}

// refreshOp is a refresh of the DERP map.
func (fd *frontDoor) refreshOp() *op {
	relays := refreshDraw(fd.t, fd.configured)

	o := &op{name: "a DERP refresh", all: true, run: func() {
		// The map is the server's from then on.
		fd.srv.State().SetDERPMap(relays.Clone())
	}}
	o.apply = func(m *frontDoor) func(*frontDoor) string {
		m.given.relays = relays

		return func(*frontDoor) string { return "" }
	}

	return o
}

var recordsKinds = [...]string{"the policy's regions", "DERP map"}

// recordsStep changes what the running server serves beside its nodes: its extra
// records, its DERP map, or the regions of the policy, which the next policy write, here
// or in any other step, drops again.
func (fd *frontDoor) recordsStep(at string) {
	fd.run.tally.steps[stepNames[stepRecords]]++

	// The second may take what the first gave.
	for range 2 {
		fd.alone(fd.recordsOp())
		fd.quiet(at)
	}

	for i, change := range []func(){
		func() { fd.policyRelaysStep(at) },
		func() { fd.alone(fd.refreshOp()) },
	} {
		if uniform(fd.t, 4, "not changed: "+recordsKinds[i]) > 0 {
			change()
			fd.quiet(at)
		}
	}
}

// alone does o with nothing beside it.
func (fd *frontDoor) alone(o *op) {
	o.run()
	o.apply(fd)
	fd.run.tally.steps[stepNames[stepRecords]+": "+o.name]++
}

// fdOmitsRegions is a policy without the default regions that leaves out one which the
// server has.
const fdOmitsRegions = "the policy omits a region that the server has"

// policyRelaysStep writes the policy with regions of its own, or without.
func (fd *frontDoor) policyRelaysStep(at string) {
	body := strings.TrimSpace(string(fd.w.Policy.HuJSON()))

	var relays *tailcfg.DERPMap

	if fd.policyRelays == nil || rapid.Bool().Draw(fd.t, "other regions") {
		relays = policyRelaysDraw(fd.t, fd.given.relays)

		doc, err := json.Marshal(relays)
		if err != nil {
			fd.t.Fatal(err)
		}

		if body = strings.TrimSuffix(body, "}"); body != "{" {
			body += ",\n"
		}

		body += `"derpMap": ` + string(doc) + "}"
	}

	name := fmt.Sprintf(
		"%s: the policy's DERP regions, some %t",
		stepNames[stepRecords],
		relays != nil,
	)

	// The write is refused while a token of the policy names several users.
	refused := len(policymodel.NewView(fd.w).AmbiguousRefs()) > 0

	switch err := fd.api(
		http.MethodPut,
		"/api/v1/policy",
		map[string]any{"policy": body},
		nil,
	); {
	case err == nil:
		fd.policyRelays = relays
		fd.run.tally.steps[name]++

		if relays != nil && relays.OmitDefaultRegions && slices.ContainsFunc(
			slices.Collect(maps.Keys(fd.given.relays.Regions)),
			func(id tailcfg.DERPRegionID) bool {
				_, named := relays.Regions[id]

				return !named
			},
		) {
			fd.run.tally.steps[fdOmitsRegions]++
		}
	case refused:
		fd.run.tally.steps[name+" (refused: a token names several users)"]++
	default:
		fd.t.Fatalf("%s: the policy %s is not written: %v", at, body, err)
	}
}
