package mapper

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
)

// frontDoorOnly are the stored fields this level cannot say, in full or at
// the present time ([lifeUnsaid]);
// the front door holds all of them to its own judge
// ([servertest.TestRapidFrontDoorClientsFollowTheModel]).
var frontDoorOnly = []string{
	"CapVer",
	"GivenName",
	"LastSeen",
	"OfflineSince",
	"SessionStart",
	"Unhealthy",
}

// TestJudgesSeeEveryField changes one field at a time of what the State
// stores of a node and of what a client is served, alone, and holds the
// judges every level shares to objecting: a field they say they judge and
// do not look at fails here, whatever a property reaches.
func TestJudgesSeeEveryField(t *testing.T) {
	t.Setenv(state.TestCapabilitySourcesEnv, "false")
	t.Setenv(state.TestFilterChunksEnv, "false")

	v4a, v6a := policymodel.OwnAddrs(1)
	v4b, v6b := policymodel.OwnAddrs(2)
	v4c, v6c := policymodel.OwnAddrs(3)
	world := policymodel.World{
		Policy: policymodel.Policy{AllowAll: true, SSH: []policymodel.SSHRule{
			{
				Src: []policymodel.Sel{
					{Kind: policymodel.SelMember},
				},
				Dst:   []policymodel.Sel{{Kind: policymodel.SelTag, I: 0}},
				Users: []int{0},
			},
		}},
		Topology: policymodel.Topology{
			Users: []policymodel.User{
				{ID: 1, Name: "alice", Email: "alice@example.org", DisplayName: "Alice"},
			},
			Nodes: []policymodel.Node{
				{
					ID:        1,
					User:      1,
					V4:        v4a,
					V6:        v6a,
					Announced: []int{0},
					Approved:  []int{0},
				},
				{
					ID:        2,
					Tags:      []int{0},
					V4:        v4b,
					V6:        v6b,
					Announced: []int{1},
					Approved:  []int{1},
				},
				{
					ID:      3,
					User:    1,
					V4:      v4c,
					V6:      v6c,
					Offline: true,
				},
			},
		},
	}
	p := newPBTWorld(t, world)
	snap := p.s.Snapshot()

	nodeKey := key.NewNode()

	var held policymodel.HeldJudge

	judge := func(id types.NodeID, m *tailcfg.MapResponse) string {
		wire, err := Marshal(m)
		require.NoError(t, err)

		nm, err := ClientNetmapForTest(
			wire,
			(&persist.Persist{PrivateNodeKey: nodeKey}).View(),
		)
		if err != nil {
			return err.Error()
		}

		// The view fields the client makes are its own.
		peers := make([]types.NodeID, 0, len(nm.Peers))
		for _, n := range nm.Peers {
			peers = append(peers, types.NodeID(n.ID())) //nolint:gosec // small
		}

		n, _ := world.Topology.Node(id)
		want := statemodel.MapWant{
			Cfg: p.cfg, World: world, Node: n, Peers: peers, DERP: snap.DERPMap(),
			Name: func(id types.NodeID) string { return "n" + id.String() },
		}

		for _, d := range []string{
			statemodel.FirstMap(m, want),
			statemodel.Served(p, p.cfg, nm.SelfNode, nm.Peers),
			policymodel.WireKeys(nm, p.registrationKeys),
			held.At(statemodel.Moment(p)).Client(id, nm, false),
		} {
			if d != "" {
				return d
			}
		}

		return ""
	}

	// The present time is another start for a session only once some has passed, which a
	// clock that computing does not move needs to be told.
	<-time.After(10 * time.Millisecond)

	for _, n := range world.Topology.Nodes {
		assert.Equal(
			t,
			frontDoorOnly,
			statemodel.StoredBlind(p, n.ID, time.Now()),
			"n%d stored: fields that change with no judge objecting",
			n.ID,
		)
	}

	// What the client makes of an entry itself, or a judge cannot see for
	// the field's own reason.
	entrySkip := []string{
		"ComputedName",
		"ComputedNameWithHost",
		"computedHostIfDifferent",
	}

	for _, id := range []types.NodeID{1, 2} {
		wire, _, err := FirstMapForTest(p.cfg, snap, id, tailcfg.CurrentCapabilityVersion)
		require.NoError(t, err)

		first := func() *tailcfg.MapResponse {
			var m tailcfg.MapResponse

			require.NoError(t, json.Unmarshal(wire, &m))

			return &m
		}

		require.Empty(t, judge(id, first()), "n%d: test sanity: the map as rendered", id)

		var blind []string

		fields := func(at string, target func(*tailcfg.MapResponse) reflect.Value, skip ...string) {
			for _, f := range reflect.VisibleFields(target(first()).Type()) {
				if !f.IsExported() || slices.Contains(skip, f.Name) {
					continue
				}

				m := first()
				statemodel.Perturb(target(m).FieldByName(f.Name))

				if judge(id, m) == "" {
					blind = append(blind, at+"."+f.Name)
				}
			}
		}

		fields(
			"map",
			func(m *tailcfg.MapResponse) reflect.Value { return reflect.ValueOf(m).Elem() },
			"ControlTime",
			"PacketFilters",
		)
		fields(
			"dns",
			func(m *tailcfg.MapResponse) reflect.Value { return reflect.ValueOf(m.DNSConfig).Elem() },
		)
		fields(
			"self",
			func(m *tailcfg.MapResponse) reflect.Value { return reflect.ValueOf(m.Node).Elem() },
			entrySkip...)
		fields(
			"profile",
			func(m *tailcfg.MapResponse) reflect.Value { return reflect.ValueOf(&m.UserProfiles[0]).Elem() },
		)
		fields("filter", func(m *tailcfg.MapResponse) reflect.Value {
			return reflect.ValueOf(&m.PacketFilters["base"][0]).Elem()
		}, "CapGrant")

		// A list of rules and a rule's grants, by what they let in: a name or
		// a grant that lets nothing in changes nothing.
		m := first()
		m.PacketFilters["more"] = []tailcfg.FilterRule{
			{
				SrcIPs: []string{
					"*",
				},
				CapGrant: []tailcfg.CapGrant{
					{
						Dsts:   m.Node.Addresses,
						CapMap: tailcfg.PeerCapMap{"example.com/cap": nil},
					},
				},
			},
		}
		assert.NotEmpty(t, judge(id, m), "n%d: a capability nothing grants", id)

		for i := range first().Peers {
			fields(
				"peer",
				func(m *tailcfg.MapResponse) reflect.Value { return reflect.ValueOf(m.Peers[i]).Elem() },
				entrySkip...)
		}

		assert.Empty(
			t,
			strings.Join(blind, " "),
			"n%d: served fields that change with no judge objecting",
			id,
		)
	}
}
