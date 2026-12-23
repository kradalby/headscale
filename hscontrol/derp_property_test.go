package hscontrol

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestRapidRelayOrderFollowsTheNoiseKey holds the order of each region's
// relays to docs/ref/derp.md: a server gives every region the relays it is
// configured with, in an order that stays while the region's list and the
// Noise key do, whatever else moves (a restart, another region, the names the
// server goes by), and that spreads the first place over installations and
// regions.
func TestRapidRelayOrderFollowsTheNoiseKey(t *testing.T) {
	app := createTestApp(t)
	path := filepath.Join(policymodel.MemDir(t), "derp.json")

	// start is each region's relays as a server of noise serves them.
	start := func(t *rapid.T, noise uint64, regions map[int]int) map[int][]string {
		dm := tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{}}

		for id, relays := range regions {
			r := &tailcfg.DERPRegion{
				RegionID: tailcfg.DERPRegionID(
					id,
				),
				RegionCode: fmt.Sprintf("r%d", id),
				RegionName: "r",
			}
			for _, name := range relayNames(id, relays) {
				r.Nodes = append(r.Nodes, &tailcfg.DERPNode{
					Name: name, RegionID: r.RegionID, HostName: name + ".example.com",
				})
			}

			dm.Regions[r.RegionID] = r
		}

		b, err := json.Marshal(dm)
		if err != nil {
			t.Fatal(err)
		}

		err = os.WriteFile(path, b, 0o600)
		if err != nil {
			t.Fatal(err)
		}

		cfg := *app.cfg
		cfg.DERP = types.DERPConfig{Paths: []string{path}}
		cfg.DNSConfig.BaseDomain = rapid.SampledFrom([]string{"", "a.example.com", "b.example.com"}).
			Draw(t, "base domain")
		cfg.ServerURL = rapid.SampledFrom([]string{"https://a.example.com", "https://b.example.com"}).
			Draw(t, "server URL")

		// The key a seed stands for: nothing but the case draws may decide it,
		// or a failure would not replay.
		var private key.MachinePrivate

		err = private.UnmarshalText(
			fmt.Appendf(nil, "privkey:%x", sha256.Sum256(fmt.Append(nil, noise))),
		)
		if err != nil {
			t.Fatal(err)
		}

		h := &Headscale{cfg: &cfg, state: app.state, noisePrivateKey: &private}

		err = h.loadInitialDERPMap(t.Context())
		if err != nil {
			t.Fatalf("the relay map does not load: %v", err)
		}

		out := map[int][]string{}

		for id, r := range app.state.DERPMap().Regions().All() {
			for _, n := range r.Nodes().All() {
				out[int(id)] = append(out[int(id)], n.Name())
			}
		}

		return out
	}

	rapid.Check(t, func(t *rapid.T) {
		draw := rapid.MapOfN(rapid.IntRange(1, 12), rapid.IntRange(1, 5), 1, 6)
		regions, later := draw.Draw(t, "regions"), draw.Draw(t, "regions later")
		noise := rapid.Uint64().Draw(t, "noise key")

		first, second := start(t, noise, regions), start(t, noise, later)

		for id, relays := range regions {
			got := slices.Clone(first[id])
			slices.Sort(got)

			if want := relayNames(id, relays); !slices.Equal(got, want) {
				t.Fatalf("region %d has relays %v, want %v", id, got, want)
			}

			if later[id] == relays && !slices.Equal(first[id], second[id]) {
				t.Fatalf(
					"region %d has its relays in order %v, after a restart in %v",
					id,
					first[id],
					second[id],
				)
			}
		}

		// Of any relays, each comes first in some region of some
		// installation, and in some region of one: a region of n misses one
		// of them in 150 draws once in 10^13 times.
		n := rapid.IntRange(2, 5).Draw(t, "relays")

		same := map[int]int{}
		for id := range 150 {
			same[id+1] = n
		}

		inRegions, inInstallations := map[string]bool{}, map[string]bool{}

		for id, relays := range start(t, noise, same) {
			inRegions[relays[0][len(strconv.Itoa(id)):]] = true
		}

		for i := range uint64(150) {
			inInstallations[start(t, noise+1+i, map[int]int{1: n})[1][0]] = true
		}

		if len(inRegions) != n || len(inInstallations) != n {
			t.Fatalf(
				"of %d relays %d come first in 150 regions, %d in 150 installations",
				n,
				len(inRegions),
				len(inInstallations),
			)
		}
	})
}

// relayNames are the relays of region id, sorted.
func relayNames(id, relays int) []string {
	out := make([]string, relays)
	for i := range out {
		out[i] = fmt.Sprintf("%d%c", id, 'a'+i)
	}

	return out
}
