package state

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"pgregory.net/rapid"
)

// TestRapidNamesStayApart: whatever devices ask for at once, and whichever writes the
// database refuses, no two rows ever share a name. Once it takes them all, rows and
// memory name each node alike, and no name is held for nobody.
func TestRapidNamesStayApart(t *testing.T) {
	type op struct {
		device     int
		what, name string
	}

	whats := []string{"login", "report", "rename", "delete"}
	names := []string{"laptop", "LapTop", "laptop-1", "phone", "desk"}
	ops := rapid.Custom(func(rt *rapid.T) op {
		return op{
			rapid.IntRange(0, 3).Draw(rt, "device"),
			rapid.SampledFrom(whats).Draw(rt, "op"),
			rapid.SampledFrom(names).Draw(rt, "name"),
		}
	})

	rapid.Check(t, func(rt *rapid.T) {
		tb := caseTB{t, rt}
		s, alice, _ := loginState(tb)
		newDevice := namedDevices(tb, s, alice)
		devices := []namedDevice{newDevice(), newDevice(), newDevice(), newDevice()}

		refused := rapid.SliceOfN(rapid.Bool(), 0, 40).Draw(rt, "refused writes")

		var writes atomic.Int64

		onNodeWrite(tb, s, func(tx *gorm.DB) {
			if n := int(writes.Add(1)) - 1; n < len(refused) && refused[n] {
				_ = tx.AddError(errInjectedNodeUpdate)
			}
		})

		run := func(o op) {
			d := devices[o.device]
			if o.what == "login" {
				_, _ = d.login(o.name)

				return
			}

			nodes := s.Snapshot().GetNodesByMachineKey(d.machine)
			if len(nodes) == 0 {
				return
			}

			switch o.what {
			case "report":
				_ = report(tb, s, nodes[0], o.name)
			case "rename":
				_, _ = s.RenameNode(nodes[0].ID(), strings.ToLower(o.name))
			case "delete":
				_ = s.DeleteNode(nodes[0])
			}
		}

		for range rapid.IntRange(1, 12).Draw(rt, "steps") {
			var wg sync.WaitGroup
			for _, o := range rapid.SliceOfN(ops, 1, 4).Draw(rt, "at once") {
				wg.Go(func() { run(o) })
			}

			wg.Wait()

			rows, err := s.db.ListNodes()
			require.NoError(rt, err)

			owner := map[string]types.NodeID{}

			for _, row := range rows {
				require.NotContains(rt, owner, row.GivenName, "row %d has it too", row.ID)
				owner[row.GivenName] = row.ID
			}
		}

		writes.Store(int64(len(refused)))
		require.NoError(rt, s.tryStoreRows())
		requireOwnNames(rt, s)
	})
}

// TestRapidNamesFollowHosts holds the names that change with the host name to the
// reference: the host name, or that and a number, where a long one is cut. A person can
// give a node a name that only starts like it.
func TestRapidNamesFollowHosts(t *testing.T) {
	label := func(rt *rapid.T, longest int, what string) string {
		// Few letters, so that parts meet.
		l := rapid.StringMatching(`[ab0-3-]{0,70}`).Draw(rt, what)

		return strings.Trim(l[:min(len(l), longest)], "-")
	}
	follow, stay := 0, 0

	rapid.Check(t, func(rt *rapid.T) {
		host := label(rt, 63, "host")
		if rapid.Bool().Draw(rt, "a long host") {
			host = strings.Trim((host + strings.Repeat("ab-", 21))[:63], "-")
		}

		if host == "" {
			host = "a"
		}

		number := rapid.SampledFrom([]string{
			"0", "1", "3", "10", "01", "3-2", "-1", "b", "+1", "99999999999999999999",
		}).Draw(rt, "number")
		room := max(0, 63-1-len(number)-rapid.IntRange(0, 2).Draw(rt, "cut more"))
		name := host[:min(len(host), room)] + "-" + number

		switch rapid.IntRange(0, 3).Draw(rt, "name") {
		case 0:
			name = host
		case 1:
			name = label(rt, 63, "another name")
		case 2:
			name = strings.TrimRight(host[:min(len(host), room)], "-") + "-" + number
		}

		want := policymodel.NameFollows(name, host)
		if want {
			follow++
		} else {
			stay++
		}

		if got := isAutoDerivedGivenName(name, host); got != want {
			rt.Fatalf("%q follows %q: %t, want %t", name, host, got, want)
		}
	})

	t.Logf("%d follow, %d stay", follow, stay)
}
