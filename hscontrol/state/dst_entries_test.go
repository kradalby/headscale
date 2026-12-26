package state

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
)

// TestDstEntriesWarnOncePastLimit: a policy in force whose destinations
// grow past the limit a write may set as nodes join is told once per
// crossing, keeps serving every rule, and the count kept from commit to
// commit is the one counted from scratch.
func TestDstEntriesWarnOncePastLimit(t *testing.T) {
	// Two port ranges for each member address.
	const policy = `{"acls":[{"action":"accept","src":["*"],"dst":["autogroup:member:22,80"]}]}`

	t.Cleanup(policyv2.SetMaxResolvedDstPortsForTest(10))

	var logged bytes.Buffer

	previousLogger, previousLevel := log.Logger, zerolog.GlobalLevel()
	log.Logger = zerolog.New(&logged)

	zerolog.SetGlobalLevel(zerolog.WarnLevel)

	t.Cleanup(func() {
		log.Logger = previousLogger

		zerolog.SetGlobalLevel(previousLevel)
	})

	alice := &types.User{Name: "alice"}
	alice.ID = 1

	w, err := newWorld(nil, []types.User{*alice}, []byte(policy), types.DNSView{})
	require.NoError(t, err)

	warnings := func() int {
		return strings.Count(logged.String(), "resolve past the limit")
	}

	// check holds the kept count to one from scratch, and the served
	// rules to every member address on both ports.
	check := func(members int) {
		t.Helper()

		snap := w.snapshot()
		kept := snap.DstEntries()

		fresh, err := snap.served().Fresh().DstEntries()
		require.NoError(t, err)
		require.Equal(t, fresh, kept, "the kept count is the one from scratch")
		require.Equal(t, int64(2*members), kept)

		rules, _, err := snap.Filter()
		require.NoError(t, err)

		var served int
		for _, r := range rules {
			served += len(r.DstPorts)
		}

		require.Equal(t, 2*members, served, "every rule is served")
	}

	join := func(id byte) {
		w.PutNode(*worldNode(
			types.NodeID(id),
			alice,
			netip.AddrFrom4([4]byte{100, 64, 0, id}).String(),
		))
	}

	join(1)
	check(1)

	full := policyv2.DstFullCountsForTest()

	for id := byte(2); id <= 5; id++ {
		join(id)
		check(int(id))
	}

	// Fresh filters count in full once per check; the kept ones never.
	require.Equal(t, full+4, policyv2.DstFullCountsForTest(), "joins count what moved")

	require.Zero(t, warnings(), "10 entries are within the limit")

	for id := byte(6); id <= 8; id++ {
		join(id)
		check(int(id))
	}

	require.Equal(t, 1, warnings(), "the crossing warns, the writes above it do not")
	require.Contains(t, logged.String(), `"entries":12`)

	for id := 8; id >= 5; id-- {
		w.DeleteNode(types.NodeID(id)) //nolint:gosec // small
		check(id - 1)
	}

	require.Equal(t, 1, warnings(), "going back below says nothing")

	join(5)
	join(6)
	check(6)

	require.Equal(t, 2, warnings(), "crossing again warns again:\n%s", logged.String())
}
