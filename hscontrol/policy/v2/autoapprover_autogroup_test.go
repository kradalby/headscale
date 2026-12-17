package v2

import (
	"net/netip"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/require"
	"go4.org/netipx"
)

// TestAutoApproverAutogroup: Tailscale takes an autogroup as an auto
// approver. autogroup:member approves for user-owned nodes and
// autogroup:tagged for tagged ones; the rest are refused.
func TestAutoApproverAutogroup(t *testing.T) {
	t.Parallel()

	users := types.Users{{ID: 1, Name: "user1"}}
	nodes := types.Nodes{
		{IPv4: ap("100.64.0.1"), User: &users[0]},
		{IPv4: ap("100.64.0.2"), Tags: []string{"tag:router"}},
	}

	pol, err := unmarshalPolicy([]byte(`{
  "tagOwners": {"tag:router": ["user1@"]},
  "autoApprovers": {
    "routes": {
      "10.0.0.0/24": ["autogroup:member"],
      "10.0.1.0/24": ["autogroup:tagged"],
    },
    "exitNode": ["autogroup:member", "autogroup:tagged"],
  },
}`))
	require.NoError(t, err)

	routes, exit, err := resolveAutoApprovers(pol, users, nodes.ViewSlice())
	require.NoError(t, err)

	cmps := append(util.Comparers, cmp.Comparer(ipSetComparer))
	want := map[netip.Prefix]*netipx.IPSet{
		mp("10.0.0.0/24"): mustIPSet("100.64.0.1/32"),
		mp("10.0.1.0/24"): mustIPSet("100.64.0.2/32"),
	}

	if diff := cmp.Diff(want, routes, cmps...); diff != "" {
		t.Errorf("routes mismatch (-want +got):\n%s", diff)
	}

	wantExit := mustIPSet("100.64.0.1/32", "100.64.0.2/32")
	if diff := cmp.Diff(wantExit, exit, cmps...); diff != "" {
		t.Errorf("exit node mismatch (-want +got):\n%s", diff)
	}

	for _, ag := range []string{
		"autogroup:self",
		"autogroup:internet",
		"autogroup:danger-all",
		"autogroup:nonroot",
	} {
		_, err := unmarshalPolicy(
			[]byte(`{"autoApprovers": {"exitNode": ["` + ag + `"]}}`),
		)
		require.ErrorIs(t, err, ErrInvalidAutoApprover, ag)
	}
}
