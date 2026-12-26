package servertest

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
)

// TestRegionScoresGo: a client that streams while the DERP map loses its scores has what
// one that connects then has.
func TestRegionScoresGo(t *testing.T) {
	srv := NewServer(t)
	user := srv.CreateUser(t, "alice")
	c := NewClient(
		t,
		srv,
		"a",
		WithAuthKey(srv.CreatePreAuthKey(t, types.UserID(user.ID))),
	)
	plain := srv.State().DERPMap().AsStruct()

	scored := plain.Clone()
	scored.HomeParams = &tailcfg.DERPHomeParams{
		RegionScore: map[tailcfg.DERPRegionID]float64{900: 0.5},
	}
	score := func() float64 {
		v := c.Netmap().DERPMap.HomeParams
		if v == nil {
			return 1
		}

		if s, ok := v.RegionScore[900]; ok {
			return s
		}

		return 1
	}

	srv.State().SetDERPMap(scored)
	require.Eventually(
		t,
		func() bool { return score() == 0.5 },
		5*time.Second,
		10*time.Millisecond,
	)
	srv.State().SetDERPMap(plain)
	require.Eventually(
		t,
		func() bool { return score() == 1 },
		5*time.Second,
		10*time.Millisecond,
	)
}
