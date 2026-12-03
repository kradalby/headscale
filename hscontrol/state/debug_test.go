package state

import (
	"testing"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDebugRegistrationCache(t *testing.T) {
	s := &State{
		authCacheMaxEntries: defaultRegisterCacheMaxEntries,
		authCacheExpiration: time.Minute,
		authCache: expirable.NewLRU[types.AuthID, *types.AuthRequest](
			defaultRegisterCacheMaxEntries, nil, time.Minute),
	}
	t.Cleanup(s.authCache.Close)
	require.NoError(t, s.SetAuthCacheEntry(types.MustAuthID(), types.NewAuthRequest()))

	info := s.DebugRegistrationCache()

	assert.Equal(t, "expirable-lru", info["type"])
	assert.Equal(t, time.Minute.String(), info["expiration"])
	assert.Equal(t, defaultRegisterCacheMaxEntries, info["max_entries"])
	assert.Equal(t, 1, info["current_len"])

	for _, tt := range []struct {
		name string
		set  time.Duration
		want time.Duration
	}{
		{name: "configured", set: 20 * time.Minute, want: 20 * time.Minute},
		{name: "zero is the default", set: 0, want: 15 * time.Minute},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")
			cfg.Tuning.RegisterCacheExpiration = tt.set
			state, err := NewState(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, state.Close()) })
			assert.Equal(
				t,
				tt.want.String(),
				state.DebugRegistrationCache()["expiration"],
			)

			cfg.Tuning.RegisterCacheExpiration = time.Hour

			assert.Equal(
				t,
				tt.want.String(),
				state.DebugRegistrationCache()["expiration"],
				"diagnostics report the captured cache TTL",
			)
		})
	}
}
