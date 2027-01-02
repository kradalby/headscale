// TODO(0.33): remove with /api/v1.

package apiv1

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// TestRenameUserRefreshFails: /api/v1 answers a rename whose refresh of the
// policy failed after the commit with 500, as it always has, while /api/v0
// answers what was stored.
func TestRenameUserRefreshFails(t *testing.T) {
	cfg := config.Default()
	cfg.Database.Type = types.DatabaseSqlite
	cfg.Database.Sqlite.Path = t.TempDir() + "/headscale.db"
	cfg.Policy.Mode = types.PolicyModeDB
	cfg.Tuning.NodeStoreBatchTimeout = time.Millisecond

	st, err := state.NewState(t.Context(), &cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	key, _, err := st.CreateAPIKey(nil)
	require.NoError(t, err)

	router := chi.NewMux()
	NewAPI(router, Backend{State: st, Cfg: &cfg})

	alice := st.CreateUserForTest("alice")

	require.NoError(
		t,
		st.DB().
			DB.Callback().
			Query().
			Before("gorm:query").
			Register("test:fail-user-refresh", func(tx *gorm.DB) {
				if _, users := tx.Statement.Dest.(*[]types.User); users {
					_ = tx.AddError(io.ErrUnexpectedEOF)
				}
			}),
	)

	req := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		"/api/v1/user/"+strconv.FormatUint(uint64(alice.ID), 10)+"/rename/alicia",
		nil,
	)
	req.Header.Set("Authorization", "Bearer "+key)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())

	stored, err := st.GetUserByID(types.UserID(alice.ID))
	require.NoError(t, err)
	require.Equal(t, "alicia", stored.Name, "the rename committed")
}
