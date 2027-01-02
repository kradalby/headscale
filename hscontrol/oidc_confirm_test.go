package hscontrol

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/oauth2-proxy/mockoidc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/types/key"
)

func newConfirmRequest(
	t *testing.T,
	authID types.AuthID,
	formCSRF, cookieCSRF string,
) *http.Request {
	t.Helper()

	form := strings.NewReader(registerConfirmCSRFCookie + "=" + formCSRF)
	req := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		"/register/confirm/"+authID.Raw(),
		form,
	)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	//nolint:gosec // G124: test fixture
	req.AddCookie(&http.Cookie{
		Name:  registerConfirmCSRFCookie,
		Value: cookieCSRF,
	})

	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("auth_id", authID.Raw())
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

	return req
}

// TestRegisterConfirmHandler_RejectsCSRFMismatch verifies that the
// /register/confirm POST handler refuses to finalise a pending
// registration when the form CSRF token does not match the cookie.
func TestRegisterConfirmHandler_RejectsCSRFMismatch(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	provider := &AuthProviderOIDC{h: app}

	// Mint a pending registration with a stashed pending-confirmation,
	// as the OIDC callback would have done after resolving the user
	// identity but before the user clicked the interstitial form.
	authID := types.MustAuthID()
	regReq := types.NewRegisterAuthRequest(&types.RegistrationData{
		Hostname: "phish-target",
	})
	regReq.SetPendingConfirmation(&types.PendingRegistrationConfirmation{
		UserID: 1,
		CSRF:   "expected-csrf",
	})
	require.NoError(t, app.state.SetAuthCacheEntry(authID, regReq))

	rec := httptest.NewRecorder()
	provider.RegisterConfirmHandler(
		rec,
		newConfirmRequest(t, authID, "wrong-csrf", "expected-csrf"),
	)

	assert.Equal(
		t,
		http.StatusForbidden,
		rec.Code,
		"CSRF cookie/form mismatch must be rejected with 403",
	)

	// And the registration must still be pending — the rejected POST
	// must not have called [AuthProviderOIDC.handleRegistration].
	cached, ok := app.state.GetAuthCacheEntry(authID)
	require.True(t, ok, "rejected POST must not evict the cached registration")
	require.NotNil(
		t,
		cached.PendingConfirmation(),
		"rejected POST must not clear the pending confirmation",
	)
}

// TestRegisterConfirmHandler_AnswersTheValidatedRequest: the confirmation
// answers the request whose pending confirmation and CSRF it checked. A
// different request admitted under the same auth_id meanwhile is refused.
func TestRegisterConfirmHandler_AnswersTheValidatedRequest(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	provider := &AuthProviderOIDC{h: app}
	user := app.state.CreateUserForTest("confirmer")

	authID := types.MustAuthID()
	confirmed := types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: key.NewMachine().Public(),
		NodeKey:    key.NewNode().Public(),
		Hostname:   "confirmed",
	})
	confirmed.SetPendingConfirmation(&types.PendingRegistrationConfirmation{
		UserID: user.ID,
		CSRF:   "csrf",
	})
	require.NoError(t, app.state.SetAuthCacheEntry(authID, confirmed))

	replacement := types.NewRegisterAuthRequest(&types.RegistrationData{
		MachineKey: key.NewMachine().Public(),
		NodeKey:    key.NewNode().Public(),
		Hostname:   "replacement",
	})

	// The handler looks the user up between validating the request and
	// answering it: swap the request there.
	var swap sync.Once

	gdb := app.state.DB().DB
	require.NoError(
		t,
		gdb.Callback().
			Query().
			After("gorm:query").
			Register("swap_auth_request", func(tx *gorm.DB) {
				if tx.Statement.Table != "users" {
					return
				}

				swap.Do(func() {
					app.state.DeleteAuthCacheEntryForTest(authID)
					assert.NoError(t, app.state.SetAuthCacheEntry(authID, replacement))
				})
			}),
	)
	t.Cleanup(func() { _ = gdb.Callback().Query().Remove("swap_auth_request") })

	rec := httptest.NewRecorder()
	provider.RegisterConfirmHandler(rec, newConfirmRequest(t, authID, "csrf", "csrf"))

	assert.Equal(t, http.StatusGone, rec.Code, "body=%s", rec.Body.String())
	assert.Zero(t, app.state.ListNodes().Len(), "the replacement must not be registered")

	cached, ok := app.state.GetAuthCacheEntry(authID)
	require.True(t, ok, "the replacement must still be pending")
	assert.Same(t, replacement, cached)
}

// TestRegisterConfirmHandler_RejectsWithoutPending verifies that
// /register/confirm refuses to finalise a registration that did not
// first complete the OIDC interstitial. Without this check an attacker
// who knew an auth_id could POST directly to the confirm endpoint and
// claim the device.
func TestRegisterConfirmHandler_RejectsWithoutPending(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	provider := &AuthProviderOIDC{h: app}

	authID := types.MustAuthID()
	// Cached registration with NO pending confirmation set — i.e. the
	// OIDC callback has not run yet.
	require.NoError(t, app.state.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(
		&types.RegistrationData{Hostname: "no-oidc-yet"},
	)))

	rec := httptest.NewRecorder()
	provider.RegisterConfirmHandler(rec, newConfirmRequest(t, authID, "fake", "fake"))

	assert.Equal(
		t,
		http.StatusForbidden,
		rec.Code,
		"confirm without prior OIDC pending state must be rejected with 403",
	)
}

// TestRegisterConfirmReloadOfASpentLink: the browser reloads the confirmation
// page of a
// registration an admin rejected; 002 promises 410 for a spent link.
func TestRegisterConfirmReloadOfASpentLink(t *testing.T) {
	app := createTestApp(t)
	provider := &AuthProviderOIDC{h: app}
	user := app.state.CreateUserForTest("alice")

	get := func(id types.AuthID) int {
		req := httptest.NewRequestWithContext(
			context.Background(),
			http.MethodGet,
			"/register/confirm/"+id.Raw(),
			nil,
		)
		//nolint:gosec
		req.AddCookie(&http.Cookie{Name: registerConfirmCSRFCookie, Value: "c"})

		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("auth_id", id.Raw())
		req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
		rec := httptest.NewRecorder()
		provider.RegisterConfirmGetHandler(rec, req)

		return rec.Code
	}

	pending := func() types.AuthID {
		id := types.MustAuthID()
		r := types.NewRegisterAuthRequest(&types.RegistrationData{Hostname: "h"})
		r.SetPendingConfirmation(
			&types.PendingRegistrationConfirmation{UserID: user.ID, CSRF: "c"},
		)
		require.NoError(t, app.state.SetAuthCacheEntry(id, r))

		return id
	}

	open := pending()
	require.Equal(t, http.StatusOK, get(open), "control: a pending link opens")

	spent := pending()
	require.NoError(t, app.state.AnswerAuthRequest(t.Context(), spent, nil, false))
	require.Equal(t, http.StatusGone, get(spent), "a rejected link is spent")
}

// TestLoginPagesWhileAWriteIsInDoubt: a login that meets a device or a user whose
// earlier write may be stored changes nothing. The page says so and what to do,
// which works; the cause stays in the log.
func TestLoginPagesWhileAWriteIsInDoubt(t *testing.T) {
	refuse := func(
		t *testing.T,
		gdb *gorm.DB,
		table string,
		told error,
		learned func(),
	) func() {
		t.Helper()

		const name = "in_doubt"

		require.NoError(t, gdb.Callback().
			Create().
			Before("gorm:create").
			Register(name, func(tx *gorm.DB) {
				if tx.Statement.Table == table {
					_ = tx.AddError(fmt.Errorf("%w: %w", told, db.ErrCommitUnknown))
				}
			}))

		return func() {
			require.NoError(t, gdb.Callback().Create().Remove(name))
			learned()
		}
	}

	unsure := func(t *testing.T, status int, body, advice string) {
		t.Helper()

		assert.Equal(t, http.StatusServiceUnavailable, status)
		assert.Contains(t, body, "Nothing was changed.")
		assert.Contains(t, body, advice)
		assert.NotContains(t, body, "database")
	}

	run := func(t *testing.T, options ...func(*types.Config)) {
		t.Helper()

		b := newOIDCBrowser(t, options...)
		gdb := b.app.state.DB().DB
		learned := b.app.state.WaitLearnedForTest

		confirm := func(page string, form url.Values) (int, string) {
			//nolint:noctx // test client
			resp, err := b.client.PostForm(page, form)
			require.NoError(t, err)

			defer resp.Body.Close()

			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)

			return resp.StatusCode, string(body)
		}

		_, link := b.pendingNode(t)

		settled := refuse(t, gdb, "users", state.ErrUserUnsure, learned)

		b.idp.QueueUser(&mockoidc.MockUser{Subject: "a", PreferredUsername: "a"})

		status, _, body := b.get(t, link)
		unsure(t, status, body, "Start the login again on your device")
		settled()

		// The link the device shows is still good.
		page, form := b.confirmForm(t, link, "a")

		settled = refuse(t, gdb, "nodes", state.ErrDeviceUnsure, learned)

		status, body = confirm(page.String(), form)
		unsure(t, status, body, "Go back and try again")
		assert.Zero(t, b.app.state.ListNodes().Len())
		settled()

		status, _, body = b.get(t, page.String())
		require.Equal(t, http.StatusOK, status, body)

		status, body = confirm(page.String(), form)
		require.Equal(t, http.StatusOK, status, body)
		assert.Equal(t, 1, b.app.state.ListNodes().Len())
	}

	t.Run("sqlite", func(t *testing.T) { run(t) })
	t.Run("postgres", func(t *testing.T) { run(t, onPostgres(t)) })
}
