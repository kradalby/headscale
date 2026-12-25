package hscontrol

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/templates"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"golang.org/x/oauth2"
	"gorm.io/gorm"
	"tailscale.com/util/rands"
)

const (
	randomByteSize           = 16
	defaultOAuthOptionsCount = 3
	authCacheExpiration      = time.Minute * 15

	// Registrations may use authCacheMaxEntries slots; SSH checks may also use
	// the reserve so new registrations cannot fill all pending OIDC capacity.
	authCacheMaxEntries = 1024
	authCacheSSHReserve = 64

	// cookieNamePrefixLen is the number of leading characters from a
	// state/nonce value that [getCookieName] splices into the cookie name.
	// State and nonce values that are shorter than this are rejected at
	// the callback boundary so [getCookieName] cannot panic on a slice
	// out-of-range.
	cookieNamePrefixLen = 6
)

var errOIDCStateTooShort = errors.New("oidc state parameter is too short")

var (
	errEmptyOIDCCallbackParams = errors.New("empty OIDC callback params")
	errNoOIDCIDToken           = errors.New("extracting ID token")
	errOIDCAllowedDomains      = errors.New(
		"authenticated principal does not match any allowed domain",
	)
	errOIDCAllowedGroups = errors.New(
		"authenticated principal is not in any allowed group",
	)
	errOIDCAllowedUsers = errors.New(
		"authenticated principal does not match any allowed user",
	)
	errOIDCUnverifiedEmail = errors.New("authenticated principal has an unverified email")
	errInvalidPKCEMethod   = errors.New("invalid pkce.method")
)

// AuthInfo contains both auth ID and verifier information for OIDC validation.
type AuthInfo struct {
	AuthID       types.AuthID
	Verifier     *string
	Registration bool
}

type AuthProviderOIDC struct {
	h         *Headscale
	serverURL string
	cfg       *types.OIDCConfig

	// authCacheMu serializes non-evicting admission and single-use consumption.
	// Reads use Peek to preserve insertion order, so the oldest entry expires first.
	authCacheMu            sync.Mutex
	authCacheRegistrations atomic.Int64
	authCache              *expirable.LRU[string, AuthInfo]

	// userMu makes the lookup and create in [AuthProviderOIDC.createOrUpdateUserFromClaim]
	// atomic, so concurrent first logins of one identity share a single user.
	userMu sync.Mutex

	oidcProvider *oidc.Provider
	oauth2Config *oauth2.Config
}

func NewAuthProviderOIDC(
	ctx context.Context,
	h *Headscale,
	serverURL string,
	cfg *types.OIDCConfig,
	clientSecret string, // cfg.ClientSecret, resolved
) (*AuthProviderOIDC, error) {
	// Use the caller's context (bounded, see app.go) so a slow or unreachable
	// issuer fails discovery within the timeout instead of hanging startup.
	oidcProvider, err := oidc.NewProvider(ctx, string(cfg.Issuer))
	if err != nil {
		return nil, fmt.Errorf("creating OIDC provider from issuer config: %w", err)
	}

	oauth2Config := &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: clientSecret,
		Endpoint:     oidcProvider.Endpoint(),
		RedirectURL:  oidcCallbackURL(serverURL),
		Scopes:       cfg.Scope,
	}

	a := &AuthProviderOIDC{
		h:         h,
		serverURL: serverURL,
		cfg:       cfg,

		oidcProvider: oidcProvider,
		oauth2Config: oauth2Config,
	}
	a.authCache = expirable.NewLRU[string, AuthInfo](
		authCacheMaxEntries+authCacheSSHReserve,
		func(_ string, info AuthInfo) {
			if info.Registration {
				a.authCacheRegistrations.Add(-1)
			}
		},
		authCacheExpiration,
	)

	return a, nil
}

// cookiesSecure reports whether the OIDC cookies should carry the Secure flag.
// It keys off the configured server_url scheme, not req.TLS, so cookies stay
// Secure behind a TLS-terminating reverse proxy (where the proxy→Headscale hop
// is plain HTTP and req.TLS is nil). Deriving it from config avoids trusting a
// spoofable X-Forwarded-Proto header.
func (a *AuthProviderOIDC) cookiesSecure() bool {
	return strings.HasPrefix(a.serverURL, "https://")
}

func oidcCallbackURL(serverURL string) string {
	return serverURL + "/oidc/callback"
}

func (a *AuthProviderOIDC) oidcCallbackPath() string {
	//nolint:noinlineerr
	if u, err := url.Parse(oidcCallbackURL(a.serverURL)); err == nil {
		return u.Path
	}

	return "/oidc/callback"
}

func (a *AuthProviderOIDC) AuthURL(authID types.AuthID) string {
	return authPathURL(a.serverURL, "auth", authID)
}

func (a *AuthProviderOIDC) AuthHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	a.authHandler(writer, req, false)
}

func (a *AuthProviderOIDC) RegisterURL(authID types.AuthID) string {
	return authPathURL(a.serverURL, "register", authID)
}

// RegisterHandler registers the OIDC callback handler with the given router.
// It puts NodeKey in cache so the callback can retrieve it using the oidc state param.
// Listens in /register/:auth_id.
func (a *AuthProviderOIDC) RegisterHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	a.authHandler(writer, req, true)
}

// authHandler takes an incoming request that needs to be authenticated and
// validates and prepares it for the OIDC flow.
func (a *AuthProviderOIDC) authHandler(
	writer http.ResponseWriter,
	req *http.Request,
	registration bool,
) {
	authID, err := authIDFromRequest(req)
	if err != nil {
		httpUserError(writer, err)
		return
	}

	authReq, ok := a.h.state.GetAuthCacheEntry(authID)
	if !ok {
		httpUserError(
			writer,
			NewHTTPError(http.StatusGone, "login session expired, try again", nil),
		)

		return
	}

	if registration && !authReq.IsRegistration() {
		httpUserError(
			writer,
			NewHTTPError(
				http.StatusBadRequest,
				"auth session is not for node registration",
				nil,
			),
		)

		return
	}

	if !registration && !authReq.IsSSHCheck() {
		httpUserError(
			writer,
			NewHTTPError(http.StatusBadRequest, "auth session is not for SSH check", nil),
		)

		return
	}

	state := rands.HexString(64)
	nonce := rands.HexString(64)

	registrationInfo := AuthInfo{
		AuthID:       authID,
		Registration: registration,
	}

	extras := make(
		[]oauth2.AuthCodeOption,
		0,
		len(a.cfg.ExtraParams)+defaultOAuthOptionsCount,
	)
	// Add PKCE verification if enabled
	if a.cfg.PKCE.Enabled {
		verifier := oauth2.GenerateVerifier()
		registrationInfo.Verifier = &verifier

		extras = append(extras, oauth2.AccessTypeOffline)

		switch a.cfg.PKCE.Method {
		case types.PKCEMethodS256:
			extras = append(extras, oauth2.S256ChallengeOption(verifier))
		case types.PKCEMethodPlain:
			// oauth2 does not have a plain challenge option, so we add it manually
			extras = append(
				extras,
				oauth2.SetAuthURLParam("code_challenge_method", "plain"),
				oauth2.SetAuthURLParam("code_challenge", verifier),
			)
		default:
			// An unknown method must not silently emit no challenge: a
			// verifier was generated and is sent at token exchange, so a
			// missing challenge degrades to no-PKCE without anyone noticing.
			httpError(
				writer,
				NewHTTPError(
					http.StatusInternalServerError,
					"internal server error",
					fmt.Errorf("%w: %q", errInvalidPKCEMethod, a.cfg.PKCE.Method),
				),
			)

			return
		}
	}

	// Add any extra parameters from configuration
	for k, v := range a.cfg.ExtraParams {
		extras = append(extras, oauth2.SetAuthURLParam(k, v))
	}

	extras = append(extras, oidc.Nonce(nonce))

	if !a.addAuthInfoToState(state, registrationInfo) {
		writer.Header().Set("Retry-After", "10")
		httpUserError(
			writer,
			NewHTTPError(
				http.StatusServiceUnavailable,
				"too many pending OIDC logins, try again later",
				nil,
			),
		)

		return
	}

	a.setCSRFCookie(writer, req, "state", state)
	a.setCSRFCookie(writer, req, "nonce", nonce)

	authURL := a.oauth2Config.AuthCodeURL(state, extras...)
	log.Debug().Caller().Msgf("redirecting to %s for authentication", authURL)

	http.Redirect(writer, req, authURL, http.StatusFound)
}

// OIDCCallbackHandler handles the callback from the OIDC endpoint
// Retrieves the nkey from the state cache and adds the node to the users email user
// TODO: A confirmation page for new nodes should be added to avoid phishing vulnerabilities
// TODO: Add groups information from OIDC tokens into node HostInfo
// Listens in /oidc/callback.
func (a *AuthProviderOIDC) OIDCCallbackHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	code, state, err := extractCodeAndStateParamFromRequest(req)
	if err != nil {
		httpUserError(writer, err)
		return
	}

	stateCookieName := getCookieName("state", state)

	cookieState, err := req.Cookie(stateCookieName)
	if err != nil {
		httpUserError(writer, NewHTTPError(http.StatusBadRequest, "state not found", err))
		return
	}

	if state != cookieState.Value {
		httpUserError(
			writer,
			NewHTTPError(http.StatusForbidden, "state did not match", nil),
		)

		return
	}

	// A cookie-bound callback spends its state even if authentication fails;
	// retrying then requires a fresh login flow rather than reusing the callback.
	authInfo := a.getAuthInfoFromState(state)
	if authInfo == nil {
		httpUserError(
			writer,
			NewHTTPError(http.StatusGone, "login session expired, try again", nil),
		)

		return
	}

	if req.URL.Query().Get("error") != "" {
		httpUserError(
			writer,
			NewHTTPError(http.StatusForbidden, "OIDC authentication failed", nil),
		)

		return
	}

	oauth2Token, err := a.getOauth2Token(req.Context(), code, authInfo)
	if err != nil {
		httpUserError(writer, err)
		return
	}

	idToken, err := a.extractIDToken(req.Context(), oauth2Token)
	if err != nil {
		httpUserError(writer, err)
		return
	}

	if idToken.Nonce == "" {
		httpUserError(
			writer,
			NewHTTPError(http.StatusBadRequest, "nonce not found in IDToken", err),
		)

		return
	}

	nonceCookieName := getCookieName("nonce", idToken.Nonce)

	nonce, err := req.Cookie(nonceCookieName)
	if err != nil {
		httpUserError(writer, NewHTTPError(http.StatusBadRequest, "nonce not found", err))
		return
	}

	if idToken.Nonce != nonce.Value {
		httpUserError(
			writer,
			NewHTTPError(http.StatusForbidden, "nonce did not match", nil),
		)

		return
	}

	// The state/nonce cookies have served their CSRF purpose; clear them so a
	// single-use pair does not linger in the browser until MaxAge.
	a.clearOIDCCallbackCookie(writer, stateCookieName)
	a.clearOIDCCallbackCookie(writer, nonceCookieName)

	nodeExpiry := a.determineNodeExpiry(idToken.Expiry)

	var claims types.OIDCClaims
	if err := idToken.Claims(&claims); err != nil { //nolint:noinlineerr
		httpUserError(writer, fmt.Errorf("decoding ID token claims: %w", err))
		return
	}

	// Fetch user information (email, groups, name, etc) from the userinfo endpoint
	// https://openid.net/specs/openid-connect-core-1_0.html#UserInfo
	var userinfo *oidc.UserInfo

	userinfo, err = a.oidcProvider.UserInfo(
		req.Context(),
		oauth2.StaticTokenSource(oauth2Token),
	)
	if err != nil {
		util.LogErr(err, "could not get userinfo; only using claims from id token")
	}

	// The [oidc.UserInfo] type only decodes some fields (Subject, Profile, Email, EmailVerified).
	// We are interested in other fields too (e.g. groups are required for allowedGroups) so we
	// decode into our own [types.OIDCUserInfo] type using the underlying claims struct.
	if userinfoClaims, ok := userInfoForSubject(userinfo, claims.Sub); ok {
		// Update the user with the userinfo claims (with id token claims as fallback).
		// TODO(kradalby): there might be more interesting fields here that we have not found yet.
		claims.Email, claims.EmailVerified = mergeEmailClaims(&claims, &userinfoClaims)
		claims.Username = cmp.Or(userinfoClaims.PreferredUsername, claims.Username)
		claims.Name = cmp.Or(userinfoClaims.Name, claims.Name)

		claims.ProfilePictureURL = cmp.Or(
			userinfoClaims.Picture,
			claims.ProfilePictureURL,
		)
		if userinfoClaims.Groups != nil {
			claims.Groups = userinfoClaims.Groups
		}
	}

	// The user claims are now updated from the userinfo endpoint so we can verify the user
	// against allowed emails, email domains, and groups.
	err = doOIDCAuthorization(a.cfg, &claims)
	if err != nil {
		httpUserError(writer, err)
		return
	}

	if !claims.IdentifierKeepsSubject() {
		log.Warn().
			Str("subject", claims.Sub).
			Msg("OIDC subject would be altered by provider identifier cleaning")
		httpUserError(
			writer,
			NewHTTPError(
				http.StatusForbidden,
				"OIDC subject cannot be used as a provider identifier",
				nil,
			),
		)

		return
	}

	user, userChange, err := a.createOrUpdateUserFromClaim(&claims)
	if err != nil {
		httpUserError(writer, userWriteError(err))

		return
	}

	a.h.Change(userChange)

	a.beginConfirmation(
		writer,
		req,
		authInfo.AuthID,
		authInfo.Registration,
		user,
		nodeExpiry,
	)
}

func userInfoForSubject(
	userinfo *oidc.UserInfo,
	subject string,
) (types.OIDCUserInfo, bool) {
	var claims types.OIDCUserInfo
	if userinfo == nil || userinfo.Claims(&claims) != nil {
		return claims, false
	}

	return claims, claims.Sub == subject
}

// mergeEmailClaims keeps each verification flag with the address it describes.
func mergeEmailClaims(
	claims *types.OIDCClaims,
	userinfo *types.OIDCUserInfo,
) (string, types.FlexibleBoolean) {
	if userinfo.Email == "" {
		return claims.Email, claims.EmailVerified
	}

	if userinfo.Email == claims.Email {
		return claims.Email, claims.EmailVerified || userinfo.EmailVerified
	}

	return userinfo.Email, userinfo.EmailVerified
}

func (a *AuthProviderOIDC) determineNodeExpiry(idTokenExpiration time.Time) *time.Time {
	if a.cfg.UseExpiryFromToken {
		return &idTokenExpiration
	}

	return nil
}

func extractCodeAndStateParamFromRequest(
	req *http.Request,
) (string, string, error) {
	query := req.URL.Query()
	code := query.Get("code")
	state := query.Get("state")

	hasAuthenticationResult := code != "" || query.Get("error") != ""
	if !hasAuthenticationResult || state == "" {
		return "", "", NewHTTPError(
			http.StatusBadRequest,
			"missing code or state parameter",
			errEmptyOIDCCallbackParams,
		)
	}

	// Reject states that are too short for [getCookieName] to splice
	// into a cookie name. Without this guard a request with
	// ?state=abc panics on the slice out-of-range and is recovered by
	// chi's [middleware.Recoverer], amplifying small-DoS log noise.
	if len(state) < cookieNamePrefixLen {
		return "", "", NewHTTPError(
			http.StatusBadRequest,
			"invalid state parameter",
			errOIDCStateTooShort,
		)
	}

	return code, state, nil
}

// getOauth2Token exchanges the code from the callback for an oauth2 token.
func (a *AuthProviderOIDC) getOauth2Token(
	ctx context.Context,
	code string,
	authInfo *AuthInfo,
) (*oauth2.Token, error) {
	var exchangeOpts []oauth2.AuthCodeOption

	if a.cfg.PKCE.Enabled && authInfo.Verifier != nil {
		exchangeOpts = []oauth2.AuthCodeOption{oauth2.VerifierOption(*authInfo.Verifier)}
	}

	oauth2Token, err := a.oauth2Config.Exchange(ctx, code, exchangeOpts...)
	if err != nil {
		return nil, NewHTTPError(
			http.StatusForbidden,
			"invalid code",
			fmt.Errorf("exchanging code for token: %w", err),
		)
	}

	return oauth2Token, nil
}

// extractIDToken extracts the ID token from the oauth2 token.
func (a *AuthProviderOIDC) extractIDToken(
	ctx context.Context,
	oauth2Token *oauth2.Token,
) (*oidc.IDToken, error) {
	rawIDToken, ok := oauth2Token.Extra("id_token").(string)
	if !ok {
		return nil, NewHTTPError(http.StatusBadRequest, "no id_token", errNoOIDCIDToken)
	}

	verifier := a.oidcProvider.Verifier(&oidc.Config{ClientID: a.cfg.ClientID})

	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, NewHTTPError(
			http.StatusForbidden,
			"failed to verify id_token",
			fmt.Errorf("verifying ID token: %w", err),
		)
	}

	return idToken, nil
}

// validateOIDCAllowedDomains checks that if AllowedDomains is provided,
// that the authenticated principal ends with @<alloweddomain>.
func validateOIDCAllowedDomains(
	allowedDomains []string,
	claims *types.OIDCClaims,
) error {
	if len(allowedDomains) > 0 {
		if _, domain, found := strings.CutLast(claims.Email, "@"); !found ||
			!slices.Contains(allowedDomains, domain) {
			return NewHTTPError(
				http.StatusUnauthorized,
				"unauthorised domain",
				errOIDCAllowedDomains,
			)
		}
	}

	return nil
}

// validateOIDCAllowedGroups checks if AllowedGroups is provided,
// and that the user has one group in the list.
// claims.Groups can be populated by adding a client scope named
// 'groups' that contains group membership.
func validateOIDCAllowedGroups(
	allowedGroups []string,
	claims *types.OIDCClaims,
) error {
	for _, group := range allowedGroups {
		if slices.Contains(claims.Groups, group) {
			return nil
		}
	}

	return NewHTTPError(
		http.StatusUnauthorized,
		"unauthorised group",
		errOIDCAllowedGroups,
	)
}

// validateOIDCAllowedUsers checks that if AllowedEmails is provided,
// that the authenticated principal is part of that list.
func validateOIDCAllowedUsers(
	allowedUsers []string,
	claims *types.OIDCClaims,
) error {
	if !slices.Contains(allowedUsers, claims.Email) {
		return NewHTTPError(
			http.StatusUnauthorized,
			"unauthorised user",
			errOIDCAllowedUsers,
		)
	}

	return nil
}

// doOIDCAuthorization applies authorization tests to claims.
//
// The following tests are always applied:
//
// - [validateOIDCAllowedGroups]
//
// The following tests are applied if cfg.RequireVerifiedEmail=false
// or claims.email_verified=true:
//
// - [validateOIDCAllowedDomains]
// - [validateOIDCAllowedUsers]
//
// NOTE that, contrary to the function name, [validateOIDCAllowedUsers]
// only checks the email address -- not the username.
func doOIDCAuthorization(
	cfg *types.OIDCConfig,
	claims *types.OIDCClaims,
) error {
	if len(cfg.AllowedGroups) > 0 {
		err := validateOIDCAllowedGroups(cfg.AllowedGroups, claims)
		if err != nil {
			return err
		}
	}

	trustEmail := !cfg.RequireVerifiedEmail || bool(claims.EmailVerified)

	hasEmailTests := len(cfg.AllowedDomains) > 0 || len(cfg.AllowedEmails) > 0
	if !trustEmail && hasEmailTests {
		return NewHTTPError(
			http.StatusUnauthorized,
			"unverified email",
			errOIDCUnverifiedEmail,
		)
	}

	if len(cfg.AllowedDomains) > 0 {
		err := validateOIDCAllowedDomains(cfg.AllowedDomains, claims)
		if err != nil {
			return err
		}
	}

	if len(cfg.AllowedEmails) > 0 {
		err := validateOIDCAllowedUsers(cfg.AllowedEmails, claims)
		if err != nil {
			return err
		}
	}

	return nil
}

func (a *AuthProviderOIDC) addAuthInfoToState(state string, info AuthInfo) bool {
	a.authCacheMu.Lock()
	defer a.authCacheMu.Unlock()

	// Len includes expired entries until the sweeper removes their bucket.
	for {
		oldest, _, ok := a.authCache.GetOldest()
		if !ok {
			break
		}

		if _, live := a.authCache.Peek(oldest); live {
			break
		}

		a.authCache.Remove(oldest)
	}

	if a.authCache.Contains(state) || a.authCache.Len() >= a.authCache.Cap() {
		return false
	}

	if info.Registration &&
		a.authCacheRegistrations.Load() >= int64(a.authCache.Cap()-authCacheSSHReserve) {
		return false
	}

	// Increment before Add: an expiry callback may run as soon as it is stored.
	if info.Registration {
		a.authCacheRegistrations.Add(1)
	}

	a.authCache.Add(state, info)

	return true
}

// getAuthInfoFromState retrieves and consumes the auth info for a state. The
// entry is removed on read so a state is single-use: a replayed callback cannot
// resolve the same auth session twice, even within the cache TTL.
func (a *AuthProviderOIDC) getAuthInfoFromState(state string) *AuthInfo {
	a.authCacheMu.Lock()
	defer a.authCacheMu.Unlock()

	authInfo, ok := a.authCache.Peek(state)
	a.authCache.Remove(state)

	if !ok {
		return nil
	}

	return &authInfo
}

func (a *AuthProviderOIDC) createOrUpdateUserFromClaim(
	claims *types.OIDCClaims,
) (*types.User, change.Change, error) {
	var (
		user *types.User
		err  error
		c    change.Change
	)

	a.userMu.Lock()
	defer a.userMu.Unlock()

	user, err = a.h.state.GetUserByOIDCIdentifier(claims.Identifier())
	if err != nil && !errors.Is(err, db.ErrUserNotFound) {
		return nil, change.Change{}, fmt.Errorf("creating or updating user: %w", err)
	}

	var bound bool

	if user == nil && a.cfg.BindLocalUsersByEmail {
		user, err = a.localUserByVerifiedEmail(claims)
		if err != nil {
			return nil, change.Change{}, fmt.Errorf("creating or updating user: %w", err)
		}

		bound = user != nil
	}

	// if the user is still not found, create a new empty user.
	// TODO(kradalby): This context is not inherited from the request, which is probably not ideal.
	// However, we need a context to use the OIDC provider.
	if user == nil {
		user = &types.User{}
		user.FromClaim(claims, a.cfg.RequireVerifiedEmail)

		user, c, err = a.createUser(*user, claims)
		if err != nil {
			return nil, change.Change{}, fmt.Errorf("creating user: %w", err)
		}
	} else {
		id, update := types.UserID(user.ID), a.updateFromClaims(*user, bound, claims)
		if bound {
			user, c, err = a.h.state.BindUserByEmail(id, claims.Email, update)
		} else {
			user, c, err = a.h.state.UpdateUser(id, update)
		}

		if err != nil {
			return nil, change.Change{}, fmt.Errorf("updating user: %w", err)
		}
	}

	if bound {
		log.Info().
			Uint(zf.UserID, user.ID).
			Str(zf.UserEmail, claims.Email).
			Str(zf.UserProviderID, user.ProviderIdentifier.String).
			Msg("local user bound to an OIDC identity by its verified email")
	}

	return user, c, nil
}

// createUser stores the user of a first login that found none to bind. A
// local user that came with the email since then is for the next login to
// bind; creating a second holder of the email would shut it out for good.
func (a *AuthProviderOIDC) createUser(
	user types.User,
	claims *types.OIDCClaims,
) (*types.User, change.Change, error) {
	if !a.cfg.BindLocalUsersByEmail {
		return a.h.state.CreateUser(user)
	}

	return a.h.state.CreateUserIf(user, func(users []types.User) error {
		if bindableByEmail(users, claims) != nil {
			return errOIDCUserChanged
		}

		return nil
	})
}

// updateFromClaims applies claims to the user as the write reads it, if it
// still has the identity of judged, the user the login looked up. An admin
// bind or unbind since then gave the user to another identity or took it
// from this one; writing the old identity back would undo it. A local user
// the login binds by email must still have that email too.
func (a *AuthProviderOIDC) updateFromClaims(
	judged types.User,
	bound bool,
	claims *types.OIDCClaims,
) func(*types.User) error {
	return func(u *types.User) error {
		if u.ProviderIdentifier != judged.ProviderIdentifier ||
			bound && u.Email != judged.Email {
			return errOIDCUserChanged
		}

		u.FromClaim(claims, a.cfg.RequireVerifiedEmail)

		return nil
	}
}

// errOIDCUserChanged fails a login whose user changed hands during it; the
// next login looks the user up again.
var errOIDCUserChanged = errors.New("the user changed during the login")

// userWriteError answers a failed user write of a login. A user that changed
// hands during the login, took a second holder of the email it binds by, or
// lost the identity to an admin's bind of another user, which the unique index
// refuses, is a race the next login resolves, not a fault.
func userWriteError(err error) error {
	if errors.Is(err, errOIDCUserChanged) ||
		errors.Is(err, state.ErrUserEmailShared) ||
		errors.Is(err, gorm.ErrDuplicatedKey) {
		return newHTTPUserError(
			http.StatusConflict,
			"user changed during the login",
			"Your account changed while you logged in. Start the login again.",
			err,
		)
	}

	return NewHTTPError(
		http.StatusInternalServerError,
		"could not create or update user",
		err,
	)
}

// localUserByVerifiedEmail is [bindableByEmail] of the stored users.
func (a *AuthProviderOIDC) localUserByVerifiedEmail(
	claims *types.OIDCClaims,
) (*types.User, error) {
	users, err := a.h.state.ListAllUsers()
	if err != nil {
		return nil, err
	}

	return bindableByEmail(users, claims), nil
}

// bindableByEmail is the local user of users a first login of claims takes
// over under oidc.bind_local_users_by_email, or nil. The email is the only
// proof of who logs in, so every doubt ends in a new user, as without the
// option: the claim must say the address is verified, whatever
// oidc.require_verified_email allows elsewhere; one user only may have the
// address, compared exactly as the policy compares it; and that user must
// be bound to no identity, which also makes the takeover happen once.
func bindableByEmail(users []types.User, claims *types.OIDCClaims) *types.User {
	if !claims.EmailVerified || claims.Email == "" {
		return nil
	}

	var found *types.User

	for i := range users {
		if users[i].Email != claims.Email {
			continue
		}

		if found != nil || users[i].FromIdentityProvider() {
			log.Warn().
				Str(zf.UserEmail, claims.Email).
				Msg("not binding an OIDC login by email: more than one user has the address, or an identity holds it")

			return nil
		}

		found = &users[i]
	}

	return found
}

// registerConfirmCSRFCookie is the cookie name used to bind the
// /register/confirm POST handler's CSRF token to the OIDC callback that
// rendered the interstitial. It includes a per-session prefix derived
// from the auth ID so cookies for unrelated registrations on the same
// browser do not collide.
const registerConfirmCSRFCookie = "headscale_register_confirm"

// registrationLinkSpentMsg is logged when a user returns to a
// registration link whose session is gone, which is usually a reload or a
// back button after they already confirmed. The page the user sees comes
// from [userMessageForStatusCode].
const registrationLinkSpentMsg = "registration link already used or expired"

const registrationLinkSpentUserMsg = "This link has already been used or has expired. " +
	"If your device is connected you are done; otherwise start the login again."

var errRegistrationLinkSpent = newHTTPUserError(
	http.StatusGone,
	registrationLinkSpentMsg,
	registrationLinkSpentUserMsg,
	nil,
)

// registerConfirmURL is the browser-facing URL of the confirmation page.
// It is built from server_url, like [AuthProviderOIDC.RegisterURL] and the
// OIDC redirect URI, so a Headscale that a reverse proxy serves under a
// path prefix hands the browser a URL that resolves.
func (a *AuthProviderOIDC) registerConfirmURL(authID types.AuthID) string {
	return authPathURL(a.serverURL, "register/confirm", authID)
}

// setRegisterConfirmCookie writes the per-session register-confirm CSRF
// cookie. Pass the CSRF token and authCacheExpiration seconds to set it;
// pass ("", -1) to clear it after the registration is finalised.
func (a *AuthProviderOIDC) setRegisterConfirmCookie(
	writer http.ResponseWriter,
	req *http.Request,
	authID types.AuthID,
	value string,
	maxAge int,
) {
	// Scope the cookie to the browser-facing path, which carries the
	// reverse proxy's prefix; the routed path does not.
	path := "/register/confirm/" + authID.Raw()
	//nolint:noinlineerr
	if u, err := url.Parse(a.registerConfirmURL(authID)); err == nil {
		path = u.Path
	}

	//nolint:gosec // G124: Secure from server_url scheme or req.TLS; HttpOnly + SameSite already set
	http.SetCookie(writer, &http.Cookie{
		Name:     registerConfirmCSRFCookie,
		Value:    value,
		Path:     path,
		MaxAge:   maxAge,
		Secure:   a.cookiesSecure() || req.TLS != nil,
		HttpOnly: true,
		// Lax, not Strict: the callback sets this cookie and immediately
		// redirects to the confirmation page. That hop ends a redirect
		// chain which began cross-site at the IdP, and Firefox evaluates
		// the whole chain, so a Strict cookie is withheld and the
		// confirmation page 403s. Lax still never rides a cross-site
		// POST, so the confirm submission stays protected.
		SameSite: http.SameSiteLaxMode,
	})
}

func (a *AuthProviderOIDC) sshCheckSource(
	authID types.AuthID,
	authReq *types.AuthRequest,
	user *types.User,
) (types.NodeView, error) {
	if !authReq.IsSSHCheck() {
		log.Warn().Caller().
			Str("auth_id", authID.Hidden()).
			Msg("OIDC callback hit non-registration path with auth request that is not an SSH check binding")

		return types.NodeView{}, NewHTTPError(
			http.StatusBadRequest,
			"auth session is not for SSH check",
			nil,
		)
	}

	binding := authReq.SSHCheckBinding()

	srcNode, ok := a.h.state.GetNodeByID(binding.SrcNodeID)
	if !ok {
		log.Warn().Caller().
			Str("auth_id", authID.Hidden()).
			Uint64("src_node_id", binding.SrcNodeID.Uint64()).
			Msg("SSH check src node no longer exists")

		return types.NodeView{}, NewHTTPError(
			http.StatusGone,
			"src node no longer exists",
			nil,
		)
	}

	// Strict identity binding: only the user that owns the src node
	// may approve an SSH check for that node. Tagged source nodes are
	// rejected because they have no user owner to compare against.
	if srcNode.IsTagged() || !srcNode.UserID().Valid() {
		log.Warn().Caller().
			Str("auth_id", authID.Hidden()).
			Uint64("src_node_id", binding.SrcNodeID.Uint64()).
			Bool("src_is_tagged", srcNode.IsTagged()).
			Str("oidc_user", user.Username()).
			Msg("SSH check rejected: src node has no user owner")

		return types.NodeView{}, NewHTTPError(
			http.StatusForbidden,
			"src node has no user owner",
			nil,
		)
	}

	if srcNode.UserID().Get() != user.ID {
		log.Warn().Caller().
			Str("auth_id", authID.Hidden()).
			Uint64("src_node_id", binding.SrcNodeID.Uint64()).
			Uint("src_owner_id", srcNode.UserID().Get()).
			Uint("oidc_user_id", user.ID).
			Str("oidc_user", user.Username()).
			Msg("SSH check rejected: OIDC user is not the owner of src node")

		return types.NodeView{}, NewHTTPError(
			http.StatusForbidden,
			"OIDC user is not the owner of the SSH source node",
			nil,
		)
	}

	return srcNode, nil
}

// beginConfirmation captures the resolved OIDC identity and
// node expiry into the cached [types.AuthRequest], sets the CSRF cookie, and
// redirects the browser to the confirmation page.
//
// The interstitial is served from its own URL rather than written inline
// here, because this request carries the single-use OAuth authorization
// code. A page rendered on this response leaves the browser parked on the
// code-bearing URL, and anything that reloads it — an extension calling
// window.location.reload(), the back button, pull-to-refresh, a prerender
// — re-enters the callback with a spent code and paints an error over the
// interstitial. Redirecting keeps the code exchange one-shot and makes the
// page the user waits on safe to reload.
func (a *AuthProviderOIDC) beginConfirmation(
	writer http.ResponseWriter,
	req *http.Request,
	authID types.AuthID,
	registration bool,
	user *types.User,
	nodeExpiry *time.Time,
) {
	authReq, ok := a.h.state.GetAuthCacheEntry(authID)
	if !ok {
		log.Debug().
			Caller().
			Str("auth_id", authID.Hidden()).
			Msg("auth session expired before authorization completed")
		httpUserError(
			writer,
			NewHTTPError(http.StatusGone, "login session expired, try again", nil),
		)

		return
	}

	if registration && !authReq.IsRegistration() {
		log.Warn().Caller().
			Str("auth_id", authID.Hidden()).
			Msg("OIDC callback hit registration path with auth request that is not a node registration")
		httpUserError(
			writer,
			NewHTTPError(
				http.StatusBadRequest,
				"auth session is not for node registration",
				nil,
			),
		)

		return
	}

	if !registration {
		_, err := a.sshCheckSource(authID, authReq, user)
		if err != nil {
			httpUserError(writer, err)

			return
		}
	}

	csrf := rands.HexString(32)

	authReq.SetPendingConfirmation(&types.PendingRegistrationConfirmation{
		UserID:             user.ID,
		ProviderIdentifier: user.ProviderIdentifier.String,
		NodeExpiry:         nodeExpiry,
		CSRF:               csrf,
	})

	a.setRegisterConfirmCookie(
		writer,
		req,
		authID,
		csrf,
		int(authCacheExpiration.Seconds()),
	)

	// 303 See Other so the browser issues a fresh GET for the
	// confirmation page and leaves the code-bearing URL behind as a
	// transient hop rather than a history entry it can return to.
	http.Redirect(writer, req, a.registerConfirmURL(authID), http.StatusSeeOther)
}

// pendingUser is the user of pending while it has the identity that logged
// in. An admin bind or unbind since gave the user to another identity, or
// took it from this one, so the login no longer speaks for the user.
func (a *AuthProviderOIDC) pendingUser(
	pending *types.PendingRegistrationConfirmation,
) (*types.User, error) {
	user, err := a.h.state.GetUserByID(types.UserID(pending.UserID))
	if err != nil {
		return nil, fmt.Errorf("looking up user: %w", err)
	}

	if user.ProviderIdentifier.String != pending.ProviderIdentifier {
		return nil, loginVoided(state.ErrLoginIdentityChanged)
	}

	return user, nil
}

// loginVoided is the answer to a login whose user an admin bound to another
// identity since; State checks again as it acts ([state.ErrLoginIdentityChanged]).
func loginVoided(err error) error {
	return newHTTPUserError(
		http.StatusForbidden,
		"user bound to another identity since the login",
		"Your account changed since you logged in. Start the login again.",
		err,
	)
}

// RegisterConfirmGetHandler renders the OIDC registration or SSH confirmation
// interstitial. It is reached via the redirect that
// [AuthProviderOIDC.beginConfirmation] issues from the OIDC
// callback, and it is safe to reload: it only reads the pending
// confirmation captured on the cached [types.AuthRequest] and never touches
// the one-time code exchange.
//
// Listens in GET /register/confirm/:auth_id.
func (a *AuthProviderOIDC) RegisterConfirmGetHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	authID, err := authIDFromRequest(req)
	if err != nil {
		httpUserError(writer, err)

		return
	}

	// An answered request is spent too, though the cache still holds it.
	authReq, ok := a.h.state.AuthRequest(authID)
	if !ok {
		httpUserError(writer, errRegistrationLinkSpent)

		return
	}

	pending := authReq.PendingConfirmation()
	if pending == nil {
		httpUserError(
			writer,
			NewHTTPError(http.StatusForbidden, "registration not OIDC-authorized", nil),
		)

		return
	}

	// Only the browser that completed the OIDC flow holds this cookie, and
	// holding it is what authorises the confirm POST. Requiring it here too
	// keeps the device details, and the token that finalises the
	// registration, away from anyone who merely knows the auth ID — which
	// the node being registered does.
	cookie, err := req.Cookie(registerConfirmCSRFCookie)
	if err != nil {
		httpUserError(
			writer,
			NewHTTPError(http.StatusForbidden, "missing csrf cookie", err),
		)

		return
	}

	if cookie.Value != pending.CSRF {
		httpUserError(
			writer,
			NewHTTPError(http.StatusForbidden, "csrf token mismatch", nil),
		)

		return
	}

	user, err := a.pendingUser(pending)
	if err != nil {
		httpUserError(writer, err)

		return
	}

	info := templates.RegisterConfirmInfo{
		FormAction:    a.registerConfirmURL(authID),
		CSRFTokenName: registerConfirmCSRFCookie,
		CSRFToken:     pending.CSRF,
		User:          user.Display(),
	}

	var content string

	if authReq.IsSSHCheck() {
		src, err := a.sshCheckSource(authID, authReq, user)
		if err != nil {
			httpUserError(writer, err)

			return
		}

		dst, ok := a.h.state.GetNodeByID(authReq.SSHCheckBinding().DstNodeID)
		if !ok {
			httpUserError(
				writer,
				NewHTTPError(http.StatusGone, "destination node no longer exists", nil),
			)

			return
		}

		content = templates.SSHCheckConfirm(info, src.GivenName(), dst.GivenName()).
			Render()
	} else {
		regData := authReq.RegistrationData()
		info.Hostname = regData.Hostname
		info.MachineKey = regData.MachineKey.ShortString()

		if node, ok := a.h.state.LoginNode(regData, types.UserID(user.ID)); ok {
			info.ExistingNode = node.GivenName()
		}

		if regData.Hostinfo != nil {
			info.OS = regData.Hostinfo.OS
			info.Tags = regData.Hostinfo.RequestTags
		}

		content = templates.RegisterConfirm(info).Render()
	}

	// The page carries the token that finalises the registration, so no
	// shared cache or history restore may serve it back.
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusOK)

	if _, err := writer.Write([]byte(content)); err != nil { //nolint:noinlineerr
		util.LogErr(err, "Failed to write HTTP response")
	}
}

// RegisterConfirmHandler is the POST endpoint behind the OIDC
// confirmation interstitial. It validates the CSRF cookie against the
// form-submitted token, then finalises registration or SSH approval.
func (a *AuthProviderOIDC) RegisterConfirmHandler(
	writer http.ResponseWriter,
	req *http.Request,
) {
	authID, err := authIDFromRequest(req)
	if err != nil {
		httpUserError(writer, err)

		return
	}

	// Cap the form body. The confirmation form is a single CSRF token,
	// so 4 KiB is generous and prevents an unauthenticated client from
	// submitting an arbitrarily large body to ParseForm.
	req.Body = http.MaxBytesReader(writer, req.Body, 4*1024)

	//nolint:noinlineerr,gosec // body is bounded above
	if err := req.ParseForm(); err != nil {
		httpUserError(writer, NewHTTPError(http.StatusBadRequest, "invalid form", err))

		return
	}

	//nolint:gosec // body is bounded above
	formCSRF := req.PostFormValue(registerConfirmCSRFCookie)
	if formCSRF == "" {
		httpUserError(
			writer,
			NewHTTPError(http.StatusBadRequest, "missing csrf token", nil),
		)

		return
	}

	cookie, err := req.Cookie(registerConfirmCSRFCookie)
	if err != nil {
		httpUserError(
			writer,
			NewHTTPError(http.StatusForbidden, "missing csrf cookie", err),
		)

		return
	}

	if cookie.Value != formCSRF {
		httpUserError(
			writer,
			NewHTTPError(http.StatusForbidden, "csrf token mismatch", nil),
		)

		return
	}

	authReq, ok := a.h.state.GetAuthCacheEntry(authID)
	if !ok {
		httpUserError(writer, errRegistrationLinkSpent)

		return
	}

	pending := authReq.PendingConfirmation()
	if pending == nil {
		httpUserError(
			writer,
			NewHTTPError(http.StatusForbidden, "registration not OIDC-authorized", nil),
		)

		return
	}

	if pending.CSRF != cookie.Value {
		httpUserError(
			writer,
			NewHTTPError(
				http.StatusForbidden,
				"csrf token does not match cached registration",
				nil,
			),
		)

		return
	}

	user, err := a.pendingUser(pending)
	if err != nil {
		httpUserError(writer, err)

		return
	}

	var content *bytes.Buffer

	if authReq.IsSSHCheck() {
		_, err := a.sshCheckSource(authID, authReq, user)
		if err != nil {
			httpUserError(writer, err)

			return
		}

		// The page says what the machine was told: an answer that came
		// first leaves this one spent.
		err = a.h.state.ApproveSSHCheckAs(req.Context(), authID, authReq, pending)
		if err != nil {
			if requestEnded(req, err) {
				return
			}

			switch {
			case errors.Is(err, db.ErrNodeNotFoundRegistrationCache):
				err = errRegistrationLinkSpent
			case errors.Is(err, state.ErrLoginIdentityChanged):
				err = loginVoided(err)
			}

			httpUserError(writer, err)

			return
		}

		content = renderAuthSuccessTemplate(user)
	} else {
		_, reauth := a.h.state.LoginNode(
			authReq.RegistrationData(),
			types.UserID(user.ID),
		)

		node, err := a.handleRegistration(
			req.Context(),
			user,
			authID,
			authReq,
			pending.NodeExpiry,
			pending,
		)
		if err != nil {
			if requestEnded(req, err) {
				return
			}

			if errors.Is(err, db.ErrNodeNotFoundRegistrationCache) {
				httpUserError(writer, newHTTPUserError(
					http.StatusGone,
					registrationLinkSpentMsg,
					registrationLinkSpentUserMsg,
					err,
				))

				return
			}

			httpUserError(writer, err)

			return
		}

		content = renderRegistrationSuccessTemplate(user, node, reauth)
	}

	// Clear the CSRF cookie now that the request is final.
	a.setRegisterConfirmCookie(writer, req, authID, "", -1)

	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusOK)

	// [renderRegistrationSuccessTemplate]'s output only embeds
	// HTML-escaped values from a server-side template, so the gosec
	// XSS warning is a false positive here.
	if _, err := writer.Write(content.Bytes()); err != nil { //nolint:noinlineerr,gosec
		util.LogErr(err, "Failed to write HTTP response")
	}
}

// requestEnded reports whether err is req's context ending: the browser left
// while its answer waited, which is no fault to log or answer.
func requestEnded(req *http.Request, err error) bool {
	ended := req.Context().Err()

	return ended != nil && errors.Is(err, ended)
}

func (a *AuthProviderOIDC) handleRegistration(
	ctx context.Context,
	user *types.User,
	registrationID types.AuthID,
	authReq *types.AuthRequest,
	expiry *time.Time,
	login *types.PendingRegistrationConfirmation,
) (types.NodeView, error) {
	node, _, nodeChange, err := a.h.state.HandleNodeFromAuthPathBy(
		ctx,
		registrationID,
		authReq,
		types.UserID(user.ID),
		expiry,
		util.RegisterMethodOIDC,
		login,
	)
	a.h.Change(nodeChange)

	if err != nil {
		if errors.Is(err, state.ErrLoginIdentityChanged) {
			return types.NodeView{}, loginVoided(err)
		}

		if errors.Is(err, types.ErrHostinfoTooLarge) {
			return types.NodeView{}, newHTTPUserError(
				http.StatusBadRequest,
				"node report too large",
				"This device reports too much data. Ask your administrator to reduce its reported metadata, then sign in again.",
				err,
			)
		}

		// As on Tailscale SaaS, the reason is the message: without it the
		// person who just authenticated sees a generic 500 page for what is
		// their request being refused, not the server failing.
		if errors.Is(err, state.ErrRequestedTagsInvalidOrNotPermitted) {
			return types.NodeView{}, newHTTPUserError(
				http.StatusBadRequest,
				err.Error(),
				err.Error(),
				err,
			)
		}

		return types.NodeView{}, fmt.Errorf("registering node: %w", err)
	}

	return node, nil
}

func renderRegistrationSuccessTemplate(
	user *types.User,
	node types.NodeView,
	reauth bool,
) *bytes.Buffer {
	result := templates.AuthSuccessResult{
		Title:   "Headscale - Node Reauthenticated",
		Heading: "Node reauthenticated",
		Verb:    "Reauthenticated",
		User:    user.Display(),
		Message: "You can now close this window.",
	}
	if node.IsTagged() {
		result.User = strings.Join(node.Tags().AsSlice(), ", ")
	}

	if !reauth {
		result.Title = "Headscale - Node Registered"
		result.Heading = "Node registered"
		result.Verb = "Registered"
	}

	if !node.Approved() {
		result.Heading = "Device approval required"
		result.Message = fmt.Sprintf(
			"Node %s (%s) is registered. Contact your administrator to approve this device.",
			node.StringID(),
			node.GivenName(),
		)
	}

	return bytes.NewBufferString(templates.AuthSuccess(result).Render())
}

func renderAuthSuccessTemplate(
	user *types.User,
) *bytes.Buffer {
	result := templates.AuthSuccessResult{
		Title:   "Headscale - SSH Session Authorized",
		Heading: "SSH session authorized",
		Verb:    "Authorized",
		User:    user.Display(),
		Message: "You may return to your terminal.",
	}

	return bytes.NewBufferString(templates.AuthSuccess(result).Render())
}

// getCookieName generates a unique cookie name based on a cookie value. It
// uses at most [cookieNamePrefixLen] bytes of value, and fewer if value is
// shorter, so a short value (e.g. a malformed nonce from a misbehaving IdP)
// yields a non-matching name rather than panicking with slice-out-of-range.
func getCookieName(baseName, value string) string {
	n := min(len(value), cookieNamePrefixLen)

	return fmt.Sprintf("%s_%s", baseName, value[:n])
}

// clearOIDCCallbackCookie expires an OIDC callback cookie by name. Matching
// the browser-facing path the cookie was set with is required for the browser
// to drop it.
func (a *AuthProviderOIDC) clearOIDCCallbackCookie(w http.ResponseWriter, name string) {
	//nolint:gosec // G124: a deletion cookie (empty value, MaxAge<0); security attributes are moot
	http.SetCookie(w, &http.Cookie{
		Name:   name,
		Path:   a.oidcCallbackPath(),
		MaxAge: -1,
	})
}

func (a *AuthProviderOIDC) setCSRFCookie(
	w http.ResponseWriter,
	r *http.Request,
	name string,
	val string,
) {
	//nolint:gosec // G124: Secure from server_url scheme or req.TLS; HttpOnly + SameSite set below
	c := &http.Cookie{
		Path:     a.oidcCallbackPath(),
		Name:     getCookieName(name, val),
		Value:    val,
		MaxAge:   int(time.Hour.Seconds()),
		Secure:   a.cookiesSecure() || r.TLS != nil,
		HttpOnly: true,
		// Lax, not Strict: the OIDC callback is a cross-site top-level GET
		// redirect from the IdP that must still carry this cookie. Strict
		// would drop it and break login. Setting it explicitly also stops
		// pre-Lax-default browsers from sending it on other cross-site
		// requests.
		SameSite: http.SameSiteLaxMode,
	}
	http.SetCookie(w, c)
}
