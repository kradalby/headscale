package hscontrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/juanfont/headscale/hscontrol/capver"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/dns/dnstest"
	"github.com/juanfont/headscale/hscontrol/mapper"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/control/ts2021"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netutil"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

var privateDiagnosticPaths = []string{
	"/metrics",
	"/debug/",
	"/debug/vars",
	"/debug/varz",
	"/debug/pprof/",
	"/debug/pprof/goroutine",
	"/debug/statsviz/",
	"/debug/statsviz/ws",
	"/debug/overview",
	"/debug/config",
	"/debug/policy",
	"/debug/filter",
	"/debug/ssh",
	"/debug/derp",
	"/debug/nodestore",
	"/debug/registration-cache",
	"/debug/routes",
	"/debug/policy-manager",
	"/debug/mapresponses",
	"/debug/batcher",
	"/debug/ping",
}

// TestNoiseRouter_DoesNotExposeAdministrativeEndpoints covers https://github.com/juanfont/headscale/issues/3571.
func TestNoiseRouter_DoesNotExposeAdministrativeEndpoints(t *testing.T) {
	t.Parallel()

	for _, metricsAddr := range []string{"", "127.0.0.1:9090"} {
		t.Run("metrics_addr="+metricsAddr, func(t *testing.T) {
			t.Parallel()

			serverKey := key.NewMachine()
			app := &Headscale{
				cfg: &types.Config{
					MetricsAddr: types.ListenAddr(metricsAddr),
				},
				noisePrivateKey: &serverKey,
			}
			server := httptest.NewServer(http.HandlerFunc(app.NoiseUpgradeHandler))
			t.Cleanup(server.Close)

			dialer := tsdial.NewDialer(netmon.NewStatic())

			t.Cleanup(func() { assert.NoError(t, dialer.Close()) })

			// A fresh machine key has no registered node or credentials.
			client, err := ts2021.NewClient(ts2021.ClientOpts{
				ServerURL:    server.URL,
				PrivKey:      key.NewMachine(),
				ServerPubKey: serverKey.Public(),
				Dialer:       dialer,
				Logf:         t.Logf,
			})
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, client.Close()) })

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			resp, err := client.DoWithBody(
				ctx,
				http.MethodGet,
				"/machine/whoami",
				key.NodePublic{},
				nil,
			)
			require.NoError(t, err)
			assert.Equal(
				t,
				http.StatusNotImplemented,
				resp.StatusCode,
				"the Noise protocol router must remain reachable before registration",
			)
			require.NoError(t, resp.Body.Close())

			paths := slices.Concat(privateDiagnosticPaths, []string{
				"/api/v1/node",
				"/api/v1/apikey",
				"/api/v1/debug/node",
				"/api/v1/openapi.yaml",
				"/api/v2/tailnet/-/settings",
				"/api/v2/tailnet/-/keys",
				"/api/v2/docs",
			})
			for _, path := range paths {
				for _, method := range []string{http.MethodGet, http.MethodHead} {
					t.Run(method+" "+path, func(t *testing.T) {
						resp, err := client.DoWithBody(
							ctx,
							method,
							path,
							key.NodePublic{},
							nil,
						)
						require.NoError(t, err)

						defer resp.Body.Close()

						assert.Equal(
							t,
							2,
							resp.ProtoMajor,
						)
						assert.Equal(
							t,
							http.StatusNotFound,
							resp.StatusCode,
							"administrative endpoints must not be mounted on Noise",
						)
					})
				}
			}
		})
	}
}

func TestMetricsRouterIsolation(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	public := app.HTTPHandler()

	for _, path := range privateDiagnosticPaths {
		t.Run(path, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
			rec := httptest.NewRecorder()
			public.ServeHTTP(rec, req)

			assert.Equal(
				t,
				http.StatusNotFound,
				rec.Code,
				"diagnostic endpoints must not be mounted on the public router",
			)
		})
	}

	private := app.debugHTTPServer().Handler
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	private.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "# HELP")
}

// newNoiseRouterWithBodyLimit builds a chi router with the same body-limit
// middleware used in the real Noise router but wired to a test handler that
// captures the [io.ReadAll] result. This lets us verify the limit without
// needing a full [Headscale] instance.
func newNoiseRouterWithBodyLimit(readBody *[]byte, readErr *error) http.Handler {
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, noiseBodyLimit)
			next.ServeHTTP(w, r)
		})
	})

	handler := func(w http.ResponseWriter, r *http.Request) {
		*readBody, *readErr = io.ReadAll(r.Body)
		if *readErr != nil {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)

			return
		}

		w.WriteHeader(http.StatusOK)
	}

	r.Post("/machine/map", handler)
	r.Post("/machine/register", handler)

	return r
}

func TestNoiseBodyLimit_MapEndpoint(t *testing.T) {
	t.Parallel()

	t.Run("normal_map_request", func(t *testing.T) {
		t.Parallel()

		var body []byte

		var readErr error

		router := newNoiseRouterWithBodyLimit(&body, &readErr)

		mapReq := tailcfg.MapRequest{Version: 100, Stream: true}
		payload, err := json.Marshal(mapReq)
		require.NoError(t, err)

		req := httptest.NewRequestWithContext(
			context.Background(),
			http.MethodPost,
			"/machine/map",
			bytes.NewReader(payload),
		)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		require.NoError(t, readErr)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Len(t, body, len(payload))
	})

	t.Run("oversized_body_rejected", func(t *testing.T) {
		t.Parallel()

		var body []byte

		var readErr error

		router := newNoiseRouterWithBodyLimit(&body, &readErr)

		oversized := bytes.Repeat([]byte("x"), int(noiseBodyLimit)+1)
		req := httptest.NewRequestWithContext(
			context.Background(),
			http.MethodPost,
			"/machine/map",
			bytes.NewReader(oversized),
		)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		require.Error(t, readErr)
		assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
		assert.LessOrEqual(t, len(body), int(noiseBodyLimit))
	})
}

func TestNoiseBodyLimit_RegisterEndpoint(t *testing.T) {
	t.Parallel()

	t.Run("normal_register_request", func(t *testing.T) {
		t.Parallel()

		var body []byte

		var readErr error

		router := newNoiseRouterWithBodyLimit(&body, &readErr)

		regReq := tailcfg.RegisterRequest{Version: 100}
		payload, err := json.Marshal(regReq)
		require.NoError(t, err)

		req := httptest.NewRequestWithContext(
			context.Background(),
			http.MethodPost,
			"/machine/register",
			bytes.NewReader(payload),
		)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		require.NoError(t, readErr)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Len(t, body, len(payload))
	})

	t.Run("oversized_body_rejected", func(t *testing.T) {
		t.Parallel()

		var body []byte

		var readErr error

		router := newNoiseRouterWithBodyLimit(&body, &readErr)

		oversized := bytes.Repeat([]byte("x"), int(noiseBodyLimit)+1)
		req := httptest.NewRequestWithContext(
			context.Background(),
			http.MethodPost,
			"/machine/register",
			bytes.NewReader(oversized),
		)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		require.Error(t, readErr)
		assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
		assert.LessOrEqual(t, len(body), int(noiseBodyLimit))
	})
}

func TestNoiseBodyLimit_AtExactLimit(t *testing.T) {
	t.Parallel()

	var body []byte

	var readErr error

	router := newNoiseRouterWithBodyLimit(&body, &readErr)

	payload := bytes.Repeat([]byte("a"), int(noiseBodyLimit))
	req := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		"/machine/map",
		bytes.NewReader(payload),
	)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	require.NoError(t, readErr)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Len(t, body, int(noiseBodyLimit))
}

// TestPollNetMapHandler_OversizedBody calls the real handler with a
// [http.MaxBytesReader]-wrapped body to verify it fails gracefully (json decode
// error on truncated data) rather than consuming unbounded memory.
func TestPollNetMapHandler_OversizedBody(t *testing.T) {
	t.Parallel()

	ns := &noiseServer{}

	oversized := bytes.Repeat([]byte("x"), int(noiseBodyLimit)+1)
	req := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		"/machine/map",
		bytes.NewReader(oversized),
	)
	rec := httptest.NewRecorder()
	req.Body = http.MaxBytesReader(rec, req.Body, noiseBodyLimit)

	ns.PollNetMapHandler(rec, req)

	// Body is truncated → [json.Decoder.Decode] fails → [httpError] returns 500.
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
}

func pollMapRequest(
	t *testing.T,
	ns *noiseServer,
	remoteAddr string,
	mapRequest tailcfg.MapRequest,
) *httptest.ResponseRecorder {
	t.Helper()

	payload, err := json.Marshal(mapRequest)
	require.NoError(t, err)

	req := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		"/machine/map",
		bytes.NewReader(payload),
	)
	req.RemoteAddr = remoteAddr
	rec := httptest.NewRecorder()

	ns.PollNetMapHandler(rec, req)

	return rec
}

func TestPollNetMapHandler_LastControlAddress(t *testing.T) {
	app := createTestApp(t)
	user := app.state.CreateUserForTest("control-address-user")
	node := app.state.CreateRegisteredNodeForTest(user, "control-address-node")
	node.User = user
	node.Endpoints = types.AddrPorts{
		netip.MustParseAddrPort("198.51.100.77:41641"),
	}
	view := app.state.PutNodeInStoreForTest(*node)

	ns := &noiseServer{headscale: app, machineKey: view.MachineKey()}
	request := tailcfg.MapRequest{
		Version:   tailcfg.CurrentCapabilityVersion,
		NodeKey:   view.NodeKey(),
		OmitPeers: true,
		Endpoints: []netip.AddrPort{
			netip.MustParseAddrPort("198.51.100.77:41641"),
		},
	}

	for _, test := range []struct {
		name       string
		remoteAddr string
		want       string
	}{
		{name: "direct IPv4 with port", remoteAddr: "203.0.113.10:52184", want: "203.0.113.10"},
		{name: "direct IPv6 with port", remoteAddr: "[2001:db8::10]:52184", want: "2001:db8::10"},
		{name: "trusted proxy IPv4 without port", remoteAddr: "192.0.2.44", want: "192.0.2.44"},
		{name: "trusted proxy IPv6 without port", remoteAddr: "2001:db8::44", want: "2001:db8::44"},
		{name: "IPv4-mapped IPv6", remoteAddr: "[::ffff:203.0.113.44]:52184", want: "203.0.113.44"},
	} {
		t.Run(test.name, func(t *testing.T) {
			resp := pollMapRequest(t, ns, test.remoteAddr, request)
			require.Equalf(t, http.StatusOK, resp.Code, "body: %s", resp.Body)

			stored, ok := app.state.GetNodeByID(view.ID())
			require.True(t, ok)
			require.True(t, stored.LastControlAddress().Valid())
			assert.Equal(t, test.want, stored.LastControlAddress().Get().String())
		})
	}

	// Seeded, so the cases below do not depend on the ones above.
	wantUnchanged := netip.MustParseAddr("203.0.113.50")
	require.NoError(t, app.state.SetLastControlAddress(view.ID(), wantUnchanged))

	t.Run("invalid address is ignored", func(t *testing.T) {
		resp := pollMapRequest(t, ns, "not-an-address", request)
		require.Equalf(t, http.StatusOK, resp.Code, "body: %s", resp.Body)

		stored, ok := app.state.GetNodeByID(view.ID())
		require.True(t, ok)
		require.True(t, stored.LastControlAddress().Valid())
		assert.Equal(t, wantUnchanged, stored.LastControlAddress().Get())
	})

	t.Run("machine key mismatch cannot overwrite", func(t *testing.T) {
		rogue := &noiseServer{headscale: app, machineKey: key.NewMachine().Public()}
		resp := pollMapRequest(t, rogue, "192.0.2.99:1234", request)
		assert.Equal(t, http.StatusNotFound, resp.Code)

		stored, ok := app.state.GetNodeByID(view.ID())
		require.True(t, ok)
		assert.Equal(t, wantUnchanged, stored.LastControlAddress().Get())
	})

	t.Run("unknown node cannot overwrite", func(t *testing.T) {
		unknownRequest := request
		unknownRequest.NodeKey = key.NewNode().Public()
		resp := pollMapRequest(t, ns, "192.0.2.100:1234", unknownRequest)
		assert.Equal(t, http.StatusNotFound, resp.Code)

		stored, ok := app.state.GetNodeByID(view.ID())
		require.True(t, ok)
		assert.Equal(t, wantUnchanged, stored.LastControlAddress().Get())
	})

	api := registerAPIV2(t, app)
	attrs := getDevicePostureAttributes(t, api, view.StringID())
	assert.Equal(
		t,
		map[string]any{"type": "IpAddr", "value": wantUnchanged.String()},
		attrs.Attributes["ip:publicAddress"],
	)
	encodedAttrs, err := json.Marshal(attrs)
	require.NoError(t, err)
	assert.NotContains(
		t,
		string(encodedAttrs),
		"198.51.100.77",
		"reported Magicsock endpoints must not influence posture attributes",
	)
}

// TestRegistrationHandler_OversizedBody calls the real handler with a
// [http.MaxBytesReader]-wrapped body to verify it returns an error response
// rather than consuming unbounded memory.
func TestRegistrationHandler_OversizedBody(t *testing.T) {
	t.Parallel()

	ns := &noiseServer{}

	oversized := bytes.Repeat([]byte("x"), int(noiseBodyLimit)+1)
	req := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		"/machine/register",
		bytes.NewReader(oversized),
	)
	rec := httptest.NewRecorder()
	req.Body = http.MaxBytesReader(rec, req.Body, noiseBodyLimit)

	ns.RegistrationHandler(rec, req)

	// [json.Decoder.Decode] returns [http.MaxBytesError] before any field is
	// decoded, so [rejectUnsupported] sees version 0 and answers 400 before
	// the decode error is reported.
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// serveRegister guards against panics so a handler that reaches a nil
// dependency fails its own row instead of the whole test binary. body is
// any so a [json.RawMessage] can carry a request that fails to decode.
func serveRegister(t *testing.T, ns *noiseServer, body any) *httptest.ResponseRecorder {
	t.Helper()

	payload, err := json.Marshal(body)
	require.NoError(t, err)

	req := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		"/machine/register",
		bytes.NewReader(payload),
	)
	rec := httptest.NewRecorder()

	require.NotPanics(t, func() {
		ns.RegistrationHandler(rec, req)
	})

	return rec
}

func TestRegistrationHandler_AdmissionRetry(t *testing.T) {
	app := createTestApp(t, func(cfg *types.Config) {
		cfg.Tuning.RegisterCacheMaxEntries = 1
	})
	defer func() { require.NoError(t, app.state.Close()) }()

	require.NoError(
		t,
		app.state.SetAuthCacheEntry(types.MustAuthID(), types.NewAuthRequest()),
	)

	ns := &noiseServer{headscale: app, machineKey: key.NewMachine().Public()}
	rec := serveRegister(t, ns, tailcfg.RegisterRequest{
		Version:  capver.MinSupportedCapabilityVersion,
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "node"},
	})
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.NotEmpty(t, rec.Header().Get("Retry-After"))

	var response tailcfg.RegisterResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
	require.Empty(t, response.AuthURL)
	require.NotEmpty(t, response.Error)
}

// A client shows and ends on an error that comes with HTTP 200, so a fault of
// the server comes without, and does not say what the database said. A full
// address range stays until an admin acts, so the user is told.
func TestRegistrationHandler_ServerFault(t *testing.T) {
	for _, tt := range []struct {
		name  string
		fault func(t *testing.T, app *Headscale)
		code  int
		text  string
		// level is how the operator is told, once.
		level string
	}{
		{
			name: "no-database",
			fault: func(t *testing.T, app *Headscale) {
				t.Helper()
				require.NoError(t, app.state.Close())
			},
			code:  http.StatusInternalServerError,
			text:  "internal server error",
			level: "error",
		},
		{
			name:  "no-address-left",
			fault: func(*testing.T, *Headscale) {},
			code:  http.StatusOK,
			text:  db.ErrCouldNotAllocateIP.Error(),
			level: "warn",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			app := createTestApp(t, func(cfg *types.Config) {
				// No address for a node.
				cfg.Prefixes.V4 = new(netip.MustParsePrefix("100.64.0.0/31"))
				cfg.Prefixes.V6 = nil
			})
			user := app.state.CreateUserForTest("user")
			pak, err := app.state.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
			require.NoError(t, err)
			tt.fault(t, app)

			var logged bytes.Buffer

			old, oldLevel := log.Logger, zerolog.GlobalLevel()
			log.Logger = zerolog.New(zerolog.SyncWriter(&logged))

			zerolog.SetGlobalLevel(zerolog.WarnLevel)

			t.Cleanup(func() {
				log.Logger = old

				zerolog.SetGlobalLevel(oldLevel)
			})

			ns := &noiseServer{headscale: app, machineKey: key.NewMachine().Public()}
			rec := serveRegister(t, ns, tailcfg.RegisterRequest{
				Version:  tailcfg.CurrentCapabilityVersion,
				NodeKey:  key.NewNode().Public(),
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				Hostinfo: &tailcfg.Hostinfo{Hostname: "node"},
			})
			assert.Equal(t, tt.code, rec.Code)

			var resp tailcfg.RegisterResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			assert.Contains(t, resp.Error, tt.text)

			require.Equal(t, 1, strings.Count(logged.String(), "\n"), logged.String())

			var line struct{ Level, Error, Message string }
			require.NoError(t, json.Unmarshal(logged.Bytes(), &line))
			assert.Equal(t, tt.level, line.Level)
			assert.Equal(t, "registration refused", line.Message)
			assert.NotEmpty(t, line.Error)
			assert.NotEqual(t, tt.text, line.Error, "the operator is told the cause")
		})
	}
}

// TestPostgresLoginWithAKeyThatGoes: a deletion of the auth key that ended
// without an answer commits after the login read the key. The login changes
// nothing and is answered as one that comes after the deletion.
func TestPostgresLoginWithAKeyThatGoes(t *testing.T) {
	postgres := onPostgres(t)

	for _, again := range []bool{false, true} {
		t.Run(fmt.Sprintf("has a node %t", again), func(t *testing.T) {
			app := createTestApp(t, postgres)
			user := app.state.CreateUserForTest("user")
			ns := &noiseServer{headscale: app, machineKey: key.NewMachine().Public()}
			dbase := app.state.DB().DB

			authKey := func() *types.PreAuthKeyNew {
				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					true,
					false,
					nil,
					nil,
				)
				require.NoError(t, err)

				return pak
			}
			login := func(authKey string) (int, string) {
				rec := serveRegister(t, ns, tailcfg.RegisterRequest{
					Version:  tailcfg.CurrentCapabilityVersion,
					NodeKey:  key.NewNode().Public(),
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: authKey},
					Hostinfo: &tailcfg.Hostinfo{Hostname: "node"},
				})

				return rec.Code, rec.Body.String()
			}
			nodeKeys := func() []string {
				var keys []string

				err := dbase.Model(&types.Node{}).Pluck("node_key", &keys).Error
				require.NoError(t, err)

				return keys
			}

			if again {
				login(authKey().Key)
				require.Len(t, nodeKeys(), 1)
			}

			before, pak := nodeKeys(), authKey()

			var gone sync.Once

			goes := func(tx *gorm.DB) {
				if tx.Statement.Table != "nodes" {
					return
				}

				gone.Do(func() {
					// On a connection of its own.
					err := dbase.Delete(&types.Credential{}, pak.ID).Error
					assert.NoError(t, err)
				})
			}

			on := dbase.Callback()
			err := on.Create().Before("gorm:create").Register("test:key_goes", goes)
			require.NoError(t, err)
			err = on.Update().Before("gorm:update").Register("test:key_goes", goes)
			require.NoError(t, err)

			code, body := login(pak.Key)
			goneCode, goneBody := login(pak.Key)

			assert.Contains(t, goneBody, "invalid pre auth key")
			assert.Equal(t, goneCode, code)
			assert.Equal(t, goneBody, body)
			assert.Equal(t, before, nodeKeys())
		})
	}
}

func TestServerFault(t *testing.T) {
	cause := db.ErrCommitUnknown

	for _, told := range []error{
		state.ErrDeviceUnsure, state.ErrStoredLater, state.ErrNodeLeaving,
	} {
		code, text := serverFault(fmt.Errorf("%w: %w", told, cause))
		assert.Equal(t, http.StatusServiceUnavailable, code)
		assert.Equal(t, told.Error(), text)
	}

	code, text := serverFault(cause)
	assert.Equal(t, http.StatusInternalServerError, code)
	assert.Equal(t, "internal server error", text)

	// As a map report without a stream answers.
	rec := httptest.NewRecorder()
	httpError(rec, fmt.Errorf("%w: %w", state.ErrDeviceUnsure, cause))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, state.ErrDeviceUnsure.Error(), strings.TrimSpace(rec.Body.String()))
}

// An error a retry cannot end, the client's or the admin's, comes with HTTP 200
// and a text, which the client shows and ends the login on.
func TestRegistrationHandler_ClientErrors(t *testing.T) {
	join := func(t *testing.T, app *Headscale, secret string, mk key.MachinePublic) key.NodePublic {
		t.Helper()

		nk := key.NewNode().Public()
		_, err := app.handleRegister(
			t.Context(),
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: secret},
				NodeKey:  nk,
				Hostinfo: &tailcfg.Hostinfo{Hostname: "node"},
			},
			mk,
		)
		require.NoError(t, err)

		return nk
	}

	userKey := func(t *testing.T, app *Headscale, name string) string {
		t.Helper()

		user := app.state.CreateUserForTest(name)
		pak, err := app.state.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		return pak.Key
	}

	byKey := func(secret string) tailcfg.RegisterRequest {
		return tailcfg.RegisterRequest{
			NodeKey:  key.NewNode().Public(),
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: secret},
			Hostinfo: &tailcfg.Hostinfo{Hostname: "node"},
		}
	}

	for _, tt := range []struct {
		name string
		// setup returns the request the machine mk sends.
		setup func(t *testing.T, app *Headscale, mk key.MachinePublic) tailcfg.RegisterRequest
		text  string
	}{
		{
			name: "malformed-key",
			setup: func(*testing.T, *Headscale, key.MachinePublic) tailcfg.RegisterRequest {
				return byKey("hskey-auth-short")
			},
			text: "invalid pre auth key",
		},
		{
			name: "unknown-key",
			setup: func(*testing.T, *Headscale, key.MachinePublic) tailcfg.RegisterRequest {
				return byKey("nonsense")
			},
			text: "invalid pre auth key",
		},
		{
			name: "used-key",
			setup: func(t *testing.T, app *Headscale, _ key.MachinePublic) tailcfg.RegisterRequest {
				t.Helper()

				secret := userKey(t, app, "user")
				join(t, app, secret, key.NewMachine().Public())

				return byKey(secret)
			},
			text: "authkey already used",
		},
		{
			name: "expired-key",
			setup: func(t *testing.T, app *Headscale, _ key.MachinePublic) tailcfg.RegisterRequest {
				t.Helper()

				user := app.state.CreateUserForTest("user")
				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					false,
					false,
					new(time.Now().Add(-time.Hour)),
					nil,
				)
				require.NoError(t, err)

				return byKey(pak.Key)
			},
			text: "authkey expired",
		},
		{
			name: "undefined-tag",
			setup: func(t *testing.T, app *Headscale, _ key.MachinePublic) tailcfg.RegisterRequest {
				t.Helper()

				_, err := app.state.SetPolicy([]byte(`{"tagOwners": {"tag:a": []}}`))
				require.NoError(t, err)

				pak, err := app.state.CreatePreAuthKey(nil, false, false, nil, []string{"tag:a"})
				require.NoError(t, err)

				_, err = app.state.SetPolicy([]byte(`{}`))
				require.NoError(t, err)

				return byKey(pak.Key)
			},
			text: "key tagged with non-existent tag: tag:a",
		},
		{
			name: "tags-not-permitted",
			setup: func(t *testing.T, app *Headscale, _ key.MachinePublic) tailcfg.RegisterRequest {
				t.Helper()

				req := byKey(userKey(t, app, "user"))
				req.Hostinfo.RequestTags = []string{"tag:nobody"}

				return req
			},
			text: "requested tags [tag:nobody] are invalid or not permitted",
		},
		{
			name: "other-machine-key",
			setup: func(t *testing.T, app *Headscale, _ key.MachinePublic) tailcfg.RegisterRequest {
				t.Helper()

				nk := join(t, app, userKey(t, app, "user"), key.NewMachine().Public())

				return tailcfg.RegisterRequest{NodeKey: nk, Expiry: time.Now().Add(-time.Hour)}
			},
			text: "node exists with a different machine key",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			app := createTestApp(t)
			mk := key.NewMachine().Public()
			req := tt.setup(t, app, mk)
			req.Version = tailcfg.CurrentCapabilityVersion

			rec := serveRegister(t, &noiseServer{headscale: app, machineKey: mk}, req)
			assert.Equal(t, http.StatusOK, rec.Code)

			var resp tailcfg.RegisterResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			assert.Equal(t, tt.text, resp.Error)
		})
	}
}

func TestRegistrationHandler_RegistrationPayloadLimit(t *testing.T) {
	app := createTestApp(t)
	defer func() { require.NoError(t, app.state.Close()) }()

	hostinfo := &tailcfg.Hostinfo{
		Hostname: "node",
		OS:       strings.Repeat("x", types.MaxHostinfoSize-128),
	}
	require.NoError(
		t,
		types.ValidateHostinfo(hostinfo),
		"the full registration must reach cache admission",
	)

	ns := &noiseServer{headscale: app, machineKey: key.NewMachine().Public()}
	rec := serveRegister(t, ns, tailcfg.RegisterRequest{
		Version:  capver.MinSupportedCapabilityVersion,
		NodeKey:  key.NewNode().Public(),
		Hostinfo: hostinfo,
	})
	require.Equal(t, http.StatusOK, rec.Code, "body=%q", rec.Body.String())
	require.Empty(t, rec.Header().Get("Retry-After"))

	var response tailcfg.RegisterResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
	require.Contains(t, response.Error, types.ErrRegistrationPayloadTooLarge.Error())
	require.Contains(t, response.Error, strconv.Itoa(types.MaxRegistrationPayloadBytes))
	require.Empty(t, response.AuthURL)
	require.False(t, response.MachineAuthorized)
	require.Zero(
		t,
		app.state.DebugRegistrationCache()["current_len"],
		"oversized registrations must not enter the auth cache",
	)
}

func TestSSHActionFollowUp_ReleasesConsumedSession(t *testing.T) {
	f := newSSHVerdictFixture(t)
	authID, auth := f.mint(t)
	auth.FinishAuth(types.AuthVerdict{})

	_, ok := f.ns.headscale.state.GetAuthCacheEntryForFollowup(authID)
	require.True(t, ok, "approval must remain available until the client consumes it")

	action := sshActionFromRecorder(t, f.followUp(t, authID))
	require.True(t, action.Accept)

	_, ok = f.ns.headscale.state.GetAuthCacheEntryForFollowup(authID)
	require.False(t, ok, "a consumed verdict must release its admission slot")
}

func requireBelowFloorRejected(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()

	require.Equal(t, http.StatusBadRequest, rec.Code, "body=%q", rec.Body.String())
	assert.Contains(t, rec.Body.String(), ErrUnsupportedClientVersion.Error())
}

// TestRegistrationHandler_LogoutOfAChangedRegistration pins the wire shape of
// a logout whose node changed under it: HTTP 200 with the named key expired,
// as when no node holds it, and nothing a client could act on — no AuthURL,
// no authorization, no cache entry.
func TestRegistrationHandler_LogoutOfAChangedRegistration(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, app *Headscale, node types.NodeView)
	}{
		{
			"deleted",
			func(t *testing.T, app *Headscale, node types.NodeView) {
				t.Helper()
				require.NoError(t, app.state.DeleteNode(node))
			},
		},
		{
			"rekeyed",
			func(t *testing.T, app *Headscale, node types.NodeView) {
				t.Helper()

				rekeyed := node.AsStruct()
				rekeyed.NodeKey = key.NewNode().Public()
				app.state.PutNodeInStoreForTest(*rekeyed)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := createTestApp(t)
			defer func() { require.NoError(t, app.state.Close()) }()

			user := app.state.CreateUserForTest("logout-wire")
			pak, err := app.state.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			machine := key.NewMachine().Public()
			nodeKey := key.NewNode().Public()
			node, err := app.state.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth: &tailcfg.RegisterResponseAuth{
						AuthKey: pak.Key,
					},
					NodeKey:  nodeKey,
					Hostinfo: &tailcfg.Hostinfo{Hostname: "logout-wire"},
				},
				machine,
			)
			require.NoError(t, err)

			app.state.SetBeforeLogoutWriteForTest(func() { tc.change(t, app, node) })

			ns := &noiseServer{headscale: app, machineKey: machine}
			rec := serveRegister(t, ns, tailcfg.RegisterRequest{
				Version: capver.MinSupportedCapabilityVersion,
				NodeKey: nodeKey,
				Expiry:  time.Unix(123, 0),
			})
			require.Equal(t, http.StatusOK, rec.Code, "body=%q", rec.Body.String())

			var response tailcfg.RegisterResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
			assert.Equal(t, tailcfg.RegisterResponse{NodeKeyExpired: true}, response)
			assert.Zero(
				t,
				app.state.DebugRegistrationCache()["current_len"],
				"a refused logout must not start a registration",
			)
		})
	}
}

// TestLogoutEndsTheNodeThatHasTheKey: a login of another user takes the node key for a
// new node of the machine, after a request with that key has found the old one. The
// request is then for the new node, as if it had come after the login.
func TestLogoutEndsTheNodeThatHasTheKey(t *testing.T) {
	t.Parallel()

	later := time.Now().UTC().Truncate(time.Second).Add(time.Hour)

	for name, tt := range map[string]struct {
		ephemeral bool
		oldGone   bool
		expiry    time.Time
	}{
		"logout":                                   {expiry: time.Unix(123, 0)},
		"logout, the old one deleted":              {expiry: time.Unix(123, 0), oldGone: true},
		"logout, ephemeral":                        {expiry: time.Unix(123, 0), ephemeral: true},
		"an expiry asked for":                      {expiry: later},
		"an expiry asked for, the old one deleted": {expiry: later, oldGone: true},
	} {
		for _, approved := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, approved=%t", name, approved), func(t *testing.T) {
				t.Parallel()

				app := createTestApp(t)
				defer func() { require.NoError(t, app.state.Close()) }()

				app.state.SetDeviceApprovalForTesting(!approved)

				machine, nodeKey := key.NewMachine().Public(), key.NewNode().Public()
				alice := app.state.CreateUserForTest("alice")
				bob := app.state.CreateUserForTest("bobby")
				join := func(user *types.User, under key.NodePublic, ephemeral bool) types.NodeView {
					t.Helper()

					pak, err := app.state.CreatePreAuthKey(
						user.TypedID(),
						true,
						ephemeral,
						nil,
						nil,
					)
					require.NoError(t, err)

					node, err := app.state.HandleNodeFromPreAuthKey(
						tailcfg.RegisterRequest{
							Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
							NodeKey:  under,
							Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
						},
						machine,
					)
					require.NoError(t, err)

					return node
				}

				if tt.ephemeral {
					join(bob, key.NewNode().Public(), true)
				}

				found := join(alice, nodeKey, false)

				// Bob logs in in a browser: a login with a key would wake Alice's node up.
				authID := types.MustAuthID()
				require.NoError(t, app.state.SetAuthCacheEntry(
					authID,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: machine,
						NodeKey:    nodeKey,
						Hostname:   "device",
						Hostinfo:   &tailcfg.Hostinfo{Hostname: "device"},
					}),
				))

				holder, err := app.state.HandleNodeFromAuthPath(
					authID,
					types.UserID(bob.ID),
					nil,
					util.RegisterMethodOIDC,
				)
				require.NoError(t, err)
				require.NotEqual(t, found.ID(), holder.ID())
				require.Equal(t, nodeKey, holder.NodeKey())
				require.Equal(t, approved, holder.Approved())
				require.Equal(t, tt.ephemeral, holder.IsEphemeral())

				if tt.oldGone {
					require.NoError(t, app.state.DeleteNode(found))
				}

				resp, err := app.handleLogout(
					t.Context(),
					found,
					tailcfg.RegisterRequest{NodeKey: nodeKey, Expiry: tt.expiry},
					machine,
				)
				require.NoError(t, err)
				assert.Equal(t, !tt.expiry.Equal(later), resp.NodeKeyExpired)
				assert.Equal(t, approved, resp.MachineAuthorized)

				if old, ok := app.state.GetNodeByID(found.ID()); ok {
					assert.False(t, old.IsExpired(), "the old node has another key")
				}

				now, ok := app.state.GetNodeByID(holder.ID())
				require.Equal(t, !tt.ephemeral, ok)

				if !ok {
					return
				}

				assert.Equal(t, resp.NodeKeyExpired, now.IsExpired())
				require.True(t, now.Expiry().Valid())

				if tt.expiry.Equal(later) {
					assert.True(t, now.Expiry().Get().Equal(later))
				}
			})
		}
	}
}

// TestAskedExpiryOfANodeThatExpires: an admin ends a node after a request for an expiry
// has found it live. The client gets the answer of a node that was expired before.
func TestAskedExpiryOfANodeThatExpires(t *testing.T) {
	t.Parallel()

	past := types.StoredExpiry(time.Now().Add(-time.Hour))

	for name, tt := range map[string]struct {
		before, ends func(*testing.T, *state.State, types.NodeID)
	}{
		"a time that is past": {
			ends: func(t *testing.T, s *state.State, id types.NodeID) {
				t.Helper()

				_, err := s.SetNodeExpiry(id, &past)
				require.NoError(t, err)
			},
		},
		"key expiry on, with the time it kept": {
			before: func(t *testing.T, s *state.State, id types.NodeID) {
				t.Helper()

				_, err := s.SetNodeKeyExpiryDisabled(id, true)
				require.NoError(t, err)
				_, err = s.SetNodeExpiry(id, &past)
				require.NoError(t, err)
			},
			ends: func(t *testing.T, s *state.State, id types.NodeID) {
				t.Helper()

				_, err := s.SetNodeKeyExpiryDisabled(id, false)
				require.NoError(t, err)
			},
		},
	} {
		for _, approved := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, approved=%t", name, approved), func(t *testing.T) {
				t.Parallel()

				app := createTestApp(t)
				defer func() { require.NoError(t, app.state.Close()) }()

				app.state.SetDeviceApprovalForTesting(!approved)

				machine := key.NewMachine().Public()
				pak, err := app.state.CreatePreAuthKey(
					app.state.CreateUserForTest("alice").TypedID(),
					true,
					false,
					nil,
					nil,
				)
				require.NoError(t, err)

				node, err := app.state.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
						NodeKey:  key.NewNode().Public(),
						Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
					},
					machine,
				)
				require.NoError(t, err)

				if tt.before != nil {
					tt.before(t, app.state, node.ID())
				}

				found, ok := app.state.GetNodeByID(node.ID())
				require.True(t, ok)
				require.False(t, found.IsExpired())

				tt.ends(t, app.state, node.ID())

				ended, ok := app.state.GetNodeByID(node.ID())
				require.True(t, ok)
				require.True(t, ended.IsExpired())

				ask := tailcfg.RegisterRequest{
					NodeKey: node.NodeKey(),
					Expiry:  time.Now().Add(time.Hour),
				}

				got, err := app.handleLogout(t.Context(), found, ask, machine)
				require.NoError(t, err)

				want, err := app.handleLogout(t.Context(), ended, ask, machine)
				require.NoError(t, err)
				assert.Equal(t, want, got)
				assert.Equal(t, approved, got.MachineAuthorized)

				now, ok := app.state.GetNodeByID(node.ID())
				require.True(t, ok)
				assert.True(t, now.Expiry().Get().Equal(past), "the ask changes nothing")
			})
		}
	}
}

// TestRegistrationHandler_BelowFloorLeavesNoStateChange pins that the
// capability floor is checked before [Headscale.handleRegister]. A logout,
// pre-auth key use or auth-cache write that ran first would not be undone by
// the 400 the client then receives.
func TestRegistrationHandler_BelowFloorLeavesNoStateChange(t *testing.T) {
	t.Parallel()

	type versionCase struct {
		name    string
		version tailcfg.CapabilityVersion
	}

	belowFloor := []versionCase{
		{"v0", 0},
		{"floor-1", capver.MinSupportedCapabilityVersion - 1},
	}

	// A nil headscale proves the rejected request never reaches it.
	t.Run("nil_server", func(t *testing.T) {
		t.Parallel()

		authID := types.MustAuthID()

		requests := []struct {
			name string
			req  tailcfg.RegisterRequest
		}{
			{
				"interactive",
				tailcfg.RegisterRequest{
					NodeKey:  key.NewNode().Public(),
					Hostinfo: &tailcfg.Hostinfo{Hostname: "floor-interactive"},
				},
			},
			{
				"authkey",
				tailcfg.RegisterRequest{
					NodeKey: key.NewNode().Public(),
					Auth:    &tailcfg.RegisterResponseAuth{AuthKey: "floor-authkey"},
				},
			},
			{
				"followup",
				tailcfg.RegisterRequest{
					NodeKey:  key.NewNode().Public(),
					Followup: "http://localhost:8080/register/" + authID.Raw(),
				},
			},
			{
				"logout",
				tailcfg.RegisterRequest{
					NodeKey: key.NewNode().Public(),
					Expiry:  time.Unix(123, 0),
				},
			},
		}

		for _, rc := range requests {
			t.Run(rc.name, func(t *testing.T) {
				t.Parallel()

				for _, vc := range belowFloor {
					t.Run(vc.name, func(t *testing.T) {
						t.Parallel()

						req := rc.req
						req.Version = vc.version

						ns := &noiseServer{machineKey: key.NewMachine().Public()}
						requireBelowFloorRejected(t, serveRegister(t, ns, req))
					})
				}
			})
		}
	})

	// A request that passes the floor but fails to decode must be answered
	// with RegisterResponse.Error before anything reaches the nil headscale.
	// NodeKey 1 is a type error, which still leaves Version decoded.
	t.Run("decode_error_at_floor", func(t *testing.T) {
		t.Parallel()

		body := json.RawMessage(
			fmt.Sprintf(
				`{"Version":%d,"NodeKey":1}`,
				capver.MinSupportedCapabilityVersion,
			),
		)

		ns := &noiseServer{machineKey: key.NewMachine().Public()}
		rec := serveRegister(t, ns, body)
		require.Equal(t, http.StatusOK, rec.Code, "body=%q", rec.Body.String())

		var resp tailcfg.RegisterResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.NotEmpty(t, resp.Error)
	})

	t.Run("authkey", func(t *testing.T) {
		t.Parallel()

		// Positive control: exactly the floor registers, pinning the >= boundary.
		cases := append(
			slices.Clone(belowFloor),
			versionCase{"floor", capver.MinSupportedCapabilityVersion},
		)

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				app := createTestApp(t)
				user := app.state.CreateUserForTest("floor-authkey-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					false,
					false,
					nil,
					nil,
				)
				require.NoError(t, err)

				ns := &noiseServer{headscale: app, machineKey: key.NewMachine().Public()}
				rec := serveRegister(t, ns, tailcfg.RegisterRequest{
					Version:  tc.version,
					NodeKey:  key.NewNode().Public(),
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					Hostinfo: &tailcfg.Hostinfo{Hostname: "floor-authkey-node"},
				})

				stored, err := app.state.GetPreAuthKey(pak.Key)
				require.NoError(t, err)

				if tc.version < capver.MinSupportedCapabilityVersion {
					requireBelowFloorRejected(t, rec)
					assert.Equal(
						t,
						0,
						app.state.ListNodes().Len(),
						"rejected request must not register a node",
					)
					assert.False(
						t,
						stored.Used,
						"rejected request must not consume the key",
					)

					return
				}

				require.Equal(t, http.StatusOK, rec.Code, "body=%q", rec.Body.String())

				var resp tailcfg.RegisterResponse
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
				assert.True(t, resp.MachineAuthorized, "resp=%+v", resp)
				assert.Equal(t, 1, app.state.ListNodes().Len())
				assert.True(t, stored.Used)
			})
		}
	})

	t.Run("logout", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name      string
			ephemeral bool
		}{
			{"regular", false},
			{"ephemeral", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				app := createTestApp(t)
				user := app.state.CreateUserForTest("floor-logout-user")

				pak, err := app.state.CreatePreAuthKey(
					user.TypedID(),
					false,
					tc.ephemeral,
					nil,
					nil,
				)
				require.NoError(t, err)

				machineKey := key.NewMachine().Public()
				nodeKey := key.NewNode().Public()

				_, err = app.handleRegisterWithAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
						NodeKey:  nodeKey,
						Hostinfo: &tailcfg.Hostinfo{Hostname: "floor-logout-node"},
					},
					machineKey,
				)
				require.NoError(t, err)

				before, ok := app.state.GetNodeByNodeKey(nodeKey)
				require.True(t, ok)
				require.Equal(t, tc.ephemeral, before.IsEphemeral())
				require.False(t, before.IsExpired())

				ns := &noiseServer{headscale: app, machineKey: machineKey}
				rec := serveRegister(t, ns, tailcfg.RegisterRequest{
					Version: capver.MinSupportedCapabilityVersion - 1,
					NodeKey: nodeKey,
					Expiry:  time.Unix(123, 0),
				})
				requireBelowFloorRejected(t, rec)

				after, ok := app.state.GetNodeByNodeKey(nodeKey)
				require.True(t, ok, "rejected logout must not delete the node")
				assert.False(
					t,
					after.IsExpired(),
					"rejected logout must not expire the node",
				)
			})
		}
	})
}

// TestSSHActionRoute_OldPathReturns404 pins the wire-format shape of the
// SSH check-action endpoint. Pre-alignment headscale served
// /machine/ssh/action/from/{src}/to/{dst}?ssh_user=...; the current
// endpoint is /machine/ssh/action/{src}/to/{dst}?local_user=.... If
// someone re-adds the old route shape, this fails.
func TestSSHActionRoute_OldPathReturns404(t *testing.T) {
	t.Parallel()

	r := chi.NewRouter()
	r.Route("/machine", func(r chi.Router) {
		r.Get(
			"/ssh/action/{src_node_id}/to/{dst_node_id}",
			func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			},
		)
	})

	cases := []struct {
		name string
		path string
		want int
	}{
		{"new", "/machine/ssh/action/1/to/2", http.StatusOK},
		{"old-with-from", "/machine/ssh/action/from/1/to/2", http.StatusNotFound},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequestWithContext(
				context.Background(),
				http.MethodGet,
				tc.path,
				nil,
			)
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)

			assert.Equal(t, tc.want, rec.Code)
		})
	}
}

// sshTestLocalUser is the non-root local user the SSH action tests log in as.
const sshTestLocalUser = "alice"

// newSSHActionRequest builds an httptest request with the chi URL params
// [noiseServer.SSHActionHandler] reads (src_node_id and dst_node_id), so the handler
// can be exercised directly without going through the chi router.
func newSSHActionRequest(t *testing.T, src, dst types.NodeID) *http.Request {
	t.Helper()

	url := fmt.Sprintf(
		"/machine/ssh/action/%d/to/%d?local_user=%s",
		src.Uint64(),
		dst.Uint64(),
		sshTestLocalUser,
	)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)

	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("src_node_id", strconv.FormatUint(src.Uint64(), 10))
	rctx.URLParams.Add("dst_node_id", strconv.FormatUint(dst.Uint64(), 10))
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

	return req
}

// putTestNodeInStore creates a node via the database test helper and
// also stages it in memory so handlers that read the snapshot (e.g.
// [state.State.GetNodeByID]) can see it.
func putTestNodeInStore(
	t *testing.T,
	app *Headscale,
	user *types.User,
	hostname string,
) *types.Node {
	t.Helper()

	node := app.state.CreateRegisteredNodeForTest(user, hostname)
	app.state.PutNodeInStoreForTest(*node)

	return node
}

// sshCheckPolicy subjects every same-user pair of userName's nodes to an
// SSH check.
func sshCheckPolicy(userName string) string {
	return fmt.Sprintf(
		`{"ssh": [{
		"action": "check",
		"src":    [%q],
		"dst":    ["autogroup:self"],
		"users":  ["autogroup:nonroot"]
	}]}`,
		userName+"@",
	)
}

// putSSHCheckNodes stages one node per hostname for a new user and sets
// [sshCheckPolicy], so the SSH action handler holds and delegates for any
// pair of them.
func putSSHCheckNodes(
	t *testing.T,
	app *Headscale,
	userName string,
	hostnames ...string,
) []*types.Node {
	t.Helper()

	user := app.state.CreateUserForTest(userName)
	require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())

	nodes := make([]*types.Node, 0, len(hostnames))
	for _, hostname := range hostnames {
		node := app.state.CreateRegisteredNodeForTest(user, hostname)
		node.User = user
		app.state.PutNodeInStoreForTest(*node)
		nodes = append(nodes, node)
	}

	require.NoError(t, app.state.UpdatePolicyManagerNodesForTest())

	_, err := app.state.SetPolicy([]byte(sshCheckPolicy(userName)))
	require.NoError(t, err)

	_, checkFound := app.state.SSHCheckParams(
		nodes[0].ID,
		nodes[len(nodes)-1].ID,
		sshTestLocalUser,
	)
	require.True(t, checkFound, "test setup: nodes must be subject to an SSH check")

	return nodes
}

// TestSSHActionHandler_RejectsRogueMachineKey verifies that the SSH
// check action endpoint rejects a Noise session whose machine key does
// not match the dst node.
func TestSSHActionHandler_RejectsRogueMachineKey(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	user := app.state.CreateUserForTest("ssh-handler-user")

	src := putTestNodeInStore(t, app, user, "src-node")
	dst := putTestNodeInStore(t, app, user, "dst-node")

	// [noiseServer] carries the wrong machine key — a fresh throwaway key,
	// not dst.MachineKey.
	rogue := key.NewMachine().Public()
	require.NotEqual(
		t,
		dst.MachineKey,
		rogue,
		"test sanity: rogue key must differ from dst",
	)

	ns := &noiseServer{
		headscale:  app,
		machineKey: rogue,
	}

	rec := httptest.NewRecorder()
	ns.SSHActionHandler(rec, newSSHActionRequest(t, src.ID, dst.ID))

	assert.Equal(
		t,
		http.StatusUnauthorized,
		rec.Code,
		"rogue machine key must be rejected with 401",
	)

	// And the auth cache must not have been mutated by the rejected request.
	if last, ok := app.state.GetLastSSHAuth(src.ID, dst.ID); ok {
		t.Fatalf("rejected SSH action must not record lastSSHAuth, got %v", last)
	}
}

// TestSSHActionHandler_RejectsUnknownDst verifies that the handler
// rejects a request for a dst_node_id that does not exist with 404.
func TestSSHActionHandler_RejectsUnknownDst(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	user := app.state.CreateUserForTest("ssh-handler-unknown-user")
	src := putTestNodeInStore(t, app, user, "src-node")

	ns := &noiseServer{
		headscale:  app,
		machineKey: key.NewMachine().Public(),
	}

	rec := httptest.NewRecorder()
	ns.SSHActionHandler(rec, newSSHActionRequest(t, src.ID, 9999))

	assert.Equal(
		t,
		http.StatusNotFound,
		rec.Code,
		"unknown dst node id must be rejected with 404",
	)
}

// TestSSHActionFollowUp_RejectsBindingMismatch: an approval is for the pair it was
// asked for. A follow-up for another source, or from another destination, gets no
// answer, and the approval stays for who asked. Without this check an approved
// auth_id lets any source in, and lets in to any destination that learns it.
func TestSSHActionFollowUp_RejectsBindingMismatch(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		// src and dst are the nodes the follow-up is for: 0 and 1 asked.
		src, dst int
	}{
		"other source":      {2, 1},
		"other destination": {0, 3},
		"both other":        {2, 3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			app := createTestApp(t)
			nodes := putSSHCheckNodes(
				t,
				app,
				"ssh-binding-user",
				"src-cached",
				"dst-cached",
				"src-other",
				"dst-other",
			)

			authID := types.MustAuthID()
			auth := askedSSHCheck(app, nodes[0].ID, nodes[1].ID)
			require.NoError(t, app.state.SetAuthCacheEntry(authID, auth))
			auth.FinishAuth(types.AuthVerdict{})

			// The session is of the destination the follow-up names, so only the
			// binding can refuse it.
			followUp := func(src, dst *types.Node) *httptest.ResponseRecorder {
				ns := &noiseServer{headscale: app, machineKey: dst.MachineKey}
				rec := httptest.NewRecorder()
				ns.SSHActionHandler(
					rec,
					newSSHActionFollowUpRequest(t, src.ID, dst.ID, authID),
				)

				return rec
			}

			rec := followUp(nodes[tc.src], nodes[tc.dst])
			assert.Equal(t, http.StatusUnauthorized, rec.Code, "body=%s", rec.Body)

			action := sshActionFromRecorder(t, followUp(nodes[0], nodes[1]))
			assert.True(t, action.Accept, "who asked gets the answer, got %+v", action)
		})
	}
}

// TestSSHActionFollowUp_GoneAsksOnlyWhatIsChecked: the policy changes while a follow-up
// waits, and its session goes. It is not asked again for a login that no check rule
// covers any more: nobody could pass that check.
func TestSSHActionFollowUp_GoneAsksOnlyWhatIsChecked(t *testing.T) {
	t.Parallel()

	const userName = "ssh-gone-user"

	for name, tc := range map[string]struct {
		policy    string // in force once the session is gone
		localUser string
		asked     bool
	}{
		"rule kept":    {sshCheckPolicy(userName), sshTestLocalUser, true},
		"rule removed": {`{}`, sshTestLocalUser, false},
		// A check rule still covers the pair, but not for root.
		"not for root": {sshCheckPolicy(userName), "root", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			app := createTestApp(t)
			nodes := putSSHCheckNodes(t, app, userName, "src-node", "dst-node")
			_, err := app.state.SetPolicy([]byte(tc.policy))
			require.NoError(t, err)

			// Called directly: the rule was there when the request came in.
			ns := &noiseServer{headscale: app, machineKey: nodes[1].MachineKey}
			action, err := ns.sshActionFollowUp(
				t.Context(),
				zerolog.Nop(),
				&tailcfg.SSHAction{},
				types.MustAuthID().Raw(),
				nodes[0].ID,
				nodes[1].ID,
				tc.localUser,
			)
			require.NoError(t, err)

			assert.Equal(t, !tc.asked, action.Reject, "got %+v", action)
			assert.Equal(t, tc.asked, action.HoldAndDelegate != "", "got %+v", action)
		})
	}
}

// TestSSHActionHandler_ApprovalLastsItsPeriod: an approval lets a later login in
// unasked for the period of its rule, and not after it.
func TestSSHActionHandler_ApprovalLastsItsPeriod(t *testing.T) {
	t.Parallel()

	const userName = "ssh-period-user"

	for period, accepted := range map[string]bool{
		"1h":     true,
		"1ms":    false,
		"always": false,
	} {
		t.Run(period, func(t *testing.T) {
			t.Parallel()

			app := createTestApp(t)
			nodes := putSSHCheckNodes(t, app, userName, "src-node", "dst-node")
			src, dst := nodes[0], nodes[1]

			_, err := app.state.SetPolicy([]byte(strings.Replace(
				sshCheckPolicy(userName),
				`"action": "check",`,
				fmt.Sprintf(`"action": "check", "checkPeriod": %q,`, period),
				1,
			)))
			require.NoError(t, err)

			app.state.SetLastSSHAuthForTest(src.ID, dst.ID)
			<-time.After(2 * time.Millisecond)

			ns := &noiseServer{headscale: app, machineKey: dst.MachineKey}
			rec := httptest.NewRecorder()
			ns.SSHActionHandler(rec, newSSHActionRequest(t, src.ID, dst.ID))

			action := sshActionFromRecorder(t, rec)
			assert.Equal(t, accepted, action.Accept, "got %+v", action)
			assert.Equal(t, !accepted, action.HoldAndDelegate != "", "got %+v", action)
		})
	}
}

// TestOverrideRemoteAddr asserts the middleware used inside the Noise
// tunnel pins r.RemoteAddr to the value captured from the outer
// (pre-hijack) request, so /machine/* requests log the trusted-proxy
// resolved client IP instead of the hijacked TCP socket's loopback peer.
func TestOverrideRemoteAddr(t *testing.T) {
	t.Parallel()

	const clientAddr = "192.168.91.240"

	r := chi.NewRouter()
	r.Use(overrideRemoteAddr(clientAddr))

	var observed string

	r.Get("/x", func(w http.ResponseWriter, r *http.Request) {
		observed = r.RemoteAddr

		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil)
	req.RemoteAddr = "127.0.0.1:44388"

	r.ServeHTTP(httptest.NewRecorder(), req)

	assert.Equal(t, clientAddr, observed)
}

// TestSSHActionHoldAndDelegate_PersistsAuthSession guards the happy path: the
// initial SSH-check poll returns a HoldAndDelegate URL carrying an auth_id, and
// that auth session must remain in the cache for the follow-up poll to find.
func TestSSHActionHoldAndDelegate_PersistsAuthSession(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	nodes := putSSHCheckNodes(t, app, "ssh-persist-user", "src-node", "dst-node")
	src, dst := nodes[0], nodes[1]

	ns := &noiseServer{headscale: app, machineKey: dst.MachineKey}

	rec := httptest.NewRecorder()
	ns.SSHActionHandler(rec, newSSHActionRequest(t, src.ID, dst.ID))
	require.Equal(t, http.StatusOK, rec.Code, "initial poll body=%s", rec.Body.String())

	var action tailcfg.SSHAction
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &action))
	require.NotEmpty(
		t,
		action.HoldAndDelegate,
		"expected HoldAndDelegate, got %+v",
		action,
	)

	u, err := url.Parse(action.HoldAndDelegate)
	require.NoError(t, err)

	authIDStr := u.Query().Get("auth_id")
	require.NotEmpty(
		t,
		authIDStr,
		"HoldAndDelegate URL missing auth_id: %s",
		action.HoldAndDelegate,
	)

	authID, err := types.AuthIDFromString(authIDStr)
	require.NoError(t, err)

	_, ok := app.state.GetAuthCacheEntry(authID)
	require.True(t, ok, "auth session %s must persist after HoldAndDelegate", authID)
}

// TestSSHActionHandler_RejectsWithoutCheck verifies that a pair no check rule
// covers is denied with a 200 Reject on both the initial and the follow-up
// poll. Such a call comes from a client holding a stale check rule; an HTTP
// error would make tailssh retry for up to 30 minutes. Re-delegation for a
// missing session (issue #3305) applies only while a check is required.
// https://github.com/juanfont/headscale/issues/3508
func TestSSHActionHandler_RejectsWithoutCheck(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	user := app.state.CreateUserForTest("ssh-nocheck-user")
	src := putTestNodeInStore(t, app, user, "src-node")
	dst := putTestNodeInStore(t, app, user, "dst-node")

	_, checkFound := app.state.SSHCheckParams(src.ID, dst.ID, sshTestLocalUser)
	require.False(t, checkFound, "test setup: pair must not be subject to a check")

	ns := &noiseServer{headscale: app, machineKey: dst.MachineKey}

	for name, req := range map[string]*http.Request{
		"initial":   newSSHActionRequest(t, src.ID, dst.ID),
		"follow-up": newSSHActionFollowUpRequest(t, src.ID, dst.ID, types.MustAuthID()),
	} {
		rec := httptest.NewRecorder()
		ns.SSHActionHandler(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, "%s: body=%s", name, rec.Body.String())

		var action tailcfg.SSHAction
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &action))
		assert.True(t, action.Reject, "%s: must reject, got %+v", name, action)
		assert.Empty(t, action.HoldAndDelegate, "%s: must not delegate", name)
	}
}

// TestSSHActionFollowUp_RejectsVerdictAfterCheckRemoved verifies the check is
// re-evaluated once the user authenticates: a rule removed while the login
// prompt was open must not grant access.
// https://github.com/juanfont/headscale/issues/3508
func TestSSHActionFollowUp_RejectsVerdictAfterCheckRemoved(t *testing.T) {
	t.Parallel()

	const userName = "ssh-verdict-user"

	nonrootOnly := sshCheckPolicy(userName)
	rootAndNonroot := strings.Replace(
		nonrootOnly,
		`["autogroup:nonroot"]`,
		`["root", "autogroup:nonroot"]`,
		1,
	)

	for name, tc := range map[string]struct {
		after     string // policy once the user has authenticated; "" keeps it
		localUser string
	}{
		"rule kept":    {"", sshTestLocalUser},
		"rule removed": {`{}`, sshTestLocalUser},
		// Another check rule still covers the pair, but not for root.
		"root rule removed": {nonrootOnly, "root"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			app := createTestApp(t)
			nodes := putSSHCheckNodes(t, app, userName, "src-node", "dst-node")
			src, dst := nodes[0], nodes[1]

			_, err := app.state.SetPolicy([]byte(rootAndNonroot))
			require.NoError(t, err)

			authID := types.MustAuthID()
			require.NoError(
				t,
				app.state.SetAuthCacheEntry(
					authID,
					askedSSHCheck(app, src.ID, dst.ID),
				),
			)

			auth, ok := app.state.GetAuthCacheEntry(authID)
			require.True(t, ok)
			auth.FinishAuth(types.AuthVerdict{})

			if tc.after != "" {
				_, err := app.state.SetPolicy([]byte(tc.after))
				require.NoError(t, err)
			}

			ns := &noiseServer{headscale: app, machineKey: dst.MachineKey}

			// Call the follow-up directly: the verdict is already in, as if
			// the policy changed while the user was authenticating.
			action, err := ns.sshActionFollowUp(
				t.Context(),
				zerolog.Nop(),
				&tailcfg.SSHAction{},
				authID.Raw(),
				src.ID,
				dst.ID,
				tc.localUser,
			)
			require.NoError(t, err)

			kept := tc.after == ""
			_, recorded := app.state.GetLastSSHAuth(src.ID, dst.ID)

			assert.Equal(t, kept, action.Accept, "accept, got %+v", action)
			assert.Equal(t, !kept, action.Reject, "reject, got %+v", action)
			assert.Equal(t, kept, recorded, "auth recorded for auto-approval")
		})
	}
}

// TestSSHActionFollowUp_HoldsForTheOwnerAsked: an SSH check is for the owner
// and the login the source node had when it was asked. Once either is another,
// the approval lets nobody in and is not remembered: the source is checked
// again, and that check ends.
func TestSSHActionFollowUp_HoldsForTheOwnerAsked(t *testing.T) {
	t.Parallel()

	const alice, bob = "ssh-owner-alice", "ssh-owner-bob"

	expire := func(src *types.Node, _ *types.User) {
		src.Expiry = new(time.Now().Add(-time.Hour))
	}

	for name, tc := range map[string]struct {
		// before is what the source node was when the check was asked, after
		// what became of it since.
		before func(src *types.Node, bob *types.User)
		after  func(src *types.Node, bob *types.User)
		holds  bool
	}{
		"unchanged": {
			nil,
			nil,
			true,
		},
		"renamed": {
			nil,
			func(src *types.Node, _ *types.User) { src.GivenName = "other" },
			true,
		},
		"another user's": {
			nil,
			func(src *types.Node, bob *types.User) {
				src.UserID, src.User = &bob.ID, bob
			},
			false,
		},
		"logged in again": {
			nil,
			func(src *types.Node, _ *types.User) {
				src.NodeKey = key.NewNode().Public()
			},
			false,
		},
		"expired": {
			nil,
			expire,
			false,
		},
		"expired by itself": {
			func(src *types.Node, _ *types.User) {
				src.Expiry = new(time.Now().Add(time.Second))
			},
			func(src *types.Node, _ *types.User) {
				<-time.After(time.Until(*src.Expiry) + time.Millisecond)
			},
			false,
		},
		"expired when asked": {
			expire,
			nil,
			true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			app := createTestApp(t)
			nodes := putSSHCheckNodes(t, app, alice, "src-node", "dst-node")
			src, dst := nodes[0], nodes[1]
			other := app.state.CreateUserForTest(bob)
			require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())

			dst.UserID, dst.User, dst.Tags = nil, nil, []string{"tag:dst"}
			app.state.PutNodeInStoreForTest(*dst)
			require.NoError(t, app.state.UpdatePolicyManagerNodesForTest())

			// The policy checks every source alike, so only the approval differs.
			_, err := app.state.SetPolicy(fmt.Appendf(
				nil,
				`{
				"tagOwners": {"tag:dst": []},
				"ssh": [{
					"action": "check",
					"src": [%q, %q],
					"dst": ["tag:dst"],
					"users": ["autogroup:nonroot"]
				}]
			}`,
				alice+"@",
				bob+"@",
			))
			require.NoError(t, err)

			if tc.before != nil {
				tc.before(src, other)
				app.state.PutNodeInStoreForTest(*src)
			}

			authID := types.MustAuthID()
			require.NoError(
				t,
				app.state.SetAuthCacheEntry(
					authID,
					askedSSHCheck(app, src.ID, dst.ID),
				),
			)

			if tc.after != nil {
				tc.after(src, other)
			}

			app.state.PutNodeInStoreForTest(*src)
			require.NoError(t, app.state.UpdatePolicyManagerNodesForTest())

			_, checked := app.state.SSHCheckParams(src.ID, dst.ID, sshTestLocalUser)
			require.True(t, checked, "test setup: the policy still checks the source")

			ns := &noiseServer{headscale: app, machineKey: dst.MachineKey}
			approve := func(authID types.AuthID) *tailcfg.SSHAction {
				t.Helper()

				require.NoError(
					t,
					app.state.AnswerAuthRequest(t.Context(), authID, nil, true),
				)

				action, err := ns.sshActionFollowUp(
					t.Context(),
					zerolog.Nop(),
					&tailcfg.SSHAction{},
					authID.Raw(),
					src.ID,
					dst.ID,
					sshTestLocalUser,
				)
				require.NoError(t, err)
				assert.False(t, action.Reject)

				return action
			}

			action := approve(authID)
			assert.Equal(t, tc.holds, action.Accept)

			if tc.holds {
				assert.Empty(t, action.HoldAndDelegate)
			} else {
				_, recorded := app.state.GetLastSSHAuth(src.ID, dst.ID)
				assert.False(t, recorded)

				hold, err := url.Parse(action.HoldAndDelegate)
				require.NoError(t, err)
				next, err := types.AuthIDFromString(hold.Query().Get("auth_id"))
				require.NoError(t, err)
				require.NotEqual(t, authID, next, "a new check")

				action = approve(next)
				assert.True(t, action.Accept, "nothing changed since the new check")
			}

			// A longer expiry must not bring back an approval of an expired source.
			expired := src.IsExpired()
			src.Expiry = nil
			app.state.PutNodeInStoreForTest(*src)

			_, recorded := app.state.GetLastSSHAuth(src.ID, dst.ID)
			assert.Equal(t, !expired, recorded, "auth recorded for auto-approval")
		})
	}
}

// askedSSHCheck is the request of the check src has to pass to log in to dst.
func askedSSHCheck(app *Headscale, src, dst types.NodeID) *types.AuthRequest {
	check, _ := app.state.SSHCheck(src, dst, sshTestLocalUser)

	return check.AuthRequest()
}

// TestSSHCheckIsOfThePolicyThatAsked: a policy that comes between the rule and the
// session does not take over the check.
func TestSSHCheckIsOfThePolicyThatAsked(t *testing.T) {
	t.Parallel()

	const userName = "ssh-asked-user"

	app := createTestApp(t)
	nodes := putSSHCheckNodes(t, app, userName, "src-node", "dst-node")
	src, dst := nodes[0].ID, nodes[1].ID
	ns := &noiseServer{headscale: app, machineKey: nodes[1].MachineKey}

	check, ok := app.state.SSHCheck(src, dst, sshTestLocalUser)
	require.True(t, ok)

	changed, err := app.state.SetPolicy([]byte(strings.Replace(
		sshCheckPolicy(userName),
		`"action": "check",`,
		`"action": "check", "checkPeriod": "1h",`,
		1,
	)))
	require.NoError(t, err)
	require.True(t, changed)

	action, err := ns.sshActionHoldAndDelegate(
		zerolog.Nop(),
		&tailcfg.SSHAction{},
		check,
		sshTestLocalUser,
	)
	require.NoError(t, err)

	hold, err := url.Parse(action.HoldAndDelegate)
	require.NoError(t, err)

	authID := types.AuthID(hold.Query().Get("auth_id"))
	auth, ok := app.state.GetAuthCacheEntry(authID)
	require.True(t, ok)
	auth.FinishAuth(types.AuthVerdict{})

	action, err = ns.sshActionFollowUp(
		t.Context(),
		zerolog.Nop(),
		&tailcfg.SSHAction{},
		authID.Raw(),
		src,
		dst,
		sshTestLocalUser,
	)
	require.NoError(t, err)
	require.True(t, action.Accept)

	_, counts := app.state.GetLastSSHAuth(src, dst)
	require.False(t, counts, "the approval is of the policy before")
}

// TestSSHActionFollowUp_ApprovalHeldToItsPolicy changes the policy after a check
// was asked: before its approval, or between the follow-up's check of the rule and the
// record. A later login under the new policy is asked again.
func TestSSHActionFollowUp_ApprovalHeldToItsPolicy(t *testing.T) {
	t.Parallel()

	for _, approvedFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("approved-first=%v", approvedFirst), func(t *testing.T) {
			t.Parallel()
			sshApprovalUnderAnotherPolicy(t, approvedFirst)
		})
	}
}

func sshApprovalUnderAnotherPolicy(t *testing.T, approvedFirst bool) {
	t.Helper()

	const userName = "ssh-policy-user"

	app := createTestApp(t)
	nodes := putSSHCheckNodes(t, app, userName, "src-node", "dst-node")
	src, dst := nodes[0], nodes[1]

	authID := types.MustAuthID()
	require.NoError(
		t,
		app.state.SetAuthCacheEntry(authID, askedSSHCheck(app, src.ID, dst.ID)),
	)

	auth, ok := app.state.GetAuthCacheEntry(authID)
	require.True(t, ok)
	// Another check rule for the pair, which nobody approved.
	after := strings.Replace(
		sshCheckPolicy(userName),
		`"action": "check",`,
		`"action": "check", "checkPeriod": "1h",`,
		1,
	)
	require.NotEqual(t, sshCheckPolicy(userName), after)

	change := func() {
		_, err := app.state.SetPolicy([]byte(after))
		require.NoError(t, err)
	}

	if approvedFirst {
		app.state.SetSSHCheckRecordedHookForTesting(change)
	} else {
		change()
	}

	auth.FinishAuth(types.AuthVerdict{})

	ns := &noiseServer{headscale: app, machineKey: dst.MachineKey}

	action, err := ns.sshActionFollowUp(
		t.Context(),
		zerolog.Nop(),
		&tailcfg.SSHAction{},
		authID.Raw(),
		src.ID,
		dst.ID,
		sshTestLocalUser,
	)
	require.NoError(t, err)
	require.True(t, action.Accept, "the login asked under the policy before: %+v", action)

	rec := httptest.NewRecorder()
	ns.SSHActionHandler(rec, newSSHActionRequest(t, src.ID, dst.ID))
	requireSSHHold(t, sshActionFromRecorder(t, rec))
}

// TestTS2021Route_AcceptsGETAndPOST reproduces a regression where the
// browser/WASM control client could not connect. Tailscale's JS/WASM control
// client opens /ts2021 as a WebSocket, which is an HTTP GET upgrade; the native
// Go client uses an HTTP POST upgrade. The gorilla->chi router migration
// registered /ts2021 for POST only, so the GET WebSocket handshake was rejected
// with 405 Method Not Allowed by the router before it could reach
// NoiseUpgradeHandler. Both methods must route to the handler.
//
// NoiseUpgradeHandler dispatches on the Upgrade header, not the HTTP method, so
// once the route is reachable the handler handles both upgrade styles. The
// httptest recorder is not an http.Hijacker, so the upgrade itself fails past
// the router (501 for the WebSocket path, 400 for the native path) — the point
// is only that neither is 405, i.e. the router no longer rejects GET early.
func TestTS2021Route_AcceptsGETAndPOST(t *testing.T) {
	t.Parallel()

	handler := createTestApp(t).HTTPHandler()

	tests := []struct {
		name    string
		method  string
		headers map[string]string
	}{
		{
			name:   "websocket_get_from_wasm_client",
			method: http.MethodGet,
			headers: map[string]string{
				"Connection":             "Upgrade",
				"Upgrade":                "websocket",
				"Sec-WebSocket-Version":  "13",
				"Sec-WebSocket-Key":      "dGhlIHNhbXBsZSBub25jZQ==",
				"Sec-WebSocket-Protocol": "tailscale-control-protocol",
			},
		},
		{
			name:   "native_post_upgrade",
			method: http.MethodPost,
			headers: map[string]string{
				"Connection":            "upgrade",
				"Upgrade":               "tailscale-control-protocol",
				"X-Tailscale-Handshake": "AAAA",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequestWithContext(
				context.Background(),
				tt.method,
				"/ts2021?X-Tailscale-Handshake=AAAA",
				nil,
			)
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			assert.NotEqual(
				t,
				http.StatusMethodNotAllowed,
				rec.Code,
				"%s /ts2021 must reach NoiseUpgradeHandler, not be rejected by the router with 405",
				tt.method,
			)
		})
	}
}

// newSSHActionFollowUpRequest is like newSSHActionRequest but carries the
// auth_id query parameter that marks a follow-up poll.
func newSSHActionFollowUpRequest(
	t *testing.T,
	src, dst types.NodeID,
	authID types.AuthID,
) *http.Request {
	t.Helper()

	req := newSSHActionRequest(t, src, dst)

	q := req.URL.Query()
	q.Set("auth_id", authID.Raw())
	req.URL.RawQuery = q.Encode()

	return req
}

var errSSHCheckRejectedForTest = errors.New("ssh check rejected for test")

// sshVerdictCases are the two verdicts a check session can resolve to.
var sshVerdictCases = []struct {
	name    string
	verdict types.AuthVerdict
	accept  bool
}{
	{
		name:    "accept",
		verdict: types.AuthVerdict{},
		accept:  true,
	},
	{
		name:    "reject",
		verdict: types.AuthVerdict{Err: errSSHCheckRejectedForTest},
		accept:  false,
	},
}

// sshVerdictFixture is a same-user (src, dst) pair under an SSH check with
// checkPeriod "always". Period 0 never auto-approves from the ledger, so any
// Accept not backed by a verdict is a replay.
type sshVerdictFixture struct {
	ns       *noiseServer
	src, dst types.NodeID
}

func newSSHVerdictFixture(
	t *testing.T,
	options ...func(*types.Config),
) *sshVerdictFixture {
	t.Helper()

	app := createTestApp(t, options...)
	user := app.state.CreateUserForTest("ssh-verdict-user")
	require.NoError(t, app.state.UpdatePolicyManagerUsersForTest())

	var ids [2]types.NodeID

	for i, name := range []string{"src-node", "dst-node"} {
		node := app.state.CreateRegisteredNodeForTest(user, name)
		// autogroup:self compares hydrated users.
		node.User = user

		// SSHCheckParams resolves against the nodes in memory.
		app.state.PutNodeInStoreForTest(*node)

		ids[i] = node.ID
	}

	_, err := app.state.SetPolicy(fmt.Appendf(
		nil,
		`{
		"ssh": [{
			"action": "check",
			"checkPeriod": "always",
			"src": [%q],
			"dst": ["autogroup:self"],
			"users": ["autogroup:nonroot"]
		}]
	}`,
		user.Name+"@",
	))
	require.NoError(t, err)

	period, checkFound := app.state.SSHCheckParams(ids[0], ids[1], sshTestLocalUser)
	require.True(t, checkFound, "test setup: pair must be subject to a check")
	require.Zero(t, period, "test setup: checkPeriod must be always")

	dst, ok := app.state.GetNodeByID(ids[1])
	require.True(t, ok)

	return &sshVerdictFixture{
		ns:  &noiseServer{headscale: app, machineKey: dst.MachineKey()},
		src: ids[0],
		dst: ids[1],
	}
}

// mint runs the initial poll and returns the check session it created.
func (f *sshVerdictFixture) mint(t *testing.T) (types.AuthID, *types.AuthRequest) {
	t.Helper()

	rec := httptest.NewRecorder()
	f.ns.SSHActionHandler(rec, newSSHActionRequest(t, f.src, f.dst))

	authID := requireSSHHold(t, sshActionFromRecorder(t, rec))

	auth, ok := f.ns.headscale.state.GetAuthCacheEntry(authID)
	require.True(t, ok, "minted session must be cached")

	return authID, auth
}

// cancellableFollowUp returns a follow-up request and the cancel for its
// context, derived from the request's own so chi's route values survive.
func (f *sshVerdictFixture) cancellableFollowUp(
	t *testing.T,
	authID types.AuthID,
) (*http.Request, context.CancelFunc) {
	t.Helper()

	req := newSSHActionFollowUpRequest(t, f.src, f.dst, authID)
	ctx, cancel := context.WithCancel(req.Context())

	return req.WithContext(ctx), cancel
}

func (f *sshVerdictFixture) serve(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	f.ns.SSHActionHandler(rec, req)

	return rec
}

func (f *sshVerdictFixture) followUp(
	t *testing.T,
	authID types.AuthID,
) *httptest.ResponseRecorder {
	t.Helper()

	return f.serve(newSSHActionFollowUpRequest(t, f.src, f.dst, authID))
}

func sshActionFromRecorder(
	t *testing.T,
	rec *httptest.ResponseRecorder,
) tailcfg.SSHAction {
	t.Helper()

	require.Equal(t, http.StatusOK, rec.Code, "body=%s", rec.Body.String())

	var action tailcfg.SSHAction
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &action))

	return action
}

// carriesSSHVerdict reports whether action is the answer to the verdict.
func carriesSSHVerdict(action tailcfg.SSHAction, accept bool) bool {
	if action.HoldAndDelegate != "" || action.Accept == action.Reject {
		return false
	}

	return action.Accept == accept
}

// requireSSHHold asserts action re-delegates and returns its fresh auth_id.
func requireSSHHold(t *testing.T, action tailcfg.SSHAction) types.AuthID {
	t.Helper()

	require.False(t, action.Accept, "expected HoldAndDelegate, got Accept: %+v", action)
	require.False(t, action.Reject, "expected HoldAndDelegate, got Reject: %+v", action)
	require.NotEmpty(t, action.HoldAndDelegate, "expected HoldAndDelegate: %+v", action)

	u, err := url.Parse(action.HoldAndDelegate)
	require.NoError(t, err)

	authID, err := types.AuthIDFromString(u.Query().Get("auth_id"))
	require.NoError(t, err)

	return authID
}

// TestSSHActionFollowUp_ConsumedVerdictNotReplayed guards the one-shot
// check: after a follow-up consumed the verdict, a second follow-up on the
// same auth_id must re-decide instead of acting on it again.
func TestSSHActionFollowUp_ConsumedVerdictNotReplayed(t *testing.T) {
	t.Parallel()

	for _, tc := range sshVerdictCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newSSHVerdictFixture(t)
			authID, auth := f.mint(t)
			auth.FinishAuth(tc.verdict)

			first := sshActionFromRecorder(t, f.followUp(t, authID))
			require.True(
				t,
				carriesSSHVerdict(first, tc.accept),
				"first follow-up must carry the verdict, got %+v",
				first,
			)

			second := sshActionFromRecorder(t, f.followUp(t, authID))
			replayID := requireSSHHold(t, second)
			assert.NotEqual(t, authID, replayID, "re-delegation must mint a new session")

			// A replay that recorded auth would feed auto-approval.
			_, recorded := f.ns.headscale.state.GetLastSSHAuth(f.src, f.dst)
			assert.Equal(
				t,
				tc.accept,
				recorded,
				"only an accepted verdict may record auth",
			)
		})
	}

	// With the check gone there is nothing to re-delegate, but the replay
	// must still not be answered from the consumed verdict.
	for _, tc := range sshVerdictCases {
		t.Run(tc.name+"-check-removed", func(t *testing.T) {
			t.Parallel()

			f := newSSHVerdictFixture(t)
			authID, auth := f.mint(t)
			auth.FinishAuth(tc.verdict)

			first := sshActionFromRecorder(t, f.followUp(t, authID))
			require.True(
				t,
				carriesSSHVerdict(first, tc.accept),
				"first follow-up must carry the verdict, got %+v",
				first,
			)

			_, err := f.ns.headscale.state.SetPolicy([]byte(`{}`))
			require.NoError(t, err)

			_, checkFound := f.ns.headscale.state.SSHCheckParams(
				f.src,
				f.dst,
				sshTestLocalUser,
			)
			require.False(
				t,
				checkFound,
				"test setup: pair must no longer be subject to a check",
			)

			rec := f.followUp(t, authID)
			action := sshActionFromRecorder(t, rec)
			assert.True(t, action.Reject, "replay without a check must be refused")
			assert.False(
				t,
				action.Accept,
				"replay without a check must never approve access",
			)
		})
	}
}

// TestSSHActionFollowUp_ConcurrentWaiters parks two follow-ups on one
// session: exactly one may consume the verdict, the other re-decides.
// FinishAuth can land before either waiter parks and nothing signals the
// park, so the body repeats to exercise the both-parked order.
func TestSSHActionFollowUp_ConcurrentWaiters(t *testing.T) {
	t.Parallel()

	const iterations = 200

	for _, tc := range sshVerdictCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newSSHVerdictFixture(t)

			for range iterations {
				authID, auth := f.mint(t)

				var (
					wg   sync.WaitGroup
					recs [2]*httptest.ResponseRecorder
				)

				for i := range recs {
					wg.Go(func() {
						recs[i] = f.followUp(t, authID)
					})
				}

				auth.FinishAuth(tc.verdict)
				wg.Wait()

				var carried, held int

				for _, rec := range recs {
					action := sshActionFromRecorder(t, rec)
					if carriesSSHVerdict(action, tc.accept) {
						carried++

						continue
					}

					requireSSHHold(t, action)

					held++
				}

				require.Equal(t, 1, carried, "exactly one waiter must carry the verdict")
				require.Equal(t, 1, held, "the other waiter must re-delegate")
			}
		})
	}
}

// TestSSHActionFollowUp_CancelledWaiterLeavesVerdict: a follow-up that
// returns before FinishAuth must not consume the verdict, so the retry gets
// it exactly once.
func TestSSHActionFollowUp_CancelledWaiterLeavesVerdict(t *testing.T) {
	t.Parallel()

	for _, tc := range sshVerdictCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newSSHVerdictFixture(t)
			authID, auth := f.mint(t)

			req1, cancel := f.cancellableFollowUp(t, authID)
			done1 := make(chan *httptest.ResponseRecorder)

			go func() {
				done1 <- f.serve(req1)
			}()

			cancel()

			rec1 := <-done1
			require.Equal(
				t,
				http.StatusUnauthorized,
				rec1.Code,
				"cancelled follow-up must return 401, body=%s",
				rec1.Body.String(),
			)

			// The handler has returned, so its select could only take ctx.Done.
			auth.FinishAuth(tc.verdict)

			second := sshActionFromRecorder(t, f.followUp(t, authID))
			require.True(
				t,
				carriesSSHVerdict(second, tc.accept),
				"retry must carry the verdict, got %+v",
				second,
			)

			third := sshActionFromRecorder(t, f.followUp(t, authID))
			requireSSHHold(t, third)
		})
	}
}

// TestSSHActionFollowUp_CancelRacingVerdictAtMostOnce makes both select cases
// ready before the handler parks. Either outcome is allowed; the verdict
// must reach at most one response.
func TestSSHActionFollowUp_CancelRacingVerdictAtMostOnce(t *testing.T) {
	t.Parallel()

	const iterations = 200

	for _, tc := range sshVerdictCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newSSHVerdictFixture(t)

			for range iterations {
				authID, auth := f.mint(t)

				auth.FinishAuth(tc.verdict)

				req1, cancel := f.cancellableFollowUp(t, authID)
				cancel()

				rec1 := f.serve(req1)
				retry := sshActionFromRecorder(t, f.followUp(t, authID))

				if rec1.Code == http.StatusUnauthorized {
					require.True(
						t,
						carriesSSHVerdict(retry, tc.accept),
						"cancelled follow-up left the verdict; retry must carry it, got %+v",
						retry,
					)

					continue
				}

				first := sshActionFromRecorder(t, rec1)
				require.True(
					t,
					carriesSSHVerdict(first, tc.accept),
					"cancelled follow-up consumed the verdict, got %+v",
					first,
				)
				requireSSHHold(t, retry)
			}
		})
	}
}

// TestSSHActionFollowUp_ExpiryRejectsWaiter: expiry retires the session
// itself, so the follow-up waiting on it is refused rather than re-delegated.
func TestSSHActionFollowUp_ExpiryRejectsWaiter(t *testing.T) {
	t.Parallel()

	f := newSSHVerdictFixture(t, func(cfg *types.Config) {
		cfg.Tuning.RegisterCacheExpiration = 2 * time.Second
	})
	authID, _ := f.mint(t)

	action := sshActionFromRecorder(t, f.followUp(t, authID))
	assert.True(t, action.Reject, "expiry must refuse the waiter, got %+v", action)
	assert.Empty(t, action.HoldAndDelegate)
}

// TestSSHActionFollowUp_LostResponseRedecides: the client never saw the
// Accept (dropped response) and retries. The retry must re-decide through a
// fresh session, which then completes normally.
func TestSSHActionFollowUp_LostResponseRedecides(t *testing.T) {
	t.Parallel()

	f := newSSHVerdictFixture(t)
	authID, auth := f.mint(t)
	auth.FinishAuth(types.AuthVerdict{})

	// The Accept response is lost on the way to the client.
	_ = f.followUp(t, authID)

	retry := sshActionFromRecorder(t, f.followUp(t, authID))
	freshID := requireSSHHold(t, retry)
	require.NotEqual(t, authID, freshID)

	fresh, ok := f.ns.headscale.state.GetAuthCacheEntry(freshID)
	require.True(t, ok, "re-delegated session must be cached")
	fresh.FinishAuth(types.AuthVerdict{})

	final := sshActionFromRecorder(t, f.followUp(t, freshID))
	assert.True(
		t,
		carriesSSHVerdict(final, true),
		"fresh session must complete with its verdict, got %+v",
		final,
	)
}

// TestSSHActionFollowUp_RetiresOnlyItsOwnSession: a follow-up acts on the
// request whose verdict it read. A different request admitted under the same
// auth_id meanwhile is neither consumed nor expired by it.
func TestSSHActionFollowUp_RetiresOnlyItsOwnSession(t *testing.T) {
	t.Parallel()

	f := newSSHVerdictFixture(t)
	authID, auth := f.mint(t)

	// Claimed, the request leaves the cache undecided, as one whose approval
	// is in flight when it expires.
	require.True(t, auth.Claim())

	gid := make(chan string, 1)
	done := make(chan *httptest.ResponseRecorder, 1)

	go func() {
		buf := make([]byte, 64)
		gid <- strings.Fields(string(buf[:runtime.Stack(buf, false)]))[1]

		done <- f.followUp(t, authID)
	}()

	parked := "goroutine " + <-gid + " [select"

	require.Eventually(t, func() bool {
		var buf bytes.Buffer

		require.NoError(t, pprof.Lookup("goroutine").WriteTo(&buf, 2))

		return strings.Contains(buf.String(), parked)
	}, 5*time.Second, time.Millisecond, "the follow-up never waited on the session")

	f.ns.headscale.state.DeleteAuthCacheEntryForTest(authID)

	replacement := askedSSHCheck(f.ns.headscale, f.src, f.dst)
	require.NoError(t, f.ns.headscale.state.SetAuthCacheEntry(authID, replacement))

	auth.Deliver(types.AuthVerdict{})

	requireSSHHold(t, sshActionFromRecorder(t, <-done))

	cached, ok := f.ns.headscale.state.GetAuthCacheEntry(authID)
	require.True(t, ok, "the replacement must still be pending")
	assert.Same(t, replacement, cached)

	_, recorded := f.ns.headscale.state.GetLastSSHAuth(f.src, f.dst)
	assert.False(t, recorded, "a retired session's verdict must not record auth")
}

// TestNULInAHostnameIsDropped: PostgreSQL would refuse the row, and with it every other
// change of the node; the client would repeat a report that was refused.
func TestNULInAHostnameIsDropped(t *testing.T) {
	app := createTestApp(t)
	user := app.state.CreateUserForTest("user")
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	ns := &noiseServer{headscale: app, machineKey: key.NewMachine().Public()}
	nodeKey := key.NewNode().Public()

	rec := serveRegister(t, ns, tailcfg.RegisterRequest{
		Version:  tailcfg.CurrentCapabilityVersion,
		NodeKey:  nodeKey,
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		Hostinfo: &tailcfg.Hostinfo{Hostname: "lap\x00top"},
	})
	require.Equal(t, http.StatusOK, rec.Code)

	node, ok := app.state.GetNodeByNodeKey(nodeKey)
	require.True(t, ok)
	assert.Equal(t, "laptop", node.Hostname())

	rec = httptest.NewRecorder()
	ns.PollNetMapHandler(rec, newMapRequest(t, tailcfg.MapRequest{
		Version:   tailcfg.CurrentCapabilityVersion,
		NodeKey:   nodeKey,
		DiscoKey:  key.NewDisco().Public(),
		OmitPeers: true,
		Hostinfo:  &tailcfg.Hostinfo{Hostname: "desk\x00top"},
	}))
	require.Equal(t, http.StatusOK, rec.Code)

	node, ok = app.state.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.Equal(t, "desktop", node.Hostname())
	assert.Equal(t, "desktop", node.Hostinfo().Hostname())
}

// newMapRequest builds a streaming [tailcfg.MapRequest] POST for
// /machine/map. Version is mandatory: [rejectUnsupported] runs before the
// handler looks the node up, and a zero version is rejected with 400.
func newMapRequest(t *testing.T, req tailcfg.MapRequest) *http.Request {
	t.Helper()

	body, err := json.Marshal(req)
	require.NoError(t, err)

	return httptest.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		"/machine/map",
		bytes.NewReader(body),
	)
}

// TestPollNetMapHandler_DeletedNodeGetsNotFound pins parity with Tailscale's
// control server: a deleted node's map request gets a bare 404. Clients read a
// map 404 as "removed from the tailnet" ([controlclient.ErrNodeRemoved]) and
// retry with a growing backoff. A 200 carrying a netmap instead resets that
// backoff, so when the stream then ends the client re-polls within
// milliseconds, forever.
//
// See: https://github.com/juanfont/headscale/issues/3688
func TestPollNetMapHandler_DeletedNodeGetsNotFound(t *testing.T) {
	t.Parallel()

	for _, stream := range []bool{true, false} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			t.Parallel()

			app := createTestApp(t)
			user := app.state.CreateUserForTest("deleted-node-user")
			node := putTestNodeInStore(t, app, user, "deleted-node")

			nodeView, ok := app.state.GetNodeByID(node.ID)
			require.True(t, ok)

			err := app.state.DeleteNode(nodeView)
			require.NoError(t, err)

			ns := &noiseServer{headscale: app, machineKey: node.MachineKey}

			rec := httptest.NewRecorder()
			ns.PollNetMapHandler(rec, newMapRequest(t, tailcfg.MapRequest{
				Version: tailcfg.CurrentCapabilityVersion,
				NodeKey: node.NodeKey,
				Stream:  stream,
			}))

			assert.Equal(t, http.StatusNotFound, rec.Code, "body=%q", rec.Body.String())
		})
	}
}

// TestPollNetMapHandler_ForeignMachineKeyStillRejected pins that the
// expired-self response is limited to a genuinely unknown node. A known
// NodeKey presented by the wrong machine key is an impostor, and answering it
// with "your key expired" would wipe the real client's persisted node ID.
func TestPollNetMapHandler_ForeignMachineKeyStillRejected(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	user := app.state.CreateUserForTest("impostor-user")
	victim := putTestNodeInStore(t, app, user, "victim-node")
	impostor := putTestNodeInStore(t, app, user, "impostor-node")

	ns := &noiseServer{headscale: app, machineKey: impostor.MachineKey}

	rec := httptest.NewRecorder()
	ns.PollNetMapHandler(rec, newMapRequest(t, tailcfg.MapRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: victim.NodeKey,
		Stream:  true,
	}))

	assert.Equal(t, http.StatusNotFound, rec.Code, "body=%q", rec.Body.String())
}

const setDNSZone = "ts.example.com"

// challengeValue returns a well-formed ACME DNS-01 TXT value.
func challengeValue(seed string) string {
	sum := sha256.Sum256([]byte(seed))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// setDNSTestApp returns an app with node certificates enabled and an
// in-memory DNS provider that records every call.
func setDNSTestApp(t *testing.T) (*Headscale, *dnstest.Provider) {
	t.Helper()

	provider := &dnstest.Provider{}
	app := createTestApp(t, func(cfg *types.Config) {
		cfg.DNSConfig.BaseDomain = setDNSZone
		cfg.DNSConfig.Certificates = types.CertificatesConfig{
			Enabled: true,
			Zone:    setDNSZone,
		}
		cfg.DNSConfig.Challenge.Provider = provider
		cfg.DNSConfig.Challenge.PropagationTimeout = 0
		cfg.DNSConfig.MagicDNS = true
	})
	t.Cleanup(func() { app.challenges.Close(context.Background()) })

	return app, provider
}

func putCertNode(
	t *testing.T,
	app *Headscale,
	user *types.User,
	name string,
	modify ...func(*types.Node),
) *types.Node {
	t.Helper()

	node := app.state.CreateRegisteredNodeForTest(user, name)
	node.GivenName = name

	for _, m := range modify {
		m(node)
	}

	app.state.PutNodeInStoreForTest(*node)

	return node
}

func setDNS(
	t *testing.T,
	ns *noiseServer,
	req tailcfg.SetDNSRequest,
) *httptest.ResponseRecorder {
	t.Helper()

	return setDNSWithContext(t.Context(), t, ns, req)
}

func setDNSWithContext(
	ctx context.Context,
	t *testing.T,
	ns *noiseServer,
	req tailcfg.SetDNSRequest,
) *httptest.ResponseRecorder {
	t.Helper()

	body, err := json.Marshal(req)
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	ns.SetDNSHandler(rec, httptest.NewRequestWithContext(
		ctx,
		http.MethodPost,
		"/machine/set-dns",
		bytes.NewReader(body),
	))

	return rec
}

// TestSetDNSHandler pins who may publish which record. The Noise endpoint
// accepts any machine key and the client's LocalAPI forwards any name and
// value, so every rejection must leave the operator's zone untouched.
func TestSetDNSHandler(t *testing.T) {
	t.Parallel()

	value := challengeValue("laptop")

	tests := []struct {
		name      string
		mutate    func(req *tailcfg.SetDNSRequest, mkey *key.MachinePublic)
		givenName string
		expired   bool
		wantCode  int
		wantValue bool
	}{
		{
			name:      "own challenge",
			wantCode:  http.StatusOK,
			wantValue: true,
		},
		{
			name: "own name in another case",
			mutate: func(req *tailcfg.SetDNSRequest, _ *key.MachinePublic) {
				req.Name = "_acme-challenge.Laptop." + setDNSZone
			},
			wantCode: http.StatusForbidden,
		},
		{
			name: "other node's name",
			mutate: func(req *tailcfg.SetDNSRequest, _ *key.MachinePublic) {
				req.Name = "_acme-challenge.desktop." + setDNSZone
			},
			wantCode: http.StatusForbidden,
		},
		{
			name: "zone apex",
			mutate: func(req *tailcfg.SetDNSRequest, _ *key.MachinePublic) {
				req.Name = "_acme-challenge." + setDNSZone
			},
			wantCode: http.StatusForbidden,
		},
		{
			name: "subdomain of own name",
			mutate: func(req *tailcfg.SetDNSRequest, _ *key.MachinePublic) {
				req.Name = "_acme-challenge.www.laptop." + setDNSZone
			},
			wantCode: http.StatusForbidden,
		},
		{
			name: "own name below another zone",
			mutate: func(req *tailcfg.SetDNSRequest, _ *key.MachinePublic) {
				req.Name = "_acme-challenge.laptop." + setDNSZone + ".evil.com"
			},
			wantCode: http.StatusForbidden,
		},
		{
			name: "own name without challenge label",
			mutate: func(req *tailcfg.SetDNSRequest, _ *key.MachinePublic) {
				req.Name = "laptop." + setDNSZone
			},
			wantCode: http.StatusForbidden,
		},
		{
			name: "not TXT",
			mutate: func(req *tailcfg.SetDNSRequest, _ *key.MachinePublic) {
				req.Type = "CNAME"
			},
			wantCode: http.StatusBadRequest,
		},
		{
			name: "value is not a challenge",
			mutate: func(req *tailcfg.SetDNSRequest, _ *key.MachinePublic) {
				req.Value = "v=spf1 include:evil.com ~all"
			},
			wantCode: http.StatusBadRequest,
		},
		{
			name: "empty value",
			mutate: func(req *tailcfg.SetDNSRequest, _ *key.MachinePublic) {
				req.Value = ""
			},
			wantCode: http.StatusBadRequest,
		},
		{
			name: "rogue machine key",
			mutate: func(_ *tailcfg.SetDNSRequest, mkey *key.MachinePublic) {
				*mkey = key.NewMachine().Public()
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "unknown node key",
			mutate: func(req *tailcfg.SetDNSRequest, _ *key.MachinePublic) {
				req.NodeKey = key.NewNode().Public()
			},
			wantCode: http.StatusNotFound,
		},
		{
			name: "unsupported client",
			mutate: func(req *tailcfg.SetDNSRequest, _ *key.MachinePublic) {
				req.Version = 1
			},
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "expired node",
			expired:  true,
			wantCode: http.StatusForbidden,
		},
		{
			// Case folding would match U+017F against 's'.
			name: "unicode lookalike name",
			mutate: func(req *tailcfg.SetDNSRequest, _ *key.MachinePublic) {
				req.Name = "_acme-challenge.laptop.t\u017f.example.com"
			},
			wantCode: http.StatusForbidden,
		},
		{
			// Names from before renames were lowercased get no certificate.
			name:      "node without certificate name",
			givenName: "Laptop",
			mutate: func(req *tailcfg.SetDNSRequest, _ *key.MachinePublic) {
				req.Name = "_acme-challenge.Laptop." + setDNSZone
			},
			wantCode: http.StatusForbidden,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			app, provider := setDNSTestApp(t)
			user := app.state.CreateUserForTest("set-dns-user")

			laptop := putCertNode(t, app, user, "laptop", func(n *types.Node) {
				if tt.expired {
					n.Expiry = new(time.Now().Add(-time.Hour))
				}

				if tt.givenName != "" {
					n.GivenName = tt.givenName
				}
			})
			putCertNode(t, app, user, "desktop")

			req := tailcfg.SetDNSRequest{
				Version: tailcfg.CurrentCapabilityVersion,
				NodeKey: laptop.NodeKey,
				Name:    "_acme-challenge.laptop." + setDNSZone,
				Type:    "TXT",
				Value:   value,
			}
			mkey := laptop.MachineKey

			if tt.mutate != nil {
				tt.mutate(&req, &mkey)
			}

			rec := setDNS(t, &noiseServer{headscale: app, machineKey: mkey}, req)
			require.Equal(t, tt.wantCode, rec.Code, rec.Body.String())

			if !tt.wantValue {
				assert.Empty(
					t,
					provider.Calls(),
					"rejected request must not reach the DNS provider",
				)

				return
			}

			var resp tailcfg.SetDNSResponse
			require.NoError(
				t,
				json.Unmarshal(rec.Body.Bytes(), &resp),
				"client needs a JSON body",
			)
			assert.Equal(
				t,
				[]string{value},
				provider.Values("_acme-challenge.laptop."+setDNSZone+"."),
			)
		})
	}
}

func TestSetDNSHandlerExtraRecordsReload(t *testing.T) {
	app, provider := setDNSTestApp(t)
	app.cfg.DNSConfig.BaseDomain = "changed.example.com"
	app.cfg.DNSConfig.Certificates.Enabled = false
	user := app.state.CreateUserForTest("set-dns-reload")
	laptop := putCertNode(t, app, user, "laptop")
	ns := &noiseServer{headscale: app, machineKey: laptop.MachineKey}
	req := tailcfg.SetDNSRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: laptop.NodeKey,
		Name:    "_acme-challenge.laptop." + setDNSZone,
		Type:    "TXT",
		Value:   challengeValue("reload"),
	}

	app.state.SetExtraRecords(
		[]tailcfg.DNSRecord{
			{Name: "www.LAPTOP." + setDNSZone + ".", Type: "A", Value: "100.64.0.99"},
		},
	)

	denied := setDNS(t, ns, req)
	require.Equal(t, http.StatusForbidden, denied.Code, denied.Body.String())
	assert.Empty(t, provider.Calls())

	app.state.SetExtraRecords(nil)

	allowed := setDNS(t, ns, req)
	require.Equal(t, http.StatusOK, allowed.Code, allowed.Body.String())
	assert.Equal(t, []string{req.Value}, provider.Values(req.Name+"."))
}

// TestSetDNSHandlerProviderErrors pins the status codes the client shows
// when publishing fails after validation passed.
func TestSetDNSHandlerProviderErrors(t *testing.T) {
	t.Parallel()

	app, provider := setDNSTestApp(t)
	user := app.state.CreateUserForTest("set-dns-errors-user")
	laptop := putCertNode(t, app, user, "laptop")
	ns := &noiseServer{headscale: app, machineKey: laptop.MachineKey}

	req := func(seed string) tailcfg.SetDNSRequest {
		return tailcfg.SetDNSRequest{
			Version: tailcfg.CurrentCapabilityVersion,
			NodeKey: laptop.NodeKey,
			Name:    "_acme-challenge.laptop." + setDNSZone,
			Type:    "TXT",
			Value:   challengeValue(seed),
		}
	}

	provider.SetError(errSetDNSProviderDown)
	assert.Equal(t, http.StatusBadGateway, setDNS(t, ns, req("down")).Code)
	provider.SetError(nil)

	require.Equal(t, http.StatusOK, setDNS(t, ns, req("0")).Code)

	// Later values on the name wait out the CA's cache of the first; a
	// client that gives up meanwhile still fills the node's slots.
	gone, cancel := context.WithCancel(t.Context())
	cancel()

	for i := 1; i < 4; i++ {
		require.Equal(
			t,
			http.StatusGatewayTimeout,
			setDNSWithContext(gone, t, ns, req(strconv.Itoa(i))).Code,
		)
	}

	assert.Equal(t, http.StatusTooManyRequests, setDNS(t, ns, req("one-too-many")).Code)

	// Renaming the node does not free its slots.
	laptop.GivenName = "renamed"
	app.state.PutNodeInStoreForTest(*laptop)

	renamed := req("renamed")
	renamed.Name = "_acme-challenge.renamed." + setDNSZone
	assert.Equal(t, http.StatusTooManyRequests, setDNS(t, ns, renamed).Code)

	app.challenges.Close(t.Context())
	assert.Equal(t, http.StatusServiceUnavailable, setDNS(t, ns, renamed).Code)
}

var errSetDNSProviderDown = errors.New("provider down")

func TestSetDNSHandlerBadBody(t *testing.T) {
	t.Parallel()

	app, provider := setDNSTestApp(t)
	user := app.state.CreateUserForTest("set-dns-body-user")
	laptop := putCertNode(t, app, user, "laptop")

	rec := httptest.NewRecorder()
	(&noiseServer{headscale: app, machineKey: laptop.MachineKey}).SetDNSHandler(
		rec,
		httptest.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			"/machine/set-dns",
			strings.NewReader("{not json"),
		),
	)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Empty(t, provider.Calls())
}

// TestSetDNSHandlerDisabled pins that the endpoint stays unimplemented
// unless node certificates are enabled.
func TestSetDNSHandlerDisabled(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	user := app.state.CreateUserForTest("set-dns-off-user")
	laptop := putCertNode(t, app, user, "laptop")

	rec := setDNS(
		t,
		&noiseServer{headscale: app, machineKey: laptop.MachineKey},
		tailcfg.SetDNSRequest{
			Version: tailcfg.CurrentCapabilityVersion,
			NodeKey: laptop.NodeKey,
			Name:    "_acme-challenge.laptop." + setDNSZone,
			Type:    "TXT",
			Value:   challengeValue("laptop"),
		},
	)
	assert.Equal(t, http.StatusNotImplemented, rec.Code)
}

func manyServices(n int) []tailcfg.Service {
	services := make([]tailcfg.Service, n)
	for i := range services {
		services[i] = tailcfg.Service{Proto: tailcfg.TCP, Port: uint16(i)}
	}

	return services
}

func TestPollNetMapHandler_AcceptsClientReport(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	user := app.state.CreateUserForTest("report-map-user")
	// Registered, so it has addresses and its peer below sees it.
	node := app.state.CreateRegisteredNodeForTest(user, "report-map-node")
	app.state.PutNodeInStoreForTest(*node)

	endpoints := make([]netip.AddrPort, types.MaxEndpoints+1)
	for i := range endpoints {
		endpoints[i] = netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(i))
	}

	report := tailcfg.MapRequest{
		Version:       tailcfg.CurrentCapabilityVersion,
		NodeKey:       node.NodeKey,
		DiscoKey:      node.DiscoKey,
		OmitPeers:     true,
		Endpoints:     endpoints,
		EndpointTypes: make([]tailcfg.EndpointType, types.MaxEndpoints+1),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "report-map-node",
			Services: manyServices(300),
			NetInfo: &tailcfg.NetInfo{
				PreferredDERP: 1,
				DERPLatency:   map[string]float64{"1-v4": 0.01},
			},
			RoutableIPs: slices.Repeat(
				[]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
				types.MaxRoutableIPs+1,
			),
		},
	}

	ns := &noiseServer{headscale: app, machineKey: node.MachineKey}
	rec := httptest.NewRecorder()
	ns.PollNetMapHandler(rec, newMapRequest(t, report))
	require.Equal(t, http.StatusOK, rec.Code, "body=%q", rec.Body.String())

	stored, ok := app.state.GetNodeByID(node.ID)
	require.True(t, ok)
	assert.Equal(t, report.Hostinfo.Hostname, stored.Hostname())
	report.Endpoints = report.Endpoints[:types.MaxEndpoints]
	report.EndpointTypes = report.EndpointTypes[:types.MaxEndpoints]
	report.Hostinfo.RoutableIPs = report.Hostinfo.RoutableIPs[:types.MaxRoutableIPs]
	report.Hostinfo.NetInfo.DERPLatency = nil
	assert.Equal(t, report.Endpoints, stored.Endpoints().AsSlice())
	assert.True(
		t,
		report.Hostinfo.Equal(stored.Hostinfo().AsStruct()),
		"accepted Hostinfo must remain unchanged, including lists longer than 256 entries",
	)

	// Online, as a reporting client is: a disconnected node's render
	// carries the LastSeen every report stamps.
	app.state.Connect(node.ID)

	peer := app.state.CreateRegisteredNodeForTest(user, "report-map-peer")
	app.state.PutNodeInStoreForTest(*peer)

	stream := mapper.NewStream(
		app.cfg,
		app.MapHub(),
		peer.ID,
		tailcfg.CurrentCapabilityVersion,
	)
	_, err := stream.Initial(app.state.Snapshot())
	require.NoError(t, err)

	var rowWrites atomic.Int32

	require.NoError(t, app.state.DB().DB.Callback().Update().Before("gorm:update").
		Register("count_node_update", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				rowWrites.Add(1)
			}
		}))

	err = app.state.UpdateNodeFromMapRequest(t.Context(), node.ID, report)
	require.NoError(t, err)

	resps, err := stream.Update(app.state.Snapshot())
	require.NoError(t, err)
	assert.Empty(t, resps, "an unchanged report must not be a change")
	assert.Zero(t, rowWrites.Load(), "an unchanged report must not rewrite the row")
}

func TestPollNetMapHandler_RejectsOversizedClientReport(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name   string
		report tailcfg.MapRequest
		status int
	}{
		{
			name:   "zoned IPv6 endpoint",
			report: tailcfg.MapRequest{Endpoints: []netip.AddrPort{netip.MustParseAddrPort("[fe80::1%eth0]:41641")}},
			status: http.StatusBadRequest,
		},
		{
			name: "hostname",
			report: tailcfg.MapRequest{Hostinfo: &tailcfg.Hostinfo{
				Hostname: strings.Repeat("h", types.MaxHostnameLength+1),
			}},
		},
		{
			name: "requested tags",
			report: tailcfg.MapRequest{Hostinfo: &tailcfg.Hostinfo{
				RequestTags: slices.Repeat([]string{"tag:test"}, types.MaxRequestTags+1),
			}},
		},
		{
			name: "metadata",
			report: tailcfg.MapRequest{Hostinfo: &tailcfg.Hostinfo{
				OSVersion: strings.Repeat("v", types.MaxHostinfoSize),
			}},
		},
		{
			name: "netinfo",
			report: tailcfg.MapRequest{Hostinfo: &tailcfg.Hostinfo{
				NetInfo: &tailcfg.NetInfo{LinkType: strings.Repeat("l", types.MaxHostinfoSize)},
			}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			app := createTestApp(t)
			user := app.state.CreateUserForTest("rejected-report")
			node := putTestNodeInStore(t, app, user, "rejected-report")
			before, ok := app.state.GetNodeByID(node.ID)
			require.True(t, ok)

			ns := &noiseServer{headscale: app, machineKey: node.MachineKey}
			rec := httptest.NewRecorder()
			tt.report.Version = tailcfg.CurrentCapabilityVersion

			tt.report.NodeKey = node.NodeKey
			if tt.status == 0 {
				tt.status = http.StatusRequestEntityTooLarge
			}

			ns.PollNetMapHandler(rec, newMapRequest(t, tt.report))
			assert.Equal(t, tt.status, rec.Code, "body=%q", rec.Body.String())

			after, ok := app.state.GetNodeByID(node.ID)
			require.True(t, ok)
			assert.Equal(t, before, after, "rejection must not mutate the node")
		})
	}
}

func TestPollNetMapHandler_UnknownNodeBeforeReportValidation(t *testing.T) {
	t.Parallel()
	app := createTestApp(t)
	ns := &noiseServer{headscale: app, machineKey: key.NewMachine().Public()}
	rec := httptest.NewRecorder()
	ns.PollNetMapHandler(rec, newMapRequest(t, tailcfg.MapRequest{
		Version: tailcfg.CurrentCapabilityVersion,
		NodeKey: key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: strings.Repeat("h", types.MaxHostnameLength+1),
		},
	}))
	require.Equal(t, http.StatusNotFound, rec.Code)
}

func TestRegistrationHandler_ValidatesClientReport(t *testing.T) {
	t.Parallel()

	t.Run("pending registration retains auth metadata", func(t *testing.T) {
		t.Parallel()

		app := createTestApp(t)
		ns := &noiseServer{headscale: app, machineKey: key.NewMachine().Public()}

		rec := serveRegister(t, ns, tailcfg.RegisterRequest{
			Version: tailcfg.CurrentCapabilityVersion,
			NodeKey: key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{
				Hostname:    "report-pending-node",
				OS:          "linux",
				OSVersion:   "6.12",
				RequestTags: []string{"tag:test"},
				Services:    manyServices(300),
				RoutableIPs: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
				NetInfo:     &tailcfg.NetInfo{PreferredDERP: 1},
			},
		})
		require.Equal(t, http.StatusOK, rec.Code, "body=%q", rec.Body.String())

		var resp tailcfg.RegisterResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

		authID, err := extractRegistrationIDFromAuthURL(resp.AuthURL)
		require.NoError(t, err, "resp=%+v", resp)

		entry, ok := app.state.GetAuthCacheEntry(authID)
		require.True(t, ok)
		assert.Equal(
			t,
			&tailcfg.Hostinfo{
				Hostname:    "report-pending-node",
				OS:          "linux",
				RequestTags: []string{"tag:test"},
			},
			entry.RegistrationData().Hostinfo,
		)
	})

	t.Run("followup discards unused request data", func(t *testing.T) {
		t.Parallel()
		app := createTestApp(t)
		ns := &noiseServer{headscale: app, machineKey: key.NewMachine().Public()}
		rec := serveRegister(t, ns, tailcfg.RegisterRequest{
			Version: tailcfg.CurrentCapabilityVersion, NodeKey: key.NewNode().Public(),
			Followup: "http://localhost:8080/register/" + types.MustAuthID().Raw(),
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: "unused-followup-key"},
			Hostinfo: &tailcfg.Hostinfo{
				Hostname: "followup-node", OS: "linux", RequestTags: []string{"tag:test"},
				OSVersion: strings.Repeat("v", types.MaxHostinfoSize),
			},
			DeviceCert: []byte("unused"), Signature: []byte("unused"), Tailnet: "unused",
		})
		require.Equal(t, http.StatusOK, rec.Code)

		var resp tailcfg.RegisterResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		require.Empty(t, resp.Error)
		authID, err := extractRegistrationIDFromAuthURL(resp.AuthURL)
		require.NoError(t, err)

		entry, ok := app.state.GetAuthCacheEntry(authID)
		require.True(t, ok)
		assert.Equal(
			t,
			&tailcfg.Hostinfo{
				Hostname: "followup-node", OS: "linux", RequestTags: []string{"tag:test"},
			},
			entry.RegistrationData().Hostinfo,
		)
	})

	t.Run("oversized report", func(t *testing.T) {
		t.Parallel()

		// A nil headscale proves rejection happens before any state access.
		ns := &noiseServer{machineKey: key.NewMachine().Public()}

		rec := serveRegister(t, ns, tailcfg.RegisterRequest{
			Version: tailcfg.CurrentCapabilityVersion,
			NodeKey: key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{
				OSVersion: strings.Repeat("v", types.MaxHostinfoSize),
			},
		})
		require.Equal(t, http.StatusOK, rec.Code, "body=%q", rec.Body.String())

		var resp tailcfg.RegisterResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.Contains(t, resp.Error, types.ErrHostinfoTooLarge.Error())
		assert.Empty(t, resp.AuthURL)
	})

	t.Run("pre-auth key trims routes and drops unused latency", func(t *testing.T) {
		t.Parallel()
		app := createTestApp(t)
		user := app.state.CreateUserForTest("trim-pak-user")
		pak, err := app.state.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		nodeKey := key.NewNode().Public()
		ns := &noiseServer{headscale: app, machineKey: key.NewMachine().Public()}
		rec := serveRegister(t, ns, tailcfg.RegisterRequest{
			Version: tailcfg.CurrentCapabilityVersion, NodeKey: nodeKey,
			Auth: &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			Hostinfo: &tailcfg.Hostinfo{
				Hostname: "trim-pak-node",
				RoutableIPs: slices.Repeat(
					[]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
					types.MaxRoutableIPs+1,
				),
				NetInfo: &tailcfg.NetInfo{
					PreferredDERP: 1,
					DERPLatency:   map[string]float64{"1-v4": 0.01},
				},
			},
		})
		require.Equal(t, http.StatusOK, rec.Code)

		var resp tailcfg.RegisterResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		require.Empty(t, resp.Error)

		node, ok := app.state.GetNodeByNodeKey(nodeKey)
		require.True(t, ok)

		hi := node.Hostinfo().AsStruct()
		assert.Len(t, hi.RoutableIPs, types.MaxRoutableIPs)
		assert.Equal(t, tailcfg.DERPRegionID(1), hi.NetInfo.PreferredDERP)
		assert.Nil(t, hi.NetInfo.DERPLatency)
	})

	t.Run("oversized report leaves pre-auth key unused", func(t *testing.T) {
		t.Parallel()

		app := createTestApp(t)
		user := app.state.CreateUserForTest("report-pak-user")

		pak, err := app.state.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		nodeKey := key.NewNode().Public()
		ns := &noiseServer{headscale: app, machineKey: key.NewMachine().Public()}

		rec := serveRegister(t, ns, tailcfg.RegisterRequest{
			Version: tailcfg.CurrentCapabilityVersion,
			NodeKey: nodeKey,
			Auth:    &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			Hostinfo: &tailcfg.Hostinfo{
				Hostname: strings.Repeat("p", types.MaxHostnameLength+1),
			},
		})
		require.Equal(t, http.StatusOK, rec.Code, "body=%q", rec.Body.String())

		var resp tailcfg.RegisterResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.Contains(t, resp.Error, types.ErrHostinfoTooLarge.Error())
		assert.Empty(t, resp.AuthURL)

		_, ok := app.state.GetNodeByNodeKey(nodeKey)
		assert.False(t, ok)

		stored, err := app.state.GetPreAuthKey(pak.Key)
		require.NoError(t, err)
		assert.False(t, stored.Used)
	})
}

// TestNoiseHTTPServerTimeouts pins the limits of the server inside a Noise
// tunnel. Any machine key gets a tunnel, so without them a stalled request
// body or an empty tunnel lives as long as the TCP connection.
func TestNoiseHTTPServerTimeouts(t *testing.T) {
	t.Parallel()

	const timeout = 200 * time.Millisecond

	// serve runs handler the way NoiseUpgradeHandler serves a tunnel. It
	// returns a client for the tunnel and a channel closed once the server
	// has closed the connection.
	serve := func(t *testing.T, handler http.Handler) (*http.Client, <-chan struct{}) {
		t.Helper()

		serverConn, clientConn := net.Pipe()

		t.Cleanup(func() {
			serverConn.Close()
			clientConn.Close()
		})

		closed := make(chan struct{})
		srv := newNoiseHTTPServer(handler, timeout)
		srv.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				close(closed)
			}
		}

		go func() { _ = srv.Serve(netutil.NewOneConnListener(serverConn, nil)) }()

		protocols := new(http.Protocols)
		protocols.SetUnencryptedHTTP2(true)

		transport := &http.Transport{
			Protocols: protocols,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return clientConn, nil
			},
		}
		t.Cleanup(transport.CloseIdleConnections)

		return &http.Client{Transport: transport}, closed
	}

	t.Run("stalled body times out", func(t *testing.T) {
		t.Parallel()

		readErr := make(chan error, 1)
		client, _ := serve(t, http.HandlerFunc(func(
			_ http.ResponseWriter, r *http.Request,
		) {
			_, err := io.ReadAll(r.Body)
			readErr <- err
		}))

		// One byte of body, then silence.
		body, bodyWriter := io.Pipe()

		t.Cleanup(func() { bodyWriter.Close() })

		go func() { _, _ = bodyWriter.Write([]byte("{")) }()

		ctx, cancel := context.WithTimeout(context.Background(), 10*timeout)
		defer cancel()

		req, err := http.NewRequestWithContext(
			ctx,
			http.MethodPost,
			"http://noise/machine/register",
			body,
		)
		require.NoError(t, err)

		resp, err := client.Do(req)
		require.NoError(t, err, "the handler must not stay blocked on a stalled body")
		resp.Body.Close()

		require.ErrorIs(t, <-readErr, os.ErrDeadlineExceeded)
	})

	// set-dns answers only once the nameservers serve the record, which can
	// take longer than the timeout, and writes nothing until then.
	t.Run("quiet answer past the timeout is delivered", func(t *testing.T) {
		t.Parallel()

		client, _ := serve(t, http.HandlerFunc(func(
			w http.ResponseWriter, r *http.Request,
		) {
			_, _ = io.ReadAll(r.Body)

			select {
			case <-time.After(3 * timeout):
			case <-r.Context().Done():
				return
			}

			_, _ = io.WriteString(w, "{}")
		}))

		req, err := http.NewRequestWithContext(
			context.Background(),
			http.MethodPost,
			"http://noise/machine/set-dns",
			strings.NewReader("{}"),
		)
		require.NoError(t, err)

		resp, err := client.Do(req)
		require.NoError(t, err)

		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.NoError(t, err)
		assert.Equal(t, "{}", string(got))
	})

	t.Run("long poll is kept, then the idle tunnel closes", func(t *testing.T) {
		t.Parallel()

		const chunks = 5

		client, closed := serve(t, http.HandlerFunc(func(
			w http.ResponseWriter, r *http.Request,
		) {
			_, _ = io.ReadAll(r.Body)

			for range chunks {
				_, _ = io.WriteString(w, "chunk\n")
				w.(http.Flusher).Flush() //nolint:forcetypeassert // h2 writers flush

				select {
				case <-time.After(timeout):
				case <-r.Context().Done():
					return
				}
			}
		}))

		req, err := http.NewRequestWithContext(
			context.Background(),
			http.MethodPost,
			"http://noise/machine/map",
			strings.NewReader("{}"),
		)
		require.NoError(t, err)

		resp, err := client.Do(req)
		require.NoError(t, err)

		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.NoError(t, err)
		assert.Equal(
			t,
			strings.Repeat("chunk\n", chunks),
			string(got),
			"a stream that outlives the timeout must not be cut",
		)

		select {
		case <-closed:
		case <-time.After(10 * timeout):
			t.Fatal("the server kept a tunnel with no open stream")
		}
	})
}

// TestSSHActionFollowUp_ParksOneRequestPerSession pins that a pending SSH
// check keeps one waiting follow-up, the newest. Older waiters re-delegate at
// once instead of staying parked until the session ends.
func TestSSHActionFollowUp_ParksOneRequestPerSession(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	nodes := putSSHCheckNodes(t, app, "ssh-park-user", "src-node", "dst-node")
	src, dst := nodes[0], nodes[1]

	authID := types.MustAuthID()
	auth := askedSSHCheck(app, src.ID, dst.ID)
	require.NoError(t, app.state.SetAuthCacheEntry(authID, auth))

	ns := &noiseServer{headscale: app, machineKey: dst.MachineKey}

	const followups = 50

	type answer struct {
		action *tailcfg.SSHAction
		err    error
	}

	answered := make(chan answer, followups)

	for range followups {
		go func() {
			action, err := ns.sshActionFollowUp(
				t.Context(),
				zerolog.Nop(),
				&tailcfg.SSHAction{},
				authID.Raw(),
				src.ID,
				dst.ID,
				sshTestLocalUser,
			)
			answered <- answer{action, err}
		}()
	}

	next := func(msg string) answer {
		t.Helper()

		select {
		case a := <-answered:
			return a
		case <-time.After(5 * time.Second):
			require.FailNow(t, msg)

			return answer{}
		}
	}

	for range followups - 1 {
		a := next("more than one follow-up is parked on the session")
		require.NoError(t, a.err)
		assert.NotEqual(
			t,
			authID,
			requireSSHHold(t, *a.action),
			"re-delegation must mint a new session",
		)
	}

	select {
	case a := <-answered:
		require.FailNowf(t, "the newest follow-up must still be waiting", "got %+v", a)
	case <-time.After(50 * time.Millisecond):
	}

	auth.FinishAuth(types.AuthVerdict{})

	last := next("the parked follow-up did not collect the verdict")
	require.NoError(t, last.err)
	assert.True(t, last.action.Accept, "accept, got %+v", last.action)
}

func newC2NResponseRequest(c2nID string, body []byte) *http.Request {
	return httptest.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		"/machine/c2n-response?id="+c2nID,
		bytes.NewReader(body),
	)
}

// TestC2NResponseHandler_DeliversBody verifies that the target node's
// Noise session completes its pending c2n request with the raw body.
func TestC2NResponseHandler_DeliversBody(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	user := app.state.CreateUserForTest("c2n-user")
	node := putTestNodeInStore(t, app, user, "c2n-node")

	c2nID, responseCh := app.state.RegisterC2N(node.ID)
	defer app.state.CancelC2N(c2nID)

	ns := &noiseServer{headscale: app, machineKey: node.MachineKey}

	const raw = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"

	rec := httptest.NewRecorder()
	ns.C2NResponseHandler(rec, newC2NResponseRequest(c2nID, []byte(raw)))

	assert.Equal(t, http.StatusNoContent, rec.Code)

	select {
	case body := <-responseCh:
		assert.Equal(t, raw, string(body))
	case <-time.After(time.Second):
		t.Fatal("c2n response not delivered")
	}
}

// TestC2NResponseHandler_RejectsRogueMachineKey verifies that a Noise
// session of another machine cannot answer a c2n request sent to a node.
func TestC2NResponseHandler_RejectsRogueMachineKey(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	user := app.state.CreateUserForTest("c2n-rogue-user")
	node := putTestNodeInStore(t, app, user, "c2n-node")

	c2nID, responseCh := app.state.RegisterC2N(node.ID)
	defer app.state.CancelC2N(c2nID)

	ns := &noiseServer{headscale: app, machineKey: key.NewMachine().Public()}

	rec := httptest.NewRecorder()
	ns.C2NResponseHandler(
		rec,
		newC2NResponseRequest(c2nID, []byte("HTTP/1.1 200 OK\r\n\r\n")),
	)

	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	_, pending := app.state.C2NTarget(c2nID)
	assert.True(t, pending, "rejected response must leave the request pending")

	select {
	case <-responseCh:
		t.Fatal("rejected response must not be delivered")
	default:
	}
}

// TestC2NResponseHandler_UnknownID verifies that responses without a
// pending request are refused.
func TestC2NResponseHandler_UnknownID(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	ns := &noiseServer{headscale: app, machineKey: key.NewMachine().Public()}

	for id, want := range map[string]int{
		"":        http.StatusBadRequest,
		"unknown": http.StatusNotFound,
	} {
		rec := httptest.NewRecorder()
		ns.C2NResponseHandler(rec, newC2NResponseRequest(id, nil))

		assert.Equal(t, want, rec.Code, "id %q", id)
	}
}

// TestC2NResponseHandler_OversizedBody verifies that the body is capped
// at [maxC2NResponseBytes] and the request stays pending.
func TestC2NResponseHandler_OversizedBody(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	user := app.state.CreateUserForTest("c2n-big-user")
	node := putTestNodeInStore(t, app, user, "c2n-node")

	c2nID, _ := app.state.RegisterC2N(node.ID)
	defer app.state.CancelC2N(c2nID)

	ns := &noiseServer{headscale: app, machineKey: node.MachineKey}

	rec := httptest.NewRecorder()
	ns.C2NResponseHandler(
		rec,
		newC2NResponseRequest(c2nID, bytes.Repeat([]byte("a"), maxC2NResponseBytes+1)),
	)

	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)

	_, pending := app.state.C2NTarget(c2nID)
	assert.True(t, pending)
}

// TestC2NResponseHandler_BrokenBody verifies that a body that fails to read
// for another reason than its size is a 400, not a 413.
func TestC2NResponseHandler_BrokenBody(t *testing.T) {
	t.Parallel()

	app := createTestApp(t)
	user := app.state.CreateUserForTest("c2n-broken-user")
	node := putTestNodeInStore(t, app, user, "c2n-node")

	c2nID, _ := app.state.RegisterC2N(node.ID)
	defer app.state.CancelC2N(c2nID)

	ns := &noiseServer{headscale: app, machineKey: node.MachineKey}

	req := newC2NResponseRequest(c2nID, nil)
	req.Body = io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))

	rec := httptest.NewRecorder()
	ns.C2NResponseHandler(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestTunnelsCloseWaitsForHandlers: closing the tunnels waits for the
// requests already running on them, which may write state, and refuses new
// ones, so none outlives Serve.
func TestTunnelsCloseWaitsForHandlers(t *testing.T) {
	var tun tunnels

	entered, release := make(chan struct{}), make(chan struct{})
	h := tun.handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(entered)
		<-release
	}))

	go h.ServeHTTP(
		httptest.NewRecorder(),
		httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil),
	)

	<-entered

	closed := make(chan struct{})

	go func() {
		tun.closeAll(t.Context())
		close(closed)
	}()

	select {
	case <-closed:
		t.Fatal("closeAll returned while a handler ran")
	case <-time.After(100 * time.Millisecond):
	}

	close(release)

	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("closeAll did not return after the handler ended")
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(
		rec,
		httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil),
	)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestRegistrationHandler_KeyBeforeTags: as on Tailscale SaaS, a login with a bad
// auth key that also asks for a tag it may not have is told of the key. A restart
// uses neither, and goes on with both.
func TestRegistrationHandler_KeyBeforeTags(t *testing.T) {
	const tagsText = "requested tags [tag:nobody] are invalid or not permitted"

	for _, state := range []struct {
		name string
		// spoil makes a good key bad.
		spoil func(t *testing.T, app *Headscale, pak *types.PreAuthKeyNew, join joinFunc)
		text  string
	}{
		{
			name:  "good",
			spoil: func(*testing.T, *Headscale, *types.PreAuthKeyNew, joinFunc) {},
			text:  tagsText,
		},
		{
			name: "deleted",
			spoil: func(t *testing.T, app *Headscale, pak *types.PreAuthKeyNew, _ joinFunc) {
				t.Helper()
				require.NoError(t, app.state.DeletePreAuthKey(pak.ID))
			},
			text: "invalid pre auth key",
		},
		{
			name: "expired",
			spoil: func(t *testing.T, app *Headscale, pak *types.PreAuthKeyNew, _ joinFunc) {
				t.Helper()
				require.NoError(t, app.state.ExpirePreAuthKey(pak.ID))
			},
			text: "authkey expired",
		},
		{
			name: "used",
			spoil: func(t *testing.T, _ *Headscale, pak *types.PreAuthKeyNew, join joinFunc) {
				t.Helper()
				join(key.NewMachine().Public(), key.NewNode().Public(), pak.Key)
			},
			text: "authkey already used",
		},
	} {
		for _, tagged := range []bool{false, true} {
			for _, node := range []string{"none", "live", "expired", "restarts"} {
				name := fmt.Sprintf("%s/tagged=%t/%s", state.name, tagged, node)
				t.Run(name, func(t *testing.T) {
					app := createTestApp(t)
					_, err := app.state.SetPolicy([]byte(`{"tagOwners": {"tag:a": []}}`))
					require.NoError(t, err)

					send := func(
						mk key.MachinePublic,
						nk key.NodePublic,
						secret string,
						tags ...string,
					) string {
						rec := serveRegister(
							t,
							&noiseServer{headscale: app, machineKey: mk},
							tailcfg.RegisterRequest{
								Version: tailcfg.CurrentCapabilityVersion,
								NodeKey: nk,
								Auth:    &tailcfg.RegisterResponseAuth{AuthKey: secret},
								Hostinfo: &tailcfg.Hostinfo{
									Hostname:    "node",
									RequestTags: tags,
								},
							},
						)
						require.Equal(t, http.StatusOK, rec.Code)

						var resp tailcfg.RegisterResponse
						require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

						return resp.Error
					}
					join := func(mk key.MachinePublic, nk key.NodePublic, secret string) {
						require.Empty(t, send(mk, nk, secret))
					}

					user := app.state.CreateUserForTest("user").TypedID()
					newKey := func() *types.PreAuthKeyNew {
						owner, tags := user, []string(nil)
						if tagged {
							owner, tags = nil, []string{"tag:a"}
						}

						pak, err := app.state.CreatePreAuthKey(
							owner,
							false,
							false,
							nil,
							tags,
						)
						require.NoError(t, err)

						return pak
					}

					mk, nk := key.NewMachine().Public(), key.NewNode().Public()

					if node != "none" {
						join(mk, nk, newKey().Key)
					}

					if node == "expired" {
						n, ok := app.state.GetNodeByNodeKey(nk)
						require.True(t, ok)

						_, err := app.state.ExpireNodeAt(n.ID(), time.Now())
						require.NoError(t, err)
					}

					pak := newKey()
					state.spoil(t, app, pak, join)

					if node == "restarts" {
						assert.Empty(t, send(mk, nk, pak.Key, "tag:nobody"))

						return
					}

					next := key.NewNode().Public()
					assert.Equal(t, state.text, send(mk, next, pak.Key, "tag:nobody"))

					_, ok := app.state.GetNodeByNodeKey(next)
					assert.False(t, ok, "a refused login takes no node")
				})
			}
		}
	}
}

type joinFunc = func(key.MachinePublic, key.NodePublic, string)
