package crawl

import (
	"context"
	"encoding/json"
	"flag"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/tscompat"
	"github.com/stretchr/testify/require"
)

var update = flag.Bool("update", false, "rewrite testdata/golden.json")

// fakeAPI is a Tailscale API that serves testdata/api: the request path plus
// .json or .hujson names the file, and no file is a 404 as the real one answers.
type fakeAPI struct {
	key string
	// status forces an answer for a path (query left out).
	status map[string]int
	// body forces the body of a 200 for a path (query left out).
	body map[string]string
	// onRequest sees every authenticated request.
	onRequest func(path string)
}

func (f fakeAPI) start(t *testing.T) *httptest.Server {
	t.Helper()

	files := os.DirFS("testdata/api")

	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, pass, ok := r.BasicAuth()
			if !ok || user != f.key || pass != "" {
				http.Error(w, `{"message":"unauthorized"}`, http.StatusUnauthorized)

				return
			}

			p, ok := strings.CutPrefix(r.URL.Path, "/api/v2")
			if !ok {
				http.NotFound(w, r)

				return
			}

			if f.onRequest != nil {
				f.onRequest(p)
			}

			if code, forced := f.status[p]; forced {
				http.Error(w, `{"message":"forced"}`, code)

				return
			}

			if b, forced := f.body[p]; forced {
				_, _ = w.Write([]byte(b))

				return
			}

			for _, ext := range []string{".json", ".hujson"} {
				body, err := fs.ReadFile(
					files,
					strings.TrimPrefix(path.Clean(p), "/")+ext,
				)
				if err == nil {
					//nolint:gosec // a test server of our own fixtures
					_, _ = w.Write(body)

					return
				}
			}

			http.Error(w, `{"message":"404 page not found"}`, http.StatusNotFound)
		}),
	)
	t.Cleanup(srv.Close)

	return srv
}

func crawlFake(
	t *testing.T,
	f fakeAPI,
) (*tscompat.Snapshot, error) {
	t.Helper()

	f.key = testKey
	srv := f.start(t)

	return Tailnet(context.Background(), Config{
		BaseURL: srv.URL,
		APIKey:  testKey,
		Client:  srv.Client(),
	})
}

func TestTailnetGolden(t *testing.T) {
	snap, err := crawlFake(t, fakeAPI{})
	require.NoError(t, err)

	got, err := json.MarshalIndent(snap, "", "  ")
	require.NoError(t, err)

	if *update {
		require.NoError(t, os.WriteFile("testdata/golden.json", append(got, '\n'), 0o600))
	}

	want, err := os.ReadFile("testdata/golden.json")
	require.NoError(t, err)
	require.JSONEq(t, string(want), string(got))

	// The policy stays the HuJSON text, comments included.
	require.True(t, strings.HasPrefix(snap.Policy, "// Anonymised policy"))
}

func TestTailnetUnread(t *testing.T) {
	tests := []struct {
		name       string
		status     map[string]int
		body       map[string]string
		wantUnread []tscompat.Unread
		check      func(t *testing.T, snap *tscompat.Snapshot)
	}{
		{
			name: "what the fixtures do not hold",
			wantUnread: []tscompat.Unread{
				{Path: "/tailnet/-/logging/network/stream", Status: http.StatusNotFound},
			},
		},
		{
			name: "settings refused",
			status: map[string]int{
				"/tailnet/-/settings": http.StatusForbidden,
			},
			wantUnread: []tscompat.Unread{
				{Path: "/tailnet/-/settings", Status: http.StatusForbidden},
				{Path: "/tailnet/-/logging/network/stream", Status: http.StatusNotFound},
			},
			check: func(t *testing.T, snap *tscompat.Snapshot) {
				t.Helper()
				require.Nil(t, snap.Settings)
				require.Len(t, snap.Devices, 3)
			},
		},
		{
			name: "attributes refused stop at the first device",
			status: map[string]int{
				"/device/1002/attributes": http.StatusTooManyRequests,
			},
			wantUnread: []tscompat.Unread{
				{Path: "/device/{id}/attributes", Status: http.StatusTooManyRequests},
				{Path: "/tailnet/-/logging/network/stream", Status: http.StatusNotFound},
			},
			check: func(t *testing.T, snap *tscompat.Snapshot) {
				t.Helper()
				require.NotNil(t, snap.Devices[0].PostureAttributes)
				require.Nil(t, snap.Devices[1].PostureAttributes)
				require.Nil(t, snap.Devices[2].PostureAttributes)
			},
		},
		{
			name: "a device gone since the list is left out",
			status: map[string]int{
				"/device/1002":            http.StatusNotFound,
				"/device/1002/attributes": http.StatusNotFound,
			},
			wantUnread: []tscompat.Unread{
				{Path: "/tailnet/-/logging/network/stream", Status: http.StatusNotFound},
			},
			check: func(t *testing.T, snap *tscompat.Snapshot) {
				t.Helper()
				require.Len(t, snap.Devices, 2)
				require.NotEqual(t, "1002", snap.Devices[1].ID)
				require.Len(t, snap.Gone, 1)
				require.NotEmpty(t, snap.Gone[0])
				require.NotNil(t, snap.Devices[0].PostureAttributes)
				require.NotNil(t, snap.Devices[1].PostureAttributes)
			},
		},
		{
			name: "a refusal to say whether a device is gone keeps it, and stops",
			status: map[string]int{
				"/device/1002":            http.StatusTooManyRequests,
				"/device/1002/attributes": http.StatusNotFound,
			},
			wantUnread: []tscompat.Unread{
				{Path: "/device/{id}/attributes", Status: http.StatusNotFound},
				{Path: "/device/{id}", Status: http.StatusTooManyRequests},
				{Path: "/tailnet/-/logging/network/stream", Status: http.StatusNotFound},
			},
			check: func(t *testing.T, snap *tscompat.Snapshot) {
				t.Helper()
				require.Len(t, snap.Devices, 3)
				require.Nil(t, snap.Devices[2].PostureAttributes)
			},
		},
		{
			name: "attributes the key may not read keep the device",
			status: map[string]int{
				"/device/1002/attributes": http.StatusNotFound,
			},
			body: map[string]string{"/device/1002": "{}"},
			wantUnread: []tscompat.Unread{
				{Path: "/device/{id}/attributes", Status: http.StatusNotFound},
				{Path: "/tailnet/-/logging/network/stream", Status: http.StatusNotFound},
			},
			check: func(t *testing.T, snap *tscompat.Snapshot) {
				t.Helper()
				require.Len(t, snap.Devices, 3)
				require.Nil(t, snap.Devices[1].PostureAttributes)
				require.NotNil(t, snap.Devices[2].PostureAttributes)
			},
		},
		{
			name: "everything optional missing",
			status: func() map[string]int {
				m := map[string]int{}
				for _, p := range []string{
					"keys", "dns/nameservers", "dns/searchpaths", "dns/split-dns",
					"dns/preferences", "dns/configuration", "settings", "contacts",
					"webhooks", "services", "user-invites", "posture/integrations",
					"logging/configuration/stream", "logging/network/stream",
				} {
					m["/tailnet/-/"+p] = http.StatusNotImplemented
				}

				return m
			}(),
			check: func(t *testing.T, snap *tscompat.Snapshot) {
				t.Helper()
				require.Len(t, snap.Unread, 14)
				require.Empty(t, snap.Keys)
				require.Empty(t, snap.LogStreams)
				require.Len(t, snap.Devices, 3)
				require.Len(t, snap.Users, 3)
				require.NotEmpty(t, snap.Policy)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			snap, err := crawlFake(t, fakeAPI{status: tt.status, body: tt.body})
			require.NoError(t, err)

			if tt.wantUnread != nil {
				if diff := cmp.Diff(tt.wantUnread, snap.Unread); diff != "" {
					t.Fatalf("unread mismatch (-want +got):\n%s", diff)
				}
			}

			if tt.check != nil {
				tt.check(t, snap)
			}
		})
	}
}

func TestTailnetFatal(t *testing.T) {
	tests := []struct {
		name    string
		status  map[string]int
		body    map[string]string
		wantErr error
		wantIn  string
	}{
		{
			name:    "devices not in the answer",
			body:    map[string]string{"/tailnet/-/devices": `{}`},
			wantErr: ErrNoList,
			wantIn:  "GET /tailnet/-/devices",
		},
		{
			name:    "users null",
			body:    map[string]string{"/tailnet/-/users": `{"users": null}`},
			wantErr: ErrNoList,
			wantIn:  "GET /tailnet/-/users",
		},
		{
			name:    "devices fail",
			status:  map[string]int{"/tailnet/-/devices": http.StatusInternalServerError},
			wantErr: ErrStatus,
			wantIn:  "GET /tailnet/-/devices",
		},
		{
			name:    "users missing",
			status:  map[string]int{"/tailnet/-/users": http.StatusNotFound},
			wantErr: ErrStatus,
			wantIn:  "GET /tailnet/-/users",
		},
		{
			name:    "policy forbidden",
			status:  map[string]int{"/tailnet/-/acl": http.StatusForbidden},
			wantErr: ErrStatus,
			wantIn:  "GET /tailnet/-/acl",
		},
		{
			name:    "policy blank",
			body:    map[string]string{"/tailnet/-/acl": " \n"},
			wantErr: ErrNoPolicy,
			wantIn:  "GET /tailnet/-/acl",
		},
		{
			name:    "key refused on an optional endpoint",
			status:  map[string]int{"/tailnet/-/settings": http.StatusUnauthorized},
			wantErr: ErrUnauthorized,
			wantIn:  "GET /tailnet/-/settings",
		},
		{
			name:    "key refused on a device",
			status:  map[string]int{"/device/1001/attributes": http.StatusUnauthorized},
			wantErr: ErrUnauthorized,
			wantIn:  "GET /device/1001/attributes",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			snap, err := crawlFake(t, fakeAPI{status: tt.status, body: tt.body})
			require.ErrorIs(t, err, tt.wantErr)
			require.Nil(t, snap)
			require.ErrorContains(t, err, tt.wantIn)
			require.NotContains(t, err.Error(), testKey)
		})
	}
}

// An empty tailnet says so with empty lists, which the crawl takes.
func TestTailnetEmptyLists(t *testing.T) {
	snap, err := crawlFake(t, fakeAPI{body: map[string]string{
		"/tailnet/-/devices": `{"devices": []}`,
		"/tailnet/-/users":   `{"users": []}`,
	}})
	require.NoError(t, err)
	require.Empty(t, snap.Devices)
	require.Empty(t, snap.Users)
}

// TestTailnetNoUserOfAll: a Headscale that knows no type "all" has no user of
// it; its users are read without a type, and that answer needs a list too.
func TestTailnetNoUserOfAll(t *testing.T) {
	inner := fakeAPI{key: testKey}.start(t).Config.Handler
	crawl := func(untyped http.Handler) (*tscompat.Snapshot, error) {
		srv := httptest.NewServer(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Query().Get("type") == "all":
					_, _ = w.Write([]byte(`{"users": []}`))
				case strings.HasSuffix(r.URL.Path, "/users"):
					untyped.ServeHTTP(w, r)
				default:
					inner.ServeHTTP(w, r)
				}
			}),
		)
		t.Cleanup(srv.Close)

		return Tailnet(t.Context(), Config{BaseURL: srv.URL, APIKey: testKey})
	}

	snap, err := crawl(inner)
	require.NoError(t, err)
	require.NotEmpty(t, snap.Users)

	_, err = crawl(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	require.ErrorIs(t, err, ErrNoList)
}

func TestTailnetWrongKey(t *testing.T) {
	srv := fakeAPI{key: "the-right-one"}.start(t)

	_, err := Tailnet(context.Background(), Config{
		BaseURL: srv.URL,
		APIKey:  testKey,
		Client:  srv.Client(),
	})
	require.ErrorIs(t, err, ErrUnauthorized)
	require.NotContains(t, err.Error(), testKey)
}

func TestTailnetNoKey(t *testing.T) {
	_, err := Tailnet(context.Background(), Config{})
	require.ErrorIs(t, err, ErrNoAPIKey)
}

func TestTailnetContext(t *testing.T) {
	t.Run("cancelled before", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		srv := fakeAPI{key: testKey}.start(t)
		_, err := Tailnet(ctx, Config{BaseURL: srv.URL, APIKey: testKey})
		require.ErrorIs(t, err, context.Canceled)
	})

	// An optional endpoint must not swallow a cancelled crawl.
	t.Run("cancelled between requests", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		f := fakeAPI{
			key: testKey,
			onRequest: func(p string) {
				if p == "/tailnet/-/settings" {
					cancel()
				}
			},
		}
		srv := f.start(t)

		_, err := Tailnet(ctx, Config{BaseURL: srv.URL, APIKey: testKey})
		require.ErrorIs(t, err, context.Canceled)
	})
}

func TestTailnetOtherTailnet(t *testing.T) {
	var paths []string

	f := fakeAPI{
		key:       testKey,
		onRequest: func(p string) { paths = append(paths, p) },
	}
	srv := f.start(t)

	_, err := Tailnet(context.Background(), Config{
		BaseURL: srv.URL,
		APIKey:  testKey,
		Tailnet: "T123CNTRL",
	})
	require.ErrorIs(t, err, ErrStatus)
	require.Equal(t, []string{"/tailnet/T123CNTRL/devices"}, paths)
}

// A Headscale serves a subset of the API: the crawl of it must succeed and
// say what it could not read.
func TestTailnetHeadscale(t *testing.T) {
	srv := servertest.NewServer(t, servertest.WithRealListener())
	owner := srv.CreateUser(t, "crawl")
	apiKey := srv.CreateAPIKey(t, owner)
	node := srv.CreateRegisteredNode(t, owner, "dut")

	st := srv.State()
	_, err := st.SetPolicyInDB(headscalePolicy)
	require.NoError(t, err)
	_, err = st.SetPolicy([]byte(headscalePolicy))
	require.NoError(t, err)

	snap, err := Tailnet(context.Background(), Config{BaseURL: srv.URL, APIKey: apiKey})
	require.NoError(t, err)

	require.Len(t, snap.Devices, 1)
	require.Equal(t, node.Hostname(), snap.Devices[0].Hostname)
	require.NotEmpty(t, snap.Devices[0].Addresses)
	require.NotNil(t, snap.Devices[0].PostureAttributes)
	require.Len(t, snap.Users, 1)
	require.Equal(t, "crawl", snap.Users[0].LoginName)
	require.NotEmpty(t, snap.Keys)
	require.JSONEq(t, headscalePolicy, snap.Policy)
	require.NotEmpty(t, snap.Settings)

	for _, u := range snap.Unread {
		require.Equal(t, http.StatusNotFound, u.Status, u.Path)
	}

	require.Contains(t, snap.Unread, tscompat.Unread{
		Path: "/tailnet/-/webhooks", Status: http.StatusNotFound,
	})
}

const headscalePolicy = `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`
