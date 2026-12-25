package crawl

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/juanfont/headscale/tscompat"
	"github.com/stretchr/testify/require"
)

const testKey = "tskey-api-test-secret"

// serve answers every request with status and body, and keeps the last one.
func serve(
	t *testing.T,
	status int,
	body string,
) (*client, *http.Request) {
	t.Helper()

	last := new(http.Request)
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			*last = *r

			w.WriteHeader(status)

			_, _ = w.Write([]byte(body))
		}),
	)
	t.Cleanup(srv.Close)

	c, err := newClient(Config{BaseURL: srv.URL + "/api/v2/", APIKey: testKey})
	require.NoError(t, err)

	return c, last
}

func TestNewClient(t *testing.T) {
	tests := []struct {
		name        string
		cfg         Config
		wantErr     error
		wantBase    string
		wantTailnet string
	}{
		{
			name:    "no key",
			wantErr: ErrNoAPIKey,
		},
		{
			name:        "defaults",
			cfg:         Config{APIKey: testKey, BaseURL: "https://hs.example.com"},
			wantBase:    "https://hs.example.com",
			wantTailnet: "-",
		},
		{
			name:    "no URL",
			cfg:     Config{APIKey: testKey},
			wantErr: ErrBaseURL,
		},
		{
			name:    "a path alone",
			cfg:     Config{APIKey: testKey, BaseURL: "/api/v2"},
			wantErr: ErrBaseURL,
		},
		{
			name:    "a port alone",
			cfg:     Config{APIKey: testKey, BaseURL: "https://:443"},
			wantErr: ErrBaseURL,
		},
		{
			name:    "a query",
			cfg:     Config{APIKey: testKey, BaseURL: "https://hs.example.com/api/v2?"},
			wantErr: ErrBaseURL,
		},
		{
			name:    "a user",
			cfg:     Config{APIKey: testKey, BaseURL: "https://user@hs.example.com"},
			wantErr: ErrBaseURL,
		},
		{
			name:    "no scheme",
			cfg:     Config{APIKey: testKey, BaseURL: "hs.example.com"},
			wantErr: ErrBaseURL,
		},
		{
			name: "trailing slash and escaped tailnet",
			cfg: Config{
				APIKey:  testKey,
				BaseURL: "http://hs.example.com/",
				Tailnet: "example.com/x",
			},
			wantBase:    "http://hs.example.com",
			wantTailnet: "example.com%2Fx",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := newClient(tt.cfg)
			require.ErrorIs(t, err, tt.wantErr)

			if tt.wantErr != nil {
				return
			}

			require.Equal(t, tt.wantBase, c.base)
			require.Equal(t, tt.wantTailnet, c.tailnet)
			require.NotNil(t, c.http)
		})
	}
}

func TestClientRaw(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		wantErr  error
		wantCode int
	}{
		{
			name:   "ok",
			status: http.StatusOK,
		},
		{
			name:    "unauthorized",
			status:  http.StatusUnauthorized,
			wantErr: ErrUnauthorized,
		},
		{
			name:     "not found",
			status:   http.StatusNotFound,
			wantErr:  ErrStatus,
			wantCode: http.StatusNotFound,
		},
		{
			name:     "server error",
			status:   http.StatusInternalServerError,
			wantErr:  ErrStatus,
			wantCode: http.StatusInternalServerError,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, last := serve(t, tt.status, `{"message":"x"}`)

			body, err := c.raw(
				context.Background(),
				"/tailnet/-/acl",
				"application/hujson",
			)
			require.ErrorIs(t, err, tt.wantErr)

			if tt.wantErr != nil {
				require.Contains(t, err.Error(), "GET /tailnet/-/acl")
				require.NotContains(t, err.Error(), testKey)
			} else {
				require.JSONEq(t, `{"message":"x"}`, string(body))
			}

			if tt.wantCode != 0 {
				var se *StatusError
				require.ErrorAs(t, err, &se)
				require.Equal(t, tt.wantCode, se.Code)
			}

			wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(testKey+":"))
			require.Equal(t, wantAuth, last.Header.Get("Authorization"))
			require.Equal(t, "application/hujson", last.Header.Get("Accept"))
			require.Equal(t, "/api/v2/tailnet/-/acl", last.URL.Path)
		})
	}
}

func TestClientRawTransportError(t *testing.T) {
	c, err := newClient(Config{BaseURL: "http://127.0.0.1:0", APIKey: testKey})
	require.NoError(t, err)

	_, err = c.raw(context.Background(), "/tailnet/-/acl", "*/*")
	require.Error(t, err)
	require.NotContains(t, err.Error(), testKey)
}

func TestClientRead(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		key     string
		want    []string
		wantErr bool
	}{
		{name: "member", body: `{"a":["x","y"]}`, key: "a", want: []string{"x", "y"}},
		{name: "null member", body: `{"a":null}`, key: "a"},
		{name: "member missing", body: `{"b":["x"]}`, key: "a"},
		{name: "bare array", body: `["x"]`, want: []string{"x"}},
		{name: "bare null", body: `null`},
		{name: "not an object", body: `["x"]`, key: "a", wantErr: true},
		{name: "wrong type", body: `{"a":"x"}`, key: "a", wantErr: true},
		{name: "not json", body: `<html>`, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := serve(t, http.StatusOK, tt.body)

			var got []string

			err := c.read(context.Background(), "/x", tt.key, &got)
			if tt.wantErr {
				require.ErrorContains(t, err, "GET /x: decoding")

				return
			}

			require.NoError(t, err)

			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Fatalf("decoded mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestClientOptional(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		wantUnread []tscompat.Unread
		wantErr    error
	}{
		{
			name:   "ok",
			status: http.StatusOK,
		},
		{
			name:       "not found is recorded",
			status:     http.StatusNotFound,
			wantUnread: []tscompat.Unread{{Path: "/x", Status: http.StatusNotFound}},
		},
		{
			name:       "forbidden is recorded",
			status:     http.StatusForbidden,
			wantUnread: []tscompat.Unread{{Path: "/x", Status: http.StatusForbidden}},
		},
		{
			name:   "server error is recorded",
			status: http.StatusInternalServerError,
			wantUnread: []tscompat.Unread{
				{Path: "/x", Status: http.StatusInternalServerError},
			},
		},
		{
			name:    "unauthorized stays fatal",
			status:  http.StatusUnauthorized,
			wantErr: ErrUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := serve(t, tt.status, `{}`)

			var out map[string]any

			// The query is not part of what is reported.
			err := c.optional(context.Background(), "/x?all=true", "", &out)
			require.ErrorIs(t, err, tt.wantErr)

			if diff := cmp.Diff(tt.wantUnread, c.unread); diff != "" {
				t.Fatalf("unread mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
