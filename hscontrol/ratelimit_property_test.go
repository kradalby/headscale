package hscontrol

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"pgregory.net/rapid"
	"tailscale.com/types/key"
)

// limitAddrs are the addresses requests come from and proxies sit at:
// IPv4, IPv6 sharing a /64 and not, so trusted ranges cover several.
var limitAddrs = []netip.Addr{
	netip.MustParseAddr("192.0.2.1"),
	netip.MustParseAddr("192.0.2.2"),
	netip.MustParseAddr("198.51.100.7"),
	netip.MustParseAddr("10.0.0.1"),
	netip.MustParseAddr("10.0.0.2"),
	netip.MustParseAddr("2001:db8::1"),
	netip.MustParseAddr("2001:db8::2"),
	netip.MustParseAddr("2001:db8:0:1::1"),
	netip.MustParseAddr("fd00::1"),
}

// limitRequest is one request through the router, or through the unix
// socket.
type limitRequest struct {
	socket bool
	path   string
	peer   netip.AddrPort
	// xff is the X-Forwarded-For header's entries, nil for none.
	xff []netip.Addr
	// realIP and trueClient are the headers proxies pass on from the
	// client; "" sends none.
	realIP, trueClient string
	// wait is how long the clock moves before the request.
	wait time.Duration
}

// TestRapidAPIRateLimitPerClient: whatever trusted_proxies holds and
// whatever proxy headers a request carries, the three APIs share one
// limit per client address, IPv6 per /64, never per connection, and the
// unix socket is not limited (CHANGELOG, docs/ref/api/problems.md). The
// client is the TCP peer, unless the peer is a trusted proxy: then it is
// the rightmost X-Forwarded-For entry outside trusted_proxies, or the
// proxy itself when there is none. True-Client-IP and X-Real-IP are never
// read (docs/ref/integration/reverse-proxy.md). An allowed request
// reaches the API once; a limited one is refused and never reaches it.
func TestRapidAPIRateLimitPerClient(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		addr := rapid.SampledFrom(limitAddrs)
		trusted := rapid.SliceOfN(
			rapid.Custom(func(t *rapid.T) netip.Prefix {
				a := addr.Draw(t, "proxy")
				bits := rapid.SampledFrom([]int{a.BitLen(), a.BitLen() / 2, 8}).
					Draw(t, "bits")

				return netip.PrefixFrom(a, bits).Masked()
			}),
			0,
			3,
		).Draw(rt, "trusted_proxies")

		cfg := types.APIRateLimit{
			Requests: rapid.IntRange(1, 4).Draw(rt, "requests"),
			Window: rapid.SampledFrom([]time.Duration{time.Second, 10 * time.Second, time.Minute, time.Hour}).
				Draw(rt, "window"),
		}

		header := rapid.OneOf(rapid.Just(""), rapid.Map(addr, netip.Addr.String))
		reqs := rapid.SliceOfN(rapid.Custom(func(t *rapid.T) limitRequest {
			r := limitRequest{
				socket: rapid.IntRange(0, 9).Draw(t, "socket") == 0,
				path: rapid.SampledFrom([]string{"/api/headscale/v0/user", "/api/v1/user", "/api/v2/tailnet/-/devices"}).
					Draw(t, "path"),
				peer: netip.AddrPortFrom(
					addr.Draw(t, "peer"),
					rapid.Uint16Range(1, 65535).Draw(t, "port"),
				),
				realIP:     header.Draw(t, "X-Real-IP"),
				trueClient: header.Draw(t, "True-Client-IP"),
			}

			if rapid.Bool().Draw(t, "X-Forwarded-For") {
				r.xff = rapid.SliceOfN(addr, 1, 4).Draw(t, "entries")
			}

			// Two windows on, neither the current nor the previous one
			// counts anything yet.
			if rapid.IntRange(0, 9).Draw(t, "wait") == 0 {
				r.wait = time.Duration(
					rapid.IntRange(2, 3).Draw(t, "windows"),
				) * cfg.Window
			}

			return r
		}), 1, 40).Draw(rt, "requests")

		policymodel.ClockCase(t, func() {
			checkRateLimit(rt, trusted, cfg, reqs)
		})
	})
}

func checkRateLimit(
	t *rapid.T,
	trusted []netip.Prefix,
	cfg types.APIRateLimit,
	reqs []limitRequest,
) {
	reached := 0
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached++

		w.WriteHeader(http.StatusOK)
	})

	noise := key.NewMachine()
	app := &Headscale{
		cfg:             &types.Config{API: types.APIConfig{RateLimit: cfg}},
		authProvider:    NewAuthProviderWeb(""),
		noisePrivateKey: &noise,
	}

	// As NewHeadscale builds it.
	if len(trusted) > 0 {
		mw, err := trustedProxyRealIP(trusted)
		if err != nil {
			t.Fatal(err)
		}

		app.realIPMiddleware = mw
	}

	router, socket := app.createRouter(ok, ok, ok), socketHandler(ok, ok, ok)
	sent := map[string]int{}

	for i, r := range reqs {
		time.Sleep(r.wait) //nolint:forbidigo // synctest fake clock

		if r.wait > 0 {
			clear(sent)
		}

		req := httptest.NewRequestWithContext(
			context.Background(),
			http.MethodGet,
			r.path,
			nil,
		)
		req.RemoteAddr = r.peer.String()

		if r.xff != nil {
			entries := make([]string, len(r.xff))
			for j, a := range r.xff {
				entries[j] = a.String()
			}

			req.Header.Set(headerXForwardedFor, strings.Join(entries, ", "))
		}

		if r.realIP != "" {
			req.Header.Set(headerXRealIP, r.realIP)
		}

		if r.trueClient != "" {
			req.Header.Set(headerTrueClientIP, r.trueClient)
		}

		var h http.Handler = router
		if r.socket {
			h = socket
		}

		rec := httptest.NewRecorder()
		reached = 0

		h.ServeHTTP(rec, req)

		client := wantClient(trusted, r)
		limited := false

		if !r.socket {
			limited = sent[client] >= cfg.Requests
			if !limited {
				sent[client]++
			}
		}

		what := fmt.Sprintf(
			"request %d (%s from %s, X-Forwarded-For %v, X-Real-IP %q, trusted %v), client %s, %d of %d sent",
			i,
			r.path,
			r.peer,
			r.xff,
			r.realIP,
			trusted,
			client,
			sent[client],
			cfg.Requests,
		)

		switch {
		case limited && rec.Code != http.StatusTooManyRequests:
			t.Fatalf("%s: answered %d, not 429", what, rec.Code)
		case limited && rec.Header().Get("Retry-After") == "":
			t.Fatalf("%s: a 429 without Retry-After", what)
		case limited && reached != 0:
			t.Fatalf("%s: answered 429, and the API served it", what)
		case !limited && rec.Code != http.StatusOK:
			t.Fatalf("%s: answered %d, not 200", what, rec.Code)
		case !limited && reached != 1:
			t.Fatalf("%s: allowed, and the API served it %d times", what, reached)
		}
	}
}

// wantClient is the key r counts against: its client's address, an IPv6
// one as its /64.
func wantClient(trusted []netip.Prefix, r limitRequest) string {
	in := func(a netip.Addr) bool {
		return slices.ContainsFunc(
			trusted,
			func(p netip.Prefix) bool { return p.Contains(a) },
		)
	}

	client := r.peer.Addr()
	if in(client) {
		for _, a := range slices.Backward(r.xff) {
			if !in(a) {
				client = a

				break
			}
		}
	}

	if client.Is6() {
		return netip.PrefixFrom(client, 64).Masked().String()
	}

	return client.String()
}
