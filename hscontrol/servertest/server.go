// Package servertest provides an in-process test harness for Headscale's
// control plane. It wires a real Headscale server to real Tailscale
// [controlclient.Direct] instances, enabling fast, deterministic tests
// of the full control protocol without Docker or separate processes.
package servertest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hscontrol "github.com/juanfont/headscale/hscontrol"
	"github.com/juanfont/headscale/hscontrol/config"
	hsdns "github.com/juanfont/headscale/hscontrol/dns"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"tailscale.com/derp/derpserver"
	"tailscale.com/envknob"
	"tailscale.com/net/memnet"
	"tailscale.com/net/netns"
	"tailscale.com/net/netx"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// TestServer is an in-process Headscale control server suitable for
// use with Tailscale's [controlclient.Direct].
//
// Control traffic uses tailscale.com/net/memnet and stays in-process. The
// DERP and STUN servers that real clients need listen on loopback.
type TestServer struct {
	idp *MockIDP

	App           *hscontrol.Headscale
	URL           string
	SocketPath    string
	socketServer  *http.Server
	socketClient  *http.Client
	connectedSeen func() time.Time

	// EphemeralGCStarted is just before the ephemeral nodes stored at start
	// got their timeout.
	EphemeralGCStarted time.Time

	memNet     *memnet.Network
	ln         net.Listener
	conns      *connListener
	httpServer *http.Server
	st         *state.State
	cfg        *types.Config

	// realListener and the two ephemeral timeouts are what a restart
	// starts from: cfg is validated again with the timeout it was loaded
	// with, then shortened as before.
	realListener                    bool
	loadedTimeout, ephemeralTimeout time.Duration
	// noSocket leaves the unix socket out: its accept waits on I/O, which
	// keeps a synctest bubble from ever going idle.
	noSocket bool
	// onBoot runs on each State booted ([OnBoot]).
	onBoot func(tb testing.TB, s *state.State)
	// onRegister, if set, is told of each registration that a client sends.
	onRegister func(tc *TestClient, r testcapture.RegisterAttempt)

	// stops end what the running server started, last first.
	stops []func()
}

// ServerOption configures a [TestServer].
type ServerOption func(*serverConfig)

type serverConfig struct {
	withoutIPv6           bool
	registerCacheExpiry   time.Duration
	revokedRetention      *time.Duration
	policyFile            string
	connectedSeen         func() time.Time
	batchDelay            time.Duration
	ephemeralTimeout      time.Duration
	nodeExpiry            time.Duration
	nodeStoreBatchTimeout time.Duration
	nodeStoreBatchSize    int
	taildropEnabled       bool
	logTailEnabled        bool
	realListener          bool
	noSocket              bool
	onBoot                func(tb testing.TB, s *state.State)
	magicDNSDomain        string
	dnsResolvers          []string
	certProvider          hsdns.Provider
	prefixV4              netip.Prefix
	capSources            bool
	filterChunks          bool
	deviceApproval        bool
	idp                   *MockIDP
	oidcSet               []func(*types.OIDCConfig)
	dir                   string
}

func defaultServerConfig() *serverConfig {
	return &serverConfig{
		batchDelay:       50 * time.Millisecond,
		ephemeralTimeout: 30 * time.Second,
		taildropEnabled:  true,
		prefixV4:         netip.MustParsePrefix("100.64.0.0/10"),
	}
}

// WithCapabilitySources names filter sources by node capability
// (policy.capability_sources) whatever the test switch says. Without it
// the option follows [state.TestCapabilitySourcesEnv], or the production
// default; a test pins it off through that switch.
func WithCapabilitySources() ServerOption {
	return func(c *serverConfig) { c.capSources = true }
}

// WithFilterChunks sends packet filters as named chunks
// (policy.filter_chunks) whatever the test switch says, as
// [WithCapabilitySources] does for its option.
func WithFilterChunks() ServerOption {
	return func(c *serverConfig) { c.filterChunks = true }
}

// WithDeviceApproval has each new device wait for an administrator's
// approval (node.device_approval).
func WithDeviceApproval() ServerOption {
	return func(c *serverConfig) { c.deviceApproval = true }
}

// WithBatchDelay sets how long a map session coalesces a burst of
// changes into one update.
func WithBatchDelay(d time.Duration) ServerOption {
	return func(c *serverConfig) { c.batchDelay = d }
}

// WithNodeStoreBatchTimeout overrides how long node writes wait to batch
// during an HA outage.
func WithNodeStoreBatchTimeout(d time.Duration) ServerOption {
	return func(c *serverConfig) { c.nodeStoreBatchTimeout = d }
}

// WithEphemeralTimeout sets the ephemeral node inactivity timeout.
func WithEphemeralTimeout(d time.Duration) ServerOption {
	return func(c *serverConfig) { c.ephemeralTimeout = d }
}

// WithDir keeps the server's keys and database in dir, so a server started on
// it later is this one restarted. Start that once the test or subtest that owns
// this one has ended: [TestServer.Close] leaves the database in use.
func WithDir(dir string) ServerOption {
	return func(c *serverConfig) { c.dir = dir }
}

// WithNodeExpiry sets the default node key expiry duration.
func WithNodeExpiry(d time.Duration) ServerOption {
	return func(c *serverConfig) { c.nodeExpiry = d }
}

// WithRealListener binds the HTTP API to a real loopback TCP port instead of
// the in-process memnet, so external processes — the Tailscale SDK over a real
// socket, tscli, OpenTofu — can reach the API. The Noise/[TestClient] control
// path still uses memnet, so this is for REST/API tests only.
func WithRealListener() ServerOption {
	return func(c *serverConfig) { c.realListener = true }
}

// ForSynctest fits the server to a testing/synctest bubble, which idles
// only once every goroutine waits on a channel, a condition or the clock:
// no unix socket, whose accept waits on I/O ([TestServer.SocketClient] is
// nil), and no commit lingering for a batch, which waits on the clock
// holding a node's lock that another goroutine may wait for.
func ForSynctest() ServerOption {
	return func(c *serverConfig) { c.noSocket, c.nodeStoreBatchSize = true, 1 }
}

// OnBoot runs f on each State the server boots, a restart's too, before
// anything uses it.
func OnBoot(f func(tb testing.TB, s *state.State)) ServerOption {
	return func(c *serverConfig) { c.onBoot = f }
}

// WithTaildropEnabled toggles the Taildrop file-sharing feature.
// Defaults to true to match production. Pass false to verify
// behaviour when an operator has switched the toggle off — e.g.
// that [tailcfg.CapabilityFileSharing] is withheld from the
// always-on baseline.
func WithTaildropEnabled(enabled bool) ServerOption {
	return func(c *serverConfig) { c.taildropEnabled = enabled }
}

// WithMagicDNS enables MagicDNS under domain.
func WithMagicDNS(domain string) ServerOption {
	return func(c *serverConfig) { c.magicDNSDomain = domain }
}

// WithPrefixV4 sets prefixes.v4, the range node IPv4 addresses come from.
func WithPrefixV4(p netip.Prefix) ServerOption {
	return func(c *serverConfig) { c.prefixV4 = p }
}

// WithoutIPv6 unsets prefixes.v6: nodes get an IPv4 address alone.
func WithoutIPv6() ServerOption {
	return func(c *serverConfig) { c.withoutIPv6 = true }
}

// WithCertificates enables node certificates (dns.certificates) with
// provider publishing the challenges. It needs [WithMagicDNS]; the
// propagation check is off because the provider is not real DNS.
func WithCertificates(provider hsdns.Provider) ServerOption {
	return func(c *serverConfig) { c.certProvider = provider }
}

// WithDNSResolvers sets the global DNS resolvers, overriding the nodes'
// local DNS.
func WithDNSResolvers(addrs ...string) ServerOption {
	return func(c *serverConfig) { c.dnsResolvers = addrs }
}

// WithLogTailEnabled sets logtail.enabled, so the server leaves client log
// uploads alone instead of telling clients to disable them.
func WithLogTailEnabled() ServerOption {
	return func(c *serverConfig) { c.logTailEnabled = true }
}

// WithOIDC turns the server's interactive registrations into the real
// OIDC flow against idp: the register page redirects to the provider,
// and the callback exchanges the code for the claims. The provider must
// stay open for the server's lifetime. set changes the oidc section
// after the provider's own settings.
func WithOIDC(idp *MockIDP, set ...func(*types.OIDCConfig)) ServerOption {
	return func(c *serverConfig) { c.idp, c.oidcSet = idp, set }
}

// testDatabase, where this package's tests set it, puts each new server's
// database elsewhere than in a SQLite file.
var testDatabase func(tb testing.TB, cfg *types.DatabaseConfig)

// PrefixV6 is prefixes.v6, the range node IPv6 addresses come from.
var PrefixV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

// NewServer creates and starts a Headscale test server.
// The server is fully functional and accepts real Tailscale control
// protocol connections over Noise.
func NewServer(tb testing.TB, opts ...ServerOption) *TestServer {
	tb.Helper()

	sc := defaultServerConfig()
	for _, o := range opts {
		o(sc)
	}

	tmpDir := sc.dir
	if tmpDir == "" {
		tmpDir = tb.TempDir()
	}

	prefixV4 := sc.prefixV4
	prefixV6 := PrefixV6

	cfg := config.Default()
	// Placeholder; updated below once the in-memory server starts.
	cfg.ServerURL = "http://localhost:0"
	cfg.Noise.PrivateKeyPath = tmpDir + "/noise_private.key"
	cfg.Node.Expiry = sc.nodeExpiry
	cfg.Prefixes.V4 = &prefixV4

	cfg.Prefixes.V6 = &prefixV6
	if sc.withoutIPv6 {
		cfg.Prefixes.V6 = nil
	}

	cfg.Database.Type = types.DatabaseSqlite
	cfg.Database.Sqlite.Path = tmpDir + "/headscale_test.db"

	if testDatabase != nil {
		testDatabase(tb, &cfg.Database)
	}

	cfg.Policy.Mode = types.PolicyModeDB

	// Tests never reach pkgs.tailscale.com.
	cfg.AutoUpdate.CheckClientVersions = false
	// Tests poll the API faster than a client may; hscontrol tests the limit.
	cfg.API.RateLimit.Requests = 0

	if sc.revokedRetention != nil {
		cfg.Credentials.RevokedRetention = *sc.revokedRetention
	}

	if sc.policyFile != "" {
		cfg.Policy.Mode, cfg.Policy.Path = types.PolicyModeFile, sc.policyFile
	}

	if sc.registerCacheExpiry > 0 {
		cfg.Tuning.RegisterCacheExpiration = sc.registerCacheExpiry
	}

	cfg.Policy.CapabilitySources = sc.capSources
	cfg.Policy.FilterChunks = sc.filterChunks
	cfg.Node.DeviceApproval = sc.deviceApproval
	cfg.Taildrop.Enabled = sc.taildropEnabled
	cfg.LogTail.Enabled = sc.logTailEnabled
	cfg.Tuning.BatchChangeDelay = sc.batchDelay

	if sc.nodeStoreBatchTimeout > 0 {
		cfg.Tuning.NodeStoreBatchTimeout = sc.nodeStoreBatchTimeout
	}

	if sc.nodeStoreBatchSize > 0 {
		cfg.Tuning.NodeStoreBatchSize = sc.nodeStoreBatchSize
	}

	// Off unless an option sets them: tests get no DNS they did not ask
	// for.
	cfg.DNSConfig.MagicDNS = false
	cfg.DNSConfig.OverrideLocalDNS = false
	cfg.DNSConfig.BaseDomain = ""

	if sc.magicDNSDomain != "" {
		cfg.DNSConfig.MagicDNS = true
		cfg.DNSConfig.BaseDomain = sc.magicDNSDomain
	}

	if sc.certProvider != nil {
		cfg.DNSConfig.Certificates = types.CertificatesConfig{
			Enabled: true,
			Zone:    cfg.DNSConfig.BaseDomain,
		}
		cfg.DNSConfig.Challenge.Provider = sc.certProvider
		cfg.DNSConfig.Challenge.PropagationTimeout = 0
	}

	if len(sc.dnsResolvers) > 0 {
		cfg.DNSConfig.OverrideLocalDNS = true
		cfg.DNSConfig.Nameservers.Global = sc.dnsResolvers
	}

	if sc.idp != nil {
		cfg.OIDC = types.OIDCConfig{
			Issuer:                   types.HTTPURL(sc.idp.URL),
			ClientID:                 "headscale",
			ClientSecret:             types.Secret("mock-idp-secret"),
			Scope:                    []string{"openid", "profile", "email"},
			PKCE:                     types.PKCEConfig{Method: types.PKCEMethodS256},
			RequireProviderAtStartup: true,
		}

		for _, set := range sc.oidcSet {
			set(&cfg.OIDC)
		}
	}

	return start(tb, cfg, sc.ephemeralTimeout, sc)
}

// NewServerFromConfig starts cfg, as loaded, as a test server. Only the
// server URL, set to the in-memory listener, and the DERP map, set
// in-process, differ from serving cfg; the DERP map is never fetched.
// [hscontrol.Headscale.Serve] never runs: no configured listeners, no unix
// socket and no scheduled tasks, so this is not `headscale serve`.
func NewServerFromConfig(tb testing.TB, cfg types.Config) *TestServer {
	tb.Helper()

	return start(tb, cfg, cfg.Node.Ephemeral.InactivityTimeout, &serverConfig{})
}

// start runs cfg through [hscontrol.NewHeadscale], then sets the ephemeral
// timeout and starts the server's subsystems and listener.
func start(
	tb testing.TB,
	cfg types.Config,
	ephemeralTimeout time.Duration,
	sc *serverConfig,
) *TestServer {
	tb.Helper()
	state.RequireAuditClean(tb)

	ts := &TestServer{
		memNet:           &memnet.Network{},
		realListener:     sc.realListener,
		noSocket:         sc.noSocket,
		onBoot:           sc.onBoot,
		loadedTimeout:    cfg.Node.Ephemeral.InactivityTimeout,
		connectedSeen:    sc.connectedSeen,
		ephemeralTimeout: ephemeralTimeout,
		idp:              sc.idp,
	}

	// Registered first so clients, HTTP, and background subsystems stop first.
	tb.Cleanup(ts.stop)

	ts.boot(tb, cfg)

	return ts
}

// stopTB is tb with its cleanups left to the server's stop, so that a
// restart can end one server before the next starts.
type stopTB struct {
	testing.TB

	ts *TestServer
}

func (s stopTB) Cleanup(f func()) { s.ts.stops = append(s.ts.stops, f) }

// stop ends the running server: what boot started, last first.
func (s *TestServer) stop() {
	stops := s.stops
	s.stops = nil

	runAll(stops)
}

// runAll runs fs, last first, the others too when one fails the test, as [testing.T]
// does with its cleanups.
func runAll(fs []func()) {
	if len(fs) == 0 {
		return
	}

	last := len(fs) - 1
	defer runAll(fs[:last])

	fs[last]()
}

// boot starts cfg as the server, on its in-memory network.
func (s *TestServer) boot(tb testing.TB, cfg types.Config) {
	tb.Helper()

	// The provider is reached under the context of the discovery at the start
	// and of the request that brings a login back.
	base := tb.Context()
	if s.idp != nil {
		base = s.idp.context(base)
	}

	app, err := hscontrol.NewHeadscale(base, &cfg)
	if err != nil {
		tb.Fatalf("servertest: NewHeadscale: %v", err)
	}

	// Validate's floor is for clients that reconnect over real networks;
	// tests shorten it once the configuration has been validated.
	cfg.Node.Ephemeral.InactivityTimeout = s.ephemeralTimeout

	if s.onBoot != nil {
		s.onBoot(tb, app.GetState())
	}

	stb := stopTB{TB: tb, ts: s}
	if s.connectedSeen != nil {
		app.SetConnectedSeenForTest(stb, s.connectedSeen)
	}

	stb.Cleanup(func() {
		err := app.GetState().Close()
		if err != nil {
			tb.Errorf("servertest: close state: %v", err)
		}
	})
	app.CloseOIDCForTest(stb)
	app.CloseChallengesForTest(stb)

	// A DERP and a STUN server on loopback, so a real client finds its
	// endpoints at once and reaches its peers on the first handshake instead
	// of waiting out its retries. Its sockets must not be bound to the
	// interface of the default route, or nothing reaches 127.0.0.1, and it
	// must not wait for a port mapper on the gateway either.
	clientNetOnce.Do(func() {
		netns.SetEnabled(false)
		envknob.Setenv("TS_DISABLE_PORTMAPPER", "true")
	})

	// In a synctest bubble no client is real, and an accept that waits on I/O keeps the
	// clock from ever moving.
	derpNode := &tailcfg.DERPNode{
		Name:     "test0",
		RegionID: 900,
		HostName: loopback,
		IPv4:     loopback,
		DERPPort: -1, // not a real DERP, just needed for MapResponse
	}
	if !s.noSocket {
		derpNode = startDERP(stb)
	}

	app.GetState().SetDERPMap(&tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			900: {
				RegionID:   900,
				RegionCode: "test",
				RegionName: "Test Region",
				Nodes:      []*tailcfg.DERPNode{derpNode},
			},
		},
	})

	// Start subsystems.
	app.StartMapSessionsForTest(stb)

	// Its watcher waits on I/O too: a policy file of a bubble's server is reloaded by hand.
	if !s.noSocket {
		app.StartPolicyWatchForTest(stb)
	}

	s.EphemeralGCStarted = time.Now()

	app.StartEphemeralGCForTest(stb)

	// Start the HTTP server. By default it binds an in-memory network so all
	// TCP connections stay in-process; WithRealListener swaps in a real loopback
	// port so external binaries can connect.
	var ln net.Listener

	if s.realListener {
		var lc net.ListenConfig

		ln, err = lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	} else {
		ln, err = s.memNet.Listen("tcp", "127.0.0.1:443")
	}

	if err != nil {
		tb.Fatalf("servertest: Listen: %v", err)
	}

	if l, ok := ln.(*memnet.Listener); ok {
		l.NewConn = func(_, addr string, maxBuf int) (memnet.Conn, memnet.Conn) {
			c, s := memnet.NewConn(addr, maxBuf)

			return c, dialedConn{Conn: s, by: goroutineLabel()}
		}
	}

	conns := &connListener{Listener: ln}
	ln = conns

	httpServer := &http.Server{
		Handler:           app.HTTPHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(base) },
		// net/http starts the goroutine of the connection next, from this one.
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if d, ok := c.(dialedConn); ok {
				labelGoroutine(ctx, d.by)
			}

			return ctx
		},
	}

	go httpServer.Serve(ln) //nolint:errcheck // will return on Close

	if !s.noSocket {
		s.serveSocket(tb, stb, app)
	}

	serverURL := "http://" + ln.Addr().String()

	// In-process clients reach a real listener's server too, at the same
	// URL, so they can share a tailnet with external programs.
	if s.realListener {
		memLn, err := s.memNet.Listen("tcp", ln.Addr().String())
		if err != nil {
			tb.Fatalf("servertest: Listen: %v", err)
		}

		go httpServer.Serve(memLn) //nolint:errcheck // will return on Close
	}

	s.App, s.URL, s.ln, s.conns, s.httpServer, s.st, s.cfg = app, serverURL, ln, conns, httpServer, app.GetState(), &cfg

	stb.Cleanup(s.Close)

	// Now update the config to point at the real URL so that
	// MapResponse.ControlURL etc. are correct.
	app.SetServerURLForTest(tb, serverURL)
}

// Restart stops the server and starts it again from its database and
// Noise key, listening where it did, as headscale restarted on its host:
// every map session ends, and clients find the new server at the same
// URL. A server with a real listener cannot restart.
func (s *TestServer) Restart(tb testing.TB) {
	tb.Helper()

	s.RestartWith(tb, func(*types.Config) {})
}

// RestartWith is [TestServer.Restart] with the configuration edited while the server
// is down. What edit writes to the database stays: the server that stops stores its last
// changes before.
func (s *TestServer) RestartWith(tb testing.TB, edit func(*types.Config)) {
	tb.Helper()

	if s.realListener {
		tb.Fatalf("servertest: Restart: a real listener's port is not kept")
	}

	cfg := *s.cfg
	cfg.Node.Ephemeral.InactivityTimeout = s.loadedTimeout

	s.stop()
	edit(&cfg)

	// The Noise upgrade takes connections over from net/http, which then
	// no longer closes them; an exiting process's would close.
	s.conns.closeAll()

	s.boot(tb, cfg)
}

// BreakConnections closes every connection the server holds, as a restart or a
// failing network does: the requests under way go on at the server, and their
// answers are lost. It listens on.
func (s *TestServer) BreakConnections() { s.conns.closeAll() }

// dialedConn is the server's end of a connection, with the label of the goroutine
// that dialed it: what the server does for it goes by that name too.
type dialedConn struct {
	memnet.Conn

	by string
}

// dialAs dials the server in the name of a client, made on this goroutine. Each dial has a
// number, as the server does the same for two connections of one client that end at once.
func (s *TestServer) dialAs(name string) netx.DialFunc {
	name = goroutineLabel() + " " + name

	var dials atomic.Int64

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		name := fmt.Sprintf("%s %d", name, dials.Add(1))

		type dialed struct {
			conn net.Conn
			err  error
		}

		// On a goroutine of its own: the caller keeps its label.
		done := make(chan dialed, 1)

		go func() {
			labelGoroutine(ctx, name)

			c, err := s.memNet.Dial(ctx, network, addr)
			done <- dialed{conn: c, err: err}
		}()

		d := <-done

		return d.conn, d.err
	}
}

// labelGoroutine names whom the calling goroutine works for, and all that it
// starts from here on. A schedule tells by it two requests that do the same.
func labelGoroutine(ctx context.Context, of string) {
	pprof.SetGoroutineLabels(
		pprof.WithLabels(ctx, pprof.Labels("of", of)),
	)
}

// goroutineLabel is the label of the calling goroutine, "" for none.
func goroutineLabel() string {
	buf := make([]byte, 1<<10)
	header, _, _ := strings.Cut(string(buf[:runtime.Stack(buf, false)]), "\n")
	_, label, _ := strings.Cut(header, "]")

	return strings.Trim(label, " :")
}

// connListener is a listener that remembers the connections it accepted.
type connListener struct {
	net.Listener

	mu    sync.Mutex
	conns []net.Conn
}

func (l *connListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, c)
		l.mu.Unlock()
	}

	return c, err
}

func (l *connListener) closeAll() {
	l.mu.Lock()
	defer l.mu.Unlock()

	for _, c := range l.conns {
		_ = c.Close()
	}

	l.conns = nil
}

// State returns the server's state manager for creating users,
// nodes, and pre-auth keys.
func (s *TestServer) State() *state.State {
	return s.st
}

// serveSocket serves app's socket handler on a unix socket of its own.
func (s *TestServer) serveSocket(tb testing.TB, stb stopTB, app *hscontrol.Headscale) {
	tb.Helper()

	// Not tb.TempDir: a socket path is limited to about 100 bytes, and a test
	// name can be longer.
	socketDir, err := os.MkdirTemp("", "hs-sock-") //nolint:usetesting // see above
	if err != nil {
		tb.Fatalf("servertest: socket dir: %v", err)
	}

	stb.Cleanup(func() { _ = os.RemoveAll(socketDir) })

	socketPath := filepath.Join(socketDir, "headscale.sock")

	socketLn, err := new(
		net.ListenConfig,
	).Listen(context.Background(), "unix", socketPath)
	if err != nil {
		tb.Fatalf("servertest: socket: %v", err)
	}

	socketServer := &http.Server{
		Handler:           app.SocketHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go socketServer.Serve(socketLn) //nolint:errcheck // will return on Close

	s.socketServer = socketServer
	s.SocketPath = socketPath
	s.socketClient = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socketPath)
		},
	}}
}

// Close shuts down the in-memory HTTP server and listener.
// The ephemeral GC stops in the [testing.TB.Cleanup] callback registered by
// [hscontrol.Headscale.StartEphemeralGCForTest].
func (s *TestServer) Close() {
	// Stop streams before Shutdown waits for their handlers.
	s.App.MapHub().Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	began := time.Now()
	_ = s.httpServer.Shutdown(ctx)

	// Shutdown waits a random time before it looks again for connections in use, and by
	// the machine's luck it finds one or none. A bubble's clock goes on from a whole
	// moment, or the same draws would meet another minute's end in the next run. What it
	// had below the microsecond stays.
	if s.noSocket {
		const whole = 100 * time.Millisecond

		now := time.Now()
		part := began.Sub(began.Truncate(time.Microsecond))

		<-time.After(now.Truncate(whole).Add(whole + part).Sub(now))
	}

	s.httpServer.Close()
	s.ln.Close()

	if s.socketServer != nil {
		s.socketServer.Close()
		s.socketClient.CloseIdleConnections()
	}

	s.App.DrainMapSessions()
}

// SocketClient is an HTTP client that reaches the server through
// SocketPath, whatever host a URL names.
func (s *TestServer) SocketClient() *http.Client {
	return s.socketClient
}

// RegisterOnShutdown runs f when [TestServer.Close] starts waiting for the
// active handlers, so a test can tell Close is parked there.
func (s *TestServer) RegisterOnShutdown(f func()) {
	s.httpServer.RegisterOnShutdown(f)
}

// MemNet returns the in-memory network used by this server,
// so that [TestClient] dialers can be wired to it.
func (s *TestServer) MemNet() *memnet.Network {
	return s.memNet
}

// SetExtraRecords replaces the extra DNS records and sends them to every
// node, as a reload of dns.extra_records_path does.
func (s *TestServer) SetExtraRecords(records []tailcfg.DNSRecord) {
	s.st.SetExtraRecords(records)
}

// CreateUser creates a test user and returns it.
func (s *TestServer) CreateUser(tb testing.TB, name string) *types.User {
	tb.Helper()

	u, err := s.st.CreateUser(types.User{Name: name})
	if err != nil {
		tb.Fatalf("servertest: CreateUser(%q): %v", name, err)
	}

	return u
}

// ApproveAuth registers the pending login authID to user through the v1
// API, as `headscale auth register` does.
func (s *TestServer) ApproveAuth(ctx context.Context, authID, user string) error {
	apiKey, _, err := s.st.CreateAPIKey(nil)
	if err != nil {
		return fmt.Errorf("servertest: ApproveAuth: %w", err)
	}

	body, err := json.Marshal(map[string]string{"authId": authID, "user": user})
	if err != nil {
		return fmt.Errorf("servertest: ApproveAuth: %w", err)
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		s.URL+"/api/v1/auth/register",
		bytes.NewReader(body),
	)
	if err != nil {
		return fmt.Errorf("servertest: ApproveAuth: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Transport: &http.Transport{DialContext: s.memNet.Dial}}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("servertest: ApproveAuth: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(resp.Body)

		//nolint:err113
		return fmt.Errorf(
			"servertest: ApproveAuth: %d: %s",
			resp.StatusCode,
			bytes.TrimSpace(msg),
		)
	}

	return nil
}

// CreateAPIKey mints an API key string (the Bearer/Basic credential). When
// owner is non-nil the key is owned by that user, so the v2 API mints
// user-owned (untagged) auth keys on its behalf.
func (s *TestServer) CreateAPIKey(tb testing.TB, owner *types.User) string {
	tb.Helper()

	keyStr, key, err := s.st.CreateAPIKey(nil)
	if err != nil {
		tb.Fatalf("servertest: CreateAPIKey: %v", err)
	}

	if owner != nil {
		err := s.st.SetAPIKeyUser(key.ID, types.UserID(owner.ID))
		if err != nil {
			tb.Fatalf("servertest: SetAPIKeyUser: %v", err)
		}
	}

	return keyStr
}

// CreateRegisteredNode mints a registered node (allocated IPs, registered
// method) in BOTH the database and the world, then returns its view. The v2
// device endpoints resolve nodes via State.GetNodeByID, which reads the world,
// so a DB-only node would be invisible to them.
func (s *TestServer) CreateRegisteredNode(
	tb testing.TB,
	owner *types.User,
	hostname ...string,
) types.NodeView {
	tb.Helper()

	node := s.st.CreateRegisteredNodeForTest(owner, hostname...)
	// CreateRegisteredNodeForTest sets UserID and AuthKeyID but leaves the
	// associations unloaded; the device response renders the owner login and,
	// once tagged, the login that made its key, so attach both.
	node.User = owner

	pak, err := s.st.GetPreAuthKeyByID(*node.AuthKeyID)
	if err != nil {
		tb.Fatalf("servertest: GetPreAuthKeyByID: %v", err)
	}

	node.AuthKey = pak.JoinKey()

	return s.st.PutNodeInStoreForTest(*node)
}

// CreatePreAuthKey creates a reusable pre-auth key for the given user.
func (s *TestServer) CreatePreAuthKey(tb testing.TB, userID types.UserID) string {
	tb.Helper()
	return s.createPreAuthKey(tb, userID, true, false, nil)
}

// CreateTaggedPreAuthKey creates a reusable pre-auth key with ACL tags.
func (s *TestServer) CreateTaggedPreAuthKey(
	tb testing.TB,
	userID types.UserID,
	tags []string,
) string {
	tb.Helper()
	return s.createPreAuthKey(tb, userID, true, false, tags)
}

// CreateEphemeralPreAuthKey creates an ephemeral pre-auth key.
func (s *TestServer) CreateEphemeralPreAuthKey(
	tb testing.TB,
	userID types.UserID,
) string {
	tb.Helper()
	return s.createPreAuthKey(tb, userID, false, true, nil)
}

func (s *TestServer) createPreAuthKey(
	tb testing.TB,
	userID types.UserID,
	reusable, ephemeral bool,
	tags []string,
) string {
	tb.Helper()

	pak, err := s.st.CreatePreAuthKey(&userID, reusable, ephemeral, nil, tags)
	if err != nil {
		tb.Fatalf("servertest: createPreAuthKey: %v", err)
	}

	return pak.Key
}

func WithPolicyFile(path string) ServerOption {
	return func(c *serverConfig) { c.policyFile = path }
}

func WithConnectedSeen(now func() time.Time) ServerOption {
	return func(c *serverConfig) { c.connectedSeen = now }
}

func WithRegisterCacheExpiration(d time.Duration) ServerOption {
	return func(c *serverConfig) { c.registerCacheExpiry = d }
}

func WithRevokedRetention(d time.Duration) ServerOption {
	return func(c *serverConfig) { c.revokedRetention = &d }
}

// loopback is where the DERP and STUN servers listen.
const loopback = "127.0.0.1"

// clientNetOnce sets the process-wide switches of real clients once: the
// clients of a test running in parallel read them.
var clientNetOnce sync.Once

// startDERP runs a DERP and a STUN server on loopback for the life of tb and
// returns the node of the DERP map that points at them.
func startDERP(tb testing.TB) *tailcfg.DERPNode {
	tb.Helper()

	var lc net.ListenConfig

	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("servertest: DERP listen: %v", err)
	}

	d := derpserver.New(key.NewNode(), logger.Discard)
	srv := httptest.NewUnstartedServer(derpserver.Handler(d))
	srv.Listener.Close()
	srv.Listener = ln
	// DERP upgrades an HTTP/1.1 connection; HTTP/2 would refuse it.
	srv.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	srv.StartTLS()

	stunAddr, stopSTUN := stuntest.Serve(tb)

	tb.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
		d.Close()
		stopSTUN()
	})

	tcp, _ := ln.Addr().(*net.TCPAddr)

	return &tailcfg.DERPNode{
		Name:             "test0",
		RegionID:         900,
		HostName:         loopback,
		IPv4:             loopback,
		IPv6:             "none",
		DERPPort:         tcp.Port,
		STUNPort:         stunAddr.Port,
		STUNTestIP:       loopback,
		InsecureForTests: true,
	}
}
