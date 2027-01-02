package hscontrol

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/db"
	derpServer "github.com/juanfont/headscale/hscontrol/derp/server"
	"github.com/juanfont/headscale/hscontrol/dns"
	"github.com/juanfont/headscale/hscontrol/mapper"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"github.com/sasha-s/go-deadlock"
	"tailscale.com/envknob"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

var (
	errSTUNAddressNotSet = errors.New("STUN address not set")
	errSocketInUse       = errors.New(
		"another headscale is serving unix_socket",
	)
	errSocketNotASocket = errors.New(
		"unix_socket exists and is not a socket",
	)
	errTLSCertificateNotValidNow = errors.New(
		"TLS certificate is not valid now",
	)
	errUnsupportedLetsEncryptChallengeType = errors.New(
		"unknown value for Lets Encrypt challenge type",
	)
	errEmptyInitialDERPMap = errors.New(
		"initial DERPMap is empty, Headscale requires at least one entry",
	)
)

var (
	debugDeadlock        = envknob.Bool("HEADSCALE_DEBUG_DEADLOCK")
	debugDeadlockTimeout = envknob.RegisterDuration("HEADSCALE_DEBUG_DEADLOCK_TIMEOUT")
)

func init() {
	deadlock.Opts.Disable = !debugDeadlock
	if debugDeadlock {
		deadlock.Opts.DeadlockTimeout = debugDeadlockTimeout()
		deadlock.Opts.PrintAllCurrentGoroutines = true
	}
}

const (
	updateInterval     = 5 * time.Second
	privateKeyFileMode = 0o600
)

// Headscale represents the base app of the service.
type Headscale struct {
	cfg             *types.Config
	state           *state.State
	noisePrivateKey *key.MachinePrivate
	ephemeralGC     *db.EphemeralGarbageCollector

	// The three APIs, built once and shared by the TCP router and the unix
	// socket: /api/v1 is the legacy API, /api/v2 the Tailscale API and
	// /api/headscale/v0 Headscale's own.
	apisOnce      sync.Once
	connectedSeen func() time.Time // nil is the wall clock; set only by tests
	// TODO(0.33): remove with /api/v1: legacyAPI.
	legacyAPI, tailscaleAPI, headscaleAPI http.Handler

	DERPServer *derpServer.DERPServer

	// realIPMiddleware is nil when cfg.TrustedProxies is empty; the
	// router skips the mount and r.RemoteAddr stays as the TCP peer.
	realIPMiddleware func(http.Handler) http.Handler

	// challenges is nil unless dns.certificates is enabled.
	challenges *dns.Challenges

	// Things that generate changes
	extraRecordMan   *dns.ExtraRecordsMan
	authProvider     AuthProvider
	mapHub           *mapper.Hub
	beforeMapRequest atomic.Pointer[func(types.NodeID, tailcfg.MapRequest)]

	// One per long-poll session, held through its Disconnect cleanup, so
	// shutdown can close state after waiting on it.
	clientStreams sessions

	noiseTunnels tunnels

	// ready is true from READY=1 to STOPPING=1; /ready reports it.
	ready atomic.Bool
}

var (
	profilingEnabled = envknob.Bool("HEADSCALE_DEBUG_PROFILING_ENABLED")
	profilingPath    = envknob.String("HEADSCALE_DEBUG_PROFILING_PATH")
	dumpConfig       = envknob.Bool("HEADSCALE_DEBUG_DUMP_CONFIG")
)

// NewHeadscale logs cfg's advisories, validates it and builds the server.
// An invalid cfg is returned as Validate's error before anything is read
// or written. Cancelling ctx ends a wait for the database lock or for OIDC
// discovery, and stops startup after the migrations, which run to the end.
func NewHeadscale(ctx context.Context, cfg *types.Config) (_ *Headscale, err error) {
	// First: an advisory can explain the error.
	for _, w := range config.Warnings(cfg) {
		log.Warn().Msg(w)
	}

	err = config.Validate(cfg)
	if err != nil {
		return nil, err
	}

	if profilingEnabled {
		runtime.SetBlockProfileRate(1)
	}

	// Unreadable is a config error, not an unavailable provider: it stops
	// startup, before anything is written, whatever
	// require_provider_at_startup says.
	var oidcClientSecret string
	if cfg.OIDC.Issuer != "" {
		oidcClientSecret, err = types.ResolveSecret(
			"oidc.client_secret",
			string(cfg.OIDC.ClientSecret),
		)
		if err != nil {
			return nil, err
		}
	}

	noisePrivateKey, err := readOrCreatePrivateKey(cfg.AbsPath(cfg.Noise.PrivateKeyPath))
	if err != nil {
		return nil, fmt.Errorf("reading or creating Noise protocol private key: %w", err)
	}

	provider := cfg.DNSConfig.Challenge.Provider
	if provider == nil && cfg.DNSConfig.Challenge.ProviderName() != "" {
		provider, err = cfg.DNSConfig.Challenge.NewProvider(types.ResolveSecret)
		if err != nil {
			return nil, fmt.Errorf("building dns.challenge.provider: %w", err)
		}
	}

	// Only node certificates let a client pick what is published; a record
	// shared by headscale's own certificate alone is harmless.
	if iso, ok := provider.(dns.Isolator); ok && cfg.DNSConfig.Certificates.Enabled {
		err = iso.CheckIsolation()
		if err != nil {
			// A Go-only provider may have no name.
			name := cmp.Or(
				cfg.DNSConfig.Challenge.ProviderName(),
				fmt.Sprintf("%T", provider),
			)

			return nil, fmt.Errorf("%w for %s: %w", dns.ErrProviderConfig, name, err)
		}
	}

	cfg.StartDNS(provider)

	s, err := state.NewState(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("init state: %w", err)
	}

	app := Headscale{
		cfg:             cfg,
		noisePrivateKey: noisePrivateKey,
		state:           s,
		mapHub:          mapper.NewHub(),
	}
	// A later failure must not leave the database or the OIDC cache open.
	defer func() {
		if err != nil {
			app.closeOIDC()

			_ = s.Close()
		}
	}()
	// Migrations ran to the end; a stop asked for meanwhile ends startup here.
	err = ctx.Err()
	if err != nil {
		return nil, err
	}

	if cfg.DNSConfig.Certificates.Enabled {
		app.challenges = dns.NewChallenges(
			provider,
			cfg.DNSConfig.CertificateZone(),
			cfg.DNSConfig.Challenge.ResolverAddrs(),
			cfg.DNSConfig.Challenge.PropagationTimeout,
		)
	}

	if len(cfg.TrustedProxies) > 0 {
		app.realIPMiddleware, err = trustedProxyRealIP(cfg.TrustedProxies)
		if err != nil {
			return nil, fmt.Errorf("building trusted_proxies middleware: %w", err)
		}
	}

	// Initialize ephemeral garbage collector
	ephemeralGC := db.NewEphemeralGarbageCollector(func(ni types.NodeID) {
		_, _ = app.collectEphemeral(ni)
	})
	app.ephemeralGC = ephemeralGC

	// A deleted node's inactivity timer has nothing left to collect.
	app.state.OnNodeDeleted(ephemeralGC.Cancel)
	app.state.UseEphemeralTimers(state.EphemeralTimers{
		Arm: func(id types.NodeID) {
			ephemeralGC.Schedule(id, cfg.Node.Ephemeral.InactivityTimeout)
		},
		Armed: ephemeralGC.IsScheduled,
	})

	app.authProvider, err = app.newAuthProvider(ctx, oidcClientSecret)
	if err != nil {
		return nil, err
	}

	if cfg.DERP.Server.Enabled {
		derpServerKey, err := readOrCreatePrivateKey(
			cfg.AbsPath(cfg.DERP.Server.PrivateKeyPath),
		)
		if err != nil {
			return nil, fmt.Errorf("reading or creating DERP server private key: %w", err)
		}

		if derpServerKey.Equal(*noisePrivateKey) {
			return nil, config.ErrSameKey
		}

		if cfg.DERP.Server.VerifyClients {
			registerDERPVerify(app.handleVerifyRequest)
		}

		embeddedDERPServer, err := derpServer.NewDERPServer(
			cfg.ServerURL,
			key.NodePrivate(*derpServerKey),
			&cfg.DERP,
		)
		if err != nil {
			return nil, err
		}

		app.DERPServer = embeddedDERPServer
	}

	return &app, nil
}

// collectEphemeral deletes node ni, whose inactivity timer ran out, if it is still
// idle, and reports whether it did.
func (h *Headscale) collectEphemeral(ni types.NodeID) (bool, error) {
	glog := log.With().
		Caller().
		Str(zf.Component, "ephemeral-gc").
		Uint64(zf.NodeID, ni.Uint64()).
		Logger()

	// Schedule and Cancel run outside the session transition, so a
	// disconnecting session can arm a timer after a reconnect already
	// cancelled it. State rechecks lifetime and sessions against deletion.
	deleted, err := h.state.DeleteEphemeralNode(ni)
	if err != nil {
		glog.Error().Err(err).Msg("node deletion failed")

		// Its timer is spent, and a client that stays away arms no other. The
		// full timeout, as this may replace the timer of a login since.
		h.ephemeralGC.Schedule(ni, h.cfg.Node.Ephemeral.InactivityTimeout)

		return false, err
	}

	if deleted {
		glog.Debug().Msg("node deleted after inactivity timeout")
	}

	return deleted, nil
}

func readOrCreatePrivateKey(path string) (*key.MachinePrivate, error) {
	dir := filepath.Dir(path)

	err := util.EnsureDir(dir)
	if err != nil {
		return nil, fmt.Errorf("ensuring private key directory: %w", err)
	}

	machineKey, err := config.ReadPrivateKey(path)
	if errors.Is(err, os.ErrNotExist) {
		log.Info().Str("path", path).Msg("no private key file at path, creating...")

		machineKey := key.NewMachine()

		machineKeyStr, err := machineKey.MarshalText()
		if err != nil {
			return nil, fmt.Errorf(
				"converting private key to string for saving: %w",
				err,
			)
		}

		err = os.WriteFile(path, machineKeyStr, privateKeyFileMode)
		if err != nil {
			return nil, fmt.Errorf(
				"saving private key to disk at path %q: %w",
				path,
				err,
			)
		}

		return &machineKey, nil
	}

	return machineKey, err
}

// NoisePublicKey returns the server's Noise protocol public key.
func (h *Headscale) NoisePublicKey() key.MachinePublic {
	return h.noisePrivateKey.Public()
}

// GetState returns the server's state manager for programmatic access
// to users, nodes, policies, and other server state.
func (h *Headscale) GetState() *state.State {
	return h.state
}

// MapHub returns the registry of live map sessions (for test use).
func (h *Headscale) MapHub() *mapper.Hub {
	return h.mapHub
}

// derpVerify is the verify handler of the newest server; the default
// transport is process-wide and takes a scheme only once.
// shortcut: with several servers in one process, the newest answers every
// embedded DERP server's verify; give each DERP server its own client if
// embedders need more than one.
var (
	derpVerify     atomic.Pointer[func(*http.Request, io.Writer) error]
	derpVerifyOnce sync.Once
)

func registerDERPVerify(handle func(*http.Request, io.Writer) error) {
	derpVerify.Store(&handle)

	derpVerifyOnce.Do(func() {
		t := http.DefaultTransport.(*http.Transport) //nolint:forcetypeassert
		t.RegisterProtocol(
			derpServer.DerpVerifyScheme,
			derpServer.NewDERPVerifyTransport(func(r *http.Request, w io.Writer) error {
				return (*derpVerify.Load())(r, w)
			}),
		)
	})
}

// newAuthProvider is OIDC when oidc.issuer is set and the provider answers,
// web login otherwise. A stop during discovery, or an unavailable provider
// with oidc.require_provider_at_startup, is an error.
func (h *Headscale) newAuthProvider(
	ctx context.Context,
	oidcClientSecret string,
) (AuthProvider, error) {
	cfg := h.cfg

	var authProvider AuthProvider

	authProvider = NewAuthProviderWeb(cfg.ServerURL)
	if cfg.OIDC.Issuer != "" {
		discoverCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()

		oidcProvider, err := NewAuthProviderOIDC(
			discoverCtx,
			h,
			cfg.ServerURL,
			&cfg.OIDC,
			oidcClientSecret,
		)
		if err != nil {
			// A stop is not an unavailable provider: do not start without it.
			if ctx.Err() != nil {
				return nil, fmt.Errorf("discovering OIDC provider: %w", ctx.Err())
			}

			if cfg.OIDC.RequireProviderAtStartup {
				return nil, err
			} else {
				log.Warn().
					Err(err).
					Msg("failed to set up OIDC provider, falling back to CLI based authentication")
			}
		} else {
			authProvider = oidcProvider
		}
	}

	return authProvider, nil
}
