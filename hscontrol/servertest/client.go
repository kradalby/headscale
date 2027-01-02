package servertest

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"tailscale.com/control/controlclient"
	_ "tailscale.com/feature/c2n" // registers the c2n answer hook used by [WithC2NHandler]
	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/types/persist"
	"tailscale.com/types/views"
	"tailscale.com/util/eventbus"
	"tailscale.com/version"
	"tailscale.com/wgengine/filter"
)

// TestClient wraps a Tailscale [controlclient.Direct] connected to a
// [TestServer]. It tracks all received [netmap.NetworkMap] updates, providing
// helpers to wait for convergence and inspect the client's view of
// the network.
type TestClient struct {
	// Name is a human-readable identifier for this client.
	Name string

	server  *TestServer
	direct  *controlclient.Direct
	authKey string
	// saysOfItself is what it registers with, and wantsExpiry the expiry that the request
	// under way asks for ([TestClient.SetExpirySooner]).
	saysOfItself *tailcfg.Hostinfo
	wantsExpiry  time.Time
	user         *types.User

	// machineKey survives every login and discoKey every login but
	// [TestClient.Restart], as with tailscaled.
	machineKey key.MachinePrivate
	discoKey   key.DiscoPublic
	logf       logger.Logf

	// approve completes an interactive login; see [WithInteractiveLogin].
	approve func(authID string) error

	// loginFlags and endpoints: see [WithLoginFlags] and [WithEndpoints].
	loginFlags controlclient.LoginFlags
	// asks, unless zero, is the expiry a login asks for.
	asks      time.Time
	endpoints []tailcfg.Endpoint

	// openURL is the auth URL the last login ended at; nobody waits on it yet.
	openURL string
	// stopFollowup ends the follow-up that waits on an auth URL.
	stopFollowup context.CancelFunc
	// c2nHandler answers c2n requests; see [WithC2NHandler].
	c2nHandler http.Handler

	// cleanupOnce releases the test cleanup's client capture after early teardown.
	cleanupOnce func()

	// Connection lifecycle.
	//nolint:containedctx // test-only; context stored for cancel control
	pollCtx    context.Context
	pollCancel context.CancelFunc
	pollDone   chan struct{}

	// Accumulated state from [tailcfg.MapResponse] callbacks.
	mu              sync.RWMutex
	netmap          *netmap.NetworkMap
	history         []*netmap.NetworkMap
	updatesReceived int
	noHistory       bool

	// streams and streamMaps: see [TestClient.Stream].
	streams, streamMaps int

	// pollErr is why the last map session ended; see [TestClient.PollErr].
	pollErr error

	// told is what the last login's answer said, before a map said more; nil
	// when it did not log the client in.
	told *persist.Persist

	// silent makes the client gone once its login was answered: it reports
	// nothing of itself, as a daemon killed right then.
	silent bool
	// reported is whether the client reported of itself since its last login.
	reported bool
	// onTold, if set, runs between a login's answer and the report after it.
	onTold func()
	// onFollowup, if set, runs each time the server answered how a login ended.
	onFollowup func()
	// triedLogin is when its last login began.
	triedLogin time.Time
	// woke is when the last login began that the server answered with the node of
	// node key wokeAs. One that asks for an expiry is that request alone.
	woke   time.Time
	wokeAs key.NodePublic

	// unknownClient: see [WithUnknownClient].
	unknownClient bool

	// deltaUpdates, deltaRemoved and deltaSeen: see [WithDeltaUpdates].
	deltaUpdates bool
	deltaRemoved []tailcfg.NodeID
	deltaSeen    []time.Time

	// registers: see [TestClient.RegisterAttempts].
	registers []testcapture.RegisterAttempt

	// filterHeld is set while the last netmap in history is one a
	// [WithDeltaUpdates] client's in-place filter update made for the
	// response in hand, which a full rebuild of the same response replaces.
	filterHeld bool

	// frames: see [TestClient.Frames]. stamped is set while the response
	// in hand carried a ControlTime, so its rebuild is already counted.
	frames  int
	stamped bool

	// firstMap closes on the first netmap, without taking it from updates.
	firstMap chan struct{}

	// updates is a buffered channel that receives a signal
	// each time a new [netmap.NetworkMap] arrives.
	updates chan *netmap.NetworkMap

	bus     *eventbus.Bus
	dialer  *tsdial.Dialer
	tracker *health.Tracker
}

// ClientOption configures a [TestClient].
type ClientOption func(*clientConfig)

type clientConfig struct {
	deferFirstMap bool
	noPoll        bool
	ephemeral     bool
	hostname      string
	tags          []string
	user          *types.User
	authKey       string
	deltaUpdates  bool
	noHistory     bool
	hostinfo      *tailcfg.Hostinfo
	unknownClient bool
	approve       func(authID string) error
	loginFlags    controlclient.LoginFlags
	endpoints     []tailcfg.Endpoint
	c2nHandler    http.Handler
	machineOf     *TestClient
	copyOf        *TestClient
	silent        bool
}

// WithMachineOf runs the client on the machine of share: another profile
// of one device, which shares its machine key.
func WithMachineOf(share *TestClient) ClientOption {
	return func(c *clientConfig) { c.machineOf = share }
}

// WithCopyOf starts the client on a copy of the state of share, as a daemon does whose
// state directory was copied: one machine key, one node key, one device.
func WithCopyOf(share *TestClient) ClientOption {
	return func(c *clientConfig) { c.machineOf, c.copyOf = share, share }
}

// WithStateOf runs the client on a copy of the state of from: its machine key,
// node key and login. It starts as a restarted tailscaled does, without a key.
func WithStateOf(from *TestClient) ClientOption {
	return func(c *clientConfig) { c.machineOf, c.copyOf = from, from }
}

// WithLoginOf runs the client on a copy of the state of from but for the machine key:
// another machine, with the node key of from.
func WithLoginOf(from *TestClient) ClientOption {
	return func(c *clientConfig) { c.copyOf = from }
}

// WithoutNetmapHistory retains only the latest netmap and one queued update.
// Scale tests use this to avoid retaining every client's old peer lists.
// [TestClient.UpdateCount] still counts every received full netmap.
func WithoutNetmapHistory() ClientOption {
	return func(c *clientConfig) { c.noHistory = true }
}

// WithDeltaUpdates makes the client accept incremental map updates the way
// a real tailscaled does, and record the peer removals it could apply that
// way ([TestClient.DeltaRemovedPeers]). Only those removals reach IPN bus
// watchers opted out of full netmaps, such as the Android app.
func WithDeltaUpdates() ClientOption {
	return func(c *clientConfig) { c.deltaUpdates = true }
}

// WithEphemeral makes the client register as an ephemeral node.
func WithEphemeral() ClientOption {
	return func(c *clientConfig) { c.ephemeral = true }
}

// WithHostname sets the client's hostname in [tailcfg.Hostinfo].
func WithHostname(name string) ClientOption {
	return func(c *clientConfig) { c.hostname = name }
}

// WithTags sets ACL tags on the pre-auth key.
func WithTags(tags ...string) ClientOption {
	return func(c *clientConfig) { c.tags = tags }
}

// WithAuthKey registers with key instead of a key minted for the client.
func WithAuthKey(key string) ClientOption {
	return func(c *clientConfig) { c.authKey = key }
}

// WithHostinfo registers with hi instead of a Hostinfo holding only the
// client's name, so a client can request tags or announce routes at
// registration.
func WithHostinfo(hi *tailcfg.Hostinfo) ClientOption {
	return func(c *clientConfig) { c.hostinfo = hi }
}

// WithUnknownClient makes the client report no Go client and no Tailscale
// version, as tailscale-rs does: the server cannot tell it applies
// capability sources. Without it, every Hostinfo the client sends carries
// the Go and Tailscale versions the official client reports.
func WithUnknownClient() ClientOption {
	return func(c *clientConfig) { c.unknownClient = true }
}

// WithInteractiveLogin registers without an auth key, as `tailscale up`
// does: the server answers with an auth URL and approve, given its auth ID,
// completes the login, as `headscale auth register` would.
func WithInteractiveLogin(approve func(authID string) error) ClientOption {
	return func(c *clientConfig) { c.approve = approve }
}

// WithLoginFlags adds flags to every login, as tailscaled adds
// [controlclient.LoginEphemeral] when it runs with --state=mem:.
func WithLoginFlags(flags controlclient.LoginFlags) ClientOption {
	return func(c *clientConfig) { c.loginFlags = flags }
}

// WithEndpoints makes the client report eps in its map requests, as
// tailscaled does once it has found its paths.
func WithEndpoints(eps ...tailcfg.Endpoint) ClientOption {
	return func(c *clientConfig) { c.endpoints = eps }
}

// WithC2NHandler makes the client answer c2n requests from the server
// with handler, as tailscaled answers them with its LocalBackend.
func WithC2NHandler(handler http.Handler) ClientOption {
	return func(c *clientConfig) { c.c2nHandler = handler }
}

// WithUser sets the user for the client. If not set, the harness
// creates a default user.
func WithUser(user *types.User) ClientOption {
	return func(c *clientConfig) { c.user = user }
}

// WithoutInitialMapWait returns once polling starts, for tests holding the first map.
// The caller must release its gate and wait for a map before checking client state.
func WithoutInitialMapWait() ClientOption {
	return func(c *clientConfig) { c.deferFirstMap = true }
}

// WithoutPoll returns once the client is registered, without opening a map
// session, as a node that registered and went down before it connected;
// [TestClient.RestartPoll] connects it.
func WithoutPoll() ClientOption {
	return func(c *clientConfig) { c.noPoll = true }
}

// withoutReport has the client, once its login was answered, say nothing of
// itself until [TestClient.report].
func withoutReport() ClientOption {
	return func(c *clientConfig) { c.silent = true }
}

// report sends what a login sends once it was answered: what the client is.
func (c *TestClient) report(ctx context.Context) error {
	c.silent, c.reported = false, true

	return c.direct.SendUpdate(ctx)
}

// NewClient creates a [TestClient], registers it with the [TestServer]
// using a pre-auth key, starts long-polling for map updates, and returns
// once the first map arrives. That map is still queued for
// [TestClient.WaitForUpdate].
func NewClient(
	tb testing.TB,
	server *TestServer,
	name string,
	opts ...ClientOption,
) *TestClient {
	tb.Helper()

	tc, err := TryNewClient(tb, server, name, opts...)
	if err != nil {
		tb.Fatalf("servertest: NewClient(%s): %v", name, err)
	}

	return tc
}

// TryNewClient is [NewClient] for a registration that may be refused: it
// returns the login error, and a client that holds no node and does not
// poll.
func TryNewClient(
	tb testing.TB,
	server *TestServer,
	name string,
	opts ...ClientOption,
) (*TestClient, error) {
	tb.Helper()

	cc := &clientConfig{
		hostname: name,
	}
	for _, o := range opts {
		o(cc)
	}

	// Resolve user.
	user := cc.user
	if user == nil {
		// Create a per-client user if none specified.
		user = server.CreateUser(tb, "user-"+name)
	}

	// Create pre-auth key.
	uid := types.UserID(user.ID)

	var authKey string

	switch {
	case cc.approve != nil, cc.copyOf != nil:
		// Interactive, or logged in already: no key.
	case cc.authKey != "":
		authKey = cc.authKey
	case cc.ephemeral:
		authKey = server.CreateEphemeralPreAuthKey(tb, uid)
	case len(cc.tags) > 0:
		authKey = server.CreateTaggedPreAuthKey(tb, uid, cc.tags)
	default:
		authKey = server.CreatePreAuthKey(tb, uid)
	}

	// Set up Tailscale client infrastructure.
	bus := eventbus.New()
	tracker := newTracker(bus)
	dialer := tsdial.NewDialer(netmon.NewStatic())
	dialer.SetBus(bus)

	// Route all connections through the server's in-memory network
	// so that no real TCP sockets are used.
	if _, tcp := server.ln.(*net.TCPListener); !tcp {
		dialer.SetSystemDialer(server.dialAs(name))
	}

	updateBuffer := 64
	if cc.noHistory {
		updateBuffer = 1
	}

	tc := &TestClient{
		Name:       name,
		server:     server,
		authKey:    authKey,
		user:       user,
		machineKey: key.NewMachine(),
		discoKey:   key.NewDisco().Public(),
		approve:    cc.approve,
		loginFlags: cc.loginFlags,
		endpoints:  cc.endpoints,
		c2nHandler: cc.c2nHandler,
		updates:    make(chan *netmap.NetworkMap, updateBuffer),
		firstMap:   make(chan struct{}),
		bus:        bus,
		dialer:     dialer,
		tracker:    tracker,

		deltaUpdates:  cc.deltaUpdates,
		noHistory:     cc.noHistory,
		unknownClient: cc.unknownClient,
		silent:        cc.silent,
	}

	if cc.machineOf != nil {
		tc.machineKey = cc.machineOf.machineKey
	}

	tc.logf = func(format string, args ...any) {
		line := fmt.Sprintf(format, args...)
		tb.Logf("%s", line)

		tc.mu.Lock()
		tc.logged(line)

		// The poll logs a response's ControlTime before it applies it.
		if strings.Contains(line, `{"controltime":`) {
			tc.frames++
			tc.stamped = true
			tc.filterHeld = false
		}
		tc.mu.Unlock()
	}

	hi := cc.hostinfo
	if hi == nil {
		hi = &tailcfg.Hostinfo{
			BackendLogID: "servertest-" + name,
			Hostname:     cc.hostname,
		}
	}

	var login persist.Persist
	if cc.copyOf != nil {
		login = cc.copyOf.Persist()
	}

	direct, err := tc.newDirect(login, authKey, hi)
	if err != nil {
		tb.Fatalf("servertest: NewDirect(%s): %v", name, err)
	}

	tc.direct = direct

	tc.cleanupOnce = sync.OnceFunc(tc.cleanup)
	tb.Cleanup(tc.cleanupOnce)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err = tc.tryLogin(ctx, controlclient.LoginDefault, tc.approve)
	if err != nil {
		return tc, err
	}

	if cc.noPoll {
		return tc, nil
	}

	// Start long-polling in the background.
	tc.startPoll(tb)

	if cc.deferFirstMap {
		return tc, nil
	}

	// The first map follows [state.State.Connect], so clients created in
	// turn open their control sessions in that order: the HA election
	// ranks routers by session age. No timer: under load a wall clock
	// fails a sound run, and a map that never comes hangs until the test
	// timeout, whose goroutine dump names the call it waits in.
	select {
	case <-tc.firstMap:
	case <-tc.pollDone:
		return tc, fmt.Errorf(
			"servertest: NewClient(%s): its stream ended before a map: %w",
			name,
			tc.PollErr(),
		)
	}

	return tc, nil
}

// SecondSessionClient is a second map session of share's node: the same
// machine, node and disco keys, as a tailscaled whose previous stream is
// still draining has when it reconnects. It registers through the same
// Noise and registration path as any client — the node is not
// duplicated — waits for its first map, and is cleaned up with tb.
func SecondSessionClient(
	tb testing.TB,
	server *TestServer,
	name string,
	share *TestClient,
	hi *tailcfg.Hostinfo,
) *TestClient {
	tb.Helper()

	tc, err := idleClient(tb, server, name, share, share.Persist(), hi)
	if err != nil {
		tb.Fatalf("servertest: SecondSessionClient(%s): NewDirect: %v", name, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err = tc.tryLogin(ctx, controlclient.LoginDefault, nil)
	if err != nil {
		tb.Fatalf("servertest: SecondSessionClient(%s): %v", name, err)
	}

	tc.startPoll(tb)

	select {
	case <-tc.firstMap:
	case <-tc.pollDone:
		tb.Fatalf(
			"servertest: SecondSessionClient(%s): its stream ended before a map",
			name,
		)
	}

	return tc
}

// newTracker is [health.NewTracker] with its lock taken once: it stores its timer
// without it, and the timer reads that under it a minute later, which the race
// detector reports of a tracker nobody used in between.
func newTracker(bus *eventbus.Bus) *health.Tracker {
	tracker := health.NewTracker(bus)
	tracker.GetInPollNetMap()

	return tracker
}

// idleClient is a client of share's device that holds the login p and has done
// nothing yet; it is cleaned up with tb.
func idleClient(
	tb testing.TB,
	server *TestServer,
	name string,
	share *TestClient,
	p persist.Persist,
	hi *tailcfg.Hostinfo,
) (*TestClient, error) {
	tb.Helper()

	bus := eventbus.New()
	tracker := newTracker(bus)
	dialer := tsdial.NewDialer(netmon.NewStatic())
	dialer.SetBus(bus)

	if _, tcp := server.ln.(*net.TCPListener); !tcp {
		dialer.SetSystemDialer(server.dialAs(name))
	}

	tc := &TestClient{
		Name:       name,
		server:     server,
		machineKey: share.machineKey,
		discoKey:   share.discoKey,
		updates:    make(chan *netmap.NetworkMap, 64),
		firstMap:   make(chan struct{}),
		bus:        bus,
		dialer:     dialer,
		tracker:    tracker,

		// The caller's hostinfo is sent as given, the caller's model of
		// it being what the server must store.
		unknownClient: true,
	}

	tc.logf = func(format string, args ...any) {
		line := fmt.Sprintf(format, args...)
		tb.Logf("%s", line)

		tc.mu.Lock()
		tc.logged(line)

		// The poll logs a response's ControlTime before it applies it.
		if strings.Contains(line, `{"controltime":`) {
			tc.frames++
			tc.stamped = true
			tc.filterHeld = false
		}
		tc.mu.Unlock()
	}

	direct, err := tc.newDirect(p, "", hi)
	if err != nil {
		return nil, err
	}

	tc.direct = direct

	tc.cleanupOnce = sync.OnceFunc(tc.cleanup)
	tb.Cleanup(tc.cleanupOnce)

	return tc, nil
}

// NewAutoClient starts the control client tailscaled runs, a
// [controlclient.Auto], logged in with a pre-auth key for user on the
// server's in-memory network. Unlike a [TestClient], it decides itself when
// to send lite updates and when to restart its stream. observer, which may
// be nil, sees its status as tailscaled's backend does. It is shut down
// when tb ends.
func NewAutoClient(
	tb testing.TB,
	server *TestServer,
	user *types.User,
	hi *tailcfg.Hostinfo,
	observer controlclient.Observer,
) *controlclient.Auto {
	tb.Helper()

	bus := eventbus.New()
	dialer := tsdial.NewDialer(netmon.NewStatic())
	dialer.SetBus(bus)

	if _, tcp := server.ln.(*net.TCPListener); !tcp {
		dialer.SetSystemDialer(server.dialAs("auto"))
	}

	machineKey := key.NewMachine()

	auto, err := controlclient.New(controlclient.Options{
		GetMachinePrivateKey: func() (key.MachinePrivate, error) { return machineKey, nil },
		ServerURL:            server.URL,
		AuthKey:              server.CreatePreAuthKey(tb, types.UserID(user.ID)),
		Hostinfo:             officialHostinfo(hi),
		DiscoPublicKey:       key.NewDisco().Public(),
		Logf:                 tb.Logf,
		HealthTracker:        newTracker(bus),
		Dialer:               dialer,
		Bus:                  bus,
		Observer:             observer,
	})
	if err != nil {
		tb.Fatalf("servertest: controlclient.New: %v", err)
	}

	tb.Cleanup(func() {
		auto.Shutdown()
		bus.Close()
	})

	auto.Login(controlclient.LoginDefault)

	return auto
}

// newDirect builds a [controlclient.Direct] for the client's machine.
func (c *TestClient) newDirect(
	p persist.Persist,
	authKey string,
	hi *tailcfg.Hostinfo,
) (*controlclient.Direct, error) {
	direct, err := controlclient.NewDirect(controlclient.Options{
		Persist:              p,
		GetMachinePrivateKey: func() (key.MachinePrivate, error) { return c.machineKey, nil },
		ServerURL:            c.server.URL,
		AuthKey:              authKey,
		Hostinfo:             c.clientHostinfo(hi),
		DiscoPublicKey:       c.discoKey,
		Logf:                 c.logf,
		HealthTracker:        c.tracker,
		Dialer:               c.dialer,
		Bus:                  c.bus,
		C2NHandler:           c.c2nHandler,
	})
	if err == nil && len(c.endpoints) > 0 {
		direct.SetEndpoints(c.endpoints)
	}

	c.saysOfItself = cmp.Or(hi, &tailcfg.Hostinfo{})

	return direct, err
}

// clientHostinfo is hi as the client sends it: with the Go and Tailscale
// versions [hostinfo.New] fills in, unless the client is unknown.
func (c *TestClient) clientHostinfo(hi *tailcfg.Hostinfo) *tailcfg.Hostinfo {
	if c.unknownClient {
		return hi
	}

	return officialHostinfo(hi)
}

// officialHostinfo is hi with the Go and Tailscale versions [hostinfo.New]
// fills in, where it has none; a copy.
func officialHostinfo(hi *tailcfg.Hostinfo) *tailcfg.Hostinfo {
	if hi == nil || hi.GoVersion != "" && hi.IPNVersion != "" {
		return hi
	}

	out := hi.Clone()
	if out.GoVersion == "" {
		out.GoVersion = runtime.Version()
	}

	if out.IPNVersion == "" {
		out.IPNVersion = version.Long()
	}

	return out
}

// register performs the initial [controlclient.Direct.TryLogin] to register the client.
func (c *TestClient) register(tb testing.TB) {
	tb.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := c.tryLogin(ctx, controlclient.LoginDefault, c.approve)
	if err != nil {
		tb.Fatalf("servertest: TryLogin(%s): %v", c.Name, err)
	}
}

// tryLogin logs the current Direct in. An auth URL is completed through
// approve, and is an error without it. A failed login is recorded in
// [TestClient.RegisterAttempts], as tailscaled logs it.
func (c *TestClient) tryLogin(
	ctx context.Context,
	flags controlclient.LoginFlags,
	approve func(string) error,
) error {
	c.told, c.reported, c.triedLogin = nil, false, time.Now()
	c.openURL = ""

	var (
		url string
		err error
	)

	if c.asks.IsZero() {
		url, err = c.direct.TryLogin(ctx, flags|c.loginFlags)
	} else {
		err = c.asksExpiry(ctx, c.asks)
	}

	switch {
	case err != nil:
	case url != "" && approve != nil:
		err = c.waitLogin(ctx, url, approve)
	case url != "":
		c.openURL = url
		//nolint:err113
		err = fmt.Errorf(
			"unexpected auth URL %q (expected auto-auth with preauth key)",
			url,
		)
	}

	return c.loginEnds(ctx, err)
}

// openLogin asks for a login in a browser, as hi, and leaves it open: a person
// has the URL it returns. A client that has a node key asks under that one.
func (c *TestClient) openLogin(
	ctx context.Context,
	hi *tailcfg.Hostinfo,
) (string, error) {
	direct, err := c.newDirect(c.Persist(), "", hi)
	if err != nil {
		return "", err
	}

	c.direct.Close()
	c.direct = direct

	flags := controlclient.LoginInteractive
	if !c.Persist().PrivateNodeKey.IsZero() {
		flags = controlclient.LoginDefault
	}

	return direct.TryLogin(ctx, flags|c.loginFlags)
}

// resumeLogin waits for the login that openLogin left at url, once approve has
// a person answer it.
func (c *TestClient) resumeLogin(
	ctx context.Context,
	url string,
	approve func(authID string) error,
) error {
	c.told, c.reported, c.triedLogin = nil, false, time.Now()

	return c.loginEnds(ctx, c.waitLogin(ctx, url, approve))
}

// AwaitLogin leaves a follow-up waiting on the auth URL the last login ended at,
// as tailscaled does until it is stopped or starts another login. The channel
// gets how the login ended, for [TestClient.LoggedIn]; it is nil if there is no
// such login or a follow-up waits on it already.
func (c *TestClient) AwaitLogin() <-chan error {
	if c.openURL == "" {
		return nil
	}

	url := c.openURL
	c.openURL = ""

	return c.followUp(context.Background(), url)
}

// LoggedIn goes on after the login of [TestClient.AwaitLogin] was accepted: the
// client reports and polls under its new node key.
func (c *TestClient) LoggedIn(ctx context.Context) error {
	err := c.loginEnds(ctx, nil)
	if err != nil {
		return err
	}

	c.resetNetmapState()

	return c.RestartPoll(ctx)
}

// LoginRefused reports err, how the login of [TestClient.AwaitLogin] ended, as one of
// the client's registrations.
func (c *TestClient) LoginRefused(err error) error {
	return c.loginEnds(context.Background(), err)
}

// followUp waits in the background for the end of the login at url, in place of
// an earlier follow-up. It outlives ctx.
func (c *TestClient) followUp(ctx context.Context, url string) <-chan error {
	c.endFollowup()

	ctx, c.stopFollowup = context.WithCancel(context.WithoutCancel(ctx))
	direct, ended := c.direct, make(chan error, 1)

	go func() {
		next, err := direct.WaitLoginURL(ctx, url)
		if err == nil && next != "" {
			err = fmt.Errorf("%w: %q", errLoginStartedOver, next)
		}

		ended <- err
	}()

	return ended
}

// endFollowup ends the follow-up that waits, if one does.
func (c *TestClient) endFollowup() {
	if c.stopFollowup != nil {
		c.stopFollowup()
	}
}

// loginEnds takes the end of a login, err or the client's new state, which it
// then reports.
func (c *TestClient) loginEnds(ctx context.Context, err error) error {
	if err != nil {
		c.mu.Lock()
		c.registers = append(c.registers, testcapture.RegisterAttempt{Err: err.Error()})
		c.mu.Unlock()

		return err
	}

	told := c.Persist()
	c.told = &told

	if c.asks.IsZero() {
		c.woke, c.wokeAs = c.triedLogin, told.PrivateNodeKey.Public()
	}

	if c.onTold != nil {
		c.onTold()
	}

	if c.silent {
		return nil
	}

	// Direct lacks Auto's post-login update loop; streams are read-only.
	return c.report(ctx)
}

// logged takes line, which the client logged, for its registrations. The caller holds the
// client's lock.
func (c *TestClient) logged(line string) {
	n := len(c.registers)
	c.registers, _ = testcapture.AppendRegisterLine(c.registers, line)

	if len(c.registers) > n && c.server.onRegister != nil {
		c.server.onRegister(c, c.registers[n])
	}
}

// errLoginStartedOver is a login the server answered with a new auth URL
// once approve had completed it.
var errLoginStartedOver = errors.New("the login was answered with a new auth URL")

// errNotApproved is with it if the approval failed as well.
var errNotApproved = errors.New("the approval failed")

// waitLogin waits on the auth URL while approve completes the login it names.
func (c *TestClient) waitLogin(
	ctx context.Context,
	url string,
	approve func(string) error,
) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	done := make(chan error, 1)

	go func() {
		done <- c.waitLoginURL(ctx, url)
	}()

	// The URL ends in the auth ID: /register/<id>.
	err := approve(path.Base(url))
	if err != nil {
		// A follow-up the server already told to start over is why the
		// approval found no login.
		cancel()

		ferr := <-done
		if errors.Is(ferr, errLoginStartedOver) {
			return fmt.Errorf("%w, and %w: %w", ferr, errNotApproved, err)
		}

		return err
	}

	err = <-done
	if err != nil && (strings.Contains(err.Error(), errOtherMachine) ||
		strings.Contains(err.Error(), errTagsRefused)) {
		// It asked while another device had its node key, or before anyone answered a
		// login that expiry off could not finish for its tags. As after every error,
		// tailscaled asks again, and the approval has given it the key.
		err = c.waitLoginURL(ctx, url)
	}

	return err
}

// errOtherMachine is how the server refuses a node key of another device's node.
const errOtherMachine = "node exists with a different machine key"

// errTagsRefused is how the server refuses tags that a login may not have.
const errTagsRefused = "are invalid or not permitted"

// waitLoginURL asks once how the login at url ended.
func (c *TestClient) waitLoginURL(ctx context.Context, url string) error {
	next, err := c.direct.WaitLoginURL(ctx, url)
	if c.onFollowup != nil {
		c.onFollowup()
	}

	if err == nil && next != "" {
		// The server told the client to start over: it is not logged in.
		err = fmt.Errorf("%w: %q", errLoginStartedOver, next)
	}

	return err
}

// RegisterAttempts returns the client's /machine/register exchanges as
// tailscaled logs them, with each failed login as its own entry; see
// [testcapture.AppendRegisterLine]. Node keys are short forms, not labels.
func (c *TestClient) RegisterAttempts() []testcapture.RegisterAttempt {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return slices.Clone(c.registers)
}

// startPoll begins the long-poll [tailcfg.MapRequest] loop.
func (c *TestClient) startPoll(tb testing.TB) {
	tb.Helper()

	c.startPollLoop()
}

// startPollLoop creates a fresh poll context and launches the background
// [controlclient.Direct.PollNetMap] goroutine, which blocks until the
// context is cancelled or the server closes the connection.
func (c *TestClient) startPollLoop() {
	c.pollCtx, c.pollCancel = context.WithCancel(context.Background())
	c.pollDone = make(chan struct{})

	c.mu.Lock()
	c.streams++
	c.streamMaps = 0
	c.pollErr = nil
	c.stamped = false
	c.mu.Unlock()

	go func() {
		defer close(c.pollDone)

		var updater controlclient.NetmapUpdater = c
		if c.deltaUpdates {
			updater = deltaRecorder{c}
		}

		err := c.direct.PollNetMap(c.pollCtx, updater)

		c.mu.Lock()
		c.pollErr = err
		c.mu.Unlock()
	}()
}

// resetNetmapState clears the cached netmap and drains any pending
// updates from a previous session so that convergence waits observe
// only the new session's maps.
func (c *TestClient) resetNetmapState() {
	c.mu.Lock()
	c.netmap = nil
	c.mu.Unlock()

	for {
		select {
		case <-c.updates:
		default:
			return
		}
	}
}

// UpdateFullNetmap implements [controlclient.NetmapUpdater].
// Called by [controlclient.Direct] when a new [netmap.NetworkMap] is received.
func (c *TestClient) UpdateFullNetmap(nm *netmap.NetworkMap) {
	c.mu.Lock()
	c.netmap = nm

	// A rebuild of a response whose filter was installed in place stands
	// for it: one netmap per response.
	if c.filterHeld {
		c.filterHeld = false

		if !c.noHistory && len(c.history) > 0 {
			c.history[len(c.history)-1] = nm
		}
	} else {
		c.updatesReceived++
		c.streamMaps++

		if !c.noHistory {
			c.history = append(c.history, nm)
		}
	}

	// A client built without TryNewClient has no firstMap.
	if c.updatesReceived == 1 && c.firstMap != nil {
		select {
		case <-c.firstMap:
		default:
			close(c.firstMap)
		}
	}

	// Removals sent ahead of their batch carry no ControlTime, so a rebuild
	// with none before it is a response too.
	// shortcut: one right after a response a delta client applied in place
	// goes uncounted; count at the decoder if headscale sends one alone.
	if !c.stamped {
		c.frames++
	}

	c.stamped = false
	c.mu.Unlock()

	// Non-blocking send to the updates channel.
	select {
	case c.updates <- nm:
	default:
	}
}

// deltaRecorder is the [controlclient.NetmapUpdater] of a [WithDeltaUpdates]
// client. Like tailscaled it takes packet filter and user profile updates
// narrowly, which lets [controlclient.Direct] try the delta path. It
// records removals and last seen times and declines the mutations, so the
// full netmap is still delivered and the client's peer state stays exact.
type deltaRecorder struct{ *TestClient }

// UpdatePacketFilter installs the filter in the netmap the client holds,
// as tailscaled's backend does: a response carrying only a filter builds
// no full netmap. The netmap it makes counts as one, in
// [TestClient.UpdateCount] and [TestClient.History], unless the response
// goes on to a full rebuild, which takes its place.
func (d deltaRecorder) UpdatePacketFilter(
	rules views.Slice[tailcfg.FilterRule],
	matches []filter.Match,
) bool {
	d.mu.Lock()

	nm := d.netmap
	if nm != nil {
		held := *nm
		held.PacketFilterRules, held.PacketFilter = rules, matches
		nm = &held
		d.netmap = nm
		d.updatesReceived++
		d.streamMaps++
		d.filterHeld = true

		if !d.noHistory {
			d.history = append(d.history, nm)
		}
	}
	d.mu.Unlock()

	if nm != nil {
		select {
		case d.updates <- nm:
		default:
		}
	}

	return true
}

func (d deltaRecorder) UpdateUserProfiles(
	map[tailcfg.UserID]tailcfg.UserProfileView,
) bool {
	return true
}

func (d deltaRecorder) UpdateNetmapDelta(muts []netmap.NodeMutation) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, m := range muts {
		switch m := m.(type) {
		case netmap.NodeMutationRemove:
			d.deltaRemoved = append(d.deltaRemoved, m.NodeIDBeingMutated())
		case netmap.NodeMutationLastSeen:
			d.deltaSeen = append(d.deltaSeen, m.LastSeen)
		}
	}

	return false
}

// DeltaLastSeen returns the last seen times that arrived in a response the
// client could apply incrementally; see [WithDeltaUpdates].
func (c *TestClient) DeltaLastSeen() []time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return slices.Clone(c.deltaSeen)
}

// DeltaRemovedPeers returns the peers whose removal arrived in a response
// the client could apply incrementally; see [WithDeltaUpdates].
func (c *TestClient) DeltaRemovedPeers() []tailcfg.NodeID {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return slices.Clone(c.deltaRemoved)
}

// cleanup releases all resources.
func (c *TestClient) cleanup() {
	c.endFollowup()

	if c.pollCancel != nil {
		c.pollCancel()
	}

	if c.pollDone != nil {
		// Wait for PollNetMap to exit, but don't hang.
		select {
		case <-c.pollDone:
		case <-time.After(5 * time.Second):
		}
	}

	if c.direct != nil {
		c.direct.Close()
	}

	if c.dialer != nil {
		c.dialer.Close()
	}

	if c.bus != nil {
		c.bus.Close()
	}
}

// --- Lifecycle methods ---

// Disconnect cancels the long-poll context and a follow-up that waits,
// simulating a clean client disconnect.
func (c *TestClient) Disconnect(tb testing.TB) {
	tb.Helper()

	c.endFollowup()

	if c.pollCancel != nil {
		c.pollCancel()
		<-c.pollDone
	}
}

// PollErr is why the last map session ended, nil while it runs.
func (c *TestClient) PollErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.pollErr
}

// Polling reports whether the client's long-poll session is running: a
// client that disconnected, or went down, holds the netmap it last got.
func (c *TestClient) Polling() bool {
	if c.pollDone == nil {
		return false
	}

	select {
	case <-c.pollDone:
		return false
	default:
		return true
	}
}

// Reconnect registers and starts a new long-poll session.
// Call [TestClient.Disconnect] first, or this will disconnect automatically.
func (c *TestClient) Reconnect(tb testing.TB) {
	tb.Helper()

	// Cancel any existing poll.
	if c.pollCancel != nil {
		c.pollCancel()

		select {
		case <-c.pollDone:
		case <-time.After(5 * time.Second):
			tb.Fatalf("servertest: Reconnect(%s): old poll did not exit", c.Name)
		}
	}

	// Clear stale netmap data and drain pending updates so that callers
	// like [TestClient.WaitForPeers] actually wait for the new session's
	// map instead of returning immediately based on the old session's
	// cached state.
	c.resetNetmapState()

	// Re-register and start polling again.
	c.register(tb)

	c.startPoll(tb)
}

// LogoutAndDisconnect sends a logout [tailcfg.RegisterRequest] (expiry in
// the past) and tears down the long-poll session, mirroring what
// tailscaled does on `tailscale logout`. The server marks the node
// expired; the poll teardown then triggers the server's disconnect
// grace period, after which the node goes offline.
//
// Safe to call from non-test goroutines: errors are returned, not
// fataled, so many clients can log out concurrently.
func (c *TestClient) LogoutAndDisconnect(ctx context.Context) error {
	c.endFollowup()

	err := c.direct.TryLogout(ctx)

	// Refused or not, a client has forgotten its key by now and ends its stream.
	if c.pollCancel != nil {
		c.pollCancel()

		select {
		case <-c.pollDone:
		case <-ctx.Done():
			return fmt.Errorf(
				"servertest: LogoutAndDisconnect(%s): poll did not exit: %w",
				c.Name,
				ctx.Err(),
			)
		}
	}

	if err != nil {
		return fmt.Errorf("servertest: TryLogout(%s): %w", c.Name, err)
	}

	return nil
}

// ReloginAndPoll logs the client back in after [TestClient.LogoutAndDisconnect]
// and starts a fresh long-poll session. [controlclient.Direct.TryLogout] cleared
// the persisted node key, so this generates a new NodeKey and re-registers with
// the same pre-auth key and machine key — the same shape as a real client
// running `tailscale up --authkey=...` after a logout.
//
// Safe to call from non-test goroutines.
func (c *TestClient) ReloginAndPoll(ctx context.Context) error {
	url, err := c.direct.TryLogin(ctx, controlclient.LoginDefault)
	if err != nil {
		return fmt.Errorf("servertest: TryLogin(%s): %w", c.Name, err)
	}

	if url != "" {
		//nolint:err113
		return fmt.Errorf(
			"servertest: TryLogin(%s): unexpected auth URL %q (expected auto-auth with preauth key)",
			c.Name,
			url,
		)
	}

	err = c.direct.SendUpdate(ctx)
	if err != nil {
		return fmt.Errorf("servertest: SendUpdate(%s): %w", c.Name, err)
	}

	c.resetNetmapState()
	c.startPollLoop()

	return nil
}

// Relogin logs the client in again with authKey, as tailscaled does for
// `tailscale up --auth-key` (force: `--force-reauth`): see [TestClient.Login],
// with the current login. The first request presents the current node key
// unless force rotates it. hi replaces the Hostinfo, so routes can be
// restated.
//
// Safe to call from non-test goroutines.
func (c *TestClient) Relogin(
	ctx context.Context,
	authKey string,
	force bool,
	hi *tailcfg.Hostinfo,
) error {
	flags := controlclient.LoginDefault
	if force {
		flags = controlclient.LoginInteractive
	}

	return c.Login(ctx, c.Persist(), authKey, flags, hi, nil)
}

// Login logs the machine in from p, as LocalBackend.Start does: a new
// [controlclient.Direct] keeps the machine key and presents p's node key,
// unless flags ask for a new one. p is the current login ([TestClient.Persist])
// for a relogin or restart, another profile's for a profile switch, and
// empty for a new profile. With approve set and no authKey the login is
// interactive, see [WithInteractiveLogin]. The poll restarts once the login
// succeeds; after a failed one the client does not poll.
//
// Safe to call from non-test goroutines.
func (c *TestClient) Login(
	ctx context.Context,
	p persist.Persist,
	authKey string,
	flags controlclient.LoginFlags,
	hi *tailcfg.Hostinfo,
	approve func(authID string) error,
) error {
	return c.login(ctx, p, authKey, flags, hi, approve, true)
}

// login is [TestClient.Login]; without poll the client is gone once it
// registered, as a daemon stopped before its first map request.
func (c *TestClient) login(
	ctx context.Context,
	p persist.Persist,
	authKey string,
	flags controlclient.LoginFlags,
	hi *tailcfg.Hostinfo,
	approve func(authID string) error,
	poll bool,
) error {
	c.endFollowup()

	if c.pollCancel != nil {
		c.pollCancel()

		select {
		case <-c.pollDone:
		case <-ctx.Done():
			return fmt.Errorf(
				"servertest: Login(%s): poll did not exit: %w",
				c.Name,
				ctx.Err(),
			)
		}
	}

	direct, err := c.newDirect(p, authKey, hi)
	if err != nil {
		return fmt.Errorf("servertest: Login(%s): NewDirect: %w", c.Name, err)
	}

	c.direct.Close()
	c.direct = direct
	c.authKey = authKey

	err = c.tryLogin(ctx, flags, approve)
	if err != nil {
		return fmt.Errorf("servertest: Login(%s): %w", c.Name, err)
	}

	c.resetNetmapState()

	if poll {
		c.startPollLoop()
	}

	return nil
}

// Restart logs the machine in again with a new disco key and no auth key,
// as a restarted tailscaled does: its login is kept, its disco key is not.
//
// Safe to call from non-test goroutines.
func (c *TestClient) Restart(ctx context.Context, hi *tailcfg.Hostinfo) error {
	return c.RestartWithKey(ctx, "", hi)
}

// RestartOn is [TestClient.Restart] for a client whose saved login is not the
// one it last used: tailscaled saves no profile that never logged in.
//
// Safe to call from non-test goroutines.
func (c *TestClient) RestartOn(
	ctx context.Context,
	login persist.Persist,
	hi *tailcfg.Hostinfo,
) error {
	c.discoKey = key.NewDisco().Public()

	return c.Login(ctx, login, "", controlclient.LoginDefault, hi, nil)
}

// RestartWithKey is [TestClient.Restart] for a client that hands authKey to
// its backend on every start, as a tsnet program does with TS_AUTHKEY: the
// key goes out under the node key the client already has.
//
// Safe to call from non-test goroutines.
func (c *TestClient) RestartWithKey(
	ctx context.Context,
	authKey string,
	hi *tailcfg.Hostinfo,
) error {
	c.discoKey = key.NewDisco().Public()

	return c.Login(ctx, c.Persist(), authKey, controlclient.LoginDefault, hi, nil)
}

// RotateDisco gives the client a new disco key and reports it, then logs in
// again and restarts the map poll on the same [controlclient.Direct], as
// `tailscale debug rotate-disco-key` does by restarting the backend. An auth
// URL is not approved: its follow-up waits, as tailscaled's does, while the
// poll goes on under the current node key.
//
// Safe to call from non-test goroutines.
func (c *TestClient) RotateDisco(ctx context.Context) error {
	c.discoKey = key.NewDisco().Public()
	c.direct.SetDiscoPublicKey(c.discoKey)

	err := c.direct.SendUpdate(ctx)
	if err != nil {
		return fmt.Errorf("servertest: RotateDisco(%s): %w", c.Name, err)
	}

	url, err := c.direct.TryLogin(ctx, controlclient.LoginDefault|c.loginFlags)
	if err != nil {
		return fmt.Errorf("servertest: RotateDisco(%s): %w", c.Name, err)
	}

	if url != "" {
		// The follow-up outlives this call, as tailscaled's outlives the CLI.
		c.followUp(ctx, url)
	}

	return c.RestartPoll(ctx)
}

// SetExpirySooner asks the server to expire the node's key at expiry, as
// `tailscale debug set-expire` does. A refusal is recorded in
// [TestClient.RegisterAttempts], as a failed login is.
//
// Safe to call from non-test goroutines.
func (c *TestClient) SetExpirySooner(ctx context.Context, expiry time.Time) error {
	err := c.asksExpiry(ctx, expiry)
	if err != nil {
		c.mu.Lock()
		c.registers = append(c.registers, testcapture.RegisterAttempt{Err: err.Error()})
		c.mu.Unlock()
	}

	return err
}

// asksExpiry sends the request of [TestClient.SetExpirySooner].
func (c *TestClient) asksExpiry(ctx context.Context, expiry time.Time) error {
	wants := func(t time.Time) {
		c.mu.Lock()
		defer c.mu.Unlock()

		c.wantsExpiry = t
	}

	wants(expiry)
	defer wants(time.Time{})

	return c.direct.SetExpirySooner(ctx, expiry)
}

// says has the client say hi of itself from now on.
func (c *TestClient) says(hi *tailcfg.Hostinfo) {
	c.mu.Lock()
	c.saysOfItself = hi
	c.mu.Unlock()

	c.direct.SetHostinfo(hi)
}

// Persist returns the client's current login: its node keys and user.
func (c *TestClient) Persist() persist.Persist {
	if v := c.direct.GetPersist(); v.Valid() {
		return *v.AsStruct()
	}

	return persist.Persist{}
}

// RestartPoll tears down the current long-poll session and immediately
// starts a new one without re-registering, the way tailscaled restarts
// its map poll on state-machine transitions (pause/unpause around
// login). The node key is unchanged; the server sees a rapid
// disconnect/reconnect.
//
// Safe to call from non-test goroutines.
func (c *TestClient) RestartPoll(ctx context.Context) error {
	if c.pollCancel != nil {
		c.pollCancel()

		select {
		case <-c.pollDone:
		case <-ctx.Done():
			return fmt.Errorf(
				"servertest: RestartPoll(%s): old poll did not exit: %w",
				c.Name,
				ctx.Err(),
			)
		}
	}

	c.startPollLoop()

	return nil
}

// AwaitStream returns once the map session that began last got its first map, or ended.
//
// Safe to call from non-test goroutines.
func (c *TestClient) AwaitStream(ctx context.Context) error {
	for {
		if _, got := c.Stream(); got > 0 {
			return nil
		}

		select {
		case <-c.updates:
		case <-c.pollDone:
			return nil
		case <-ctx.Done():
			return fmt.Errorf("servertest: AwaitStream(%s): %w", c.Name, ctx.Err())
		}
	}
}

// ReconnectAfter disconnects, waits for d, then reconnects.
// The timer works correctly with testing/synctest for
// time-controlled tests.
func (c *TestClient) ReconnectAfter(tb testing.TB, d time.Duration) {
	tb.Helper()
	c.Disconnect(tb)

	timer := time.NewTimer(d)
	defer timer.Stop()

	<-timer.C
	c.Reconnect(tb)
}

// --- State accessors ---

// Netmap returns the latest [netmap.NetworkMap], or nil if none received yet.
func (c *TestClient) Netmap() *netmap.NetworkMap {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return c.netmap
}

// WaitForPeers blocks until the client sees at least n peers,
// or until timeout expires.
func (c *TestClient) WaitForPeers(tb testing.TB, n int, timeout time.Duration) {
	tb.Helper()

	c.waitForPeers(tb, n, timeout, "WaitForPeers", func(got int) bool { return got >= n })
}

// waitForPeers blocks until match reports the current peer count
// satisfies the caller's predicate, or until timeout expires. op
// names the caller for the timeout failure message.
func (c *TestClient) waitForPeers(
	tb testing.TB,
	n int,
	timeout time.Duration,
	op string,
	match func(got int) bool,
) {
	tb.Helper()

	deadline := time.After(timeout)

	for {
		if nm := c.Netmap(); nm != nil && match(len(nm.Peers)) {
			return
		}

		select {
		case <-c.updates:
			// Check again.
		case <-deadline:
			nm := c.Netmap()

			got := 0
			if nm != nil {
				got = len(nm.Peers)
			}

			tb.Fatalf(
				"servertest: %s(%s, %d): timeout after %v (got %d peers)",
				op,
				c.Name,
				n,
				timeout,
				got,
			)
		}
	}
}

// WaitForUpdate blocks until the next netmap update arrives or timeout.
func (c *TestClient) WaitForUpdate(
	tb testing.TB,
	timeout time.Duration,
) *netmap.NetworkMap {
	tb.Helper()

	select {
	case nm := <-c.updates:
		return nm
	case <-time.After(timeout):
		tb.Fatalf("servertest: WaitForUpdate(%s): timeout after %v", c.Name, timeout)

		return nil
	}
}

// Peers returns the current peer list, or nil.
func (c *TestClient) Peers() []tailcfg.NodeView {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.netmap == nil {
		return nil
	}

	return c.netmap.Peers
}

// PeerByName finds a peer by hostname. Returns the peer and true
// if found, zero value and false otherwise.
func (c *TestClient) PeerByName(hostname string) (tailcfg.NodeView, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.netmap == nil {
		return tailcfg.NodeView{}, false
	}

	for _, p := range c.netmap.Peers {
		hi := p.Hostinfo()
		if hi.Valid() && hi.Hostname() == hostname {
			return p, true
		}
	}

	return tailcfg.NodeView{}, false
}

// PeerNames returns the hostnames of all current peers.
func (c *TestClient) PeerNames() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.netmap == nil {
		return nil
	}

	names := make([]string, 0, len(c.netmap.Peers))
	for _, p := range c.netmap.Peers {
		hi := p.Hostinfo()
		if hi.Valid() {
			names = append(names, hi.Hostname())
		}
	}

	return names
}

// UpdateCount returns the total number of netmaps received: full netmap
// updates, and the filters a [WithDeltaUpdates] client installs in place.
func (c *TestClient) UpdateCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return c.updatesReceived
}

// Frames returns how many map responses other than keep-alives the client
// has been sent: each one with a ControlTime, and each netmap rebuild from
// one without. Unlike [TestClient.UpdateCount] it also counts responses that
// a [WithDeltaUpdates] client applies without rebuilding its netmap.
func (c *TestClient) Frames() int {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return c.frames
}

// Stream returns how many map streams the client has opened, then how many
// netmaps the current one delivered. [TestClient.Netmap] outlives a stream,
// so only this tells a new stream that was answered from one that was not.
func (c *TestClient) Stream() (int, int) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return c.streams, c.streamMaps
}

// History returns the retained [netmap.NetworkMap] snapshots in order.
// It is empty when [WithoutNetmapHistory] is set.
func (c *TestClient) History() []*netmap.NetworkMap {
	c.mu.RLock()
	defer c.mu.RUnlock()

	out := make([]*netmap.NetworkMap, len(c.history))
	copy(out, c.history)

	return out
}

// SelfName returns the self node's hostname from the latest netmap.
func (c *TestClient) SelfName() string {
	nm := c.Netmap()
	if nm == nil || !nm.SelfNode.Valid() {
		return ""
	}

	return nm.SelfNode.Hostinfo().Hostname()
}

// WaitForPeerCount blocks until the client sees exactly n peers.
func (c *TestClient) WaitForPeerCount(tb testing.TB, n int, timeout time.Duration) {
	tb.Helper()

	c.waitForPeers(
		tb,
		n,
		timeout,
		"WaitForPeerCount",
		func(got int) bool { return got == n },
	)
}

// WaitForCondition blocks until condFn returns true on the latest
// netmap, or until timeout expires. This is useful for waiting for
// specific state changes (e.g., peer going offline).
func (c *TestClient) WaitForCondition(
	tb testing.TB,
	desc string,
	timeout time.Duration,
	condFn func(*netmap.NetworkMap) bool,
) {
	tb.Helper()

	deadline := time.After(timeout)

	for {
		if nm := c.Netmap(); nm != nil && condFn(nm) {
			return
		}

		select {
		case <-c.updates:
			// Check again.
		case <-deadline:
			tb.Fatalf(
				"servertest: WaitForCondition(%s, %q): timeout after %v",
				c.Name,
				desc,
				timeout,
			)
		}
	}
}

// MachineKey is the client's machine key, which identifies its nodes across
// logins.
func (c *TestClient) MachineKey() key.MachinePublic {
	return c.machineKey.Public()
}

// Direct returns the underlying [controlclient.Direct] for
// advanced operations like [controlclient.Direct.SetHostinfo] or SendUpdate.
func (c *TestClient) Direct() *controlclient.Direct {
	return c.direct
}

// SSHAction is the SSH check action the node's tailscaled is given for a
// connection src→dst as localUser, polled over the client's real Noise
// connection, as tailssh does. An empty authID is the initial poll the
// client makes; a non-empty one is the follow-up it parks on. The poll
// blocks until the verdict is in, as the client's does.
func (c *TestClient) SSHAction(
	ctx context.Context,
	srcID, dstID types.NodeID,
	localUser, authID string,
) (*tailcfg.SSHAction, error) {
	u := fmt.Sprintf(
		"%s/machine/ssh/action/%d/to/%d?local_user=%s",
		c.server.URL,
		srcID,
		dstID,
		url.QueryEscape(localUser),
	)
	if authID != "" {
		u += "&auth_id=" + authID
	}

	// Noise requests are addressed with the https scheme; the control
	// client routes them over the established Noise connection.
	u = strings.Replace(u, "http://", "https://", 1)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}

	resp, err := c.direct.DoNoiseRequest(req)
	if err != nil {
		return nil, err
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(resp.Body)

		//nolint:err113
		return nil, fmt.Errorf(
			"servertest: SSHAction(%s): %d: %s",
			c.Name,
			resp.StatusCode,
			bytes.TrimSpace(msg),
		)
	}

	var action tailcfg.SSHAction

	err = json.NewDecoder(resp.Body).Decode(&action)
	if err != nil {
		return nil, fmt.Errorf("servertest: SSHAction(%s): %w", c.Name, err)
	}

	return &action, nil
}

// String implements [fmt.Stringer] for debug output.
func (c *TestClient) String() string {
	nm := c.Netmap()
	if nm == nil {
		return fmt.Sprintf("TestClient(%s, no netmap)", c.Name)
	}

	return fmt.Sprintf("TestClient(%s, %d peers)", c.Name, len(nm.Peers))
}
