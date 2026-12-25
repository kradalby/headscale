package cli

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/tscompat"
	"github.com/stretchr/testify/require"
)

// tailscaleKey is the API key the fake Tailscale API takes.
//
//nolint:gosec // a made-up key
const tailscaleKey = "tskey-api-kTEST-s3cretS3cret"

// withKey is the environment of a case with the key.
var withKey = []string{"TAILSCALE_API_KEY=" + tailscaleKey}

// tailnetFiles is the tailnet the fake API serves, shared with the crawl's
// tests: tscompat/crawl/testdata/api.
const tailnetFiles = "../../../tscompat/crawl/testdata/api"

// anyTailnet is the tailnet segment of a path, which the fake serves as -.
var anyTailnet = regexp.MustCompile(`^tailnet/[^/]+/`)

// fakeTailscale is the Tailscale API of tailnetFiles, in memory: a path
// plus .json or .hujson names the file; over replaces a file by its path,
// "tailnet/-/acl", or answers its status when the text is a number.
func fakeTailscale(over map[string]string) http.RoundTripper {
	return handlerTransport{fakeAPI{files: os.DirFS(tailnetFiles), over: over}}
}

type fakeAPI struct {
	files fs.FS
	over  map[string]string
}

func (f fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key, _, _ := r.BasicAuth()
	if key != tailscaleKey {
		http.Error(w, `{"message":"unauthorized"}`, http.StatusUnauthorized)

		return
	}

	p := anyTailnet.ReplaceAllString(
		strings.TrimPrefix(path.Clean(r.URL.Path), "/api/v2/"),
		"tailnet/-/",
	)

	body, ok := f.over[p]
	if ok {
		code, err := strconv.Atoi(body)
		if err == nil {
			http.Error(w, `{"message":"forced"}`, code)

			return
		}

		_, _ = w.Write([]byte(body))

		return
	}

	for _, ext := range []string{".json", ".hujson"} {
		b, err := fs.ReadFile(f.files, p+ext)
		if err == nil {
			_, _ = w.Write(b) //nolint:gosec // our own fixtures

			return
		}
	}

	http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
}

// handlerTransport answers a request with its handler, with no network.
type handlerTransport struct{ http.Handler }

func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.ServeHTTP(rec, r)

	return rec.Result(), nil
}

// tailnetSnapshot is the tailnet the fake serves, as the crawl reads it.
func tailnetSnapshot(tb testing.TB) *tscompat.Snapshot {
	tb.Helper()

	b, err := os.ReadFile("../../../tscompat/crawl/testdata/golden.json")
	require.NoError(tb, err)

	var s tscompat.Snapshot
	require.NoError(tb, json.Unmarshal(b, &s))

	return &s
}

func tailscaleSetup(tb testing.TB, f *fixture) {
	tb.Helper()

	f.tailscale = fakeTailscale(nil)

	f.vars["keyfile"] = filepath.Join(tb.TempDir(), "tskey")
	require.NoError(tb, os.WriteFile(f.vars["keyfile"], []byte(tailscaleKey+"\n"), 0o600))
}

// serving makes the fake serve over.
func serving(over map[string]string) func(testing.TB, *fixture) {
	return func(_ testing.TB, f *fixture) { f.tailscale = fakeTailscale(over) }
}

// blockingPolicy is a policy that a role autogroup blocks.
const blockingPolicy = `{"grants": [{"src": ["autogroup:admin"], "dst": ["*"], "ip": ["*"]}]}`

// verifyJSON is verify -o json of the fake's tailnet, as change leaves it.
func verifyJSON(
	change func(*tscompat.Snapshot),
) func(testing.TB, *fixture, result) string {
	return func(tb testing.TB, _ *fixture, _ result) string {
		tb.Helper()

		s := tailnetSnapshot(tb)
		change(s)

		d := config.Default()

		server, err := config.GenerateExample(&d, config.ExampleOptions{})
		require.NoError(tb, err)

		r := tscompat.Verify(s, configTree(server))

		b, err := json.MarshalIndent(
			verifyOut{Importable: !r.Blocked(), Report: r},
			"",
			"  ",
		)
		require.NoError(tb, err)

		return string(b) + "\n"
	}
}

// nothingImported checks that the server holds no user and no node.
func nothingImported(tb testing.TB, f *fixture, _ result) {
	tb.Helper()

	users, err := f.srv.State().ListAllUsers()
	require.NoError(tb, err)
	require.Empty(tb, users)
	require.Zero(tb, f.srv.State().ListNodes().Len())
}

// imported checks that the server holds the tailnet's users and nodes.
func imported(tb testing.TB, f *fixture, _ result) {
	tb.Helper()

	st := f.srv.State()

	alice, err := st.GetUserByName("alice@example.com")
	require.NoError(tb, err)
	require.Equal(tb, "alice@example.com", alice.Email)

	bob, err := st.GetUserByName("bob@example.org")
	require.NoError(tb, err)
	require.Equal(tb, "Bob", bob.DisplayName)

	// laptop is ephemeral and shared is external: they stay behind.
	nodes := st.ListNodes()
	require.Equal(tb, 1, nodes.Len())

	router := nodes.At(0)
	require.Equal(tb, "router", router.GivenName())
	require.Equal(tb, []string{"tag:router"}, router.Tags().AsSlice())
	require.Equal(tb, "100.64.0.1", router.IPv4().String())
	require.Equal(tb, "fd7a:115c:a1e0::1", router.IPv6().String())
	require.Equal(tb, "10.0.0.0/24", router.ApprovedRoutes().At(0).String())
}

// crawlCounter counts the device lists read through it: one per crawl.
type crawlCounter struct {
	http.RoundTripper

	crawls atomic.Int32
}

func (c *crawlCounter) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/devices") {
		c.crawls.Add(1)
	}

	return c.RoundTripper.RoundTrip(r)
}

func countingCrawls(_ testing.TB, f *fixture) {
	f.tailscale = &crawlCounter{RoundTripper: f.tailscale}
}

// importedFromOneCrawl is imported, of the crawl the question showed: a
// second crawl could send what nobody confirmed.
func importedFromOneCrawl(tb testing.TB, f *fixture, r result) {
	tb.Helper()

	imported(tb, f, r)

	counter, ok := f.tailscale.(*crawlCounter)
	require.True(tb, ok)
	require.Equal(tb, int32(1), counter.crawls.Load())
}

// holdingRouterIP is a node of the server at the router's address.
func holdingRouterIP(tb testing.TB, f *fixture) {
	tb.Helper()

	f.srv.CreateRegisteredNode(tb, f.srv.CreateUser(tb, "existing"), "holder")
}

var tailscaleCases = []cliCase{
	// verify
	{
		name: "verify a tailnet that imports",
		args: "tailscale verify",
		env:  withKey,
		want: verifyText,
	},
	{
		name: "a key from a file",
		args: "tailscale verify",
		env:  []string{"TAILSCALE_API_KEY=file:{keyfile}"},
		want: verifyText,
	},
	{
		name: "verify a tailnet by name, in JSON",
		args: "tailscale verify --tailnet example.com -o json",
		env:  withKey,
		// The tailnet is named in the paths the crawl could not read.
		want: verifyJSON(func(s *tscompat.Snapshot) {
			for i := range s.Unread {
				s.Unread[i].Path = strings.Replace(
					s.Unread[i].Path,
					"/-/",
					"/example.com/",
					1,
				)
			}
		}),
	},
	{
		name:   "a tailnet that blocks exits 1 after its report",
		args:   "tailscale verify -o json",
		env:    withKey,
		setup:  serving(map[string]string{"tailnet/-/acl": blockingPolicy}),
		want:   verifyJSON(func(s *tscompat.Snapshot) { s.Policy = blockingPolicy }),
		stderr: "Error: the tailnet cannot be imported: the findings that block it say what to change.\n",
		code:   1,
	},
	{
		name:   "no key",
		args:   "tailscale verify",
		stderr: "Error: set TAILSCALE_API_KEY to an API key of the tailnet, or to file:<path> of a file that holds one.\n",
		code:   1,
	},
	{
		name:   "an empty URL is not Tailscale's",
		args:   "tailscale verify --api-url=",
		env:    withKey,
		stderr: "Error: --api-url names no server: give it as https://host, without a user, ? and #.\n",
		code:   1,
	},
	{
		name:   "a key Tailscale does not take",
		args:   "tailscale verify",
		env:    []string{"TAILSCALE_API_KEY=tskey-api-kOTHER-wrongwrong"},
		stderr: "Error: the Tailscale API did not accept the API key in TAILSCALE_API_KEY: it is wrong, expired or revoked.\n",
		code:   1,
	},
	{
		name:   "a key on the command line is refused, and not shown",
		args:   "tailscale verify --tailnet " + tailscaleKey,
		env:    withKey,
		stderr: "Error: --tailnet takes no credential: tskey-api-*** is not sent.\n",
		code:   1,
	},
	{
		name:  "a list the key may not read",
		args:  "tailscale verify",
		env:   withKey,
		setup: serving(map[string]string{"tailnet/-/devices": "403"}),
		stderr: "Error: the Tailscale API at https://api.tailscale.com answered GET " +
			"/tailnet/-/devices?fields=all with 403 Forbidden. " +
			"The key needs to read devices, users and the policy file.\n",
		code: 1,
	},
	{
		name:  "a tailnet without a policy",
		args:  "tailscale verify",
		env:   withKey,
		setup: serving(map[string]string{"tailnet/-/acl": " "}),
		stderr: "Error: the tailnet at https://api.tailscale.com has no policy; an import " +
			"would leave this server's in force. Give it the policy it should have first.\n",
		code: 1,
	},

	// import
	{
		name:   "a dry run writes nothing",
		args:   "tailscale import --dry-run",
		env:    withKey,
		stdout: "The import is valid for this server, and would create 2 users, the policy and 1 node. Nothing was changed.\n",
		stderr: importWarnings,
		check:  nothingImported,
	},
	{
		name:     "import asks first",
		args:     "tailscale import",
		env:      withKey,
		terminal: true,
		stdin:    "y\n",
		stdout:   importDone,
		stderr:   importWarnings + "Import 2 users, the policy and 1 node?\n  router\n[y/N] ",
		setup:    countingCrawls,
		check:    importedFromOneCrawl,
	},
	{
		name:     "an import not confirmed writes nothing",
		args:     "tailscale import",
		env:      withKey,
		terminal: true,
		stdin:    "n\n",
		stderr:   importWarnings + "Import 2 users, the policy and 1 node?\n  router\n[y/N] Aborted.\n",
		code:     1,
		check:    nothingImported,
	},
	{
		name:   "--force prints the server's answer",
		args:   "tailscale import --force -o json",
		env:    withKey,
		stderr: importWarnings,
		want:   answer("/api/headscale/v0/import"),
		check:  imported,
	},
	{
		name:   "a tailnet that blocks is not imported",
		args:   "tailscale import --force",
		env:    withKey,
		setup:  serving(map[string]string{"tailnet/-/acl": blockingPolicy}),
		stderr: importBlocked,
		code:   1,
		check:  nothingImported,
	},
	{
		name:   "a refusal of the server names the device",
		args:   "tailscale import --force",
		env:    withKey,
		setup:  holdingRouterIP,
		stderr: importWarnings + importRefused,
		code:   1,
	},
}

func TestTailscale(t *testing.T) {
	t.Parallel()

	runCases(t, tailscaleSetup, tailscaleCases)
}

// verifyText is verify of the fake's tailnet, as a person reads it: the
// checklist of testdata/tailscale-verify.golden.
func verifyText(tb testing.TB, _ *fixture, _ result) string {
	tb.Helper()

	b, err := os.ReadFile("testdata/tailscale-verify.golden")
	require.NoError(tb, err)

	return string(b)
}

// importWarnings is what an import of the fake's tailnet leaves out or
// leaves to the admin.
const importWarnings = `warning: by-hand: Tagged devices with key expiry (device router). A login with a tagged auth key turns key expiry off, as on Tailscale. Once the device is back, set it again: ` + "`headscale nodes set <node> --expiry <time>`" + `.
warning: lost: Ephemeral devices (device laptop). Headscale deletes an ephemeral node that is not connected; enrol it again with an ephemeral auth key.
warning: lost: Custom posture attributes (device router). Headscale stores no posture attributes.
warning: lost: Devices shared in from other tailnets (device shared). Headscale has one tailnet and no sharing: the device stays in its own tailnet.
warning: lost: User roles (user alice@example.com, user bob@example.org). Headscale has no roles: every user is a member.
warning: lost: Users shared in from other tailnets (user carol@example.net). Headscale has no sharing.
warning: by-hand: MagicDNS (dns.magic_dns: true, the server has false). With MagicDNS on, choose a base domain too.
warning: lost: Tailnet DNS name (device router). Headscale cannot serve ts.net: every MagicDNS name changes to the base domain, and HTTPS certificates are issued again.
warning: by-hand: Global nameservers (dns.nameservers.global: ["192.0.2.53","2001:db8::53"], the server has []).
warning: by-hand: Override local DNS (dns.override_local_dns: true, the server has false). Off, the global nameservers are only a fallback.
warning: lost: Nameservers used with an exit node (dns: configuration useWithExitNode). Headscale has no such setting; a node using an exit node resolves through it.
warning: by-hand: Split DNS (dns.nameservers.split: {"corp.example.com":["192.0.2.54"],"empty.example.com":[]}, the server has {}).
warning: by-hand: Split DNS domain without nameservers (dns: splitDns). Unverified: Headscale was not checked to keep a domain with no nameservers.
warning: by-hand: Search domains (dns.search_domains: ["corp.example.com"], the server has []).
warning: by-hand: Device approval (node.device_approval: true, the server has false).
warning: by-hand: Key expiry (node.expiry: 4320h, the server has 0s). Set it before the import: a device with key expiry on and no date gets one from it then. A user's login with a new node key takes its date from it when neither the client nor the identity provider gives one; 0s is never.
warning: by-hand: HTTPS certificates (settings: httpsEnabled: true). Needs a public base domain and a DNS-01 provider; ts.net certificates do not carry over.
warning: lost: Joining other tailnets (settings: usersRoleAllowedToJoinExternalTailnets: admin). Headscale has one tailnet.
warning: by-hand: Auth keys (key kDDDDDDDD11CNTRL: headscale auth keys create bob@example.org --reusable --ephemeral --expiry 90d --description 'ci runners'). Make each key again and give it to whatever enrols devices with it. Its tags must be in the policy. A description over 50 characters is cut.
warning: by-hand: API access tokens (key kAAAAAAAA11CNTRL: headscale api keys create --user alice@example.com --expiry 90d). Make each key again. Headscale API keys reach the whole API; they are not scoped to their user.
warning: by-hand: OAuth clients (key kCCCCCCCC11CNTRL: headscale api oauth-clients create devices:core --tags tag:router --description operator). Make each client that has a scope Headscale knows again and give its secret to the tools that use it. Its tags must be in the policy. A description over 50 characters is cut.
warning: lost: Webhooks (webhooks: 1). Headscale sends no webhooks.
warning: lost: Log streaming (log streams: 1). Headscale streams no audit or flow logs.
warning: not read, so not checked: /tailnet/-/logging/network/stream (404).
`

const importDone = `Imported 2 users, the policy and 1 node.
Point each client at this server with an auth key of its owner, or a tagged auth key for a tagged node.
`

const importBlocked = `Error: the tailnet cannot be imported; tailscale verify shows all it found:
  Role autogroups (policy: grants[0].src[0]: autogroup:admin): Headscale has no roles: name the users or a group instead.
  Headscale refuses the policy (policy: autogroup not supported for ACL sources: "autogroup:admin", can be [autogroup:member autogroup:tagged autogroup:danger-all]): Headscale's policy check refuses the policy; fix each place it names.
`

const importRefused = `Error: the server refused the import; it wrote nothing:
  device router: ipv4 100.64.0.1 is held by another node: Node 1 (holder)
  device router: ipv6 fd7a:115c:a1e0::1 is held by another node: Node 1 (holder)
`

// plusLogin is a tailnet of one user whose login is an email and no
// Headscale user name, with a device, and a policy that names the login.
var plusLogin = map[string]string{
	"tailnet/-/users": `{"users": [{"id": "uDDDDDDDD11CNTRL",
		"loginName": "dave+ops@example.com", "displayName": "Dave", "type": "member",
		"role": "member", "status": "active"}]}`,
	"tailnet/-/devices": `{"devices": [{"id": "1004", "nodeId": "nDDDDDDDD11CNTRL",
		"name": "phone.tail1234.ts.net", "hostname": "phone",
		"addresses": ["100.64.0.4", "fd7a:115c:a1e0::4"],
		"user": "dave+ops@example.com", "authorized": true,
		"machineKey": "mkey:8888888888888888888888888888888888888888888888888888888888888888",
		"nodeKey": "nodekey:9999999999999999999999999999999999999999999999999999999999999999"}]}`,
	"device/1004/attributes": `{"attributes": {}}`,
	"tailnet/-/acl": `{
		"grants": [{"src": ["dave+ops@example.com"], "dst": ["*"], "ip": ["*"]}],
		"tests": [{"src": "dave+ops@example.com", "accept": ["100.64.0.4:22"]}],
	}`,
}

// TestTailscaleImportPlusLogin: a login Headscale cannot take as a name is
// imported under a name of its own, owns its node, and is the user the
// policy finds by the login, which the policy's own test holds.
func TestTailscaleImportPlusLogin(t *testing.T) {
	t.Parallel()

	f := newFixture(t, false)
	tailscaleSetup(t, f)
	serving(plusLogin)(t, f)

	r := f.run(t, cliCase{args: "tailscale import --force", env: withKey})
	require.Zero(t, r.code, r.stderr)

	st := f.srv.State()

	dave, err := st.GetUserByName("dave_ops@example.com")
	require.NoError(t, err)
	require.Equal(t, "dave+ops@example.com", dave.Email)

	nodes := st.ListNodes()
	require.Equal(t, 1, nodes.Len())
	require.Equal(t, dave.ID, nodes.At(0).User().ID())
	require.False(t, nodes.At(0).IsTagged())

	// The key of the import's last step names the user by the login.
	r = f.run(t, cliCase{args: "auth keys create dave+ops@example.com"})
	require.Zero(t, r.code, r.stderr)
}

// TestTailscaleKeyCommands: the commands verify prints for the keys of the
// tailnet run, as printed, on the server the tailnet was imported to, and a
// shell reads a quoted value of one back as it was.
func TestTailscaleKeyCommands(t *testing.T) {
	t.Parallel()

	f := newFixture(t, false)
	tailscaleSetup(t, f)

	r := f.run(t, cliCase{args: "tailscale import --force", env: withKey})
	require.Zero(t, r.code, r.stderr)

	// Harmless should the quoting break: the shell exits, and the test fails.
	// Headscale takes no control character, so a copy gives a space.
	const (
		description = "it's for c:\\ci\t; exit 3"
		copied      = `it's for c:\ci ; exit 3`
	)

	s := tailnetSnapshot(t)
	for i := range s.Keys {
		if s.Keys[i].Description == "ci runners" {
			s.Keys[i].Description = description
		}
	}

	ran := 0

	for _, finding := range tscompat.Verify(s, nil).Findings {
		for _, u := range finding.Uses {
			args, ok := strings.CutPrefix(place(u), u.Where+": headscale ")
			if !ok || !strings.HasPrefix(finding.ID, "key.") {
				continue
			}

			if finding.ID == "key.auth" && strings.Contains(args, "--description") {
				//nolint:gosec // the command under test, harmless if misquoted
				out, err := exec.CommandContext(
					t.Context(),
					"sh",
					"-c",
					"set -- "+args+`; while [ "$1" != --description ]; do shift; done; printf %s "$2"`,
				).Output()
				require.NoError(t, err)
				require.Equal(t, copied, string(out))
			}

			r := f.run(t, cliCase{args: args})
			require.Zero(t, r.code, "%s: %s", u.What, r.stderr)

			ran++
		}
	}

	require.Equal(t, 3, ran, "an auth key, an API key and an OAuth client")
}

// TestChecklistCode: a text of the tailnet is code on the page, whatever it
// holds.
func TestChecklistCode(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		use  tscompat.Use
		want string
	}{
		{
			tscompat.Use{Where: "device [a](https://b)"},
			"`device [a](https://b)`",
		},
		{
			tscompat.Use{Where: "key k1", What: `headscale -d '\'"\\"`},
			"`key k1`: `headscale -d '\\'\"\\\\\"`",
		},
		{
			tscompat.Use{Where: "a`b``c"},
			"```a`b``c```",
		},
		{
			tscompat.Use{Where: "`a"},
			"`` `a ``",
		},
	} {
		require.Equal(t, tt.want, placeMarkdown(tt.use))
	}
}

// TestRefusedImport: a refusal always says why, also one in a form this build
// does not know.
func TestRefusedImport(t *testing.T) {
	t.Parallel()

	refused := func(code clientv0.ProblemCode, details map[string]any) error {
		return refusedImport(
			&clientv0.ResponseError{
				Problem: &clientv0.Problem{Code: code, Details: details},
			},
			clientv0.ImportBody{},
		)
	}

	require.ErrorIs(
		t,
		refused(clientv0.ProblemCodePolicyReadOnly, map[string]any{"path": "/p"}),
		errPolicyInFile,
	)

	for _, refusals := range []any{
		"of another form",
		[]any{},
		[]any{map[string]any{}},
		[]any{map[string]any{"location": "body.users[0].name", "reason": "new"}, "x"},
	} {
		_, ok := errors.AsType[*clientv0.ResponseError](refused(
			clientv0.ProblemCodeImportRefused,
			map[string]any{"refusals": refusals},
		))
		require.True(t, ok, "%v: the server's own answer", refusals)
	}
}
