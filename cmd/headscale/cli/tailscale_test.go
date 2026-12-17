package cli

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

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

		r := tscompat.Verify(s)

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
		name:   "verify a tailnet that imports",
		args:   "tailscale verify",
		env:    withKey,
		stdout: verifyText,
	},
	{
		name:   "a key from a file",
		args:   "tailscale verify",
		env:    []string{"TAILSCALE_API_KEY=file:{keyfile}"},
		stdout: verifyText,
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

// verifyText is verify of the fake's tailnet, as a person reads it.
const verifyText = `AREA                   FEATURE                                STATUS          IMPORT   WHERE                                                   TO DO
Policy                 Grants                                 supported       carried  policy: grants                                          -
Policy                 Groups                                 supported       carried  policy: groups                                          -
Policy                 Tag owners                             supported       carried  policy: tagOwners                                       -
Policy: Tailscale SSH  Tailscale SSH rules                    supported       carried  policy: ssh                                             -
Policy: Tailscale SSH  SSH check mode                         supported       carried  policy: ssh[0].action check                             -
Policy: selectors      autogroup:member                       supported       carried  policy: ssh[0].src[0] autogroup:member                  -
Devices                Stable node IDs                        partial         lost     device router, device laptop, device shared             Headscale's stable ID is the node ID in decimal. Choose again an exit node a client picked by ID, and update API clients that keep nodeId.
Devices                Tagged devices                         supported       carried  device router                                           A tagged device that logs in again interactively loses its tags; enrol it with a tagged auth key.
Devices                Key expiry disabled                    supported       carried  device laptop                                           -
Devices                Ephemeral devices                      supported       lost     device laptop                                           Headscale deletes an ephemeral node that is not connected; enrol it again with an ephemeral auth key.
Devices                Subnet routes                          supported       carried  device router                                           -
Devices                Tailscale SSH server                   supported       carried  device router                                           -
Devices                Custom posture attributes              unsupported     lost     device router                                           Headscale stores no posture attributes.
Devices                Devices shared in from other tailnets  unsupported     lost     device shared                                           Headscale has one tailnet and no sharing: the device stays in its own tailnet.
Users                  Users                                  partial         carried  users 3                                                 Users come over by name and email; an OIDC login finds its user by issuer and subject, which Tailscale does not give, so it is not bound to them.
Users                  User roles                             unsupported     lost     user alice@example.com, user bob@example.org            Headscale has no roles: every user is a member.
Users                  Users shared in from other tailnets    unsupported     lost     user carol@example.net                                  Headscale has no sharing.
DNS                    MagicDNS                               supported       by-hand  dns: magicDNS                                           -
DNS                    Tailnet DNS name                       partial         lost     device router, device laptop, device shared             Headscale cannot serve ts.net: every MagicDNS name changes to the base domain, and HTTPS certificates are issued again.
DNS                    Global nameservers                     supported       by-hand  dns: nameservers                                        -
DNS                    Override local DNS                     supported       by-hand  dns: configuration.preferences.overrideLocalDNS         -
DNS                    Nameservers used with an exit node     unsupported     lost     dns: configuration useWithExitNode                      Headscale has no such setting; a node using an exit node resolves through it.
DNS                    Split DNS                              supported       by-hand  dns: splitDns                                           -
DNS                    Split DNS domain without nameservers   partial         by-hand  dns: splitDns                                           Unverified: Headscale was not checked to keep a domain with no nameservers.
DNS                    Search domains                         supported       by-hand  dns: searchPaths                                        -
Settings               Device approval                        supported       by-hand  settings: devicesApprovalOn true                        -
Settings               Key expiry                             supported       by-hand  settings: devicesKeyDurationDays 180                    -
Settings               HTTPS certificates                     partial         by-hand  settings: httpsEnabled true                             Needs a public base domain and a DNS-01 provider; ts.net certificates do not carry over.
Settings               Joining other tailnets                 not-applicable  lost     settings: usersRoleAllowedToJoinExternalTailnets admin  Headscale has one tailnet.
Keys                   Auth keys                              supported       by-hand  key kBBBBBBBB11CNTRL auth                               Make new keys and give them to whatever enrols devices.
Keys                   API access tokens                      partial         by-hand  key kAAAAAAAA11CNTRL api                                Headscale API keys reach the whole API; they are not scoped to one user.
Keys                   OAuth clients                          supported       by-hand  key kCCCCCCCC11CNTRL client                             Make new clients and give their secrets to the tools that use them.
Integrations           Webhooks                               unsupported     lost     webhooks 1                                              Headscale sends no webhooks.
Integrations           Log streaming                          unsupported     lost     log streams 1                                           Headscale streams no audit or flow logs.

Not read, so not checked: /tailnet/-/logging/network/stream (404).

The tailnet can be imported. What is not carried, an import leaves out or leaves to you.
`

// importWarnings is what an import of the fake's tailnet leaves out or
// leaves to the admin.
const importWarnings = `warning: lost: Stable node IDs (device router, device laptop, device shared). Headscale's stable ID is the node ID in decimal. Choose again an exit node a client picked by ID, and update API clients that keep nodeId.
warning: lost: Ephemeral devices (device laptop). Headscale deletes an ephemeral node that is not connected; enrol it again with an ephemeral auth key.
warning: lost: Custom posture attributes (device router). Headscale stores no posture attributes.
warning: lost: Devices shared in from other tailnets (device shared). Headscale has one tailnet and no sharing: the device stays in its own tailnet.
warning: lost: User roles (user alice@example.com, user bob@example.org). Headscale has no roles: every user is a member.
warning: lost: Users shared in from other tailnets (user carol@example.net). Headscale has no sharing.
warning: by-hand: MagicDNS (dns: magicDNS).
warning: lost: Tailnet DNS name (device router, device laptop, device shared). Headscale cannot serve ts.net: every MagicDNS name changes to the base domain, and HTTPS certificates are issued again.
warning: by-hand: Global nameservers (dns: nameservers).
warning: by-hand: Override local DNS (dns: configuration.preferences.overrideLocalDNS).
warning: lost: Nameservers used with an exit node (dns: configuration useWithExitNode). Headscale has no such setting; a node using an exit node resolves through it.
warning: by-hand: Split DNS (dns: splitDns).
warning: by-hand: Split DNS domain without nameservers (dns: splitDns). Unverified: Headscale was not checked to keep a domain with no nameservers.
warning: by-hand: Search domains (dns: searchPaths).
warning: by-hand: Device approval (settings: devicesApprovalOn true).
warning: by-hand: Key expiry (settings: devicesKeyDurationDays 180).
warning: by-hand: HTTPS certificates (settings: httpsEnabled true). Needs a public base domain and a DNS-01 provider; ts.net certificates do not carry over.
warning: lost: Joining other tailnets (settings: usersRoleAllowedToJoinExternalTailnets admin). Headscale has one tailnet.
warning: by-hand: Auth keys (key kBBBBBBBB11CNTRL auth). Make new keys and give them to whatever enrols devices.
warning: by-hand: API access tokens (key kAAAAAAAA11CNTRL api). Headscale API keys reach the whole API; they are not scoped to one user.
warning: by-hand: OAuth clients (key kCCCCCCCC11CNTRL client). Make new clients and give their secrets to the tools that use them.
warning: lost: Webhooks (webhooks 1). Headscale sends no webhooks.
warning: lost: Log streaming (log streams 1). Headscale streams no audit or flow logs.
warning: not read, so not checked: /tailnet/-/logging/network/stream (404).
`

const importDone = `Imported 2 users, the policy and 1 node.
Point each client at this server with an auth key of its owner, or a tagged auth key for a tagged node.
`

const importBlocked = `Error: the tailnet cannot be imported; tailscale verify shows all it found:
  Role autogroups (policy: grants[0].src[0] autogroup:admin): Headscale has no roles: name the users or a group instead.
  Headscale refuses the policy (policy autogroup not supported for ACL sources: "autogroup:admin", can be [autogroup:member autogroup:tagged autogroup:danger-all]): Headscale's policy check refuses the policy; fix each place it names.
`

const importRefused = `Error: the server refused the import; it wrote nothing:
  device router: ipv4 100.64.0.1 is held by another node: Node 1 (holder)
  device router: ipv6 fd7a:115c:a1e0::1 is held by another node: Node 1 (holder)
`
