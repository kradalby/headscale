package hscontrol

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	gocmp "github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	apiv0 "github.com/juanfont/headscale/hscontrol/api/headscale/v0"
	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/mapper"
	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
)

// TestRapidServedConfigReloads: whatever configuration the server starts
// with, and whatever the records watcher then sets, every copy it serves
// (GET /api/headscale/v0/config with and without docs, which generate
// config --running prints as sent, and /debug/config) loads, and with the
// secrets it hid set back is the configuration it started with, so it
// validates. What a copy hides is the docs': a literal secret, a URL's
// credentials, every DNS provider setting but its name and file:
// references, and in v0 the cli section.
func TestRapidServedConfigReloads(t *testing.T) {
	dirs := policymodel.MemDir(t)
	cases := 0

	rapid.Check(t, func(rt *rapid.T) {
		cases++
		dir := filepath.Join(dirs, strconv.Itoa(cases))

		err := os.Mkdir(dir, 0o700)
		if err != nil {
			rt.Fatal(err)
		}

		// Registered first, so it runs once the server has stopped: a deep
		// run keeps no case's database.
		defer os.RemoveAll(dir)

		file, drawnEnv := policymodel.ConfigSource(rt)

		// The harness owns where the server keeps its state, from either
		// source.
		var env []string

		for _, kv := range drawnEnv {
			name, val, _ := strings.Cut(kv, "=")
			switch {
			case strings.HasPrefix(name, policymodel.ConfigEnvName("database")):
			case name == policymodel.ConfigEnvName("policy.path"):
				pol, _ := file["policy"].(map[string]any)
				if pol == nil {
					pol = map[string]any{}
					file["policy"] = pol
				}

				pol["path"] = strings.Trim(val, `"`)
			default:
				env = append(env, kv)
			}
		}

		if _, ok := file["server_url"]; !ok {
			// The one key without a default.
			file["server_url"] = "https://headscale.example.com"
		}

		db, _ := file["database"].(map[string]any)
		if db == nil {
			db = map[string]any{}
			file["database"] = db
		}

		db["type"] = "sqlite"
		db["sqlite"] = map[string]any{"path": filepath.Join(dir, "db.sqlite")}

		// A policy file the drawn file names is the operator's to write.
		if pol, _ := file["policy"].(map[string]any); pol != nil && pol["path"] != nil &&
			pol["path"] != "" {
			pol["path"] = filepath.Join(dir, "policy.hujson")

			err := os.WriteFile(filepath.Join(dir, "policy.hujson"), []byte("{}"), 0o600)
			if err != nil {
				rt.Fatal(err)
			}
		}

		data, err := json.Marshal(file)
		if err != nil {
			rt.Fatal(err)
		}

		load := func() *types.Config {
			l, err := config.LoadData("config", ".json", data, env)
			if err != nil {
				rt.Skipf("the loader refuses the drawn file: %v", err)
			}

			return l.Config
		}

		cfg := load()

		err = config.Validate(cfg)
		if err != nil {
			rt.Skipf("Validate refuses the drawn file: %v", err)
		}

		// What the operator wrote, apart from what starting the server does
		// to the copy it runs with.
		want := load()

		st, err := state.NewState(t.Context(), cfg)
		if err != nil {
			rt.Fatalf("a valid configuration does not start: %v", err)
		}
		defer st.Close()

		// The records watcher runs only on a records file.
		if cfg.DNSConfig.ExtraRecordsPath != "" {
			for _, rs := range rapid.SliceOfN(configRecords(), 0, 3).Draw(rt, "watched records") {
				st.SetExtraRecords(rs)
			}
		}

		h := &Headscale{cfg: cfg, state: st, mapHub: mapper.NewHub()}

		docs := rapid.Bool().Draw(rt, "docs")
		v0 := serveConfig(
			rt,
			h.SocketHandler(),
			fmt.Sprintf("%s/config?docs=%t", apiv0.Prefix, docs),
			"",
		)
		checkServedConfig(rt, "GET /config", v0, ".yaml", want, true)

		debug := serveConfig(
			rt,
			h.debugHTTPServer().Handler,
			"/debug/config",
			"localhost",
		)
		checkServedConfig(rt, "/debug/config", debug, ".json", want, false)
	})
}

func configRecords() *rapid.Generator[[]tailcfg.DNSRecord] {
	return rapid.SliceOfN(
		rapid.Custom(func(t *rapid.T) tailcfg.DNSRecord {
			return tailcfg.DNSRecord{
				Name: rapid.SampledFrom([]string{"a.example.com", "b.example.com"}).
					Draw(t, "name"),
				Type: "A",
				Value: rapid.SampledFrom([]string{"192.0.2.1", "192.0.2.2"}).
					Draw(t, "value"),
			}
		}),
		0,
		3,
	)
}

func serveConfig(t *rapid.T, h http.Handler, path, host string) []byte {
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
	if host != "" {
		req.Host = host
		req.RemoteAddr = "127.0.0.1:1234"
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
	}

	return rec.Body.Bytes()
}

var servedConfigOpts = gocmp.Options{
	cmpopts.EquateEmpty(),
	cmpopts.EquateComparable(netip.Prefix{}),
	cmpopts.IgnoreFields(types.Config{}, "ConfigDir"),
	cmpopts.IgnoreUnexported(types.Config{}),
}

const redacted = "<redacted>"

// checkServedConfig loads a served copy, holds what it hides to the docs,
// sets that back from want, and holds the rest to want.
func checkServedConfig(
	t *rapid.T,
	what string,
	body []byte,
	ext string,
	want *types.Config,
	noCLI bool,
) {
	l, err := config.LoadData("config", ext, body, nil)
	if err != nil {
		t.Fatalf("%s does not load: %v\n%s", what, err, body)
	}

	got := l.Config
	if noCLI {
		got.CLI = want.CLI
	}

	gotFields, wantFields := types.ConfigFields(got), types.ConfigFields(want)
	for i, g := range gotFields {
		w := wantFields[i]

		hidden, ok := hiddenAs(w.Path, w.Value.Interface())
		if !ok || (noCLI && strings.HasPrefix(w.Path, "cli.")) {
			continue
		}

		if !gocmp.Equal(g.Value.Interface(), hidden, cmpopts.EquateEmpty()) {
			t.Fatalf(
				"%s: %s is %#v, the docs show %#v",
				what,
				g.Path,
				g.Value.Interface(),
				hidden,
			)
		}

		g.Value.Set(w.Value)
	}

	if diff := gocmp.Diff(want, got, servedConfigOpts); diff != "" {
		t.Fatalf(
			"%s is not the running configuration (-running +served):\n%s",
			what,
			diff,
		)
	}

	err = config.Validate(got)
	if err != nil {
		t.Fatalf("%s, its secrets set back, fails Validate: %v", what, err)
	}
}

// hiddenAs is how the docs say a served copy shows v, a leaf at path, and
// whether it is a leaf a copy hides anything of.
func hiddenAs(path string, v any) (any, bool) {
	switch x := v.(type) {
	case types.Secret:
		if x == "" || strings.HasPrefix(string(x), "file:") {
			return x, true
		}

		return types.Secret(redacted), true
	case types.HTTPURL:
		return types.HTTPURL(withoutUserinfo(string(x))), true
	case []types.HTTPURL:
		out := make([]types.HTTPURL, len(x))
		for i, u := range x {
			out[i] = types.HTTPURL(withoutUserinfo(string(u)))
		}

		return out, true
	case map[string]any:
		if path != "dns.challenge.provider" {
			return nil, false
		}

		out := make(map[string]any, len(x))
		for k, s := range x {
			if str, ok := s.(string); (ok && strings.HasPrefix(str, "file:")) ||
				k == "name" {
				out[k] = s
			} else {
				out[k] = redacted
			}
		}

		return out, true
	}

	return nil, false
}

func withoutUserinfo(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.User == nil {
		return s
	}

	u.User = nil

	return u.String()
}
