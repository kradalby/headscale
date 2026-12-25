package tscompat

import (
	"encoding/json"
	"strings"

	"github.com/juanfont/headscale/cmdline/duration"
)

// The rows with Set: what Headscale holds in its configuration file, so
// what an import cannot write. They are compared with the configuration of
// the server, which has its own defaults: MagicDNS is on there until it is
// turned off.

// uses is where the tailnet uses the row: what Uses finds, or for a row of
// the configuration, its key when the server holds another value than the
// tailnet.
func (f Feature) uses(s *Snapshot, server map[string]any) []Use {
	if f.Set == nil {
		if f.Uses == nil {
			return nil
		}

		return f.Uses(s)
	}

	want := f.Set(s)
	have := getKey(server, strings.Split(f.Headscale, "."))

	if want == nil || same(want, have) {
		return nil
	}

	return []Use{{
		Where: f.Headscale,
		What:  plain(want) + ", the server has " + plain(have),
	}}
}

// Config is the settings [Verify] reports whose row has a Set, as the tree of a configuration
// file of Headscale: each key at the value the tailnet has. Nil when the
// server holds them all.
func Config(s *Snapshot, server map[string]any) map[string]any {
	var tree map[string]any

	for _, area := range Matrix {
		for _, f := range area.Features {
			if f.Set != nil && len(f.uses(s, server)) > 0 {
				tree = setKey(tree, strings.Split(f.Headscale, "."), f.Set(s))
			}
		}
	}

	return tree
}

// same reports whether two values of the configuration mean the same: a
// duration however it is written, and nothing however it is empty.
func same(a, b any) bool { return canonical(a) == canonical(b) }

func canonical(v any) string {
	if s, ok := v.(string); ok {
		// As the configuration reads it: 180d is 4320h.
		d, ok := duration.Parse(s)
		if ok {
			return d.String()
		}
	}

	switch p := plain(v); p {
	case "null", "[]", "{}":
		return ""
	default:
		return p
	}
}

// plain is a value of the configuration on one line, which YAML reads too.
func plain(v any) string {
	if s, ok := v.(string); ok {
		return s
	}

	b, _ := json.Marshal(v) //nolint:errchkjson // decoded from JSON or YAML

	return string(b)
}

func getKey(tree map[string]any, path []string) any {
	v := tree[path[0]]
	if len(path) == 1 {
		return v
	}

	sub, _ := v.(map[string]any)

	return getKey(sub, path[1:])
}

func setKey(tree map[string]any, path []string, v any) map[string]any {
	if tree == nil {
		tree = map[string]any{}
	}

	if len(path) == 1 {
		tree[path[0]] = v

		return tree
	}

	sub, _ := tree[path[0]].(map[string]any)
	tree[path[0]] = setKey(sub, path[1:], v)

	return tree
}

// Values for Set. Each is nil for what the crawl did not read, which JSON
// leaves nil.

// preference is a DNS preference. Tailscale leaves one that is off out of
// dns/configuration.
func preference(name string) func(*Snapshot) any {
	return func(s *Snapshot) any {
		if s.DNS.Configuration == nil {
			return nil
		}

		p, _ := s.DNS.Configuration["preferences"].(map[string]any)

		return p[name] == true
	}
}

// settingOn is a setting that is on or off.
func settingOn(key string) func(*Snapshot) any {
	return func(s *Snapshot) any {
		on, ok := s.Settings[key].(bool)
		if !ok {
			return nil
		}

		return on
	}
}

func list(l []string) any {
	if l == nil {
		return nil
	}

	return l
}
