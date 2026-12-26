package policymodel

import (
	"encoding/json"
	"reflect"
	"strings"

	"github.com/juanfont/headscale/hscontrol/types"
	"pgregory.net/rapid"
)

// ConfigSource draws a configuration over every key of [types.Config]: a
// few keys, each set to its documented example, to the empty value of the
// example's kind, or for a boolean to either value; a secret may also be
// a literal and a URL may carry credentials, which a served copy must
// hide. Each key is written to the file or to its variable;
// every other key is left out, so it loads as its default. The file is
// its keys nested as YAML or JSON writes them; what the loader or
// Validate refuses is the caller's to reject.
func ConfigSource(t *rapid.T) (map[string]any, []string) {
	fields := types.ConfigFields(&types.Config{})
	leaves := make(map[string]types.ConfigField, len(fields))
	paths := make([]string, 0, len(fields))

	for _, f := range fields {
		leaves[f.Path] = f
		paths = append(paths, f.Path)
	}

	file := map[string]any{}

	var env []string

	n := rapid.IntRange(0, 8).Draw(t, "config keys")
	for range n {
		path := rapid.SampledFrom(paths).Draw(t, "config key")
		v := configValue(t, leaves[path])

		if rapid.Bool().Draw(t, "in the environment") {
			env = append(env, ConfigEnvName(path)+"="+envValue(v))
		} else {
			setConfigPath(file, path, v)
		}
	}

	return file, env
}

// ConfigEnvName is the variable of the key at path, as the configuration
// docs name it.
func ConfigEnvName(path string) string {
	return "HEADSCALE_" + strings.ToUpper(strings.ReplaceAll(path, ".", "_"))
}

// envValue is v as a variable holds it: text as is, `""` for the empty
// text, anything else as JSON.
func envValue(v any) string {
	if s, ok := v.(string); ok {
		if s == "" {
			return `""`
		}

		return s
	}

	b, err := json.Marshal(v)
	if err != nil {
		// v is a value an example tag's JSON gave.
		panic(err)
	}

	return string(b)
}

var (
	secretType  = reflect.TypeFor[types.Secret]()
	httpURLType = reflect.TypeFor[types.HTTPURL]()
)

func configValue(t *rapid.T, f types.ConfigField) any {
	if f.Field.Type.Kind() == reflect.Bool {
		return rapid.Bool().Draw(t, f.Path)
	}

	var example any
	// The config package's schema test holds every non-boolean leaf to an
	// example that loads.
	_ = json.Unmarshal([]byte(f.Field.Tag.Get("example")), &example)

	choices := []any{example, emptyLike(example)}

	switch s, _ := example.(string); f.Field.Type {
	case secretType:
		choices = append(choices, "literal-"+strings.ReplaceAll(f.Path, ".", "-"))
	case httpURLType:
		if rest, ok := strings.CutPrefix(s, "https://"); ok {
			choices = append(choices, "https://user:pass@"+rest)
		}
	}

	return rapid.SampledFrom(choices).Draw(t, f.Path)
}

// emptyLike is the empty value of v's JSON kind.
func emptyLike(v any) any {
	switch v.(type) {
	case string:
		return ""
	case float64:
		return 0
	case []any:
		return []any{}
	case map[string]any:
		return map[string]any{}
	}

	return nil
}

func setConfigPath(m map[string]any, path string, v any) {
	parts := strings.Split(path, ".")
	for _, p := range parts[:len(parts)-1] {
		child, ok := m[p].(map[string]any)
		if !ok {
			child = map[string]any{}
			m[p] = child
		}

		m = child
	}

	m[parts[len(parts)-1]] = v
}
