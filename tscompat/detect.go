package tscompat

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/tailscale/hujson"
)

// The detectors the rows are built from. A path is a list of keys from the
// root of the policy; "*" stands for any key or any index.

// policyKey finds the members of the policy at path.
func policyKey(path ...string) Detector {
	return func(s *Snapshot) []Use {
		var uses []Use

		s.walkPolicy(func(at []string, _ any) {
			if matchPath(path, at, true) {
				uses = append(uses, Use{Where: policyWhere(at)})
			}
		})

		return uses
	}
}

// policyValue finds the strings of the policy below path that match.
func policyValue(match func(string) bool, path ...string) Detector {
	return func(s *Snapshot) []Use {
		var uses []Use

		s.walkPolicy(func(at []string, v any) {
			str, ok := v.(string)
			if ok && matchPath(path, at, false) && match(str) {
				uses = append(uses, Use{Where: policyWhere(at), What: str})
			}
		})

		return uses
	}
}

// selectorFields are, by section of the policy, the fields of its rules
// that name users, devices or addresses; nil for a section that holds
// nothing else. Other strings, such as those of app capabilities and the login
// names of ssh users, are data a selector detector must not read.
var selectorFields = map[string][]string{
	"acls":          {"src", "dst", "users", "ports"},
	"grants":        {"src", "dst", "via"},
	"ssh":           {"src", "dst", "recorder"},
	"nodeAttrs":     {"target"},
	"tests":         {"src", "user", "accept", "allow", "deny"},
	"sshTests":      {"src", "dst"},
	"groups":        nil,
	"tagOwners":     nil,
	"autoApprovers": nil,
	"ipsets":        nil,
}

// portFields are, by section of the policy, the fields whose selectors end
// in a port: "autogroup:self:22".
var portFields = map[string][]string{
	"acls":  {"dst", "ports"},
	"tests": {"accept", "allow", "deny"},
}

// trimFields are, by section of the policy, the fields whose selectors
// Headscale's parser trims; in any other selector spaces are part of the text.
var trimFields = map[string][]string{
	"acls":      {"src", "users"},
	"grants":    {"src", "dst"},
	"ssh":       {"src", "dst"},
	"nodeAttrs": {"target"},
	"sshTests":  {"src", "dst"},
}

// fieldSeparators is built once: every row compares every field of the policy.
var fieldSeparators = strings.NewReplacer("_", "", "-", "")

// sameField reports whether the policy parser reads a and b as one field: it
// ignores case, "_" and "-" in the name of a field. The name of a capability,
// which holds a "/", is data it takes as it is.
func sameField(a, b string) bool {
	if strings.Contains(a, "/") {
		return a == b
	}

	return strings.EqualFold(
		fieldSeparators.Replace(a),
		fieldSeparators.Replace(b),
	)
}

// inField reports whether path is in one of fields; a section with nil is
// in it as a whole.
func inField(fields map[string][]string, path []string) bool {
	for section, names := range fields {
		if sameField(section, path[0]) {
			return names == nil || len(path) > 2 && slices.ContainsFunc(
				names,
				func(n string) bool { return sameField(n, path[2]) },
			)
		}
	}

	return false
}

// bare is the selector at path as Headscale reads it: without the port its
// field adds, or the spaces around it.
func bare(path []string, selector string) string {
	if i := strings.LastIndex(selector, ":"); i > 0 && inField(portFields, path) {
		return selector[:i]
	}

	if inField(trimFields, path) {
		return strings.TrimSpace(selector)
	}

	return selector
}

// selector finds the selectors of the policy that match.
func selector(match func(string) bool) Detector {
	return func(s *Snapshot) []Use {
		var uses []Use

		s.walkPolicy(func(at []string, v any) {
			str, ok := v.(string)
			if ok && inField(selectorFields, at) && match(bare(at, str)) {
				uses = append(uses, Use{Where: policyWhere(at), What: str})
			}
		})

		return uses
	}
}

// anyOf finds what any of ds finds.
func anyOf(ds ...Detector) Detector {
	return func(s *Snapshot) []Use {
		found := make([][]Use, 0, len(ds))
		for _, d := range ds {
			found = append(found, d(s))
		}

		return slices.Concat(found...)
	}
}

// Matchers for policyValue.

// trimmed is match for a field whose spaces Headscale's parser trims.
func trimmed(match func(string) bool) func(string) bool {
	return func(s string) bool { return match(strings.TrimSpace(s)) }
}

func equal(vs ...string) func(string) bool {
	return func(s string) bool { return slices.Contains(vs, s) }
}

func prefix(ps ...string) func(string) bool {
	return func(s string) bool {
		return slices.ContainsFunc(
			ps,
			func(p string) bool { return strings.HasPrefix(s, p) },
		)
	}
}

// settingIs finds the setting key when it holds want.
func settingIs(key string, want any) Detector {
	return setting(key, func(v any) bool { return sameValue(v, want) })
}

// settingIsNot finds the setting key when it is set to anything but want.
func settingIsNot(key string, want any) Detector {
	return setting(key, func(v any) bool { return v != nil && !sameValue(v, want) })
}

func setting(key string, match func(any) bool) Detector {
	return func(s *Snapshot) []Use {
		v, ok := s.Settings[key]
		if !ok || !match(v) {
			return nil
		}

		return []Use{{Where: "settings: " + key, What: fmt.Sprint(v)}}
	}
}

// sameValue compares by printed form: JSON gives float64 where a row says 180.
func sameValue(a, b any) bool { return fmt.Sprint(a) == fmt.Sprint(b) }

// device finds the devices the import makes for which used holds: what
// happens to one it leaves out is only that it is left out.
func device(used func(Device) bool) Detector {
	return anyDevice(func(d Device) bool { return importedDevice(d) && used(d) })
}

// anyDevice finds every device for which used holds.
func anyDevice(used func(Device) bool) Detector {
	return func(s *Snapshot) []Use {
		var uses []Use

		for _, d := range s.Devices {
			if used(d) {
				uses = append(uses, Use{Where: "device " + deviceName(d)})
			}
		}

		return uses
	}
}

// user finds the users the import makes for which used holds.
func user(used func(User) bool) Detector {
	return anyUser(func(u User) bool { return importedUser(u) && used(u) })
}

// anyUser finds every user for which used holds.
func anyUser(used func(User) bool) Detector {
	return func(s *Snapshot) []Use {
		var uses []Use

		for _, u := range s.Users {
			if used(u) {
				uses = append(uses, Use{Where: "user " + u.LoginName})
			}
		}

		return uses
	}
}

// key finds the keys of a type that still work, each with what says of
// it; a key of which what says nothing is not found. A revoked or expired
// key is in no use.
func key(keyType string, what func(*Snapshot, Key) string) Detector {
	return func(s *Snapshot) []Use {
		var uses []Use

		for _, k := range s.Keys {
			if k.KeyType != keyType || k.Invalid {
				continue
			}

			if w := what(s, k); w != "" {
				uses = append(uses, Use{Where: "key " + k.ID, What: w})
			}
		}

		return uses
	}
}

// dns finds the DNS configuration when used holds for it.
func dns(where string, used func(DNS) bool) Detector {
	return func(s *Snapshot) []Use {
		if !used(s.DNS) {
			return nil
		}

		return []Use{{Where: "dns: " + where}}
	}
}

// listed finds a list of the snapshot that is not empty.
func listed(where string, n func(*Snapshot) int) Detector {
	return func(s *Snapshot) []Use {
		if n(s) == 0 {
			return nil
		}

		return []Use{{Where: where, What: strconv.Itoa(n(s))}}
	}
}

// deviceName is the MagicDNS name of a device without the tailnet: two
// devices can report one hostname.
func deviceName(d Device) string {
	return cmp.Or(label(d.Name), d.Hostname)
}

// walkPolicy calls f for every member, element and value of the policy,
// in key order. Editor metadata ("#" keys) is skipped, as Headscale skips
// it. A policy that is not HuJSON has nothing to walk: the policy check
// reports it.
func (s *Snapshot) walkPolicy(f func(path []string, v any)) {
	walk(nil, s.policyTree(), f)
}

// policyTree is the policy decoded, once for all detectors; nil when it
// does not decode.
func (s *Snapshot) policyTree() any {
	if s.treeOf != s.Policy {
		s.tree, s.treeOf = nil, s.Policy

		b, err := hujson.Standardize([]byte(s.Policy))
		if err == nil {
			_ = json.Unmarshal(b, &s.tree)
		}
	}

	return s.tree
}

func walk(path []string, v any, f func([]string, any)) {
	switch v := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			if strings.HasPrefix(k, "#") {
				continue
			}

			p := append(slices.Clip(path), k)
			f(p, v[k])
			walk(p, v[k], f)
		}
	case []any:
		for i, e := range v {
			p := append(slices.Clip(path), "["+strconv.Itoa(i)+"]")
			f(p, e)
			walk(p, e, f)
		}
	}
}

// matchPath reports whether path matches pattern: exactly, or with whole
// set to false, anywhere below it.
func matchPath(pattern, path []string, whole bool) bool {
	if len(path) < len(pattern) || whole && len(path) != len(pattern) {
		return false
	}

	for i, p := range pattern {
		if p != "*" && !sameField(p, path[i]) {
			return false
		}
	}

	return true
}

var identifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// policyWhere spells path as a person reads it: `ssh[0].recorder`.
func policyWhere(path []string) string {
	var b strings.Builder

	b.WriteString("policy: ")

	for i, p := range path {
		switch {
		case strings.HasPrefix(p, "["):
			b.WriteString(p)
		case identifier.MatchString(p):
			if i > 0 {
				b.WriteString(".")
			}

			b.WriteString(p)
		default:
			b.WriteString("[" + strconv.Quote(p) + "]")
		}
	}

	return b.String()
}
