package tscompat

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
)

// The checks of Verify that are not rows: Headscale's own verdict on the
// policy, and the keys no row knows.

// policyCheck is Headscale's parser on the tailnet's policy: whatever it
// refuses blocks, whether or not a row explains it. The rows list every
// unsupported construct; the parser stops at the first one it decodes.
func policyCheck(s *Snapshot) []Finding {
	if strings.TrimSpace(s.Policy) == "" {
		return nil
	}

	b := []byte(s.Policy)

	// shortcut: CheckPolicy checks against stand-ins for the users and
	// nodes; use policyv2.ValidatePolicy with the imported ones once the
	// import builds them.
	err := policyv2.CheckPolicy(b)
	if err == nil {
		return nil
	}

	ex := policyv2.Explain(b, err)

	var uses []Use

	for _, e := range ex.Errors {
		uses = append(uses, Use{Where: policyLine(e.Line, e.Column), What: e.Message})
	}

	for _, t := range ex.FailedTests {
		uses = append(uses, Use{
			Where: policyLine(t.Line, t.Column),
			What: fmt.Sprintf(
				"%s test %d: %s to %s %s is %s, want %s",
				t.Kind,
				t.Index,
				t.Src,
				t.Dst,
				t.User,
				t.Got,
				t.Want,
			),
		})
	}

	if more := ex.ErrorCount + ex.FailedTestCount - len(uses); more > 0 {
		uses = append(uses, Use{Where: "policy", What: fmt.Sprintf("%d more", more)})
	}

	return []Finding{
		{
			Area:      "Policy",
			ID:        "policy.check",
			Name:      "Headscale refuses the policy",
			Tailscale: "policy",
			Status:    Unsupported,
			Import:    Blocks,
			Note:      "Headscale's policy check refuses the policy; fix each place it names.",
			Uses:      uses,
		},
	}
}

func policyLine(line, col int) string {
	if line == 0 {
		return "policy"
	}

	return fmt.Sprintf("policy line %d:%d", line, col)
}

// unknownKeys finds the top-level policy keys and the settings that
// neither Headscale nor a row knows, so that a new Tailscale feature is
// reported instead of passed. Headscale's parser refuses an unknown policy
// key, so that blocks; an unknown setting is only unverified.
func unknownKeys(s *Snapshot) []Finding {
	top, _ := s.policyTree().(map[string]any)

	var policy, sets []Use

	for _, k := range slices.Sorted(maps.Keys(top)) {
		if !strings.HasPrefix(k, "#") && !known(k, policyFields()) {
			policy = append(policy, Use{Where: policyWhere([]string{k})})
		}
	}

	for _, k := range slices.Sorted(maps.Keys(s.Settings)) {
		if !known(k, nil) {
			sets = append(
				sets,
				Use{Where: "settings: " + k, What: fmt.Sprint(s.Settings[k])},
			)
		}
	}

	var fs []Finding

	if len(policy) > 0 {
		fs = append(fs, Finding{
			Area:      "Policy",
			Tailscale: "policy",
			ID:        "policy.unknown",
			Name:      "Policy keys unknown to this Headscale",
			Status:    Unverified,
			Import:    Blocks,
			Note:      "No row of the matrix knows these keys and Headscale refuses them.",
			Uses:      policy,
		})
	}

	if len(sets) > 0 {
		fs = append(fs, Finding{
			Area:      "Settings",
			Tailscale: "settings",
			ID:        "settings.unknown",
			Name:      "Settings unknown to this Headscale",
			Status:    Unverified,
			Import:    Lost,
			Note:      "No row of the matrix knows these settings; check what they do by hand.",
			Uses:      sets,
		})
	}

	return fs
}

// known reports whether a row names k as its Tailscale key, or Headscale
// has a field of that name. Both ignore case, as Headscale's parser does.
func known(k string, fields []string) bool {
	eq := func(n string) bool { return strings.EqualFold(n, k) }

	if slices.ContainsFunc(fields, eq) {
		return true
	}

	for _, a := range Matrix {
		if slices.ContainsFunc(
			a.Features,
			func(f Feature) bool { return eq(f.Tailscale) },
		) {
			return true
		}
	}

	return false
}

// policyFields are the top-level keys Headscale's policy parser reads.
func policyFields() []string {
	var names []string

	t := reflect.TypeFor[policyv2.Policy]()
	for field := range t.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name != "" && name != "-" {
			names = append(names, name)
		}
	}

	return names
}
