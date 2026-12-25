package tscompat

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	apiv0 "github.com/juanfont/headscale/hscontrol/api/headscale/v0"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
)

// The checks of Verify that are not rows: Headscale's own verdict on the
// policy, and the keys no row knows. Checks holds their text, which the
// compatibility page shows beside the rows.

// Checks are the findings of Verify that no row makes: what Headscale's
// own checks find, which no detector can foresee.
var Checks = []Feature{
	{
		ID:        "policy.check",
		Name:      "Headscale refuses the policy",
		Tailscale: inPolicy,
		Status:    Unsupported,
		Import:    Blocks,
		Note:      "Headscale's policy check refuses the policy; fix each place it names.",
	},
	{
		ID:        "policy.empty",
		Name:      "No policy",
		Tailscale: inPolicy,
		Status:    Unsupported,
		Import:    Blocks,
		Note: "A tailnet always has a policy; without one the import would leave " +
			"Headscale's own in force. Give the source a policy first.",
	},
	{
		ID:        "policy.unknown",
		Name:      "Policy keys unknown to this Headscale",
		Tailscale: inPolicy,
		Status:    Unverified,
		Import:    Blocks,
		Note:      "No row of the matrix knows these keys and Headscale refuses them.",
	},
	{
		ID:        "policy.user-unknown",
		Name:      "Users the policy names that the tailnet does not have",
		Tailscale: inPolicy,
		Status:    Partial,
		Import:    ByHand,
		Note: "Headscale takes the policy, but a rule matches nobody through such a " +
			"name. Create the user, or correct the name in the policy.",
	},
	{
		ID:        "policy.user-renamed",
		Name:      "Policy users that would match a renamed login",
		Tailscale: inPolicy,
		Status:    Unsupported,
		Import:    Blocks,
		Note: "The policy names a user the tailnet does not have, and that name is the " +
			"one the import gives a login that is no Headscale user name: the rule would " +
			"then match that user. Correct the name in the policy.",
	},
	{
		ID:        "device.tag-not-in-policy",
		Name:      "Tags the policy does not declare",
		Tailscale: "device tags",
		Status:    Unsupported,
		Import:    Blocks,
		Note:      "Headscale refuses a node with a tag that is not in tagOwners; declare it or untag the device.",
	},
	{
		ID:        "settings.unknown",
		Name:      "Settings unknown to this Headscale",
		Tailscale: "settings",
		Status:    Unverified,
		Import:    Lost,
		Note:      "No row of the matrix knows these settings; check what they do by hand.",
	},
	{
		ID:        "import.too-large",
		Name:      "Tailnets over the size of one import",
		Tailscale: "users, policy, devices",
		Status:    Unsupported,
		Import:    Blocks,
		Note: "Headscale takes the users, the policy and the devices in one request of at " +
			"most 1 MiB. Remove users and devices no one uses, or shorten the policy.",
	},
}

// check is the finding of the check id of Checks at uses.
func check(area, id string, uses []Use) Finding {
	i := slices.IndexFunc(Checks, func(f Feature) bool { return f.ID == id })
	f := Checks[i]

	return Finding{
		Area:      area,
		ID:        f.ID,
		Name:      f.Name,
		Tailscale: f.Tailscale,
		Status:    f.Status,
		Import:    f.Import,
		Note:      f.Note,
		Uses:      uses,
	}
}

// tooLarge is an import of more than the server takes in one request.
func tooLarge(s *Snapshot) []Finding {
	b, err := json.Marshal(Plan(s))
	if err != nil || len(b) <= apiv0.MaxImportBody {
		return nil
	}

	return []Finding{check("Import", "import.too-large", []Use{{
		Where: "import",
		What:  strconv.Itoa(len(b)) + " bytes",
	}})}
}

// policyCheck is Headscale's check of a policy write on the tailnet's
// policy, against the users and nodes the import makes ([Plan]), as the
// server's dry run checks it: whatever it refuses blocks, whether or not a
// row explains it. The rows list every unsupported construct; the parser
// stops at the first one it decodes. A device's tag that the policy does not
// own blocks too: the server refuses the node.
func policyCheck(s *Snapshot) []Finding {
	if strings.TrimSpace(s.Policy) == "" {
		return []Finding{check("Policy", "policy.empty", []Use{{Where: inPolicy}})}
	}

	b := []byte(s.Policy)
	body := Plan(s)

	err := policyv2.CheckPolicyText(b)
	if err == nil {
		users, nodes := tailnetAfter(body)

		var p *policyv2.PreparedPolicy

		p, err = policyv2.PreparePolicy(b, users, nodes.ViewSlice())
		if err == nil {
			return slices.Concat(
				unownedTags(body, p),
				unknownUsers(p, users),
				renamedUsers(p, users),
			)
		}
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
		uses = append(uses, Use{Where: inPolicy, What: fmt.Sprintf("%d more", more)})
	}

	return []Finding{check("Policy", "policy.check", uses)}
}

// unownedTags is the tags of the nodes of body that p does not declare.
func unownedTags(body clientv0.ImportBody, p *policyv2.PreparedPolicy) []Finding {
	var uses []Use

	for _, n := range body.Nodes {
		for _, t := range n.Tags {
			if !p.TagExists(t) {
				uses = append(uses, Use{Where: "device " + n.Name, What: t})
			}
		}
	}

	if uses == nil {
		return nil
	}

	return []Finding{check("Devices", "device.tag-not-in-policy", uses)}
}

// unknownUsers is the users the policy names that the import does not
// make: Headscale takes the policy, and the rules that name them match nobody.
func unknownUsers(p *policyv2.PreparedPolicy, users types.Users) []Finding {
	// The policy takes no users for users it was not told of.
	if len(users) == 0 {
		users = types.Users{{}}
	}

	names := p.UnknownUsers(users)
	if len(names) == 0 {
		return nil
	}

	uses := make([]Use, len(names))
	for i, u := range names {
		uses[i] = Use{Where: inPolicy, What: u}
	}

	return []Finding{check("Policy", "policy.user-unknown", uses)}
}

// renamedUsers is the users the policy names that match a user only by the
// name the import gave its login: on Tailscale they match nobody, here they
// would grant what the rule grants to someone the policy did not name.
func renamedUsers(p *policyv2.PreparedPolicy, users types.Users) []Finding {
	// Each user as Tailscale knows it: by its login alone, which the import
	// keeps as email, or as name when it is no email.
	logins := make(types.Users, len(users))
	for i, u := range users {
		logins[i] = types.User{ID: u.ID, Name: cmp.Or(u.Email, u.Name)}
	}

	here := p.UnknownUsers(users)

	var uses []Use

	for _, name := range p.UnknownUsers(logins) {
		if !slices.Contains(here, name) {
			uses = append(uses, Use{Where: inPolicy, What: name})
		}
	}

	if uses == nil {
		return nil
	}

	return []Finding{check("Policy", "policy.user-renamed", uses)}
}

// inPolicy is where a finding is that has no line in the policy.
const inPolicy = "policy"

func policyLine(line, col int) string {
	if line == 0 {
		return inPolicy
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
		if !strings.HasPrefix(k, "#") && !known(k, sameField, policyFields()...) {
			policy = append(policy, Use{Where: policyWhere([]string{k})})
		}
	}

	for _, k := range slices.Sorted(maps.Keys(s.Settings)) {
		if !known(k, sameSetting) {
			sets = append(
				sets,
				Use{Where: "settings: " + k, What: fmt.Sprint(s.Settings[k])},
			)
		}
	}

	var fs []Finding

	if len(policy) > 0 {
		fs = append(fs, check("Policy", "policy.unknown", policy))
	}

	if len(sets) > 0 {
		fs = append(fs, check("Settings", "settings.unknown", sets))
	}

	return fs
}

// sameSetting compares as the rows look a setting up.
func sameSetting(a, b string) bool { return a == b }

// known reports whether a row names k as its Tailscale key, or fields has it.
func known(k string, same func(a, b string) bool, fields ...string) bool {
	eq := func(n string) bool { return same(n, k) }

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
