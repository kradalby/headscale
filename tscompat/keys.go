package tscompat

import (
	"cmp"
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/juanfont/headscale/hscontrol/scope"
)

// keys are the credentials of a tailnet. Tailscale never gives out a
// secret, so a key is made again on Headscale and handed out again: each
// key that still works is reported with the command that makes it, if
// Headscale can.
var keys = []Feature{
	{
		ID:        "key.auth",
		Name:      "Auth keys",
		Tailscale: `keys keyType "auth"`,
		Headscale: "pre-auth keys",
		Status:    Supported,
		Import:    ByHand,
		Note: "Make each key again and give it to whatever enrols devices with it. " +
			"Its tags must be in the policy. A description over 50 characters is cut.",
		Uses: key("auth", authKeyCommand),
	},
	{
		ID:        "key.api",
		Name:      "API access tokens",
		Tailscale: `keys keyType "api"`,
		Headscale: "API keys",
		Status:    Partial,
		Import:    ByHand,
		Note: "Make each key again. Headscale API keys reach the whole API; " +
			"they are not scoped to their user.",
		Uses: key("api", apiKeyCommand),
	},
	{
		ID:        "key.oauth",
		Name:      "OAuth clients",
		Tailscale: `keys keyType "client"`,
		Headscale: "OAuth clients",
		Status:    Supported,
		Import:    ByHand,
		Note: "Make each client that has a scope Headscale knows again and give its secret " +
			"to the tools that use it. Its tags must be in the policy. " +
			"A description over 50 characters is cut.",
		Uses: key("client", oauthClientCommand),
	},
	{
		ID:        "key.oauth-scopes",
		Name:      "OAuth scopes Headscale does not know",
		Tailscale: "keys scopes",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale has no API behind these scopes; a client made again goes without them.",
		Uses: key("client", func(_ *Snapshot, k Key) string {
			return strings.Join(scopes(k, false), ",")
		}),
	},
	{
		ID:        "key.federated",
		Name:      "Workload identity federation",
		Tailscale: `keys keyType "federated"`,
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale has no federated identities: use an OAuth client.",
		Uses: key("federated", func(_ *Snapshot, k Key) string {
			return cmp.Or(k.Description, k.KeyType)
		}),
	},
}

// The commands that make a key of the tailnet again in Headscale. The owner
// is named by login, which the import keeps as the user's email or name.

func authKeyCommand(s *Snapshot, k Key) string {
	var c struct {
		Devices struct {
			Create struct {
				Reusable      bool     `json:"reusable"`
				Ephemeral     bool     `json:"ephemeral"`
				Preauthorized bool     `json:"preauthorized"`
				Tags          []string `json:"tags"`
			} `json:"create"`
		} `json:"devices"`
	}

	// A key without capabilities is a plain key of its user.
	_ = json.Unmarshal(k.Capabilities, &c)
	create := c.Devices.Create

	owner := cmp.Or(strings.Join(create.Tags, ","), login(s, k.UserID), "<owner>")

	// As a flag a login such as -ops@example.com would be refused.
	first, last := quote(owner), ""
	if strings.HasPrefix(owner, "-") {
		first, last = "", "-- "+first
	}

	return command(
		"headscale auth keys create",
		first,
		flag("--reusable", create.Reusable),
		flag("--ephemeral", create.Ephemeral),
		flag("--preapproved", create.Preauthorized),
		// Without one a key of Headscale lives an hour.
		option("--expiry", cmp.Or(expiry(k), "<duration>")),
		option("--description", description(k)),
		last,
	)
}

func apiKeyCommand(s *Snapshot, k Key) string {
	return command(
		"headscale api keys create",
		option("--user", login(s, k.UserID)),
		option("--expiry", expiry(k)),
	)
}

// oauthClientCommand leaves out the scopes Headscale lacks, which
// key.oauth-scopes reports; a client with none left cannot be made.
func oauthClientCommand(_ *Snapshot, k Key) string {
	known := scopes(k, true)
	if len(known) == 0 {
		return "no scope of it exists in Headscale"
	}

	return command(
		"headscale api oauth-clients create",
		strings.Join(known, ","),
		option("--tags", strings.Join(k.Tags, ",")),
		option("--description", description(k)),
	)
}

// scopes are the scopes of k that Headscale knows, or those it does not.
func scopes(k Key, known bool) []string {
	var out []string

	for _, s := range k.Scopes {
		if scope.Scope(s).Valid() == known {
			out = append(out, s)
		}
	}

	return out
}

// login is the login of the user with id as a command names it, "" when the
// tailnet has none. Headscale reads a number as a user's ID, which the
// import gives anew.
func login(s *Snapshot, id string) string {
	for _, u := range s.Users {
		if u.ID != id {
			continue
		}

		if u.LoginName != "" && strings.Trim(u.LoginName, "0123456789") == "" {
			return "<ID of " + u.LoginName + ">"
		}

		return u.LoginName
	}

	return ""
}

// maxDescription is the most characters Headscale takes.
const maxDescription = 50

// description is that of k as Headscale takes it: cut, and with a space for
// each control character, which it refuses or the checklist escapes.
func description(k Key) string {
	d := []rune(strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cc, unicode.Bidi_Control) {
			return ' '
		}

		return r
	}, k.Description))

	return strings.TrimSpace(string(d[:min(len(d), maxDescription)]))
}

// expiry is the lifetime of k as --expiry takes it, "" for a key that
// does not expire or whose lifetime is not known.
func expiry(k Key) string {
	// A Headscale caps the lifetime of a far date at the most a duration
	// holds, rounded up: --expiry refuses that.
	if k.ExpirySeconds == 0 || k.ExpirySeconds > int(math.MaxInt64/time.Second) {
		return ""
	}

	for _, unit := range []struct {
		seconds int
		name    string
	}{{86400, "d"}, {3600, "h"}, {60, "m"}} {
		if k.ExpirySeconds%unit.seconds == 0 {
			return strconv.Itoa(k.ExpirySeconds/unit.seconds) + unit.name
		}
	}

	return strconv.Itoa(k.ExpirySeconds) + "s"
}

// command is a command line of its words; the empty ones are left out.
func command(words ...string) string {
	return strings.Join(
		slices.DeleteFunc(words, func(w string) bool { return w == "" }),
		" ",
	)
}

func flag(name string, on bool) string {
	if !on {
		return ""
	}

	return name
}

func option(name, value string) string {
	if value == "" {
		return ""
	}

	if strings.HasPrefix(value, "-") {
		return name + "=" + quote(value)
	}

	return name + " " + quote(value)
}

// shellSafe has no % and no =: fish expands %self, and zsh a leading =.
var shellSafe = regexp.MustCompile(`^[A-Za-z0-9_@+:,./-]+$`)

// quoted closes the quotes around an apostrophe and a backslash, which stand
// in double quotes: in single quotes fish reads a backslash as an escape, sh
// does not.
var quoted = strings.NewReplacer("'", `'"'"'`, `\`, `'"\\"'`)

// quote is s as one word of a POSIX shell, and of fish.
func quote(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}

	return "'" + quoted.Replace(s) + "'"
}
