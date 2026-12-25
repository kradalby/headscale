package cli

import (
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/juanfont/headscale/cmd/headscale/cli/command"
	"github.com/juanfont/headscale/cmdline/table"
	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/tscompat"
	"github.com/juanfont/headscale/tscompat/crawl"
	"go.yaml.in/yaml/v4"
)

var tailscaleGroup = command.Group{
	Name:     "tailscale",
	Short:    "Check a tailnet of Tailscale's service, and import it",
	Commands: []command.Node{tailscaleVerify, tailscaleImport},
}

// apiKeyEnv holds the Tailscale API key. A key is never an argument, which
// the shell history and the process list keep.
//
//nolint:gosec // the name of a variable, not a credential
const apiKeyEnv = "TAILSCALE_API_KEY"

type verifyIn struct {
	Tailnet string `default:"-"                         flag:"tailnet" help:"The tailnet, as the Tailscale API names it; - is the API key's own"`
	APIURL  string `default:"https://api.tailscale.com" flag:"api-url" help:"The server of the Tailscale API; a Headscale serves it too"`
}

// verifyOut is what verify prints: the report, and whether it lets the
// tailnet be imported.
type verifyOut struct {
	tscompat.Report

	Importable bool `json:"importable"`

	// config is the settings of the report that are one value in Headscale's
	// configuration file, as a part of it; the findings hold the same, key by key.
	config string
}

var tailscaleVerify = command.New(command.Spec[verifyIn, verifyOut]{
	Name:  "verify",
	Short: "Report what of a tailnet this Headscale cannot carry over",
	Long: `Read a whole tailnet through the Tailscale API and print a checklist,
in Markdown, of every feature it uses: what to fix in Tailscale before an
import runs (blocks), what to set in Headscale by hand, with the
configuration and the commands for it (by-hand), what is lost, and what is
carried. Each item has its ID in the compatibility reference, what to do,
and every place the tailnet uses it; run verify again after a change and the
item is gone. The policy is checked as the server checks a policy
write, against the users and nodes an import makes.

Nothing is written, and no Headscale server is needed: settings are compared
with a Headscale at its defaults. tailscale import --dry-run compares them
with the server.

The API key is read from TAILSCALE_API_KEY, never from the command line;
file:<path> reads it from a file. It needs to read devices, users and the
policy file; whatever else it cannot read is listed, and was not checked.

The command exits 1 when anything blocks the import. With -o json it prints
the report: importable, findings and unread.`,
	Example: []string{
		"TAILSCALE_API_KEY=file:/run/secrets/ts headscale tailscale verify",
		"headscale tailscale verify --tailnet example.com -o json",
	},
	Local: true,
	Run: func(c command.Ctx, in verifyIn) (verifyOut, error) {
		s, err := readTailnet(c, in.Tailnet, in.APIURL)
		if err != nil {
			return verifyOut{}, err
		}

		d := config.Default()

		server, err := config.GenerateExample(&d, config.ExampleOptions{})
		if err != nil {
			return verifyOut{}, err
		}

		tree := configTree(server)
		r := tscompat.Verify(s, tree)
		out := verifyOut{
			Importable: !r.Blocked(),
			Report:     r,
			config:     configFragment(tscompat.Config(s, tree)),
		}

		if r.Blocked() {
			return out, command.Failed(errBlocked)
		}

		return out, nil
	},
	Done: func(_ verifyIn, out verifyOut, _ time.Time) string {
		return checklist(out.Report, out.config)
	},
})

//nolint:staticcheck // a sentence of the CLI
var errBlocked = errors.New(
	"the tailnet cannot be imported: the findings that block it say what to change.",
)

type importIn struct {
	Tailnet string `default:"-"                         flag:"tailnet"                                                help:"The tailnet, as the Tailscale API names it; - is the API key's own"`
	APIURL  string `default:"https://api.tailscale.com" flag:"api-url"                                                help:"The server of the Tailscale API; a Headscale serves it too"`
	DryRun  bool   `flag:"dry-run"                      help:"Run every check, this server's too, and change nothing"`
}

var tailscaleImport = command.New(command.Spec[importIn, clientv0.ImportResult]{
	Name:  "import",
	Short: "Create the users, policy and nodes of a tailnet in this server",
	Long: `Read a tailnet as tailscale verify does and, when nothing blocks,
create its users, its policy and its nodes in this server. Each node keeps
the ID, the machine key, the addresses, the name, the owner or tags and the
approved routes it has in Tailscale, so that its client, pointed at this
server with an auth key of its owner, or a tagged auth key, comes back as
that node, even one that switches without a restart. A device whose ID
Headscale cannot keep is named in a warning; the clients then need a restart.
A user this server has by the same name is reused, unless the tailnet gives
an email that is not its own.

What is not carried over, by-hand or lost, is printed as warnings on stderr;
a setting is one only when this server holds another value than the tailnet,
HTTPS certificates whenever the tailnet has them.
The server checks the whole import first; a node or a user that collides
with one it holds is refused, by name, and nothing is written. The command
asks before it writes; --force answers. --dry-run stops after the server's
check.

The API key is read from TAILSCALE_API_KEY, as for verify. The import is one
request, under cli.timeout; a large tailnet may need a longer one.

With -o json the command prints the server's answer: the users, whether
the policy was set, and the nodes with their IDs.`,
	Example: []string{
		"headscale tailscale import --dry-run",
		"headscale tailscale import",
		"headscale tailscale import --force -o json",
	},
	Confirm: func(c command.Ctx, in importIn) (command.Prompt, error) {
		server, err := runningConfig(c, false)
		if err != nil {
			return command.Prompt{}, err
		}

		r, body, err := importPlan(c, in, configTree(server))
		if err != nil {
			return command.Prompt{}, err
		}

		warn(c.Stderr(), r)

		if in.DryRun {
			return command.Prompt{}, nil
		}

		res, err := sendImport(c, body, true)
		if err != nil {
			return command.Prompt{}, err
		}

		names := make([]string, 0, len(body.Nodes))
		for _, n := range body.Nodes {
			names = append(names, n.Name)
		}

		return command.Prompt{
			Question: "Import " + made(res) + "?",
			Action:   "import the tailnet",
			List:     names,
		}, nil
	},
	Run: func(c command.Ctx, in importIn) (clientv0.ImportResult, error) {
		// What blocks is of the tailnet alone, whatever the server is set to.
		_, body, err := importPlan(c, in, nil)
		if err != nil {
			return clientv0.ImportResult{}, err
		}

		return sendImport(c, body, in.DryRun)
	},
	Done: func(_ importIn, out clientv0.ImportResult, _ time.Time) string {
		if out.DryRun {
			return "The import is valid for this server, and would create " + made(
				out,
			) + ". Nothing was changed."
		}

		return "Imported " + made(
			out,
		) + ".\nPoint each client at this server with an auth key of its owner, or a tagged auth key for a tagged node."
	},
})

// readTailnet crawls the tailnet with the key of TAILSCALE_API_KEY.
func readTailnet(c command.Ctx, tailnet, apiURL string) (*tscompat.Snapshot, error) {
	var value string

	for _, e := range c.Environ {
		if k, v, ok := strings.Cut(e, "="); ok && k == apiKeyEnv {
			value = v
		}
	}

	key, err := types.ResolveSecret(apiKeyEnv, value)
	if err != nil {
		return nil, err
	}

	if key == "" {
		return nil, errNoAPIKey
	}

	return c.API.Tailnet(c, crawl.Config{BaseURL: apiURL, Tailnet: tailnet, APIKey: key})
}

//nolint:staticcheck // a sentence of the CLI
var errNoAPIKey = errors.New(
	"set TAILSCALE_API_KEY to an API key of the tailnet, or to file:<path> of a file that holds one.",
)

// importPlan is the import of the tailnet and its report against server, or
// the error of a tailnet that verify blocks.
func importPlan(
	c command.Ctx,
	in importIn,
	server map[string]any,
) (tscompat.Report, clientv0.ImportBody, error) {
	s, err := readTailnet(c, in.Tailnet, in.APIURL)
	if err != nil {
		return tscompat.Report{}, clientv0.ImportBody{}, err
	}

	r := tscompat.Verify(s, server)
	if r.Blocked() {
		return tscompat.Report{}, clientv0.ImportBody{}, blockedBy(r)
	}

	return r, tscompat.Plan(s), nil
}

// sendImport is the server's answer to body.
func sendImport(
	c command.Ctx,
	body clientv0.ImportBody,
	dryRun bool,
) (clientv0.ImportResult, error) {
	res, err := clientv0.Got(c.API.ImportTailnetWithResponse(
		c,
		&clientv0.ImportTailnetParams{DryRun: new(dryRun)},
		body,
	))

	return res, refusedImport(err, body)
}

// made is what an import makes, counted: "2 users, the policy and 5 nodes".
func made(r clientv0.ImportResult) string {
	created := 0

	for _, u := range r.Users {
		if u.Created {
			created++
		}
	}

	users := table.Count(len(r.Users), "user")
	if reused := len(r.Users) - created; reused > 0 {
		users += " (" + strconv.Itoa(reused) + " existing)"
	}

	parts := []string{users}
	if r.PolicySet {
		parts = append(parts, "the policy")
	}

	parts = append(parts, table.Count(len(r.Nodes), "node"))

	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

// blockedBy is the error of a tailnet that verify blocks, a line for each
// place that blocks.
func blockedBy(r tscompat.Report) error {
	var b strings.Builder

	b.WriteString("the tailnet cannot be imported; tailscale verify shows all it found:")

	for _, f := range r.Findings {
		if f.Import == tscompat.Blocks {
			b.WriteString("\n  " + f.Name + " (" + places(f.Uses) + "): " + f.Note)
		}
	}

	//nolint:err113 // a sentence of the CLI
	return errors.New(b.String())
}

// warn writes a warning for each finding that an import does not carry,
// and for what the crawl could not read.
func warn(w io.Writer, r tscompat.Report) {
	for _, f := range r.Findings {
		if f.Import != tscompat.Lost && f.Import != tscompat.ByHand {
			continue
		}

		line := "warning: " + f.Import.String() + ": " + f.Name +
			" (" + places(f.Uses) + ")."
		if f.Note != "" {
			line += " " + f.Note
		}

		_, _ = io.WriteString(w, line+"\n")
	}

	if len(r.Unread) > 0 {
		_, _ = io.WriteString(
			w,
			"warning: not read, so not checked: "+unread(r.Unread)+".\n",
		)
	}
}

// configTree is a configuration as the server prints it, as a tree. One
// that does not parse is empty: every setting is then reported.
func configTree(yml []byte) map[string]any {
	var tree map[string]any

	_ = yaml.Unmarshal(yml, &tree)

	return tree
}

// place is a use of a finding in words. Both come from the tailnet, so
// neither may end a line and forge the next. What keeps its backslashes:
// it can be a command to copy, whose quoted words they belong to.
func place(u tscompat.Use) string {
	if u.What == "" {
		return table.Visible(u.Where, "")
	}

	return table.Visible(u.Where, "") + ": " + table.Visible(u.What, `\`)
}

// placeMarkdown is [place] with the texts as code spans: a page would drop
// backslashes of a command to copy, and show a device's name as a link or an
// image.
func placeMarkdown(u tscompat.Use) string {
	where := asCode(table.Visible(u.Where, ""))
	if u.What == "" {
		return where
	}

	return where + ": " + asCode(table.Visible(u.What, `\`))
}

// asCode is s as Markdown code, in more backticks than s has in a row.
func asCode(s string) string {
	fence := "`"
	for strings.Contains(s, fence) {
		fence += "`"
	}

	// A page drops the one space, which keeps a backtick from the fence.
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		s = " " + s + " "
	}

	return fence + s + fence
}

// places are all the uses of a finding, on one line.
func places(uses []tscompat.Use) string {
	entries := make([]string, 0, len(uses))
	for _, u := range uses {
		entries = append(entries, place(u))
	}

	return strings.Join(entries, ", ")
}

func unread(us []tscompat.Unread) string {
	paths := make([]string, 0, len(us))
	for _, u := range us {
		paths = append(paths, u.Path+" ("+strconv.Itoa(u.Status)+")")
	}

	return strings.Join(paths, ", ")
}

// sections are the parts of verify's checklist, what stops the import first.
var sections = []struct {
	imp   tscompat.Import
	title string
	box   string
}{
	{tscompat.Blocks, "Fix in Tailscale before the import", "[ ]"},
	{tscompat.ByHand, "Set in Headscale by hand", "[ ]"},
	{tscompat.Lost, "Lost: decide whether you can do without", "[ ]"},
	{tscompat.Carried, "Carried over", "[x]"},
}

// checklist is verify's report in Markdown: the verdict, then an item for
// each finding with every place of it, so that a tailnet that was fixed
// shows fewer items.
func checklist(r tscompat.Report, config string) string {
	var b strings.Builder

	b.WriteString("# Tailnet import checklist\n\n")

	if blocking := count(r, tscompat.Blocks); blocking > 0 {
		b.WriteString("BLOCKED: " + table.Count(blocking, "finding") +
			" must be fixed before the tailnet can be imported.\n")
	} else {
		b.WriteString("The tailnet can be imported.\n")
	}

	for _, sec := range sections {
		if count(r, sec.imp) == 0 {
			continue
		}

		b.WriteString("\n## " + sec.title + "\n\n")

		if sec.imp == tscompat.ByHand {
			b.WriteString(
				"A setting is compared with a Headscale at its defaults; " +
					"`headscale tailscale import --dry-run` compares it with the server.\n\n",
			)
		}

		for _, f := range r.Findings {
			if f.Import != sec.imp {
				continue
			}

			b.WriteString("- " + sec.box + " `" + f.ID + "` " + f.Name)

			if f.Note != "" {
				b.WriteString(": " + f.Note)
			}

			b.WriteString("\n")

			for _, u := range f.Uses {
				b.WriteString("  - " + placeMarkdown(u) + "\n")
			}
		}

		if sec.imp == tscompat.ByHand && config != "" {
			b.WriteString(
				"\nThe settings above that are one value in the configuration file of the " +
					"server; the others need what their note says:\n\n" +
					"```yaml\n" + config + "```\n",
			)
		}
	}

	if len(r.Unread) > 0 {
		b.WriteString("\n## Not checked: the API key could not read it\n\n")

		for _, u := range r.Unread {
			b.WriteString("- [ ] " + u.Path + " (" + strconv.Itoa(u.Status) + ")\n")
		}
	}

	return strings.TrimSuffix(b.String(), "\n")
}

func count(r tscompat.Report, imp tscompat.Import) int {
	n := 0

	for _, f := range r.Findings {
		if f.Import == imp {
			n++
		}
	}

	return n
}

// configFragment is tree as a part of Headscale's configuration file, ""
// for none.
func configFragment(tree map[string]any) string {
	if len(tree) == 0 {
		return ""
	}

	var b strings.Builder

	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	_ = enc.Encode(tree)

	return b.String()
}

// importLocation is a field of an import as the server names it:
// body.nodes[2].ipv4.
var importLocation = regexp.MustCompile(`^body\.(nodes|users)\[(\d+)\]\.?(.*)$`)

//nolint:staticcheck // a sentence of the CLI
var errPolicyInFile = errors.New(
	"the server reads its policy from a file, so an import cannot set it. " +
		"Set policy.mode: database in its configuration and restart it.",
)

// refusedImport is err with each refusal of the server said of the device or
// the user of body it names; any other error as it is.
func refusedImport(err error, body clientv0.ImportBody) error {
	re, ok := errors.AsType[*clientv0.ResponseError](err)
	if !ok || re.Problem == nil {
		return err
	}

	var lines []string

	switch re.Problem.Code { //nolint:exhaustive // the others read as they are
	case clientv0.ProblemCodeImportRefused:
		var d clientv0.ImportRefusedDetails

		//nolint:errchkjson // a map that came from JSON
		b, _ := json.Marshal(re.Problem.Details)
		if clientv0.DecodeResponse(b, &d) != nil {
			return err
		}

		for _, r := range d.Refusals {
			if r.Location == "" || r.Reason == "" {
				return err
			}

			line := importField(r.Location, body) + " " + refusalReason(r.Reason)

			h, err := r.Holder.Get()
			if err == nil {
				line += ": " + table.Entity(string(h.Kind), h.Id, h.Name)
			}

			lines = append(lines, line)
		}
	case clientv0.ProblemCodeInvalidField:
		for _, f := range re.Problem.Errors {
			lines = append(
				lines,
				importField(f.Location, body)+" "+table.Visible(f.Message, ""),
			)
		}
	case clientv0.ProblemCodePolicyReadOnly:
		return errPolicyInFile
	default:
		return err
	}

	// The error says more than no line.
	if len(lines) == 0 {
		return err
	}

	//nolint:err113 // a sentence of the CLI
	return errors.New(
		"the server refused the import; it wrote nothing:\n  " + strings.Join(
			lines,
			"\n  ",
		),
	)
}

// importField names the field at loc by the device or the user that holds
// it: device laptop: ipv4 100.64.0.1.
func importField(loc string, body clientv0.ImportBody) string {
	m := importLocation.FindStringSubmatch(loc)
	if m == nil {
		return table.Visible(loc, "") + ":"
	}

	i, _ := strconv.Atoi(m[2])
	field := m[3]

	switch {
	case m[1] == "nodes" && i < len(body.Nodes):
		n := body.Nodes[i]

		switch field {
		case "id":
			field += " " + n.Id
		case "ipv4":
			field += " " + n.Ipv4
		case "ipv6":
			field += " " + n.Ipv6
		}

		return table.Visible("device "+n.Name+": "+field, "")
	case m[1] == "users" && i < len(body.Users):
		return table.Visible("user "+body.Users[i].Name+": "+field, "")
	}

	return table.Visible(loc, "") + ":"
}

// refusalReason is the reason of a refusal in words; a reason this build
// does not know, as the server sent it.
func refusalReason(r clientv0.ImportRefusalReason) string {
	switch r {
	case clientv0.ImportRefusalReasonIdInUse,
		clientv0.ImportRefusalReasonStableIdInUse,
		clientv0.ImportRefusalReasonMachineKeyInUse,
		clientv0.ImportRefusalReasonNodeKeyInUse,
		clientv0.ImportRefusalReasonAddressInUse:
		return "is held by another node"
	case clientv0.ImportRefusalReasonIdRetired:
		return "was used by a node deleted since the server started; restart it to free the ID"
	case clientv0.ImportRefusalReasonAddressOutsidePrefixes:
		return "is outside the prefixes of this server (prefixes.v4, prefixes.v6)"
	case clientv0.ImportRefusalReasonAddressReserved:
		return "is reserved by Tailscale"
	case clientv0.ImportRefusalReasonNameTaken:
		return "is taken"
	case clientv0.ImportRefusalReasonNameInvalid:
		return "is not a valid DNS label"
	case clientv0.ImportRefusalReasonTagNotInPolicy:
		return "is not in tagOwners of the policy"
	case clientv0.ImportRefusalReasonUserNameTaken,
		clientv0.ImportRefusalReasonUserEmailTaken,
		clientv0.ImportRefusalReasonUserProviderIdTaken:
		return "is held by another user"
	}

	return "is refused (" + table.Visible(string(r), "") + ")"
}
