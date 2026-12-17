package cli

import (
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/juanfont/headscale/cmd/headscale/cli/command"
	"github.com/juanfont/headscale/cmdline/table"
	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/tscompat"
	"github.com/juanfont/headscale/tscompat/crawl"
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
	APIURL  string `default:"https://api.tailscale.com" flag:"api-url" help:"The Tailscale API, without /api/v2; a Headscale serves it too"`
}

// verifyOut is what verify prints: the report, and whether it lets the
// tailnet be imported.
type verifyOut struct {
	tscompat.Report

	Importable bool `json:"importable"`
}

var tailscaleVerify = command.New(command.Spec[verifyIn, verifyOut]{
	Name:  "verify",
	Short: "Report what of a tailnet this Headscale cannot carry over",
	Long: `Read a whole tailnet through the Tailscale API and report every
feature it uses: whether this Headscale supports it, and what an import does
with it: carried, by-hand (Headscale has it and the admin sets it), lost, or
blocks (import refuses to run). The policy is checked as the server checks a
policy write, against the users and nodes an import makes. Nothing is
written, and no Headscale server is needed.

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

		r := tscompat.Verify(s)
		out := verifyOut{Importable: !r.Blocked(), Report: r}

		if r.Blocked() {
			return out, command.Failed(errBlocked)
		}

		return out, nil
	},
	Done: func(_ verifyIn, out verifyOut, now time.Time) string {
		return reportText(out.Report, now)
	},
})

//nolint:staticcheck // a sentence of the CLI
var errBlocked = errors.New(
	"the tailnet cannot be imported: the findings that block it say what to change.",
)

type importIn struct {
	Tailnet string `default:"-"                         flag:"tailnet"                                                help:"The tailnet, as the Tailscale API names it; - is the API key's own"`
	APIURL  string `default:"https://api.tailscale.com" flag:"api-url"                                                help:"The Tailscale API, without /api/v2; a Headscale serves it too"`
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
that node, even one that switches without a restart.

What is not carried over, by-hand or lost, is printed as warnings on stderr.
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
		s, body, err := importPlan(c, in)
		if err != nil {
			return command.Prompt{}, err
		}

		warn(c.Stderr(), tscompat.Verify(s))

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
		_, body, err := importPlan(c, in)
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

// importPlan is the tailnet and its import, or the error of a tailnet that
// verify blocks.
func importPlan(
	c command.Ctx,
	in importIn,
) (*tscompat.Snapshot, clientv0.ImportBody, error) {
	s, err := readTailnet(c, in.Tailnet, in.APIURL)
	if err != nil {
		return nil, clientv0.ImportBody{}, err
	}

	if r := tscompat.Verify(s); r.Blocked() {
		return nil, clientv0.ImportBody{}, blockedBy(r)
	}

	return s, tscompat.Plan(s), nil
}

// maxImportBody is the most the server takes in one request.
//
// shortcut: a whole tailnet in one request of 1 MiB, some thousands of
// nodes, under cli.timeout; page the import when a tailnet outgrows it.
const maxImportBody = 1 << 20

// sendImport is the server's answer to body.
func sendImport(
	c command.Ctx,
	body clientv0.ImportBody,
	dryRun bool,
) (clientv0.ImportResult, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return clientv0.ImportResult{}, err
	}

	if len(b) > maxImportBody {
		//nolint:err113 // a sentence of the CLI
		return clientv0.ImportResult{}, errors.New(
			"the tailnet is " + strconv.Itoa(
				len(b)>>10,
			) + " KiB as an import, more than the 1024 KiB the server takes in one request.",
		)
	}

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

// places are the first uses of a finding, then how many more: a few
// places, never a whole tailnet.
func places(uses []tscompat.Use) string {
	const shown = 3

	entries := make([]string, 0, shown)

	for _, u := range uses[:min(len(uses), shown)] {
		e := u.Where
		if u.What != "" {
			e += " " + u.What
		}

		entries = append(entries, e)
	}

	s := strings.Join(entries, ", ")
	if more := len(uses) - shown; more > 0 {
		s += " (+" + strconv.Itoa(more) + " more)"
	}

	return s
}

func unread(us []tscompat.Unread) string {
	paths := make([]string, 0, len(us))
	for _, u := range us {
		paths = append(paths, u.Path+" ("+strconv.Itoa(u.Status)+")")
	}

	return strings.Join(paths, ", ")
}

// findingRow is a finding as a line of verify's table.
type findingRow struct {
	Area    string `json:"area"`
	Feature string `json:"feature"`
	Status  string `json:"status"`
	Import  string `json:"import"`
	Where   string `json:"where"`
	ToDo    string `json:"todo"`
}

func findingColumns() table.Columns[findingRow] {
	return table.Columns[findingRow]{
		{Name: "area", Field: "area"},
		{Name: "feature", Field: "feature"},
		{Name: "status", Field: "status"},
		{Name: "import", Field: "import"},
		{Name: "where", Field: "where"},
		{Name: "to-do", Field: "todo", Header: "TO DO"},
	}
}

// reportText is verify's table, what it could not read, and its verdict,
// last, where a person looks.
func reportText(r tscompat.Report, now time.Time) string {
	rows := make([]findingRow, 0, len(r.Findings))
	for _, f := range r.Findings {
		rows = append(rows, findingRow{
			Area:    f.Area,
			Feature: f.Name,
			Status:  f.Status.String(),
			Import:  f.Import.String(),
			Where:   places(f.Uses),
			ToDo:    f.Note,
		})
	}

	var b strings.Builder

	_ = table.Render(&b, rows, findingColumns(), now, nil)

	if len(r.Unread) > 0 {
		b.WriteString("\nNot read, so not checked: " + unread(r.Unread) + ".\n")
	}

	blocking := slices.DeleteFunc(
		slices.Clone(r.Findings),
		func(f tscompat.Finding) bool { return f.Import != tscompat.Blocks },
	)

	switch {
	case len(blocking) > 0:
		b.WriteString("\nBLOCKED: " + table.Count(
			len(blocking),
			"finding",
		) + " must be fixed before the tailnet can be imported.")
	default:
		b.WriteString(
			"\nThe tailnet can be imported. What is not carried, an import leaves out or leaves to you.",
		)
	}

	return b.String()
}

// importLocation is a field of an import as the server names it:
// body.nodes[2].ipv4.
var importLocation = regexp.MustCompile(`^body\.(nodes|users)\[(\d+)\]\.?(.*)$`)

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
		_ = clientv0.DecodeResponse(b, &d)

		for _, r := range d.Refusals {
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
	default:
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
		clientv0.ImportRefusalReasonMachineKeyInUse,
		clientv0.ImportRefusalReasonNodeKeyInUse,
		clientv0.ImportRefusalReasonAddressInUse:
		return "is held by another node"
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
		clientv0.ImportRefusalReasonUserEmailTaken:
		return "is held by another user"
	}

	return "is refused (" + table.Visible(string(r), "") + ")"
}
