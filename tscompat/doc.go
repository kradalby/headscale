package tscompat

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// The page is made from the matrix, so a stale page shows as a change
// after `go generate ./tscompat`.
//go:generate go run gendoc.go

// Markdown is the matrix as the reference page docs/ref/tailscale-compat.md:
// a table per area. The tables are aligned as mdformat aligns them, so the
// docs formatter leaves the page as it is.
func Markdown() string {
	var b strings.Builder

	b.WriteString(`<!-- Generated from the matrix in tscompat by ` +
		"`go generate ./tscompat`" + `; do not edit. -->

# Tailscale compatibility

!!! note "Generated page"

    This page is generated from the matrix in ` + "`tscompat`" + `, the same one
    the import of a Tailscale tailnet checks it against. Edit the matrix, not
    this page.

Each row is a Tailscale feature and what this version of Headscale does with it.
The ID is the one ` + "`headscale tailscale verify`" + ` prints for each item of its
checklist.

- **Status**: supported, partial (with the limits in the note), silent
  (accepted, with no effect), unsupported, not-applicable (only makes sense
  on Tailscale's service), or unverified (no row knows it).
- **Import**: what moving a tailnet that uses the feature does with it: carried
  over, by-hand (Headscale has it; the admin sets it), lost, or blocks (the
  import refuses to run until the tailnet stops using it).
`)

	for _, a := range Matrix {
		fmt.Fprintf(&b, "\n## %s\n\n", a.Name)
		writeFeatures(&b, a.Features)
	}

	b.WriteString(`
## Checks

What Headscale's own checks find in a tailnet, beside the rows: no row can
foresee it, and verify reports it under these IDs.

`)
	writeFeatures(&b, Checks)

	return b.String()
}

// writeFeatures writes fs as a table.
func writeFeatures(b *strings.Builder, fs []Feature) {
	rows := make([][]string, 0, 1+len(fs))
	rows = append(
		rows,
		[]string{"ID", "Feature", "Tailscale", "Headscale", "Status", "Import", "Note"},
	)

	for _, f := range fs {
		note := text(f.Note)
		if f.Issue != "" {
			note = strings.TrimSpace(note + " " + issueLink(f.Issue))
		}

		rows = append(rows, []string{
			code(f.ID),
			text(f.Name),
			code(f.Tailscale),
			code(f.Headscale),
			f.Status.String(),
			f.Import.String(),
			note,
		})
	}

	writeTable(b, rows)
}

// text escapes what Markdown would read as emphasis, as mdformat does.
func text(s string) string { return emphasis.Replace(s) }

var emphasis = strings.NewReplacer("*", `\*`, "_", `\_`)

func code(s string) string {
	if s == "" {
		return ""
	}

	return "`" + s + "`"
}

// issueLink is a GitHub issue URL as "[#n](url)".
func issueLink(url string) string {
	return "[#" + url[strings.LastIndex(url, "/")+1:] + "](" + url + ")"
}

// writeTable writes rows, the first the header, with every column padded
// to its widest cell.
func writeTable(b *strings.Builder, rows [][]string) {
	width := make([]int, len(rows[0]))

	for _, r := range rows {
		for i, c := range r {
			width[i] = max(width[i], utf8.RuneCountInString(c), 3)
		}
	}

	line := func(cells []string) {
		for i, c := range cells {
			b.WriteString(
				"| " + c + strings.Repeat(" ", width[i]-utf8.RuneCountInString(c)) + " ",
			)
		}

		b.WriteString("|\n")
	}

	line(rows[0])

	rule := make([]string, len(width))
	for i, w := range width {
		rule[i] = strings.Repeat("-", w)
	}

	line(rule)

	for _, r := range rows[1:] {
		line(r)
	}
}
