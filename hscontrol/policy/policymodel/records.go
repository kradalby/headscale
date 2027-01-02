package policymodel

import (
	"slices"
	"strings"

	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
)

// The fields of an extra record, as docs/ref/dns.md ("Setting extra DNS
// records") takes them: a nonempty DNS name, a type that is A, AAAA or
// left out, whether or not the address agrees, and an IP address.
var (
	recordNames = []string{
		"grafana.example.com", "grafana.example.com.", "a.b.c.example.org", "printer",
	}
	recordTypes  = []string{"", "A", "AAAA"}
	recordValues = []string{
		"100.64.0.3",
		"192.0.2.1",
		"fd7a:115c:a1e0::3",
		"2001:db8::1",
	}
	noRecordNames = []string{
		"",
		"a..example.com",
		strings.Repeat("x", 64) + ".example.com",
		"a b.example.com",
	}
	noRecordTypes  = []string{"CNAME", "TXT", "a", "AAAAA"}
	noRecordValues = []string{
		"",
		"100.64.0.300",
		"host.example.com",
		"100.64.0.0/24",
		"null",
	}
)

// ExtraRecords draws extra records and whether the documentation takes
// every one of them.
func ExtraRecords(t *rapid.T) ([]tailcfg.DNSRecord, bool) {
	out := make([]tailcfg.DNSRecord, rapid.IntRange(0, 3).Draw(t, "records"))
	good := true

	for i := range out {
		names, types, values := recordNames, recordTypes, recordValues

		switch rapid.IntRange(0, 11).Draw(t, "bad field") {
		case 1:
			names, good = noRecordNames, false
		case 2:
			types, good = noRecordTypes, false
		case 3:
			values, good = noRecordValues, false
		}

		out[i] = tailcfg.DNSRecord{
			Name:  rapid.SampledFrom(names).Draw(t, "name"),
			Type:  rapid.SampledFrom(types).Draw(t, "type"),
			Value: rapid.SampledFrom(values).Draw(t, "value"),
		}
	}

	return out, good
}

// recordTexts writes each record as the documentation does; a type left
// empty is left out.
func recordTexts(records []tailcfg.DNSRecord) []string {
	out := make([]string, len(records))

	for i, r := range records {
		fields := []member{{"name", quote(r.Name)}, {"value", quote(r.Value)}}
		if r.Type != "" {
			fields = append(fields, member{"type", quote(r.Type)})
		}

		out[i] = object(fields...)
	}

	return out
}

// RecordsJSON is records as a configuration lists them.
func RecordsJSON(records []tailcfg.DNSRecord) string {
	return "[" + strings.Join(recordTexts(records), ", ") + "]"
}

// RecordsFile is a drawn dns.extra_records_path file.
type RecordsFile struct {
	Text    string
	Records []tailcfg.DNSRecord
	// Valid is whether a server may start on it, or take it when it changes.
	Valid bool
}

// ExtraRecordsFile draws a file of extra records in the format ext names,
// valid, with a field no client takes, or not a list of records at all.
func ExtraRecordsFile(t *rapid.T, ext string) RecordsFile {
	records, good := ExtraRecords(t)

	items := recordTexts(records)

	text := func() string { return "[" + strings.Join(items, ",\n ") + "]" }

	body := text()

	switch rapid.IntRange(0, 11).Draw(t, "file defect") {
	case 1:
		body, good = `{"name": "a.example.com", "value": "100.64.0.1"}`, false
	case 2:
		items = slices.Insert(
			items,
			rapid.IntRange(0, len(items)).Draw(t, "at"),
			rapid.SampledFrom([]string{
				"null",
				`"a.example.com"`,
				`{"name": "a.example.com", "value": "100.64.0.1", "ttl": 60}`,
			}).Draw(t, "no record"),
		)
		body, good = text(), false
	case 3:
		body, good = strings.TrimSuffix(body, "]"), false
	case 4:
		body, good = "null", false
	case 5:
		// JSON files take comments and trailing commas; YAML has its own.
		if ext != ".yaml" && ext != ".yml" && len(items) > 0 {
			body = "[ // records\n" + strings.Join(items, ", /* next */\n") + ",\n]"
		}
	}

	return RecordsFile{Text: body, Records: records, Valid: good}
}

// RecordsExts are the extensions of the files' formats.
var RecordsExts = []string{".json", ".hujson", ".yaml", ".yml"}
