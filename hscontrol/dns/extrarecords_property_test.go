package dns_test

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/juanfont/headscale/hscontrol/dns"
	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
)

// TestRapidExtraRecordsFileKeepsTheLastGood writes dns.extra_records_path
// over and over: a server starts on a file exactly when the documentation
// takes every record of it, and a change it does not take leaves the
// records of the last file that it did in force (docs/ref/dns.md). The
// watcher's own events are left to the unit tests.
func TestRapidExtraRecordsFileKeepsTheLastGood(t *testing.T) {
	dir := policymodel.MemDir(t)
	cases := 0

	rapid.Check(t, func(t *rapid.T) {
		cases++
		ext := rapid.SampledFrom(policymodel.RecordsExts).Draw(t, "format")
		path := filepath.Join(dir, strconv.Itoa(cases)+ext)

		defer os.Remove(path)

		write := func(text string) {
			err := os.WriteFile(path, []byte(text), 0o600)
			if err != nil {
				t.Fatal(err)
			}
		}

		var (
			er   *dns.ExtraRecordsMan
			last []tailcfg.DNSRecord
		)

		for range rapid.IntRange(1, 6).Draw(t, "writes") {
			f := policymodel.ExtraRecordsFile(t, ext)
			write(f.Text)

			if er == nil {
				var err error

				er, err = dns.NewExtraRecordsManager(path)
				if (err == nil) != f.Valid {
					t.Fatalf("starts on %q: %v; valid: %t", f.Text, err, f.Valid)
				}

				if err != nil {
					er = nil

					continue
				}

				defer er.Close()
			} else {
				sent := reload(er)

				if sent != nil && !sameRecords(sent, f.Records) {
					t.Fatalf("%q changed to; the server is sent %v", f.Text, sent)
				}

				if f.Valid && sent == nil && !sameRecords(last, f.Records) {
					t.Fatalf("%q changed to; the server is sent nothing", f.Text)
				}
			}

			if f.Valid {
				last = f.Records
			}

			if got := er.Records(); !sameRecords(got, last) {
				t.Fatalf(
					"after %q (valid: %t) %v are in force, want %v",
					f.Text,
					f.Valid,
					got,
					last,
				)
			}

			// A file caught empty, half way through a write, changes nothing.
			if rapid.Bool().Draw(t, "emptied") {
				write("")

				if sent := reload(er); sent != nil || !sameRecords(er.Records(), last) {
					t.Fatalf(
						"an empty file left %v in force, want %v",
						er.Records(),
						last,
					)
				}
			}
		}
	})
}

// reload has er read its file, as a watcher event does, and returns what it
// sends the server, nil for nothing.
func reload(er *dns.ExtraRecordsMan) []tailcfg.DNSRecord {
	done := make(chan struct{})

	go func() {
		defer close(done)

		er.Reload()
	}()

	select {
	case sent := <-er.UpdateCh():
		<-done

		if sent == nil {
			sent = []tailcfg.DNSRecord{}
		}

		return sent
	case <-done:
		return nil
	}
}

func sameRecords(a, b []tailcfg.DNSRecord) bool {
	sorted := func(rs []tailcfg.DNSRecord) []tailcfg.DNSRecord {
		rs = slices.Clone(rs)
		slices.SortFunc(rs, func(a, b tailcfg.DNSRecord) int {
			return cmp.Or(
				cmp.Compare(a.Name, b.Name),
				cmp.Compare(a.Type, b.Type),
				cmp.Compare(a.Value, b.Value),
			)
		})

		return slices.Compact(rs)
	}

	return slices.Equal(sorted(a), sorted(b))
}
