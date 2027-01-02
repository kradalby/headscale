package config

import (
	"encoding/json"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"pgregory.net/rapid"
)

// TestRapidExtraRecordsAreCheckedAtStart holds both sources of extra
// records to docs/ref/dns.md: a configuration naming records in place, from
// its file or the environment, validates exactly when every record is one a
// client takes, and `headscale check` judges a records file the same.
func TestRapidExtraRecordsAreCheckedAtStart(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		records, good := policymodel.ExtraRecords(t)

		list := policymodel.RecordsJSON(records)

		dns := map[string]any{"base_domain": "tail.example.net"}
		file := map[string]any{"server_url": "https://headscale.example.com", "dns": dns}

		var env []string

		if rapid.Bool().Draw(t, "from the environment") {
			env = []string{policymodel.ConfigEnvName("dns.extra_records") + "=" + list}
		} else {
			dns["extra_records"] = json.RawMessage(list)
		}

		data, err := json.Marshal(file)
		if err != nil {
			t.Log(err)
			t.Fatal("the drawn configuration does not marshal")
		}

		l, err := LoadData("config", ".json", data, env)
		if err == nil {
			err = Validate(l.Config)
		}

		if (err == nil) != good {
			t.Logf("records %s: %v; valid: %t", list, err, good)
			t.Fatal("a configuration's records are judged wrong")
		}

		ext := rapid.SampledFrom(policymodel.RecordsExts).Draw(t, "format")
		f := policymodel.ExtraRecordsFile(t, ext)

		err = CheckExtraRecordsData("records"+ext, ext, []byte(f.Text))
		if (err == nil) != f.Valid {
			t.Logf("file %q: %v; valid: %t", f.Text, err, f.Valid)
			t.Fatal("a records file is judged wrong")
		}
	})
}
