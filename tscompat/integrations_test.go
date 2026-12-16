package tscompat

import "encoding/json"

// one is a list of one item, whatever it holds.
var one = []json.RawMessage{nil}

// integrationTriggers is a tailnet for each integration row that uses its
// feature.
var integrationTriggers = map[string]Snapshot{
	"integration.webhooks":      {Webhooks: one},
	"integration.log-streaming": {LogStreams: map[string]json.RawMessage{"network": nil}},
	"integration.posture":       {PostureIntegrations: one},
	"integration.services":      {Services: one},
}
