package tscompat

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// deviceTriggers is a tailnet for each device row that uses its feature.
var deviceTriggers = map[string]Snapshot{
	"device.stable-id": {
		Devices: []Device{{Name: "a", ID: "1001", NodeID: "nA1CNTRL"}},
	},
	"device.tags": {
		Devices: []Device{{Name: "a", Tags: []string{"tag:a"}}},
	},
	"device.keyExpiryDisabled": {
		Devices: []Device{{Name: "a", KeyExpiryDisabled: true}},
	},
	"device.unauthorized": {
		Devices: []Device{{Name: "a"}},
	},
	"device.ephemeral": {
		Devices: []Device{{Name: "a", IsEphemeral: true}},
	},
	"device.subnet-routes": {
		Devices: []Device{{Name: "a", EnabledRoutes: []string{"10.0.0.0/8"}}},
	},
	"device.exit-node": {
		Devices: []Device{{Name: "a", EnabledRoutes: []string{"::/0"}}},
	},
	"device.ha-routes": {Devices: []Device{
		{Name: "a", EnabledRoutes: []string{"10.0.0.0/8"}},
		{Name: "b", EnabledRoutes: []string{"10.0.0.0/8"}},
	}},
	"device.ssh": {
		Devices: []Device{{Name: "a", SSHEnabled: true}},
	},
	"device.posture-attributes": {Devices: []Device{{
		Name:              "a",
		PostureAttributes: map[string]any{"node:os": "linux", "custom:tier": "prod"},
	}}},
	"device.tailnet-lock": {
		Devices: []Device{{Name: "a", TailnetLockError: "node is not signed"}},
	},
	"device.external": {
		Devices: []Device{{Name: "a", IsExternal: true}},
	},
}

// TestSharedRoutes: one router of a route, and exit routes on two devices,
// are not failover.
func TestSharedRoutes(t *testing.T) {
	s := Snapshot{Devices: []Device{
		{Name: "a.tail.ts.net", EnabledRoutes: []string{"10.0.0.0/8", "0.0.0.0/0"}},
		{Name: "b.tail.ts.net", EnabledRoutes: []string{"10.1.0.0/16", "0.0.0.0/0"}},
		{Name: "c.tail.ts.net", EnabledRoutes: []string{"10.1.0.0/16"}},
	}}

	require.Equal(
		t,
		[]Use{{Where: "route 10.1.0.0/16", What: "b, c"}},
		sharedRoutes(&s),
	)
}
