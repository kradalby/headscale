package tscompat

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// deviceTriggers is a tailnet for each device row that uses its feature.
var deviceTriggers = map[string]Snapshot{
	"device.id-lost": {
		Devices: []Device{{Name: "a", ID: "n1234"}},
	},
	"device.gone": {
		Gone: []string{"a.tail1234.ts.net"},
	},
	"device.stable-id": {
		Devices: []Device{{Name: "a", ID: "1001", NodeID: "nA1CNTRL"}},
	},
	"device.stable-id-lost": {
		Devices: []Device{{Name: "a", ID: "1001", NodeID: "n-1"}},
	},
	"device.refused": {
		Devices: []Device{{Name: "a", Tags: []string{"tag:a"}}},
	},
	"device.tags": {
		Devices: []Device{{Name: "a", Tags: []string{"tag:a"}}},
	},
	"device.tagged-expiry": {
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

// TestLeftOutDevicesOnlyLost: a device the import leaves out is not said
// to carry anything.
func TestLeftOutDevicesOnlyLost(t *testing.T) {
	s := &Snapshot{Devices: []Device{
		{
			Name:       "ext.other.ts.net",
			ID:         "1",
			NodeID:     "nEXT",
			IsExternal: true,
			Tags:       []string{"tag:x"},
		},
		{
			Name:        "eph.tail.ts.net",
			ID:          "2",
			NodeID:      "nEPH",
			IsEphemeral: true,
			SSHEnabled:  true,
		},
	}}

	var got []string

	for _, a := range Matrix {
		for _, f := range a.Features {
			if f.Uses != nil && len(f.Uses(s)) > 0 {
				got = append(got, f.ID)
			}
		}
	}

	require.Equal(t, []string{"device.ephemeral", "device.external"}, got)
}
