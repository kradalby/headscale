package tscompat

import (
	"maps"
	"slices"
	"strings"
)

// approvalNote: the Tailscale API does not say which approvals were
// automatic, and only those drop when the router withdraws the route.
const approvalNote = "Approvals come over as an admin's: a route auto-approved " +
	"on Tailscale stays approved after its router withdraws it."

// devices is what the devices of a tailnet carry.
var devices = []Feature{
	{
		ID:        "device.id",
		Name:      "Node IDs",
		Tailscale: "device id",
		Headscale: "node ID",
		Status:    Supported,
		Import:    Carried,
		Note: "A client that moves without a restart knows its peers by these IDs. " +
			"An ID another node of this server holds refuses the import.",
	},
	{
		ID:        "device.id-lost",
		Name:      "Node IDs Headscale cannot keep",
		Tailscale: "device id",
		Headscale: "node ID",
		Status:    Unsupported,
		Import:    Lost,
		Note: "The node gets a new ID. A client that knows it by the old one refuses it " +
			"after the move; restart the clients that move without a restart.",
		Uses: device(func(d Device) bool { return numericID(d.ID) == "" }),
	},
	{
		ID:        "device.gone",
		Name:      "Devices deleted while the tailnet was read",
		Tailscale: "device",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Not in the import: the tailnet listed it, then no longer had it.",
		Uses: func(s *Snapshot) []Use {
			uses := make([]Use, 0, len(s.Gone))
			for _, d := range s.Gone {
				d = label(d)
				uses = append(uses, Use{Where: "device " + d})
			}

			return uses
		},
	},
	{
		ID:        "device.stable-id",
		Name:      "Stable node IDs",
		Tailscale: "device nodeId",
		Headscale: "node stable ID",
		Status:    Supported,
		Import:    Carried,
		Note: "An exit node a client picked and API clients that keep nodeId go on working. " +
			"A stable ID another node of this server holds refuses the import.",
		Uses: device(
			func(d Device) bool { return stableID(d.NodeID) != "" && d.NodeID != d.ID },
		),
	},
	{
		ID:        "device.stable-id-lost",
		Name:      "Stable node IDs Headscale cannot keep",
		Tailscale: "device nodeId",
		Headscale: "node stable ID",
		Status:    Unsupported,
		Import:    Lost,
		Note: "A stable ID Headscale keeps is letters and digits, not only digits; " +
			"the node gets its ID in decimal instead.",
		Uses: device(func(d Device) bool {
			return d.NodeID != "" && d.NodeID != d.ID && stableID(d.NodeID) == ""
		}),
	},
	{
		ID:        "device.refused",
		Name:      "Devices Headscale refuses",
		Tailscale: "device",
		Headscale: "node",
		Status:    Unsupported,
		Import:    Blocks,
		Note: "The API gives a field Headscale refuses for a node, such as a key that is " +
			"no key, no address, or an owner the import does not make; each place names " +
			"it. Correct or remove the device in the tailnet. An import of over 1 MiB is " +
			"refused whole; remove devices no one uses.",
		Uses: refused(false),
	},
	{
		ID:        "device.tags",
		Name:      "Tagged devices",
		Tailscale: "device tags",
		Headscale: "node tags",
		Status:    Supported,
		Import:    Carried,
		Note: "Bring it back with a tagged auth key; a login of a user makes a second " +
			"device beside it, with other addresses, to delete.",
		Uses: device(func(d Device) bool { return len(d.Tags) > 0 }),
	},
	{
		ID:        "device.tagged-expiry",
		Name:      "Tagged devices with key expiry",
		Tailscale: "device tags, expires",
		Headscale: "node key expiry",
		Status:    Partial,
		Import:    ByHand,
		Note: "A login with a tagged auth key turns key expiry off, as on Tailscale. Once " +
			"the device is back, set it again: `headscale nodes set <node> --expiry <time>`.",
		Uses: device(func(d Device) bool {
			return len(d.Tags) > 0 && !d.KeyExpiryDisabled
		}),
	},
	{
		ID:        "device.keyExpiryDisabled",
		Name:      "Key expiry disabled",
		Tailscale: "device keyExpiryDisabled",
		Headscale: "node key expiry disabled",
		Status:    Supported,
		Import:    Carried,
		Uses:      device(func(d Device) bool { return d.KeyExpiryDisabled }),
	},
	{
		ID:        "device.unauthorized",
		Name:      "Devices waiting for approval",
		Tailscale: "device authorized",
		Headscale: "node approval (node.device_approval)",
		Status:    Supported,
		Import:    Carried,
		Uses:      device(func(d Device) bool { return !d.Authorized }),
	},
	{
		ID:        "device.ephemeral",
		Name:      "Ephemeral devices",
		Tailscale: "device isEphemeral",
		Headscale: "ephemeral nodes",
		Status:    Supported,
		Import:    Lost,
		Note:      "Headscale deletes an ephemeral node that is not connected; enrol it again with an ephemeral auth key.",
		Uses:      anyDevice(ephemeralDevice),
	},
	{
		ID:        "device.subnet-routes",
		Name:      "Subnet routes",
		Tailscale: "device enabledRoutes",
		Headscale: "node approved routes",
		Status:    Partial,
		Import:    Carried,
		Note:      approvalNote,
		Uses: device(
			func(d Device) bool { return slices.ContainsFunc(d.EnabledRoutes, isSubnet) },
		),
	},
	{
		ID:        "device.exit-node",
		Name:      "Exit nodes",
		Tailscale: "device enabledRoutes 0.0.0.0/0, ::/0",
		Headscale: "node approved routes 0.0.0.0/0, ::/0",
		Status:    Partial,
		Import:    Carried,
		Note:      approvalNote,
		Uses: device(
			func(d Device) bool { return slices.ContainsFunc(d.EnabledRoutes, isExit) },
		),
	},
	{
		ID:        "device.ha-routes",
		Name:      "Highly available subnet routers",
		Tailscale: "one route enabled on several devices",
		Headscale: "route failover",
		Status:    Partial,
		Import:    Carried,
		Note:      "Headscale fails over between the routers; it does not route by region.",
		Uses:      sharedRoutes,
	},
	{
		ID:        "device.ssh",
		Name:      "Tailscale SSH server",
		Tailscale: "device sshEnabled",
		Headscale: "ssh policy",
		Status:    Supported,
		Import:    Carried,
		Uses:      device(func(d Device) bool { return d.SSHEnabled }),
	},
	{
		ID:        "device.posture-attributes",
		Name:      "Custom posture attributes",
		Tailscale: "device posture attributes other than node:* and ip:*",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale stores no posture attributes.",
		Uses: device(func(d Device) bool {
			return slices.ContainsFunc(
				slices.Collect(maps.Keys(d.PostureAttributes)),
				isCustomAttr,
			)
		}),
	},
	{
		ID:        "device.external",
		Name:      "Devices shared in from other tailnets",
		Tailscale: "device isExternal",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale has one tailnet and no sharing: the device stays in its own tailnet.",
		Uses:      anyDevice(externalDevice),
	},
	{
		ID:        "device.sharing",
		Name:      "Sharing devices out to other tailnets",
		Tailscale: "/device/{id}/device-invites",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale has no sharing. The snapshot does not list device invites.",
	},
	{
		ID:        "device.tailnet-lock",
		Name:      "Tailnet Lock",
		Tailscale: "tailnet lock",
		Status:    Unsupported,
		Import:    Blocks,
		Note: "Disable Tailnet Lock before moving: Headscale signs no node, and a client " +
			"that keeps the lock drops its peers. Found only by a device whose signature " +
			"Tailscale reports as wrong; a locked tailnet with every device signed is not " +
			"found. `tailscale lock status` on a device tells.",
		Uses: anyDevice(func(d Device) bool { return d.TailnetLockError != "" }),
	},
}

func isExit(p string) bool { return p == "0.0.0.0/0" || p == "::/0" }

func isSubnet(p string) bool { return !isExit(p) }

func isCustomAttr(k string) bool {
	return !strings.HasPrefix(k, "node:") && !strings.HasPrefix(k, "ip:")
}

// sharedRoutes finds the subnet routes enabled on more than one device. It
// is the one device detector that compares devices.
func sharedRoutes(s *Snapshot) []Use {
	by := make(map[string][]string)

	for _, d := range importedDevices(s) {
		for _, p := range d.EnabledRoutes {
			if isSubnet(p) {
				by[p] = append(by[p], deviceName(d))
			}
		}
	}

	var uses []Use

	for _, p := range slices.Sorted(maps.Keys(by)) {
		if len(by[p]) > 1 {
			uses = append(uses, Use{Where: "route " + p, What: strings.Join(by[p], ", ")})
		}
	}

	return uses
}
