package tscompat

// integrations are what a tailnet connects to outside itself.
var integrations = []Feature{
	{
		ID:        "integration.webhooks",
		Name:      "Webhooks",
		Tailscale: "/tailnet/-/webhooks",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale sends no webhooks.",
		Uses:      listed("webhooks", func(s *Snapshot) int { return len(s.Webhooks) }),
	},
	{
		ID:        "integration.log-streaming",
		Name:      "Log streaming",
		Tailscale: "/tailnet/-/logging/{type}/stream",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale streams no audit or flow logs.",
		Uses: listed(
			"log streams",
			func(s *Snapshot) int { return len(s.LogStreams) },
		),
	},
	{
		ID:        "integration.posture",
		Name:      "Posture integrations",
		Tailscale: "/tailnet/-/posture/integrations",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale reads no device posture from MDM or EDR providers.",
		Uses: listed("posture integrations", func(s *Snapshot) int {
			return len(s.PostureIntegrations)
		}),
	},
	{
		ID:        "integration.services",
		Name:      "Tailscale Services",
		Tailscale: "/tailnet/-/services",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale has no Tailscale Services: reach the hosting devices directly.",
		Uses:      listed("services", func(s *Snapshot) int { return len(s.Services) }),
	},
	{
		ID:        "integration.contacts",
		Name:      "Contacts",
		Tailscale: "/tailnet/-/contacts",
		Status:    NotApplicable,
		Import:    Lost,
		Note:      "Headscale sends no mail to the admin. Every tailnet has contacts, so it is not reported.",
	},
}
