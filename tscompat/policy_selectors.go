package tscompat

import (
	"strings"

	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
)

// roleAutogroups are Tailscale's autogroups of user roles; Headscale has
// no roles.
var roleAutogroups = []string{
	"autogroup:owner",
	"autogroup:admin",
	"autogroup:it-admin",
	"autogroup:network-admin",
	"autogroup:billing-admin",
	"autogroup:auditor",
}

// policySelectors are what src, dst, targets and owners may name.
var policySelectors = []Feature{
	{
		ID:        "policy.autogroup.member",
		Name:      "autogroup:member",
		Tailscale: "autogroup:member",
		Headscale: "autogroup:member",
		Status:    Supported,
		Import:    Carried,
		Uses:      selector(alias("autogroup:member")),
		Example:   `{"grants": [{"src": ["autogroup:member"], "dst": ["*"], "ip": ["*"]}]}`,
	},
	{
		ID:        "policy.autogroup.tagged",
		Name:      "autogroup:tagged",
		Tailscale: "autogroup:tagged",
		Headscale: "autogroup:tagged",
		Status:    Supported,
		Import:    Carried,
		Uses:      selector(alias("autogroup:tagged")),
		Example:   `{"grants": [{"src": ["autogroup:tagged"], "dst": ["*"], "ip": ["*"]}]}`,
	},
	{
		ID:        "policy.autogroup.self",
		Name:      "autogroup:self",
		Tailscale: "autogroup:self",
		Headscale: "autogroup:self",
		Status:    Supported,
		Import:    Carried,
		Uses:      selector(alias("autogroup:self")),
		Example:   `{"grants": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["*"]}]}`,
	},
	{
		ID:        "policy.autogroup.internet",
		Name:      "autogroup:internet",
		Tailscale: "autogroup:internet",
		Headscale: "autogroup:internet",
		Status:    Supported,
		Import:    Carried,
		Uses:      selector(alias("autogroup:internet")),
		Example:   `{"grants": [{"src": ["*"], "dst": ["autogroup:internet"], "ip": ["*"]}]}`,
	},
	{
		ID:        "policy.autogroup.danger-all",
		Name:      "autogroup:danger-all",
		Tailscale: "autogroup:danger-all",
		Headscale: "autogroup:danger-all",
		Status:    Supported,
		Import:    Carried,
		Uses:      selector(alias("autogroup:danger-all")),
		Example:   `{"grants": [{"src": ["autogroup:danger-all"], "dst": ["*"], "ip": ["*"]}]}`,
	},
	{
		ID:        "policy.autogroup.nonroot",
		Name:      "autogroup:nonroot",
		Tailscale: "autogroup:nonroot",
		Headscale: "autogroup:nonroot",
		Status:    Supported,
		Import:    Carried,
		Uses:      selector(alias("autogroup:nonroot")),
		Example: `{"tagOwners": {"tag:s": ["alice@example.com"]},
			"ssh": [{"action": "accept", "src": ["alice@example.com"], "dst": ["tag:s"],
			"users": ["autogroup:nonroot"]}]}`,
	},
	{
		ID:        "policy.autogroup.roles",
		Name:      "Role autogroups",
		Tailscale: "autogroup:admin, owner, it-admin, network-admin, billing-admin, auditor",
		Status:    Unsupported,
		Import:    Blocks,
		Note:      "Headscale has no roles: name the users or a group instead.",
		Uses:      selector(alias(roleAutogroups...)),
		Example:   `{"grants": [{"src": ["autogroup:admin"], "dst": ["*"], "ip": ["*"]}]}`,
		Refusal:   policyv2.ErrAutogroupNotSupportedACLSrc,
	},
	{
		ID:        "policy.autogroup.shared",
		Name:      "autogroup:shared",
		Tailscale: "autogroup:shared",
		Status:    Unsupported,
		Import:    Blocks,
		Note:      "Headscale cannot share devices with other tailnets: remove it.",
		Uses:      selector(alias("autogroup:shared")),
		Example:   `{"grants": [{"src": ["autogroup:shared"], "dst": ["*"], "ip": ["*"]}]}`,
		Refusal:   policyv2.ErrAutogroupNotSupportedACLSrc,
	},
	{
		ID:        "policy.autoApprovers.autogroup",
		Name:      "Autogroups as auto approvers",
		Tailscale: "autoApprovers with autogroup:member or autogroup:tagged",
		Headscale: "autoApprovers",
		Status:    Supported,
		Import:    Carried,
		Note:      "The user-role autogroups are refused here as everywhere.",
		Uses: policyValue(
			equal("autogroup:member", "autogroup:tagged"),
			"autoApprovers",
		),
		Example: `{"autoApprovers": {"exitNode": ["autogroup:member"]}}`,
	},
	{
		ID:        "policy.selector.svc",
		Name:      "Tailscale Services (svc:)",
		Tailscale: "svc:",
		Status:    Unsupported,
		Import:    Blocks,
		Note:      "Headscale has no Tailscale Services: name the hosting devices instead.",
		Uses:      selector(prefix("svc:")),
		Example:   `{"grants": [{"src": ["*"], "dst": ["svc:web"], "ip": ["*"]}]}`,
		Refusal:   policyv2.ErrInvalidAlias,
	},
	{
		ID:        "policy.selector.ipset",
		Name:      "IP set references (ipset:)",
		Tailscale: "ipset:",
		Status:    Unsupported,
		Import:    Blocks,
		Note:      "Name the addresses, or a host, instead of the IP set.",
		Uses:      selector(prefix("ipset:")),
		Example:   `{"grants": [{"src": ["ipset:x"], "dst": ["*"], "ip": ["*"]}]}`,
		Refusal:   policyv2.ErrInvalidAlias,
	},
	{
		ID:        "policy.selector.host-prefix",
		Name:      "Hosts written as host:name",
		Tailscale: "host: in ipsets",
		Status:    Unsupported,
		Import:    Blocks,
		Note: "Tailscale documents host:name inside ipsets only, which Headscale lacks: " +
			"write the address of the host there. Anywhere else, write the bare host name.",
		Uses: selector(prefix("host:")),
		Example: `{"hosts": {"db": "10.0.0.5"},
			"grants": [{"src": ["host:db"], "dst": ["*"], "ip": ["*"]}]}`,
		Refusal: policyv2.ErrInvalidAlias,
	},
	{
		ID:        "policy.selector.user-wildcard",
		Name:      "All users of a domain (user:*@domain)",
		Tailscale: "user:*@domain",
		Headscale: "user:*@domain",
		Status:    Partial,
		Import:    Carried,
		Note:      "Headscale does not check that the domain belongs to the tailnet.",
		Uses:      selector(prefix("user:*@")),
		Example:   `{"grants": [{"src": ["user:*@example.com"], "dst": ["*"], "ip": ["*"]}]}`,
	},
	{
		ID:        "policy.selector.provider-user",
		Name:      "GitHub and passkey users",
		Tailscale: "user@github, user@passkey",
		Headscale: "user@github, user@passkey",
		Status:    Partial,
		Import:    Carried,
		Note: "Matches the Headscale user of that name, which the import names " +
			"after the login; that user cannot log in with GitHub or a passkey.",
		Uses: selector(func(s string) bool {
			// Without the port an ACL dst adds.
			user, _, _ := strings.Cut(s, ":")

			return providerLogin(user)
		}),
		Example: `{"grants": [{"src": ["alice@github"], "dst": ["*"], "ip": ["*"]}]}`,
	},
}
