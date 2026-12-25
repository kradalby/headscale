package tscompat

import "strconv"

// settings are the tailnet settings, `GET /tailnet/-/settings`. Headscale
// sets them in its configuration file, so what it has the admin writes, and
// a row with Set is reported when the server does not hold the value.
var settings = []Feature{
	{
		ID:        "settings.aclsExternallyManagedOn",
		Name:      "Policy managed outside the admin console",
		Tailscale: "aclsExternallyManagedOn",
		Headscale: "policy.mode",
		Status:    Partial,
		Import:    ByHand,
		Note: "Import with policy.mode: database, which the import needs. To keep the " +
			"policy in a file after, save `headscale policy get` and set policy.mode: file " +
			"and policy.path.",
		Uses: settingIs("aclsExternallyManagedOn", true),
	},
	{
		ID:        "settings.aclsExternalLink",
		Name:      "Link to where the policy is managed",
		Tailscale: "aclsExternalLink",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale has no link to a repository.",
		Uses:      settingIsNot("aclsExternalLink", ""),
	},
	{
		ID:        "settings.devicesApprovalOn",
		Name:      "Device approval",
		Tailscale: "devicesApprovalOn",
		Headscale: "node.device_approval",
		Status:    Supported,
		Import:    ByHand,
		Set:       settingOn("devicesApprovalOn"),
	},
	{
		ID:        "settings.devicesAutoUpdatesOn",
		Name:      "Client auto-updates by default",
		Tailscale: "devicesAutoUpdatesOn",
		Headscale: "auto_update.enabled",
		Status:    Supported,
		Import:    ByHand,
		Set:       settingOn("devicesAutoUpdatesOn"),
	},
	{
		ID:        "settings.devicesKeyDurationDays",
		Name:      "Key expiry",
		Tailscale: "devicesKeyDurationDays",
		Headscale: "node.expiry",
		Status:    Supported,
		Import:    ByHand,
		Note: "Set it before the import: a device with key expiry on and no date gets one " +
			"from it then. A user's login with a new node key takes its date from it when " +
			"neither the client nor the identity provider gives one; 0s is never.",
		Set: keyDuration,
	},
	{
		ID:        "settings.httpsEnabled",
		Name:      "HTTPS certificates",
		Tailscale: "httpsEnabled",
		Headscale: "dns.certificates.enabled",
		Status:    Partial,
		Import:    ByHand,
		Note: "Needs a public base domain and a DNS-01 provider; " +
			"ts.net certificates do not carry over.",
		Uses: settingIs("httpsEnabled", true),
	},
	{
		ID:        "settings.usersApprovalOn",
		Name:      "User approval",
		Tailscale: "usersApprovalOn",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale has no user approval: every user that can log in is in.",
		Uses:      settingIs("usersApprovalOn", true),
	},
	{
		ID:        "settings.usersRoleAllowedToJoinExternalTailnets",
		Name:      "Joining other tailnets",
		Tailscale: "usersRoleAllowedToJoinExternalTailnets",
		Status:    NotApplicable,
		Import:    Lost,
		Note:      "Headscale has one tailnet.",
		Uses:      settingIsNot("usersRoleAllowedToJoinExternalTailnets", "none"),
	},
	{
		ID:        "settings.networkFlowLoggingOn",
		Name:      "Network flow logs",
		Tailscale: "networkFlowLoggingOn",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale collects no flow logs.",
		Issue:     "https://github.com/juanfont/headscale/issues/1687",
		Uses:      settingIs("networkFlowLoggingOn", true),
	},
	{
		ID:        "settings.regionalRoutingOn",
		Name:      "Regional routing",
		Tailscale: "regionalRoutingOn",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale fails over between subnet routers; it does not route by region.",
		Uses:      settingIs("regionalRoutingOn", true),
	},
	{
		ID:        "settings.routeSelection",
		Name:      "Route selection",
		Tailscale: "routeSelection",
		Headscale: "route failover",
		Status:    Partial,
		Import:    Lost,
		Note:      "Headscale has only active-passive-failover.",
		Uses:      settingIsNot("routeSelection", "active-passive-failover"),
	},
	{
		ID:        "settings.postureIdentityCollectionOn",
		Name:      "Posture identity collection",
		Tailscale: "postureIdentityCollectionOn",
		Status:    Unsupported,
		Import:    Lost,
		Note:      "Headscale collects no device identity.",
		Uses:      settingIs("postureIdentityCollectionOn", true),
	},
	{
		ID:        "settings.adminConsoleSessionTimeoutMinutes",
		Name:      "Admin console session timeout",
		Tailscale: "adminConsoleSessionTimeoutMinutes",
		Status:    NotApplicable,
		Import:    Lost,
		Note:      "Headscale has no admin console. Not reported.",
	},
}

// keyDuration is the key expiry of the tailnet as node.expiry takes it.
func keyDuration(s *Snapshot) any {
	days, ok := s.Settings["devicesKeyDurationDays"].(float64)
	if !ok {
		return nil
	}

	return strconv.Itoa(int(days)*24) + "h"
}
