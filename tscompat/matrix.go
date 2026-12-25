package tscompat

// Matrix is every area of the comparison, in the order reports show them.
var Matrix = []Area{
	{Name: "Policy", Features: policySections},
	{Name: "Policy: Tailscale SSH", Features: policySSH},
	{Name: "Policy: selectors", Features: policySelectors},
	{Name: "Policy: node attributes", Features: policyNodeAttrs},
	{Name: "Devices", Features: devices},
	{Name: "Users", Features: users},
	{Name: "DNS", Features: dnsFeatures},
	{Name: "Settings", Features: settings},
	{Name: "Keys", Features: keys},
	{Name: "Integrations", Features: integrations},
}
