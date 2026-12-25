package tscompat

// settingTriggers is a tailnet for each settings row that uses its
// feature: the row "settings.<key>" with the setting key at the value
// below. A number is float64, as JSON decodes it.
var settingTriggers = func() map[string]Snapshot {
	m := make(map[string]Snapshot)
	for k, v := range map[string]any{
		"aclsExternallyManagedOn":                true,
		"aclsExternalLink":                       "https://example.com/policy",
		"devicesApprovalOn":                      true,
		"devicesAutoUpdatesOn":                   true,
		"devicesKeyDurationDays":                 180.0,
		"httpsEnabled":                           true,
		"usersApprovalOn":                        true,
		"usersRoleAllowedToJoinExternalTailnets": "admin",
		"networkFlowLoggingOn":                   true,
		"regionalRoutingOn":                      true,
		"routeSelection":                         "regional",
		"postureIdentityCollectionOn":            true,
	} {
		m["settings."+k] = Snapshot{Settings: map[string]any{k: v}}
	}

	return m
}()
