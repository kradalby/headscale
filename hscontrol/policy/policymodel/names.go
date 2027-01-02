package policymodel

import (
	"regexp"
	"strings"
)

// labelLength is the longest label of a DNS name (RFC 1035).
const labelLength = 63

// numbered is a label that ends in a number, as a server writes one.
var numbered = regexp.MustCompile(`^(.*)(-(?:0|[1-9][0-9]{0,17}))$`)

// NameFollows reports whether name is one the server gave a device for its host name
// host, a label: that, or that and a number where another device has it. Such a name
// changes with the host name, and one that a person gave stays. A host that leaves the
// number no room is cut, and its hyphens at the cut can go.
func NameFollows(name, host string) bool {
	if name == host {
		return true
	}

	parts := numbered.FindStringSubmatch(name)
	if parts == nil {
		return false
	}

	cut := host[:min(len(host), labelLength-len(parts[2]))]

	return parts[1] == cut || parts[1] == strings.TrimRight(cut, "-")
}
