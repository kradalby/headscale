// Package tscompat compares a Tailscale tailnet with what this Headscale
// supports.
//
// The matrix is the list of every Tailscale feature Headscale knows of, one
// [Feature] per row, one file per area (policy.go, devices.go, …). To record
// that Headscale gained a feature, change the Status and Import of its row.
//
// [Verify] runs the matrix against a [Snapshot] of a real tailnet and reports
// what that tailnet uses and what happens to it on import.
package tscompat

// Status says how well Headscale supports a Tailscale feature.
type Status int

const (
	// Supported: Headscale behaves as Tailscale does.
	Supported Status = iota + 1
	// Partial: Headscale has the feature with limits; the Note names them.
	Partial
	// Silent: Headscale accepts the feature and does nothing with it.
	Silent
	// Unsupported: Headscale refuses the feature or has no equivalent.
	Unsupported
	// NotApplicable: the feature only makes sense on Tailscale's service.
	NotApplicable
	// Unverified: no row knows the feature; nobody has checked it. Only
	// the sweep of unknown keys reports it, never a row.
	Unverified
)

// Import says what an import does with a feature the tailnet uses.
type Import int

const (
	// Carried: the import brings it over.
	Carried Import = iota + 1
	// ByHand: Headscale has it, the import cannot set it; the admin does.
	ByHand
	// Lost: Headscale has no place for it; it does not come over.
	Lost
	// Blocks: the import refuses to run until the tailnet stops using it.
	Blocks
)

// Feature is one row of the matrix.
type Feature struct {
	// ID is stable and unique: "policy.ipsets", "device.tags".
	ID   string
	Name string

	// Tailscale is where the feature lives there: a policy key, an API field.
	// A top-level policy key or a settings key is spelled bare ("postures",
	// "usersApprovalOn"): that is how the sweep of unknown keys knows a
	// row covers it.
	Tailscale string
	// Headscale is what it maps to here: a policy key, a config key, a field.
	// Empty when there is none.
	Headscale string

	Status Status
	Import Import

	// Note is one sentence for the admin: the limit, or what to change.
	Note string
	// Issue is the tracking issue, when there is one.
	Issue string

	// Uses finds where a tailnet uses the feature. Nil when a snapshot
	// cannot show it, or only the policy check can; the Note says which.
	Uses Detector

	// Set makes the row a key of Headscale's configuration file, the one
	// Headscale names: it is the value the tailnet needs there, nil when
	// the snapshot does not tell. The row is then used when the server
	// holds another value, so it has no Uses.
	Set func(*Snapshot) any

	// Example is a policy that uses the feature. The matrix test loads it
	// with Headscale's parser: it must load unless Refusal is set, and then
	// it must fail with that error. This keeps Status true to the code.
	Example string
	Refusal error
}

// Detector lists the places a tailnet uses a feature.
type Detector func(*Snapshot) []Use

// Use is one place a tailnet uses a feature.
type Use struct {
	// Where names the place: "policy: ssh[0].recorder", "device imp-router".
	Where string `json:"where"`
	// What is the value found there, when it helps.
	What string `json:"what,omitempty"`
}

// Area groups the features of one part of a tailnet.
type Area struct {
	Name     string
	Features []Feature
}

func (s Status) String() string {
	switch s {
	case Supported:
		return "supported"
	case Partial:
		return "partial"
	case Silent:
		return "silent"
	case Unsupported:
		return "unsupported"
	case NotApplicable:
		return "not-applicable"
	case Unverified:
		return "unverified"
	}

	return "unknown"
}

func (s Status) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (i Import) String() string {
	switch i {
	case Carried:
		return "carried"
	case ByHand:
		return "by-hand"
	case Lost:
		return "lost"
	case Blocks:
		return "blocks"
	}

	return "unknown"
}

func (i Import) MarshalText() ([]byte, error) { return []byte(i.String()), nil }
