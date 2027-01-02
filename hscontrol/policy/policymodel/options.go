package policymodel

import (
	"time"

	"pgregory.net/rapid"
)

// Options are the server options a case runs under, drawn per case so
// that every property crosses them with every scenario, not only the
// combinations a test names. A level applies what its depth has and pins
// the rest.
type Options struct {
	// CapabilitySources and FilterChunks are policy.capability_sources
	// and policy.filter_chunks.
	CapabilitySources, FilterChunks bool
	// MagicDNS is dns.magic_dns.
	MagicDNS bool
	// BatchDelay is tuning.batch_change_delay: from a few milliseconds to
	// the production default, which coalesces every change of a step.
	BatchDelay time.Duration
}

var batchDelays = []time.Duration{
	20 * time.Millisecond,
	time.Millisecond,
	800 * time.Millisecond,
}

// DrawOptions draws a case's options; shrunk, both policy options off,
// no magic DNS and a short batch delay.
func DrawOptions(t *rapid.T) Options {
	return Options{
		CapabilitySources: rapid.Bool().Draw(t, "capability-sources"),
		FilterChunks:      rapid.Bool().Draw(t, "filter-chunks"),
		MagicDNS:          rapid.Bool().Draw(t, "magic-dns"),
		BatchDelay:        pick(t, batchDelays, "batch-delay"),
	}
}
