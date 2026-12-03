// Oracles over the SaaS captures, on headscale's IP-form output:
//
//   - probes: every captured node's SaaS filter and headscale's filter for
//     it behave alike in the node's own client (check B), whether or not
//     they are written alike;
//   - expander: the captured filters survive [expandCapSources], as they
//     are and with their node sources turned into caps stamped on the
//     captured netmap (check A on cap-free input);
//   - merge order: whether reducing each rule to the node before merging
//     would give the filter headscale gives today, which merges first.
//
// Nodes come from the builders of the compat tests that own each
// directory, so a capture means here what it means there.

package v2

import (
	"net/netip"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
)

// inOrderOpts compare filters as written, every list in order.
var inOrderOpts = []cmp.Option{
	cmpopts.EquateEmpty(),
	cmpopts.EquateComparable(netip.Prefix{}, netip.Addr{}),
}
