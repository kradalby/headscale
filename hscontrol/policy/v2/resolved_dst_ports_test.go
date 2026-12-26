package v2

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
)

// maxDstPorts counts a destination alias as one prefix, but the compile
// expands autogroup:member, tags, groups, users and autogroup:self to every
// device they name, so a policy far under the declared limit could emit a
// filter that grows with the tailnet. A write is counted against the nodes.
func TestResolvedDstPortsBounded(t *testing.T) {
	prev := maxResolvedDstPorts
	maxResolvedDstPorts = 1000

	t.Cleanup(func() { maxResolvedDstPorts = prev })

	ports := strings.TrimSuffix(strings.Repeat(`"443",`, 20), ",")
	// The first grant fits any tailnet here; the second is 20 entries per
	// member, over the limit from 50 members.
	member := []byte(`{"grants": [
		{"src": ["*"], "dst": ["100.64.0.1"], "ip": ["22"]},
		{"src": ["*"], "dst": ["autogroup:member"], "ip": [` + ports + `]}]}`)
	self := []byte(`{"grants": [
		{"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": [` + ports + `]}]}`)

	for _, pol := range [][]byte{member, self} {
		_, err := unmarshalPolicy(pol)
		require.NoError(t, err, "declared size is under maxDstPorts")
	}

	users, big := benchNodes(100)
	_, small := benchNodes(10)

	t.Run("write refuses", func(t *testing.T) {
		for _, pol := range [][]byte{member, self} {
			_, err := PreparePolicy(pol, users, big.ViewSlice())
			require.ErrorIs(t, err, ErrTooManyResolvedDstPorts)
		}
	})

	// The graph installs only a policy the write checks prepared, so a
	// refused write has nothing to install and the policy in force stays.
	t.Run("write refused prepares nothing", func(t *testing.T) {
		p, err := PreparePolicy(member, users, big.ViewSlice())
		require.ErrorIs(t, err, ErrTooManyResolvedDstPorts)
		require.Nil(t, p)
	})

	t.Run("growth applies in full", func(t *testing.T) {
		for _, pol := range [][]byte{member, self} {
			pm, err := NewPolicyManager(pol, users, small.ViewSlice())
			require.NoError(t, err)

			// A growing tailnet must not fail node writes or lose rules.
			grown, err := NewPolicyManagerFrom(pm, pol, users, big.ViewSlice())
			require.NoError(t, err)
			require.Greater(t, compiledDstPortsOf(grown), maxResolvedDstPorts)
		}
	})
}

func TestResolvedDstPortsMatchesCompiler(t *testing.T) {
	prev := maxResolvedDstPorts

	t.Cleanup(func() { maxResolvedDstPorts = prev })

	users, nodes := benchNodes(100)
	v6 := netip.MustParseAddr("fd7a:115c:a1e0::2")
	nodes[1].IPv6 = &v6

	for _, policy := range []string{
		`{"acls":[{"action":"accept","src":["*"],"dst":["u2@:443"]}]}`,
		`{"grants":[{"src":["*"],"dst":["u2@"],"ip":["443"],"app":{"example.com/cap/test":[{}]}}]}`,
		`{"grants":[{"src":["u2@"],"dst":["autogroup:self"],"ip":["80"]}]}`,
		`{"grants":[{"src":["u2@","autogroup:member"],"dst":["autogroup:self"],"ip":["80"]}]}`,
		`{"grants":[{"src":["*"],"dst":["*"],"app":{"example.com/cap/test":[{}]}}]}`,
		`{"grants":[{"src":["autogroup:member"],"dst":["100.64.0.1"],"app":{"tailscale.com/cap/drive":[{}]}}]}`,
		// u1 holds no node, so these sources resolve to nothing and the
		// rules compile to no port entries; capabilities still compile.
		`{"acls":[{"action":"accept","src":["u1@"],"dst":["*:*"]}]}`,
		`{"groups":{"group:empty":["u1@"]},"grants":[{"src":["group:empty"],"dst":["autogroup:member"],"ip":["443"]}]}`,
		`{"tagOwners":{"tag:none":["u2@"]},"grants":[{"src":["tag:none"],"dst":["u2@"],"ip":["443"]}]}`,
		`{"grants":[{"src":["u1@"],"dst":["u2@"],"ip":["443"],"app":{"example.com/cap/test":[{}]}}]}`,
		// Via rules compile per router: the destinations its approved routes
		// overlap, per port range; nothing when no router holds the tag.
		`{"tagOwners":{"tag:router":["u1@"]},"grants":[{"src":["u2@"],"dst":["10.0.0.0/8","10.1.0.0/24","192.168.0.0/16"],"ip":["22","443"],"via":["tag:router"]}]}`,
		`{"tagOwners":{"tag:none":["u1@"]},"grants":[{"src":["u2@"],"dst":["10.0.0.0/8"],"ip":["*"],"via":["tag:none"]}]}`,
		`{"tagOwners":{"tag:router":["u1@"]},"grants":[{"src":["u2@"],"dst":["10.0.0.0/8"],"ip":["443"],"app":{"example.com/cap/test":[{}]},"via":["tag:router"]}]}`,
	} {
		pm, err := NewPolicyManager([]byte(policy), users, nodes.ViewSlice())
		require.NoError(t, err)

		maxResolvedDstPorts = compiledDstPortsOf(pm)

		_, err = PreparePolicy([]byte(policy), users, nodes.ViewSlice())
		require.NoError(t, err, policy)

		maxResolvedDstPorts--
		_, err = PreparePolicy([]byte(policy), users, nodes.ViewSlice())
		require.ErrorIs(t, err, ErrTooManyResolvedDstPorts, policy)
	}
}

func TestSelfDstPortsStopsOverBudget(t *testing.T) {
	users, nodes := benchNodes(100)
	owners := buildUserNodeIndex(nodes.ViewSlice())
	src, err := Wildcard.Resolve(nil, users, nodes.ViewSlice())
	require.NoError(t, err)

	// Stop at the first owner that exceeds the budget, even on an exact boundary.
	count := selfDstPorts(owners, []ResolvedAddresses{src}, 1, false, 0, 20)
	require.Equal(t, int64(30), count)
}

// compiledDstPortsOf counts pm's address compile. The graph builds
// autogroup:self rules per node as they are read, so they are built here
// for every user, as main's compile does. Via rules are counted from what
// each router is served, not from the estimate under test.
func compiledDstPortsOf(pm *PolicyManager) int64 {
	grants := pm.addresses().compiledGrants
	precomputeSelfRules(grants, pm.userNodeIdx())

	var n int64

	count := func(rules []tailcfg.FilterRule) {
		for _, r := range rules {
			n += int64(len(r.DstPorts))
			for _, c := range r.CapGrant {
				n += int64(len(c.Dsts))
			}
		}
	}

	for i, g := range grants {
		count(g.rules)

		if g.via != nil {
			for _, node := range pm.nodes.All() {
				count(pm.grantRulesFor(i, node))
			}
		}

		if g.self != nil {
			for _, kr := range g.self.byUser {
				count(kr.rules)
			}
		}
	}

	return n
}

// filtersOf builds the filters of pm's document on users and nodes, as the
// world's cells do.
func filtersOf(pm *PolicyManager, users types.Users, nodes types.Nodes) *Filters {
	nodes = slices.Clone(nodes)
	slices.SortFunc(nodes, func(a, b *types.Node) int { return cmp.Compare(a.ID, b.ID) })

	sel := SelectorsFor(nil, pm)
	nm := nodeMapOf(nodes)
	roles := Roles{}.Update(NewUserSets(nil, sel, users), nm, nil)

	return NewFilters(
		BuildTemplates(nil, sel),
		Postings{}.Update(roles),
		SubnetApprovals{}.Update(nm),
		nodes.ViewSlice(),
	)
}

// TestRapidPolicyWritesHoldResolvedDstLimit: a policy write whose
// destinations, ACLs and grants alike, resolve on the tailnet's nodes to
// more entries than the limit is refused for its size (CHANGELOG: each
// address or prefix once per port range, app capability destinations with
// their companions, autogroup:self per source, via per router). The entries are what the
// compile serves; the limit is drawn around them, as the production one
// sits far above any generated tailnet. Two-sided: a write at exactly its
// entries is accepted, so a rule counts only what it compiles to, and one
// whose sources resolve to no node adds no port entry. Not parallel: the
// limit is a package var.
func TestRapidPolicyWritesHoldResolvedDstLimit(t *testing.T) {
	prev := maxResolvedDstPorts

	t.Cleanup(func() { maxResolvedDstPorts = prev })

	gen := policymodel.Scenarios(propertySteps)

	rapid.Check(t, func(t *rapid.T) {
		worlds := gen.Draw(t, "scenario").Worlds()
		w := worlds[rapid.IntRange(0, len(worlds)-1).Draw(t, "world")]
		users, nodes := w.Topology.Build()

		maxResolvedDstPorts = prev

		pm, err := NewPolicyManager(w.Policy.HuJSON(), users, nodes.ViewSlice())
		if err != nil {
			t.Fatalf("the policy does not compile: %s", stableError(err))
		}

		// Refused whatever its size: users changed under it.
		if tokens, _ := pm.AmbiguousUserReferences(); len(tokens) > 0 {
			t.Skip("a token several users answer to")
		}

		entries := compiledDstPortsOf(pm)

		// What a growing tailnet is warned by counts the same, from the
		// filters' inputs.
		counted, err := filtersOf(pm, users, nodes).DstEntries()
		if err != nil || counted != entries {
			t.Fatalf(
				"the filters count %d entries (%v), the compile %d\n%s",
				counted,
				err,
				entries,
				w.Policy.HuJSON(),
			)
		}

		over := entries > 0 && rapid.Bool().Draw(t, "over")
		if over {
			// One under is the edge: an estimate short by any rule's
			// entries is accepted there.
			maxResolvedDstPorts = rapid.OneOf(rapid.Just(entries-1), rapid.Int64Range(0, entries-1)).
				Draw(t, "limit")
		} else {
			maxResolvedDstPorts = entries
		}

		_, err = PreparePolicy(w.Policy.HuJSON(), users, nodes.ViewSlice())
		if over && !errors.Is(err, ErrTooManyResolvedDstPorts) {
			t.Fatalf(
				"%d entries over a limit of %d, the write answers %v\n%s",
				entries,
				maxResolvedDstPorts,
				err,
				w.Policy.HuJSON(),
			)
		}

		if !over && err != nil {
			t.Fatalf(
				"%d entries within a limit of %d, the write answers %v\n%s",
				entries,
				maxResolvedDstPorts,
				err,
				w.Policy.HuJSON(),
			)
		}
	})
}
