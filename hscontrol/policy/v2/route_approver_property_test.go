package v2

import (
	"database/sql"
	"net/netip"
	"slices"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

// TestRapidRouteApproverAsAllUsers: for a node that the compile does not know, the
// approver answers as the approvers resolved against every user do, whatever names the
// users share, and as if each prefix was asked for the route.
func TestRapidRouteApproverAsAllUsers(t *testing.T) {
	names := rapid.SampledFrom([]string{"a", "b", "a@x.com", "b@x.com", "c@y.com", ""})
	approver := rapid.Custom(func(rt *rapid.T) AutoApprover {
		switch name := rapid.SampledFrom([]string{
			"a@", "b@", "a@x.com", "b@x.com", "c@y.com", "user:*@x.com",
			"group:one", "group:two", "tag:a",
		}).Draw(rt, "approver"); {
		case isGroup(name):
			return new(Group(name))
		case isTag(name):
			return new(Tag(name))
		default:
			return new(Username(name))
		}
	})
	approvers := rapid.Map(
		rapid.SliceOfN(approver, 0, 3),
		func(as []AutoApprover) AutoApprovers { return as },
	)
	member := rapid.SampledFrom([]Username{"a@", "b@", "a@x.com", "b@x.com", "c@y.com"})
	members := rapid.SliceOfN(member, 0, 3)
	prefix := rapid.Custom(func(rt *rapid.T) netip.Prefix {
		p := netip.PrefixFrom(
			netip.AddrFrom4([4]byte{10, 0, 0, rapid.Byte().Draw(rt, "address")}),
			rapid.SampledFrom([]int{0, 8, 24, 25, 26, 27, 32}).Draw(rt, "bits"),
		)
		if rapid.Bool().Draw(rt, "masked") {
			return p.Masked()
		}

		return p
	})

	rapid.Check(t, func(rt *rapid.T) {
		users := make([]types.User, rapid.IntRange(1, 4).Draw(rt, "users"))
		for i := range users {
			users[i].ID = uint(i + 1)
			users[i].Name = names.Draw(rt, "name")
			users[i].Email = names.Draw(rt, "email")
			users[i].ProviderIdentifier = sql.NullString{
				String: names.Draw(rt, "provider"),
				Valid:  rapid.Bool().Draw(rt, "has a provider"),
			}
		}

		pm := &PolicyManager{
			pol: &Policy{
				Groups: Groups{
					"group:one": members.Draw(rt, "group:one"),
					"group:two": members.Draw(rt, "group:two"),
				},
				AutoApprovers: AutoApproverPolicy{
					Routes:   rapid.MapOfN(prefix, approvers, 0, 6).Draw(rt, "routes"),
					ExitNode: approvers.Draw(rt, "exit node"),
				},
			},
			// The last one may be new.
			users: users[:len(users)-rapid.IntRange(0, 1).Draw(rt, "new user")],
		}

		// Not approved, so not in the compile.
		n := &types.Node{
			ID:       1,
			IPv4:     new(netip.MustParseAddr("100.64.0.1")),
			Hostinfo: &tailcfg.Hostinfo{},
		}
		if rapid.IntRange(0, 3).Draw(rt, "tagged") == 0 {
			n.Tags = []string{"tag:a"}
		} else {
			owner := rapid.SampledFrom(users).Draw(rt, "owner")
			n.UserID = &owner.ID
			// The copy of a login can be older than the users.
			owner.Name = rapid.SampledFrom([]string{owner.Name, "old"}).
				Draw(rt, "its copy")
			n.User = &owner
		}

		node := n.View()

		all := pm.users
		if u := node.PolicyUser(); u.Valid() &&
			!slices.ContainsFunc(all, func(k types.User) bool { return k.ID == u.ID() }) {
			all = append(slices.Clone(all), *u.AsStruct())
		}

		autoMap, exitSet, err := resolveAutoApprovers(
			pm.pol,
			all,
			views.SliceOf([]types.NodeView{node}),
		)
		require.NoError(rt, err)

		canApprove := pm.RouteApprover(node)

		routes := append(
			rapid.SliceOfN(prefix, 1, 8).Draw(rt, "announced"),
			tsaddr.AllIPv4(),
			tsaddr.AllIPv6(),
		)

		for _, route := range routes {
			want := false
			if tsaddr.IsExitRoute(route) {
				want = exitSet != nil && exitSet.Contains(*n.IPv4)
			} else {
				for prefix, addrs := range autoMap {
					want = want || prefix.Bits() <= route.Bits() &&
						prefix.Overlaps(route) && addrs.Contains(*n.IPv4)
				}
			}

			require.Equal(rt, want, canApprove(route), "%s", route)
		}
	})
}
