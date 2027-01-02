package state

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// BenchmarkJudgeRoutes is what the auto-approval of what a client announces adds to a
// write, by the routes, which the client chooses, and the size of the policy.
func BenchmarkJudgeRoutes(b *testing.B) {
	for _, size := range []struct{ routes, users, approvers int }{
		{1, 200, 40}, {256, 20, 10}, {256, 200, 40}, {4096, 200, 40},
	} {
		s := newRetagTestState(b)
		user := s.CreateUserForTest("u0")
		members := []string{"u0@"}

		for i := 1; i < size.users; i++ {
			name := fmt.Sprintf("u%d", i)
			s.CreateUserForTest(name)
			members = append(members, name+"@")
		}

		require.NoError(b, s.UpdatePolicyManagerUsersForTest())

		approvers := map[string]any{}
		for i := range size.approvers {
			approvers[fmt.Sprintf("192.168.%d.0/24", i)] = []string{"group:net", "tag:a"}
		}

		owners := []string{"group:net"}
		policy, err := json.Marshal(map[string]any{
			"groups":        map[string]any{"group:net": members},
			"tagOwners":     map[string]any{"tag:a": owners, "tag:b": owners},
			"autoApprovers": map[string]any{"routes": approvers},
		})
		require.NoError(b, err)

		_, err = s.SetPolicy(policy)
		require.NoError(b, err)

		pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(b, err)

		routes := func(second byte) []netip.Prefix {
			var rs []netip.Prefix

			for i := range size.routes {
				addr := netip.AddrFrom4([4]byte{10, second + byte(i>>8), byte(i), 0})
				rs = append(rs, netip.PrefixFrom(addr, 24))
			}

			return rs
		}

		join := func(b *testing.B) types.NodeView {
			b.Helper()

			node, err := s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:    &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					NodeKey: key.NewNode().Public(),
					Hostinfo: &tailcfg.Hostinfo{
						Hostname:    "router",
						RoutableIPs: routes(0),
					},
				},
				key.NewMachine().Public(),
			)
			require.NoError(b, err)

			return node
		}

		b.Run(
			fmt.Sprintf(
				"routes=%d/users=%d/approvers=%d",
				size.routes,
				size.users,
				size.approvers,
			),
			func(b *testing.B) {
				b.Run("join", func(b *testing.B) {
					for b.Loop() {
						join(b)
					}
				})
				b.Run("retag", func(b *testing.B) {
					node, i := join(b), 0
					for b.Loop() {
						i++
						_, err := s.SetNodeTags(
							node.ID(),
							[]string{[]string{"tag:a", "tag:b"}[i%2]},
						)
						require.NoError(b, err)
					}
				})
				b.Run("report of a waiting device", func(b *testing.B) {
					node, i := join(b), 0
					_, err := s.SetNodeApproval(node.ID(), "", false)
					require.NoError(b, err)

					for b.Loop() {
						i++
						require.NoError(b, s.UpdateNodeFromMapRequest(
							b.Context(),
							node.ID(),
							tailcfg.MapRequest{
								NodeKey: node.NodeKey(),
								Hostinfo: &tailcfg.Hostinfo{
									Hostname:    "router",
									RoutableIPs: routes(byte(i%2) * 100),
								},
							},
						))
					}
				})
			},
		)
	}
}
