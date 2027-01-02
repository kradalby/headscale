package v2

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/views"
)

// TestPolicyReadsNoRealUser: the policy asks for the user of a node only through
// PolicyUser, which names none while the client asks for refused tags. A call of User
// would give such a device its user's rights back.
func TestPolicyReadsNoRealUser(t *testing.T) {
	t.Parallel()

	files, err := os.ReadDir(".")
	require.NoError(t, err)

	fset := token.NewFileSet()

	for _, f := range files {
		name := f.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}

		file, err := parser.ParseFile(fset, name, nil, 0)
		require.NoError(t, err)

		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) > 0 {
				return true
			}

			sel, ok := call.Fun.(*ast.SelectorExpr)
			if ok && sel.Sel.Name == "User" {
				t.Errorf(
					"%s: User() of a node; use PolicyUser()",
					fset.Position(sel.Pos()),
				)
			}

			return true
		})
	}
}

// TestRefusedAskKeepsRoutesOnly: the auto-approvers take a refused device for its
// user's and nothing else does, whichever of them reads a name of the user first.
func TestRefusedAskKeepsRoutesOnly(t *testing.T) {
	t.Parallel()

	alice := types.User{
		Name: "alice",
		ID:   1,
	}

	at := func(ip string) *netip.Addr { return new(netip.MustParseAddr(ip)) }
	asker := &types.Node{
		ID: 1, Hostname: "asker", IPv4: at("100.64.0.1"), Approved: true,
		UserID: &alice.ID, User: &alice, AskRefused: true,
	}
	server := &types.Node{
		ID: 2, Hostname: "server", IPv4: at("100.64.0.2"), Approved: true,
		Tags: types.Strings{"tag:server"},
	}
	nodes := views.SliceOf([]types.NodeView{asker.View(), server.View()})

	for name, owners := range map[string]string{
		"approvers first":  ``,
		"tag owners first": `"alice@", "group:own"`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			policy := `{
				"groups": {"group:own": ["alice@"]},
				"tagOwners": {"tag:server": [` + owners + `]},
				"autoApprovers": {
					"routes": {"10.1.0.0/16": ["alice@"], "10.2.0.0/16": ["group:own"]},
					"exitNode": ["alice@"],
				},
				"grants": [
					{"src": ["alice@", "group:own"], "dst": ["tag:server"], "ip": ["*"]},
				],
				"ssh": [{
					"action": "accept", "src": ["alice@", "group:own"],
					"dst": ["tag:server"], "users": ["root"],
				}],
				"nodeAttrs": [
					{"target": ["alice@"], "attr": ["user"]},
					{"target": ["group:own"], "attr": ["group"]},
				],
			}`

			pm, err := NewPolicyManager([]byte(policy), []types.User{alice}, nodes)
			require.NoError(t, err)

			// The next compile takes over what this one resolved.
			next, err := NewPolicyManagerFrom(
				pm,
				[]byte(policy),
				[]types.User{alice},
				nodes,
			)
			require.NoError(t, err)

			for _, pm := range []*PolicyManager{pm, next} {
				// The audit reads what the compile resolved.
				require.NoError(t, auditCompile(pm, []types.User{alice}, nodes))

				for _, route := range []string{"10.1.1.0/24", "10.2.1.0/24", "0.0.0.0/0"} {
					assert.True(
						t,
						pm.NodeCanApproveRoute(
							asker.View(),
							netip.MustParsePrefix(route),
						),
						route,
					)
				}

				attrs := pm.NodeCapMap(asker.ID)
				assert.NotContains(t, attrs, nodecap.Cap("user"))
				assert.NotContains(t, attrs, nodecap.Cap("group"))

				ssh, err := pm.SSHPolicy("", server.View())
				require.NoError(t, err)

				if ssh != nil {
					assert.Empty(t, ssh.Rules)
				}
			}
		})
	}
}

// TestRefusalsAreCountedFromTheLastCompile: a compile that takes over from the last one
// knows as one from scratch whether a node is refused, so its auto-approvers are the same.
func TestRefusalsAreCountedFromTheLastCompile(t *testing.T) {
	t.Parallel()

	alice := types.User{Name: "alice", ID: 1}
	users := []types.User{alice}
	node := func(id types.NodeID, refused bool) *types.Node {
		ip := netip.MustParseAddr(fmt.Sprintf("100.64.0.%d", id))

		return &types.Node{
			ID: id, IPv4: &ip, Approved: true,
			UserID: &alice.ID, User: &alice, AskRefused: refused,
		}
	}
	tagged := node(1, false)
	tagged.Tags, tagged.UserID, tagged.User = types.Strings{"tag:server"}, nil, nil

	const policy = `{
		"tagOwners": {"tag:server": []},
		"autoApprovers": {
			"routes": {"10.1.0.0/16": ["alice@"]}, "exitNode": ["alice@"],
		},
	}`

	for _, maps := range []bool{true, false} {
		var prev *PolicyManager

		for i, step := range []struct {
			nodes   types.Nodes
			refused int
		}{
			{types.Nodes{node(1, false), node(2, false)}, 0},
			{types.Nodes{node(1, true), node(2, false)}, 1},
			{types.Nodes{node(1, true), node(2, false), node(3, true)}, 2},
			{types.Nodes{node(1, true), node(2, true), node(3, true)}, 3},
			{types.Nodes{tagged, node(2, true), node(3, true)}, 2},
			{types.Nodes{tagged, node(2, true)}, 1},
			{types.Nodes{tagged, node(2, false)}, 0},
		} {
			var members *NodeMap
			if maps {
				members = nodeMapOf(step.nodes)
			}

			nodes := step.nodes.ViewSlice()

			next, err := NewPolicyManagerFromMembers(
				prev,
				[]byte(policy),
				users,
				nodes,
				members,
			)
			require.NoError(t, err)

			fresh, err := NewPolicyManager([]byte(policy), users, nodes)
			require.NoError(t, err)

			assert.Equal(t, step.refused, next.refused, "maps=%t step %d", maps, i)
			assert.Equal(t, step.refused, fresh.refused, "maps=%t step %d", maps, i)

			for _, n := range step.nodes {
				for _, route := range []string{"10.1.1.0/24", "0.0.0.0/0"} {
					assert.Equal(
						t,
						!n.IsTagged(),
						next.NodeCanApproveRoute(n.View(), netip.MustParsePrefix(route)),
						"maps=%t step %d node %d %s",
						maps,
						i,
						n.ID,
						route,
					)
				}
			}

			prev = next
		}
	}
}

// auditCompile holds who each name lists to what the compile pm resolved it to.
func auditCompile(
	pm *PolicyManager,
	users []types.User,
	nodes views.Slice[types.NodeView],
) error {
	table := make(types.Nodes, 0, nodes.Len())
	for _, n := range nodes.All() {
		table = append(table, n.AsStruct())
	}

	members, sel := nodeMapOf(table), SelectorsFor(nil, pm)
	us := NewUserSets(nil, sel, users)
	roles := Roles{}.Update(us, members, nil)

	_, err := AuditMembership(Membership{
		Selectors: sel, UserSets: us, Roles: roles, Postings: Postings{}.Update(roles),
		Users: users, Nodes: members, Policy: pm, Current: true,
	})

	return err
}

// TestRapidRefusedAskOrderOfNames: a policy names one user in many places, and the
// compile asks for each name once. Which place asks first changes no answer: the
// auto-approvers answer as if no ask were refused, everything else as if the policy had
// no auto-approvers.
func TestRapidRefusedAskOrderOfNames(t *testing.T) {
	t.Parallel()

	judged := 0

	ran := 0

	rapid.Check(t, func(t *rapid.T) {
		ran++

		w := compiled(policymodel.Worlds().Draw(t, "world"))

		// Only a user's device is refused.
		var askers []int

		for i, n := range w.Topology.Nodes {
			if !n.Tagged() {
				askers = append(askers, i)
			}
		}

		if len(askers) == 0 {
			t.Skip("no user's device")
		}

		asker := &w.Topology.Nodes[rapid.SampledFrom(askers).Draw(t, "asker")]
		asker.Refused = true

		// A name that approves and is asked for elsewhere, which seldom is so by chance.
		if rapid.Bool().Draw(t, "same-name") {
			// The first names are the first users'.
			owner := policymodel.Sel{Kind: policymodel.SelUser}
			if i := int(asker.User) - 1; i < 4 {
				owner.I = i
			}

			name := rapid.SampledFrom([]policymodel.Sel{
				owner, {Kind: policymodel.SelGroup},
			}).Draw(t, "name")

			w.Policy.AutoApprovers.Exit = append(
				slices.Clip(w.Policy.AutoApprovers.Exit),
				name,
			)
			w.Policy.NodeAttrs = append(
				slices.Clip(w.Policy.NodeAttrs),
				policymodel.NodeAttr{Targets: []policymodel.Sel{name}, Attrs: []int{0}},
			)
		}

		compile := func(w policymodel.World) (*PolicyManager, types.Nodes) {
			users, nodes := w.Topology.Build()

			pm, err := NewPolicyManager(w.Policy.HuJSON(), users, nodes.ViewSlice())
			if err != nil {
				t.Fatalf("the generated policy is refused: %v", err)
			}

			return pm, nodes
		}

		pm, nodes := compile(w)

		users, _ := w.Topology.Build()

		err := auditCompile(pm, users, nodes.ViewSlice())
		if err != nil {
			t.Fatal(err)
		}

		all := w
		all.Topology.Nodes = slices.Clone(w.Topology.Nodes)

		for i := range all.Topology.Nodes {
			all.Topology.Nodes[i].Refused = false
		}

		own, owned := compile(all)

		bare := w
		bare.Policy.AutoApprovers = policymodel.AutoApprovers{}
		rest, _ := compile(bare)

		for i, n := range nodes {
			for _, p := range policymodel.Prefixes {
				got := pm.NodeCanApproveRoute(n.View(), p)

				if want := own.NodeCanApproveRoute(owned[i].View(), p); got != want {
					t.Fatalf("n%d approves %s: %t, not refused %t", n.ID, p, got, want)
				}

				if got && n.AskRefused {
					judged++
				}
			}

			if got, want := pm.NodeCapMap(
				n.ID,
			), rest.NodeCapMap(
				n.ID,
			); !reflect.DeepEqual(
				got,
				want,
			) {
				t.Fatalf("n%d has %v, without auto-approvers %v", n.ID, got, want)
			}

			ssh, err := pm.SSHPolicy("", n.View())
			require.NoError(t, err)

			want, err := rest.SSHPolicy("", n.View())
			require.NoError(t, err)

			if !reflect.DeepEqual(ssh, want) {
				t.Fatalf(
					"n%d's SSH policy is %v, without auto-approvers %v",
					n.ID,
					ssh,
					want,
				)
			}
		}

		// The document defines a tag that only approves too.
		for tag, want := range rest.tagOwnerMap {
			if got := pm.tagOwnerMap[tag]; !got.Equal(want) {
				t.Fatalf(
					"%s is owned by %v, without auto-approvers by %v",
					tag,
					got.Ranges(),
					want.Ranges(),
				)
			}
		}
	})

	// A short run can miss it.
	if ran >= 100 {
		require.Positive(t, judged, "no route of a refused device was approved")
	}

	t.Logf("%d routes of refused devices approved", judged)
}
