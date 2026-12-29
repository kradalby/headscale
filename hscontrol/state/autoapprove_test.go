package state

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestAutoApproveBatchApprovesRoutes preserves route approval and durability
// coverage at the announcement boundary; a policy reload approves nothing.
func TestAutoApproveBatchApprovesRoutes(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	route := netip.MustParsePrefix("10.0.0.0/24")

	_, ok := s.world.UpdateNode(nodeID, func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
	})
	require.True(t, ok)

	pol := `{
		"autoApprovers": {"routes": {"10.0.0.0/24": ["persist-user@"]}},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`
	_, err := s.SetPolicy([]byte(pol))
	require.NoError(t, err)

	_, err = s.ReloadPolicy()
	require.NoError(t, err)

	nv, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	require.Empty(t, nv.ApprovedRoutes().AsSlice(), "a reload approves nothing")

	for _, routes := range [][]netip.Prefix{nil, {route}} {
		err = s.UpdateNodeFromMapRequest(t.Context(), nodeID, tailcfg.MapRequest{
			NodeKey: nv.NodeKey(), Hostinfo: &tailcfg.Hostinfo{RoutableIPs: routes},
		})
		require.NoError(t, err)
	}

	nv, ok = s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Equal(t, []netip.Prefix{route}, nv.ApprovedRoutes().AsSlice())
	assert.Equal(t, []netip.Prefix{route}, nv.AutoApprovedRoutes().AsSlice())

	durable, err := s.db.GetNodeByID(nodeID)
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{route}, []netip.Prefix(durable.ApprovedRoutes))
	assert.Equal(t, []netip.Prefix{route}, []netip.Prefix(durable.AutoApprovedRoutes))
}

// TestAutoApproveSurvivesVanishedRow verifies that a deleting node cannot block
// policy reload or the targeted, durable approval of a surviving node.
func TestAutoApproveSurvivesVanishedRow(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	routeA := netip.MustParsePrefix("10.0.0.0/24")
	routeB := netip.MustParsePrefix("10.1.0.0/24")

	_, ok := s.world.UpdateNode(nodeID, func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{routeA}}
	})
	require.True(t, ok)

	survivor := registerPersistedNode(t, s, "autoapprove-survivor")

	_, ok = s.world.UpdateNode(survivor.ID(), func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{routeB}}
	})
	require.True(t, ok)

	pol := `{
		"autoApprovers": {"routes": {
			"10.0.0.0/24": ["persist-user@"],
			"10.1.0.0/24": ["persist-user@"]
		}},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`
	_, err := s.SetPolicy([]byte(pol))
	require.NoError(t, err)

	// A lifetime delete's window: the victim's row is gone while the world
	// still knows it. Neither reload nor another node's approval may write it.
	victim, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)
	require.NoError(t, s.db.DeleteNode(victim.AsStruct()))

	_, err = s.ReloadPolicy()
	require.NoError(t, err, "a vanished node must not fail the reload")

	live, ok := s.GetNodeByID(survivor.ID())
	require.True(t, ok)
	require.Empty(t, live.ApprovedRoutes().AsSlice(), "a reload approves nothing")

	for _, routes := range [][]netip.Prefix{nil, {routeB}} {
		err = s.UpdateNodeFromMapRequest(t.Context(), survivor.ID(), tailcfg.MapRequest{
			NodeKey: live.NodeKey(), Hostinfo: &tailcfg.Hostinfo{RoutableIPs: routes},
		})
		require.NoError(t, err)
	}

	live, ok = s.GetNodeByID(survivor.ID())
	require.True(t, ok)
	assert.Equal(
		t,
		[]netip.Prefix{routeB},
		live.ApprovedRoutes().AsSlice(),
		"the surviving node's approval must publish",
	)
	assert.Equal(
		t,
		[]netip.Prefix{routeB},
		live.AutoApprovedRoutes().AsSlice(),
	)

	durable, err := s.db.GetNodeByID(survivor.ID())
	require.NoError(t, err)
	assert.Equal(
		t,
		[]netip.Prefix{routeB},
		[]netip.Prefix(durable.ApprovedRoutes),
		"the surviving node's approval must reach its row",
	)
	assert.Equal(
		t,
		[]netip.Prefix{routeB},
		[]netip.Prefix(durable.AutoApprovedRoutes),
	)

	_, err = s.db.GetNodeByID(nodeID)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound, "the deleted row must stay deleted")

	victim, ok = s.GetNodeByID(nodeID)
	require.True(t, ok)
	assert.Empty(
		t,
		victim.ApprovedRoutes().AsSlice(),
		"approval must leave the deleting node untouched",
	)
}

func TestRouteApprovalWaitsForAnnouncement(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	route := netip.MustParsePrefix("10.0.0.0/24")
	added := netip.MustParsePrefix("10.0.1.0/24")

	nv, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	report := func(hostname string, routes ...netip.Prefix) {
		t.Helper()

		err := s.UpdateNodeFromMapRequest(t.Context(), nodeID, tailcfg.MapRequest{
			NodeKey:  nv.NodeKey(),
			DiscoKey: nv.DiscoKey(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: hostname, RoutableIPs: routes},
		})
		require.NoError(t, err)
	}
	approved := func() []netip.Prefix {
		t.Helper()

		current, ok := s.GetNodeByID(nodeID)
		require.True(t, ok)

		return current.ApprovedRoutes().AsSlice()
	}

	report("router", route)
	require.Empty(t, approved())

	_, err := s.db.SetPolicy(`{
		"autoApprovers": {"routes": {"10.0.0.0/16": ["persist-user@"]}},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`)
	require.NoError(t, err)

	_, err = s.ReloadPolicy()
	require.NoError(t, err)
	assert.Empty(t, approved(), "a reload approves nothing")

	report("router-renamed", route)
	assert.Empty(t, approved(), "a report that keeps the routes approves nothing")

	report("router-renamed", route, added)
	assert.ElementsMatch(
		t,
		[]netip.Prefix{route, added},
		approved(),
		"a new announcement runs approvers over every announced route",
	)
}

func TestAutoApproveKeepsCurrentManualRoutes(t *testing.T) {
	manual := netip.MustParsePrefix("10.0.0.0/24")
	automatic := netip.MustParsePrefix("10.1.0.0/24")
	addition := netip.MustParsePrefix("10.2.0.0/24")

	for _, tt := range []struct {
		name        string
		replacement []netip.Prefix
		want        []netip.Prefix
	}{
		{name: "revoke", want: []netip.Prefix{automatic}},
		{name: "add", replacement: []netip.Prefix{manual, addition}, want: []netip.Prefix{manual, automatic, addition}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, s, nodeID := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			_, err := s.SetPolicy([]byte(`{
				"autoApprovers": {"routes": {"10.1.0.0/24": ["persist-user@"]}},
				"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
			}`))
			require.NoError(t, err)

			_, ok := s.world.UpdateNode(nodeID, func(n *types.Node) {
				n.Hostinfo = &tailcfg.Hostinfo{
					RoutableIPs: []netip.Prefix{manual, automatic},
				}
			})
			require.True(t, ok)

			stale, err := s.SetApprovedRoutes(nodeID, []netip.Prefix{manual})
			require.NoError(t, err)

			_, err = s.SetApprovedRoutes(nodeID, tt.replacement)
			require.NoError(t, err)

			err = s.AutoApproveRoutesForTest(stale)
			require.NoError(t, err)

			current, ok := s.GetNodeByID(nodeID)
			require.True(t, ok)
			assert.ElementsMatch(t, tt.want, current.ApprovedRoutes().AsSlice())

			stored, err := s.db.GetNodeByID(nodeID)
			require.NoError(t, err)
			assert.ElementsMatch(t, tt.want, stored.ApprovedRoutes.List())
		})
	}
}

func TestRegistrationApprovesOnlyWithNewNodeKey(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("approve-user")

	_, err := s.SetPolicy([]byte(`{
		"autoApprovers": {"routes": {"10.0.0.0/16": ["approve-user@"]}},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`))
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	route := netip.MustParsePrefix("10.0.1.0/24")
	machineKey := key.NewMachine().Public()
	req := tailcfg.RegisterRequest{
		Auth:    &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey: key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "router",
			RoutableIPs: []netip.Prefix{route},
		},
	}

	node, err := s.HandleNodeFromPreAuthKey(req, machineKey)
	require.NoError(t, err)
	require.Equal(t, []netip.Prefix{route}, approvedRoutes(t, s, node.ID()), "a new node")

	_, err = s.SetApprovedRoutes(node.ID(), nil)
	require.NoError(t, err)

	_, err = s.HandleNodeFromPreAuthKey(req, machineKey)
	require.NoError(t, err)
	assert.Empty(t, approvedRoutes(t, s, node.ID()), "the same node key")

	added := netip.MustParsePrefix("10.0.2.0/24")
	req.Hostinfo = &tailcfg.Hostinfo{
		Hostname:    "router",
		RoutableIPs: []netip.Prefix{route, added},
	}
	_, err = s.HandleNodeFromPreAuthKey(req, machineKey)
	require.NoError(t, err)
	assert.Equal(
		t,
		[]netip.Prefix{route, added},
		approvedRoutes(t, s, node.ID()),
		"a new announced route",
	)

	_, err = s.SetApprovedRoutes(node.ID(), nil)
	require.NoError(t, err)

	req.NodeKey = key.NewNode().Public()
	_, err = s.HandleNodeFromPreAuthKey(req, machineKey)
	require.NoError(t, err)
	assert.Equal(
		t,
		[]netip.Prefix{route, added},
		approvedRoutes(t, s, node.ID()),
		"a new node key",
	)
}

func TestRegistrationApprovalComparesReplacedNode(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("approve-user")

	_, err := s.SetPolicy([]byte(`{
		"autoApprovers": {"routes": {"10.0.0.0/16": ["approve-user@"]}},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`))
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, pak)
	stale, stalePAK := c.lookup(t, pak.Key)

	route := netip.MustParsePrefix("10.0.1.0/24")
	hi := &tailcfg.Hostinfo{Hostname: "h0", RoutableIPs: []netip.Prefix{route}}

	err = s.UpdateNodeFromMapRequest(
		t.Context(),
		c.node.ID(),
		tailcfg.MapRequest{NodeKey: c.regReq.NodeKey, Hostinfo: hi},
	)
	require.NoError(t, err)
	require.Equal(
		t,
		[]netip.Prefix{route},
		approvedRoutes(t, s, c.node.ID()),
		"the announcement approves",
	)

	_, err = s.SetApprovedRoutes(c.node.ID(), nil)
	require.NoError(t, err)

	req := c.regReq
	req.Hostinfo = hi.Clone()
	_, _, err = s.reregisterNodeWithPAK(
		stale,
		stalePAK,
		nil,
		req,
		c.machineKey,
		hi.Hostname,
		req.Hostinfo,
	)
	require.NoError(t, err)
	assert.Empty(t, approvedRoutes(t, s, c.node.ID()), "the admin revoke stands")
}

func approvedRoutes(t *testing.T, s *State, id types.NodeID) []netip.Prefix {
	t.Helper()

	nv, ok := s.GetNodeByID(id)
	require.True(t, ok)

	return nv.ApprovedRoutes().AsSlice()
}

func TestWithdrawnRouteKeepsOnlyAdminApprovals(t *testing.T) {
	auto := netip.MustParsePrefix("10.0.1.0/24")
	admin := netip.MustParsePrefix("10.0.2.0/24")

	for _, tt := range []struct {
		name string
		// after announcing both routes
		setup func(t *testing.T, s *State, id types.NodeID)
		// approved after the withdrawal
		want []netip.Prefix
	}{
		{
			name: "auto only",
			want: nil,
		},
		{
			name: "admin overlap",
			setup: func(t *testing.T, s *State, id types.NodeID) {
				t.Helper()

				_, err := s.SetApprovedRoutes(id, []netip.Prefix{auto, admin})
				require.NoError(t, err)
			},
			want: []netip.Prefix{auto, admin},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dbPath, s, id := persistTestSetup(t)

			// Stored, so the restart below keeps it.
			_, err := s.db.SetPolicy(`{
				"autoApprovers": {"routes": {"10.0.0.0/16": ["persist-user@"]}},
				"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
			}`)
			require.NoError(t, err)
			_, err = s.ReloadPolicy()
			require.NoError(t, err)

			announce(t, s, id, auto, admin)
			require.ElementsMatch(
				t,
				[]netip.Prefix{auto, admin},
				approvedRoutes(t, s, id),
			)

			if tt.setup != nil {
				tt.setup(t, s, id)
			}

			// The marks are stored, so a restart between keeps them.
			require.NoError(t, s.Close())
			s = persistTestReopen(t, dbPath)

			announce(t, s, id)
			assert.ElementsMatch(
				t,
				tt.want,
				approvedRoutes(t, s, id),
				"after the withdrawal",
			)

			stored, err := s.db.GetNodeByID(id)
			require.NoError(t, err)
			assert.ElementsMatch(t, tt.want, stored.ApprovedRoutes.List())

			announce(t, s, id, auto, admin)
			assert.ElementsMatch(
				t,
				[]netip.Prefix{auto, admin},
				approvedRoutes(t, s, id),
				"announced again",
			)
		})
	}

	t.Run("approved before the upgrade", func(t *testing.T) {
		dbPath, s, id := persistTestSetup(t)
		require.NoError(t, s.Close())

		// A row as the migration leaves it: approved, with no marks.
		database, err := db.NewHeadscaleDatabase(t.Context(), persistTestConfig(dbPath))
		require.NoError(t, err)
		require.NoError(t, database.DB.Exec(
			`UPDATE nodes SET approved_routes = ?, auto_approved_routes = NULL, host_info = ? WHERE id = ?`,
			`["10.0.1.0/24"]`,
			`{"RoutableIPs":["10.0.1.0/24"]}`,
			id,
		).Error)
		require.NoError(t, database.Close())

		s = persistTestReopen(t, dbPath)

		_, err = s.SetPolicy([]byte(`{
			"autoApprovers": {"routes": {"10.0.0.0/16": ["persist-user@"]}},
			"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
		}`))
		require.NoError(t, err)

		announce(t, s, id)
		assert.Equal(t, []netip.Prefix{auto}, approvedRoutes(t, s, id))
	})
}

func announce(t *testing.T, s *State, id types.NodeID, routes ...netip.Prefix) {
	t.Helper()

	nv, ok := s.GetNodeByID(id)
	require.True(t, ok)

	err := s.UpdateNodeFromMapRequest(t.Context(), id, tailcfg.MapRequest{
		NodeKey:  nv.NodeKey(),
		DiscoKey: nv.DiscoKey(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: nv.Hostname(), RoutableIPs: routes},
	})
	require.NoError(t, err)
}

func TestRegistrationDropsWithdrawnAutoApprovals(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("withdraw-user")

	_, err := s.SetPolicy([]byte(`{
		"autoApprovers": {"routes": {"10.0.0.0/16": ["withdraw-user@"]}},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`))
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	kept := netip.MustParsePrefix("10.0.1.0/24")
	withdrawn := netip.MustParsePrefix("10.0.2.0/24")
	machineKey := key.NewMachine().Public()
	req := tailcfg.RegisterRequest{
		Auth:    &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey: key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "router",
			RoutableIPs: []netip.Prefix{kept, withdrawn},
		},
	}

	node, err := s.HandleNodeFromPreAuthKey(req, machineKey)
	require.NoError(t, err)
	require.Equal(t, []netip.Prefix{kept, withdrawn}, approvedRoutes(t, s, node.ID()))

	req.Hostinfo = &tailcfg.Hostinfo{
		Hostname:    "router",
		RoutableIPs: []netip.Prefix{kept},
	}
	_, err = s.HandleNodeFromPreAuthKey(req, machineKey)
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{kept}, approvedRoutes(t, s, node.ID()))
}

func TestAdminTagChangeApprovesRoutes(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{
		"tagOwners": {"tag:router": ["persist-user@"]},
		"autoApprovers": {"routes": {"10.0.0.0/16": ["tag:router"]}},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`))
	require.NoError(t, err)

	route := netip.MustParsePrefix("10.0.1.0/24")

	announce(t, s, id, route)
	require.Empty(t, approvedRoutes(t, s, id), "the user may not approve it")

	node, err := s.SetNodeTags(id, []string{"tag:router"})
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{route}, node.ApprovedRoutes().AsSlice())
	assert.Equal(t, []netip.Prefix{route}, approvedRoutes(t, s, id))
}

// TestLoginApprovesInItsOwnWrite: a retag right after a login finds its routes
// approved for the user who logged in. With the approval in a write of its own,
// the routes were judged for the tag, which no order of the two gives.
func TestLoginApprovesInItsOwnWrite(t *testing.T) {
	route := netip.MustParsePrefix("10.0.1.0/24")

	for _, by := range []string{"key", "browser"} {
		for _, known := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/known=%t", by, known), func(t *testing.T) {
				s, alice, _ := loginState(t)

				_, err := s.SetPolicy([]byte(`{
					"tagOwners": {"tag:none": []},
					"autoApprovers": {"routes": {"10.0.0.0/8": ["alice@"]}}
				}`))
				require.NoError(t, err)

				mk := key.NewMachine().Public()
				hi := &tailcfg.Hostinfo{
					Hostname:    "router",
					RoutableIPs: []netip.Prefix{route},
				}
				pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, nil)
				require.NoError(t, err)

				if known {
					node, err := s.loginForTest(mk, alice)
					require.NoError(t, err)
					_, err = s.SetNodeTags(node.ID(), []string{"tag:none"})
					require.NoError(t, err)
					announce(t, s, node.ID(), route)
					require.Empty(t, approvedRoutes(t, s, node.ID()))
				}

				var retag sync.Once

				changeUserUnseen(t, s, types.UserID(alice.ID))

				// Runs once the login has published its node.
				s.beforeUsersPublish = func() {
					retag.Do(func() {
						// Approved with the login. The tag takes it away again.
						assert.Equal(
							t,
							[]netip.Prefix{route},
							approvedRoutes(
								t,
								s,
								s.Snapshot().GetNodesByMachineKey(mk)[0].ID(),
							),
						)

						done := make(chan error, 1)

						go func() {
							_, err := s.SetNodeTags(
								s.Snapshot().GetNodesByMachineKey(mk)[0].ID(),
								[]string{"tag:none"},
							)
							done <- err
						}()

						assert.NoError(t, <-done)
					})
				}

				var node types.NodeView

				if by == "key" {
					node, err = s.HandleNodeFromPreAuthKey(
						tailcfg.RegisterRequest{
							Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
							NodeKey:  key.NewNode().Public(),
							Hostinfo: hi,
						},
						mk,
					)
				} else {
					id := types.MustAuthID()
					require.NoError(t, s.SetAuthCacheEntry(
						id,
						types.NewRegisterAuthRequest(&types.RegistrationData{
							MachineKey: mk,
							NodeKey:    key.NewNode().Public(),
							Hostname:   hi.Hostname,
							Hostinfo:   hi,
						}),
					))

					node, err = s.HandleNodeFromAuthPath(
						id,
						types.UserID(alice.ID),
						nil,
						util.RegisterMethodOIDC,
					)
				}

				require.NoError(t, err)

				after, ok := s.GetNodeByID(node.ID())
				require.True(t, ok)
				require.True(t, after.IsTagged(), "the retag came after")
				assert.Empty(t, approvedRoutes(t, s, node.ID()))

				row, err := s.db.GetNodeByID(node.ID())
				require.NoError(t, err)
				assert.Empty(t, row.ApprovedRoutes)
			})
		}
	}
}

// TestLoginDecidesOnRoutesOnce: a login that takes a router over has its routes
// approved for its user as the login found that user, also when a second user of
// the name comes before the login is served and the node reports the same routes
// in another order.
func TestLoginDecidesOnRoutesOnce(t *testing.T) {
	routes := []netip.Prefix{
		netip.MustParsePrefix("10.0.1.0/24"),
		netip.MustParsePrefix("10.0.2.0/24"),
	}
	reordered := []netip.Prefix{routes[1], routes[0]}

	for _, by := range []string{"key", "browser"} {
		t.Run(by, func(t *testing.T) {
			s, alice, _ := loginState(t)

			_, err := s.SetPolicy([]byte(`{
				"tagOwners": {"tag:none": []},
				"autoApprovers": {"routes": {"10.0.0.0/8": ["alice@"]}}
			}`))
			require.NoError(t, err)

			mk := key.NewMachine().Public()
			node, err := s.loginForTest(mk, alice)
			require.NoError(t, err)
			_, err = s.SetNodeTags(node.ID(), []string{"tag:none"})
			require.NoError(t, err)
			announce(t, s, node.ID(), routes...)
			require.Empty(t, approvedRoutes(t, s, node.ID()))

			before, ok := s.GetNodeByID(node.ID())
			require.True(t, ok)

			hi := &tailcfg.Hostinfo{
				Hostname:    "router",
				RoutableIPs: routes,
			}
			pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			var second sync.Once

			reported := make(chan error, 1)

			updates := s.db.DB.Callback().Update()
			require.NoError(t, updates.After("gorm:update").Register(
				"test:second_alice",
				func(tx *gorm.DB) {
					if tx.Statement.Table != "nodes" {
						return
					}

					second.Do(func() {
						users := slices.Clone(s.Snapshot().Users())
						assert.NoError(t, s.world.SetUsers(append(
							users,
							types.User{ID: 1000, Name: alice.Name},
						)))

						// Its row waits for the login, memory does not.
						go func() {
							reported <- s.UpdateNodeFromMapRequest(
								t.Context(),
								before.ID(),
								tailcfg.MapRequest{
									NodeKey:  before.NodeKey(),
									DiscoKey: before.DiscoKey(),
									Hostinfo: &tailcfg.Hostinfo{
										Hostname:    before.Hostname(),
										RoutableIPs: reordered,
									},
								},
							)
						}()

						assert.Eventually(t, func() bool {
							n, ok := s.GetNodeByID(before.ID())

							return ok && slices.Equal(
								reordered,
								n.Hostinfo().RoutableIPs().AsSlice(),
							)
						}, 10*time.Second, time.Millisecond)
					})
				},
			))
			t.Cleanup(func() { _ = updates.Remove("test:second_alice") })

			if by == "key" {
				_, err = s.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
						NodeKey:  key.NewNode().Public(),
						Hostinfo: hi,
					},
					mk,
				)
			} else {
				id := types.MustAuthID()
				require.NoError(t, s.SetAuthCacheEntry(
					id,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: mk,
						NodeKey:    key.NewNode().Public(),
						Hostname:   hi.Hostname,
						Hostinfo:   hi,
					}),
				))

				_, err = s.HandleNodeFromAuthPath(
					id,
					types.UserID(alice.ID),
					nil,
					util.RegisterMethodOIDC,
				)
			}

			require.NoError(t, err)

			after, ok := s.GetNodeByID(node.ID())
			require.True(t, ok)
			require.False(t, after.IsTagged())
			assert.ElementsMatch(t, routes, after.ApprovedRoutes().AsSlice())
			require.NoError(t, <-reported)
			assert.ElementsMatch(t, routes, approvedRoutes(t, s, node.ID()))
		})
	}
}

const ownerRoutesPolicy = `{
	"tagOwners": {"tag:client": ["alice@"], "tag:prod": ["alice@"]},
	"autoApprovers": {
		"routes": {
			"10.20.0.0/16": ["alice@"],
			"10.21.0.0/16": ["tag:client"],
			"10.22.0.0/16": ["tag:prod"],
			"10.23.0.0/16": ["alice@", "tag:prod"]
		},
		"exitNode": ["tag:client"]
	}
}`

// ownerRoutes has a router log in on a server with [ownerRoutesPolicy].
type ownerRoutes struct {
	*State

	t       *testing.T
	alice   *types.User
	machine key.MachinePublic
	// announced are a route for each entry of the policy, one that nobody approves,
	// and the exit routes.
	announced []netip.Prefix
}

func newOwnerRoutes(t *testing.T, s *State, alice *types.User) ownerRoutes {
	t.Helper()

	_, err := s.SetPolicy([]byte(ownerRoutesPolicy))
	require.NoError(t, err)

	r := ownerRoutes{
		State:     s,
		t:         t,
		alice:     alice,
		machine:   key.NewMachine().Public(),
		announced: slices.Clone(tsaddr.ExitRoutes()),
	}
	for i := 20; i <= 24; i++ {
		r.announced = append(r.announced, r.route(i))
	}

	return r
}

func (r ownerRoutes) route(i int) netip.Prefix {
	return netip.MustParsePrefix(fmt.Sprintf("10.%d.1.0/24", i))
}

// login logs the router in, with a key that has tags or in a browser.
func (r ownerRoutes) login(browser bool, tags ...string) (types.NodeView, error) {
	r.t.Helper()

	return r.loginOn(key.NewNode().Public(), browser, tags...)
}

func (r ownerRoutes) loginOn(
	nodeKey key.NodePublic,
	browser bool,
	tags ...string,
) (types.NodeView, error) {
	r.t.Helper()

	hi := &tailcfg.Hostinfo{Hostname: "router", RoutableIPs: r.announced}

	if browser {
		hi.RequestTags = tags
		id := types.MustAuthID()
		require.NoError(r.t, r.SetAuthCacheEntry(
			id,
			types.NewRegisterAuthRequest(&types.RegistrationData{
				MachineKey: r.machine,
				NodeKey:    nodeKey,
				Hostname:   hi.Hostname,
				Hostinfo:   hi,
			}),
		))

		return r.HandleNodeFromAuthPath(id, types.UserID(r.alice.ID), nil, "oidc")
	}

	pak, err := r.CreatePreAuthKey(r.alice.TypedID(), true, false, nil, tags)
	require.NoError(r.t, err)

	return r.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth: &tailcfg.RegisterResponseAuth{
				AuthKey: pak.Key,
			},
			NodeKey:  nodeKey,
			Hostinfo: hi,
		},
		r.machine,
	)
}

// approved holds the router to the routes that the policy gives its owner, and to
// those of also, in memory and in its row.
func (r ownerRoutes) approved(id types.NodeID, owner string, also ...netip.Prefix) {
	r.t.Helper()

	want := map[string][]netip.Prefix{
		"":           {r.route(20), r.route(23)},
		"tag:client": append(slices.Clone(tsaddr.ExitRoutes()), r.route(21)),
		"tag:prod":   {r.route(22), r.route(23)},
	}[owner]
	want = append(want, also...)

	assert.ElementsMatch(r.t, want, approvedRoutes(r.t, r.State, id))

	row, err := r.db.GetNodeByID(id)
	require.NoError(r.t, err)
	assert.ElementsMatch(r.t, want, row.ApprovedRoutes.List())
}

// TestNewOwnerHasItsRoutes: the routes that only the policy approved are judged again
// with every change of the owner, in the write that makes it, as recorded from
// Tailscale (node-routes-owner).
func TestNewOwnerHasItsRoutes(t *testing.T) {
	const alice, client, prod = "", "tag:client", "tag:prod"

	for _, by := range []string{"admin", "key", "browser"} {
		for _, change := range [][2]string{
			{alice, client},
			{alice, prod},
			{client, prod},
			{prod, client},
			{client, alice},
			{prod, alice},
		} {
			if by == "admin" && change[1] == alice {
				continue
			}

			t.Run(
				fmt.Sprintf("%s: %q to %q", by, change[0], change[1]),
				func(t *testing.T) {
					s, user, _ := loginState(t)
					r := newOwnerRoutes(t, s, user)

					tags := func(owner string) []string {
						if owner == alice {
							return nil
						}

						return []string{owner}
					}

					node, err := r.login(false, tags(change[0])...)
					require.NoError(t, err)
					r.approved(node.ID(), change[0])

					rev := s.Snapshot().Rev()

					if by == "admin" {
						_, err = s.SetNodeTags(node.ID(), tags(change[1]))
						assert.Equal(t, rev+1, s.Snapshot().Rev())
					} else {
						var again types.NodeView

						again, err = r.login(by == "browser", tags(change[1])...)
						require.Equal(t, node.ID(), again.ID())
					}

					require.NoError(t, err)
					r.approved(node.ID(), change[1])
				},
			)
		}
	}
}

// TestRoutesOfAnAdminOutliveTheOwner: what an administrator enabled stays with a new
// owner, also what the policy approved before. What the administrator left out comes
// back if the new owner has it.
func TestRoutesOfAnAdminOutliveTheOwner(t *testing.T) {
	s, alice, _ := loginState(t)
	r := newOwnerRoutes(t, s, alice)
	node, err := r.login(false)
	require.NoError(t, err)

	_, err = s.SetApprovedRoutes(node.ID(), []netip.Prefix{r.route(20), r.route(24)})
	require.NoError(t, err)
	_, err = s.SetNodeTags(node.ID(), []string{"tag:prod"})
	require.NoError(t, err)
	r.approved(node.ID(), "tag:prod", r.route(20), r.route(24))

	_, err = s.SetNodeTags(node.ID(), []string{"tag:client"})
	require.NoError(t, err)
	r.approved(node.ID(), "tag:client", r.route(20), r.route(24))
}

// TestPolicyAloneChangesNoApproval: an entry that goes or comes back is seen when the
// owner changes, not before.
func TestPolicyAloneChangesNoApproval(t *testing.T) {
	s, alice, _ := loginState(t)
	r := newOwnerRoutes(t, s, alice)
	node, err := r.login(false)
	require.NoError(t, err)

	set := func(policy string) {
		t.Helper()

		_, err := s.SetPolicy([]byte(policy))
		require.NoError(t, err)
	}

	set(`{"tagOwners": {"tag:client": ["alice@"], "tag:prod": ["alice@"]}}`)
	r.approved(node.ID(), "")

	_, err = s.SetNodeTags(node.ID(), []string{"tag:prod"})
	require.NoError(t, err)
	assert.Empty(t, approvedRoutes(t, s, node.ID()))

	set(ownerRoutesPolicy)
	assert.Empty(t, approvedRoutes(t, s, node.ID()))

	_, err = s.SetNodeTags(node.ID(), []string{"tag:client"})
	require.NoError(t, err)
	r.approved(node.ID(), "tag:client")
}

// TestWhatJudgesRoutesAgain: a new node key and a changed announced set have every
// route judged again that only the policy approved, as recorded from Tailscale
// (node-routes-force); a route an administrator enabled stays.
func TestWhatJudgesRoutesAgain(t *testing.T) {
	policy := func(routes ...string) []byte {
		entries := make([]string, 0, len(routes))
		for _, r := range routes {
			entries = append(entries, fmt.Sprintf(`%q: ["alice@", "tag:client"]`, r))
		}

		return fmt.Appendf(
			nil,
			`{"tagOwners": {"tag:client": ["alice@"]}, "autoApprovers": {"routes": {%s}}}`,
			strings.Join(entries, ", "),
		)
	}

	// login is a login under a new node key.
	login := func(browser bool) func(*testing.T, ownerRoutes, types.NodeID, []string) {
		return func(t *testing.T, r ownerRoutes, id types.NodeID, tags []string) {
			t.Helper()

			again, err := r.login(browser, tags...)
			require.NoError(t, err)
			require.Equal(t, id, again.ID())
		}
	}
	// report is a map request that announces routes.
	report := func(
		routes func(ownerRoutes) []netip.Prefix,
	) func(*testing.T, ownerRoutes, types.NodeID, []string) {
		return func(t *testing.T, r ownerRoutes, id types.NodeID, _ []string) {
			t.Helper()
			announce(t, r.State, id, routes(r)...)
		}
	}

	for _, tt := range []struct {
		name  string
		do    func(*testing.T, ownerRoutes, types.NodeID, []string)
		stays bool
	}{
		{
			name:  "policy alone",
			do:    func(*testing.T, ownerRoutes, types.NodeID, []string) {},
			stays: true,
		},
		{
			name:  "same report",
			do:    report(func(r ownerRoutes) []netip.Prefix { return r.announced }),
			stays: true,
		},
		{
			name: "same node key",
			do: func(t *testing.T, r ownerRoutes, id types.NodeID, tags []string) {
				t.Helper()

				node, ok := r.GetNodeByID(id)
				require.True(t, ok)

				_, err := r.loginOn(node.NodeKey(), false, tags...)
				require.NoError(t, err)
			},
			stays: true,
		},
		{
			name: "new node key",
			do:   login(false),
		},
		{
			name: "new node key in a browser",
			do:   login(true),
		},
		{
			name: "login after an expiry",
			do: func(t *testing.T, r ownerRoutes, id types.NodeID, tags []string) {
				t.Helper()

				_, err := r.ExpireNodeAt(id, time.Now())
				require.NoError(t, err)
				login(false)(t, r, id, tags)
			},
		},
		{
			name: "one route more",
			do: report(func(r ownerRoutes) []netip.Prefix {
				return append(slices.Clone(r.announced), r.route(30))
			}),
		},
		{
			name: "one route less",
			do:   report(func(r ownerRoutes) []netip.Prefix { return r.announced[1:] }),
		},
	} {
		for _, tags := range [][]string{nil, {"tag:client"}} {
			t.Run(fmt.Sprintf("%s %q", tt.name, tags), func(t *testing.T) {
				s, alice, _ := loginState(t)
				r := newOwnerRoutes(t, s, alice)

				set := func(policy []byte) {
					t.Helper()

					_, err := s.SetPolicy(policy)
					require.NoError(t, err)
				}

				set(policy("10.20.0.0/16", "10.21.0.0/16"))

				node, err := r.login(false, tags...)
				require.NoError(t, err)

				// The administrator leaves one route, and the policy approves
				// its own again at the next login.
				byAdmin := r.route(24)
				_, err = s.SetApprovedRoutes(node.ID(), []netip.Prefix{byAdmin})
				require.NoError(t, err)
				_, err = r.login(false, tags...)
				require.NoError(t, err)

				before := []netip.Prefix{r.route(20), r.route(21), byAdmin}
				require.ElementsMatch(t, before, approvedRoutes(t, s, node.ID()))

				// One goes, one stays, one comes.
				set(policy("10.21.0.0/16", "10.22.0.0/16"))
				tt.do(t, r, node.ID(), tags)

				want := []netip.Prefix{r.route(21), r.route(22), byAdmin}
				if tt.stays {
					want = before
				}

				assert.ElementsMatch(t, want, approvedRoutes(t, s, node.ID()))

				row, err := s.db.GetNodeByID(node.ID())
				require.NoError(t, err)
				assert.ElementsMatch(t, want, row.ApprovedRoutes.List())
			})
		}
	}
}

// TestTagsAreOneOwner: the tags of a node are its owner as a set, as recorded from
// Tailscale. The policy approves nothing any more, so what is judged again is lost.
func TestTagsAreOneOwner(t *testing.T) {
	const client, prod, other = "tag:client", "tag:prod", "tag:other"

	owners := `{"tagOwners": {"tag:client": ["alice@"], "tag:prod": ["alice@"], ` +
		`"tag:other": ["alice@"]}`
	approvers := `, "autoApprovers": {"routes": {` +
		`"10.21.0.0/16": ["tag:client"], "10.22.0.0/16": ["tag:prod"]}}`

	for _, tt := range []struct {
		name  string
		tags  []string
		login bool
		stays bool
	}{
		{name: "same", tags: []string{client, prod}, stays: true},
		{name: "other order", tags: []string{prod, client}, stays: true},
		{name: "one named twice", tags: []string{prod, client, prod}, stays: true},
		{name: "login", tags: []string{prod, client}, login: true, stays: true},
		{name: "one more", tags: []string{client, prod, other}},
		{name: "one less", tags: []string{client}},
		{name: "one more by login", tags: []string{client, prod, other}, login: true},
		{name: "one less by login", tags: []string{client}, login: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, alice, _ := loginState(t)
			r := newOwnerRoutes(t, s, alice)

			_, err := s.SetPolicy([]byte(owners + approvers + "}"))
			require.NoError(t, err)

			node, err := r.login(false, client, prod)
			require.NoError(t, err)

			both := []netip.Prefix{r.route(21), r.route(22)}
			require.ElementsMatch(t, both, approvedRoutes(t, s, node.ID()))

			_, err = s.SetPolicy([]byte(owners + "}"))
			require.NoError(t, err)

			if tt.login {
				// A new node key alone has the routes judged again.
				_, err = r.loginOn(node.NodeKey(), true, tt.tags...)
			} else {
				_, err = s.SetNodeTags(node.ID(), tt.tags)
			}

			require.NoError(t, err)

			if tt.stays {
				assert.ElementsMatch(t, both, approvedRoutes(t, s, node.ID()))
			} else {
				assert.Empty(t, approvedRoutes(t, s, node.ID()))
			}
		})
	}

	// While the policy approves, each tag brings and takes its own.
	s, alice, _ := loginState(t)
	r := newOwnerRoutes(t, s, alice)
	node, err := r.login(false, client)
	require.NoError(t, err)

	_, err = s.SetNodeTags(node.ID(), []string{client, prod})
	require.NoError(t, err)
	r.approved(node.ID(), client, r.route(22), r.route(23))

	_, err = s.SetNodeTags(node.ID(), []string{prod})
	require.NoError(t, err)
	r.approved(node.ID(), prod)
}

// TestReportBesideANewOwner: the node announces a route while a login that changes
// its owner is stored. The policy gave the route to the owner before.
func TestReportBesideANewOwner(t *testing.T) {
	s, alice, _ := loginState(t)
	r := newOwnerRoutes(t, s, alice)
	node, err := r.login(false)
	require.NoError(t, err)

	prior := node.AsStruct()
	candidate := prior.Clone()
	candidate.UserID, candidate.User, candidate.Tags = nil, nil, []string{"tag:prod"}
	candidate.NodeKey = key.NewNode().Public()
	s.judgeRoutes(prior.View(), candidate)

	late := netip.MustParsePrefix("10.20.2.0/24")
	n := prior.Clone()
	n.Hostinfo.RoutableIPs = append(n.Hostinfo.RoutableIPs, late)
	n.ApprovedRoutes = append(n.ApprovedRoutes, late)
	n.AutoApprovedRoutes = append(n.AutoApprovedRoutes, late)

	s.registered(prior, candidate)(n)
	assert.ElementsMatch(
		t,
		[]netip.Prefix{r.route(22), r.route(23)},
		n.ApprovedRoutes.List(),
	)
}

// TestLostLoginGivesTheRoutesOfItsOwner: the login that changed the owner was stored
// without an answer. The routes come with the owner as the server reads the row.
func TestLostLoginGivesTheRoutesOfItsOwner(t *testing.T) {
	t.Parallel()

	s, p, l, _ := doubtfulState(t)
	r := newOwnerRoutes(t, s, l.user)
	node, err := r.login(false, "tag:client")
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(
		l.user.TypedID(),
		true,
		false,
		nil,
		[]string{"tag:prod"},
	)
	require.NoError(t, err)

	p.fault(commitFault{})

	_, err = s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:    &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey: key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{
				Hostname: "router", RoutableIPs: r.announced,
			},
		},
		r.machine,
	)
	require.True(t, errorIsUnknown(err), "%v", err)

	rev := s.Snapshot().Rev()
	require.NoError(t, s.tryLearn(device{machine: r.machine}))
	assert.Equal(t, rev+1, s.Snapshot().Rev())
	r.approved(node.ID(), "tag:prod")
}
