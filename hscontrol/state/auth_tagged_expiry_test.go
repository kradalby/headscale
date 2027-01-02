package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestTaggedReauthKeepsExpiryOff: a tagged node that logs in again in a browser and
// asks for a tag it may hold stays tagged, with key expiry off. The time the client
// asks for is stored for when an admin turns expiry on, as on Tailscale SaaS.
func TestTaggedReauthKeepsExpiryOff(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("reauth-user")
	node := database.CreateRegisteredNodeForTest(user, "reauth-node")
	machineKey := node.MachineKey
	nodeID := node.ID
	nodeKey := node.NodeKey
	discoKey := node.DiscoKey

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	// Make the node tagged with tag:foo and Expiry=nil. Leaving UserID nil
	// indexes it under userID 0 so the same-user machine-key lookup misses and
	// HandleNodeFromAuthPath takes the convert-from-tag branch. The User field
	// is retained for created-by tracking, which lets the tag re-advertisement
	// be permitted.
	seeded, ok := s.world.UpdateNode(nodeID, func(n *types.Node) {
		n.Tags = []string{"tag:foo"}
		n.UserID = nil
		n.User = user
		n.Expiry = nil
		n.KeyExpiryDisabled = true // as every login and the migration leave it
	})
	require.True(t, ok)
	require.True(t, seeded.IsTagged(), "precondition: node must be tagged")
	require.True(t, seeded.Valid())

	policy := fmt.Sprintf(`{"tagOwners":{"tag:foo":["%s@"]}}`, user.Name)
	_, err = s.SetPolicy([]byte(policy))
	require.NoError(t, err)
	require.True(
		t,
		s.policyManager().UserCanHaveTag(user.View(), "tag:foo"),
		"precondition: the user who logs in may give tag:foo",
	)

	// Registration that re-advertises tag:foo and asks for an expiry.
	clientExpiry := types.StoredExpiry(time.Now().Add(180 * 24 * time.Hour))
	regData := &types.RegistrationData{
		MachineKey: machineKey,
		NodeKey:    nodeKey,
		DiscoKey:   discoKey,
		Hostname:   "reauth-node",
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "reauth-node",
			RequestTags: []string{"tag:foo"},
		},
		Expiry: &clientExpiry,
	}

	authID := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(regData)))

	finalNode, err := s.HandleNodeFromAuthPath(
		authID,
		types.UserID(user.ID),
		nil,
		util.RegisterMethodOIDC,
	)
	require.NoError(t, err)
	require.True(t, finalNode.Valid())

	require.True(
		t,
		finalNode.IsTagged(),
		"node should remain tagged after re-advertising a permitted tag",
	)

	assert.True(t, finalNode.KeyExpiryDisabled())
	assert.True(t, clientExpiry.Equal(finalNode.Expiry().Get()))
}

// TestUntaggingLoginStoresNilTags pins that a login which takes a tagged
// node back stores no tags, like every other untagging path: a session
// rendered before the change holds nil, and a fresh one must not see a
// different empty list.
func TestUntaggingLoginStoresNilTags(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("untag-user")
	node := database.CreateRegisteredNodeForTest(user, "untag-node")
	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	_, err = s.SetPolicy(fmt.Appendf(nil, `{"tagOwners":{"tag:foo":["%s@"]}}`, user.Name))
	require.NoError(t, err)

	_, err = s.SetNodeTags(node.ID, []string{"tag:foo"})
	require.NoError(t, err)

	authID := types.MustAuthID()
	require.NoError(
		t,
		s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&types.RegistrationData{
			MachineKey: node.MachineKey, NodeKey: node.NodeKey, Hostname: node.Hostname,
			Hostinfo: &tailcfg.Hostinfo{Hostname: node.Hostname},
		})),
	)

	got, err := s.HandleNodeFromAuthPath(
		authID,
		types.UserID(user.ID),
		nil,
		util.RegisterMethodCLI,
	)
	require.NoError(t, err)
	require.Equal(t, node.ID, got.ID(), "the login takes the node back")
	require.False(t, got.IsTagged())

	tags := got.AsStruct().Tags
	assert.Nil(t, tags, "the login stores no tags, like every other untagging path")
}

// TestTaggedReauthWithReusedUserPAK reproduces issue #3312: a containerized
// node registered with a user-owned one-shot pre-auth key, then converted to a
// tagged node (UserID cleared to NULL), is logged out when the container
// restarts and re-registers with the SAME, now-used TS_AUTHKEY.
//
// Root cause: nodeForKey (state.go) looks the node up by the PAK's
// owning user (alice). After tagging, the node is indexed under UserID(0), so
// the same-user machine-key lookup misses, the re-registration fast-path is
// skipped, and the already-used one-shot PAK is re-validated and rejected with
// "authkey already used" — logging the node out.
//
// https://github.com/juanfont/headscale/issues/3312
func TestTaggedReauthWithReusedUserPAK(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("authkey-user")

	policy := fmt.Sprintf(`{"tagOwners":{"tag:foo":["%s@"]}}`, user.Name)
	_, err = s.SetPolicy([]byte(policy))
	require.NoError(t, err)

	// A single-use key belongs to its issuing user.
	pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()

	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "authkey-node"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}

	// First registration: node joins as alice, the one-shot PAK is consumed.
	first, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)
	require.True(t, first.Valid())
	nodeID := first.ID()

	// An admin converts the node to a tagged node. This clears
	// both UserID and User (state.SetNodeTags), diverging the node's ownership
	// from the still-user-owned PAK.
	tagged, err := s.SetNodeTags(nodeID, []string{"tag:foo"})
	require.NoError(t, err)
	require.True(t, tagged.IsTagged(), "precondition: node must be tagged")

	// Container restart: the same node re-registers with the SAME, now-used
	// one-shot TS_AUTHKEY. The machine key proves identity, so this must
	// succeed. It currently fails with "authkey already used".
	regReq.Expiry = time.Time{}
	second, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(
		t,
		err,
		"re-registration with a reused user PAK on a tagged node must not be rejected",
	)
	require.True(t, second.Valid())
	require.True(t, second.IsTagged(), "node must remain tagged after re-registration")
	require.Equal(
		t,
		nodeID,
		second.ID(),
		"must update the existing node, not create a new one",
	)
}

// reregisterExpiredUserNodeWithSpentKey registers a user-owned node with a
// one-shot key, forces it into the expired state, and re-registers with the
// same spent key. sameNodeKey distinguishes the two re-auth shapes:
//   - false: the node rotates its node key (normal tailscale client on re-auth))
//   - true:  the node reuses its node key
//
// In both cases an expired node is genuinely re-authenticating and must present
// a valid key; a spent one-shot key must be rejected.
func reregisterExpiredUserNodeWithSpentKey(
	t *testing.T,
	sameNodeKey bool,
) (types.NodeView, error) {
	t.Helper()

	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("expired-user")

	pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()

	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "expired-node"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}

	first, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)
	require.True(t, first.Valid())
	require.False(t, first.IsTagged(), "precondition: node must be user-owned")

	// Force the node into the expired state.
	past := types.StoredExpiry(time.Now().Add(-1 * time.Hour))
	_, ok := s.world.UpdateNode(first.ID(), func(n *types.Node) {
		n.Expiry = &past
	})
	require.True(t, ok)

	reReg := regReq
	if !sameNodeKey {
		reReg.NodeKey = key.NewNode().Public()
	}

	node, err := s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())

	return node, err
}

// TestExpiredUserNodeReusedOneShotKey_RotatedNodeKey: a node rotating its node
// key on re-auth is already a key rotation, so the key is re-validated.
func TestExpiredUserNodeReusedOneShotKey_RotatedNodeKey(t *testing.T) {
	_, err := reregisterExpiredUserNodeWithSpentKey(t, false)
	require.Error(
		t,
		err,
		"expired node re-authenticating with a rotated node key must present a valid key",
	)
	require.Contains(t, err.Error(), "authkey already used")
}

// TestExpiredUserNodeReusedOneShotKey_SameNodeKey: the security boundary must
// not depend on the client rotating its node key. An expired node re-using its
// node key must still re-validate the key, otherwise a spent one-shot key
// silently re-authorises it.
func TestExpiredUserNodeReusedOneShotKey_SameNodeKey(t *testing.T) {
	_, err := reregisterExpiredUserNodeWithSpentKey(t, true)
	require.Error(
		t,
		err,
		"expired node re-registering with the same node key must re-validate its key",
	)
	require.ErrorIs(t, err, ErrNodeKeyExpired)
}

// TestReusableUserPAKReauthOnTaggedNodeNoDuplicate guards against a reusable
// user pre-auth key creating a second node when it is re-presented for a node
// that has since been converted to tagged. The node must be updated in place.
func TestReusableUserPAKReauthOnTaggedNodeNoDuplicate(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("reusable-user")

	policy := fmt.Sprintf(`{"tagOwners":{"tag:foo":["%s@"]}}`, user.Name)
	_, err = s.SetPolicy([]byte(policy))
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "reusable-node"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}

	first, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)

	_, err = s.SetNodeTags(first.ID(), []string{"tag:foo"})
	require.NoError(t, err)

	regReq.Expiry = time.Time{}
	second, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)
	require.True(t, second.IsTagged())
	require.Equal(t, first.ID(), second.ID(), "must update in place, not duplicate")
	require.Equal(t, 1, s.ListNodes().Len(), "machine must map to exactly one node")
}

// TestTaggedPAKReauthConvertsUserOwnedNode: a tagged key logs in for the user
// who made it, so it converts that user's own node in place.
// Another user's tagged key makes a node beside it, and so does
// one that records no maker, as it is not the owner's.
func TestTaggedPAKReauthConvertsUserOwnedNode(t *testing.T) {
	for _, tt := range []struct {
		maker    string
		converts bool
	}{{"owner", true}, {"other", false}, {"", false}} {
		t.Run("maker="+tt.maker, func(t *testing.T) {
			s := newRetagTestState(t)
			users := map[string]*types.UserID{
				"owner": s.CreateUserForTest("owner").TypedID(),
				"other": s.CreateUserForTest("other").TypedID(),
			}

			userPak, err := s.CreatePreAuthKey(users["owner"], true, false, nil, nil)
			require.NoError(t, err)

			c := registerForPAKRereg(t, s, userPak)
			require.False(t, c.node.IsTagged(), "precondition: node is user-owned")

			taggedPak, err := s.CreatePreAuthKey(
				users[tt.maker],
				true,
				false,
				nil,
				[]string{"tag:foo"},
			)
			require.NoError(t, err)

			req := c.regReq
			req.Auth = &tailcfg.RegisterResponseAuth{AuthKey: taggedPak.Key}
			req.NodeKey = key.NewNode().Public()

			got, err := s.HandleNodeFromPreAuthKey(req, c.machineKey)
			require.NoError(t, err)
			require.Equal(t, []string{"tag:foo"}, got.Tags().AsSlice())

			if tt.converts {
				require.Equal(t, c.node.ID(), got.ID(), "converted in place")
				require.Equal(t, 1, s.ListNodes().Len())

				return
			}

			require.NotEqual(t, c.node.ID(), got.ID(), "a node beside the owner's")

			owned, ok := s.GetNodeByID(c.node.ID())
			require.True(t, ok)
			require.False(t, owned.IsTagged(), "the owner's node is untouched")
			require.Equal(t, c.node.NodeKey(), owned.NodeKey())
		})
	}
}

// registerTwoUsersOnOneMachine registers two user-owned nodes that share a
// machine key (the "create new, do not transfer" multi-user device state) and
// returns the State and the shared machine key.
func registerTwoUsersOnOneMachine(
	t *testing.T,
) (*State, key.MachinePublic, types.NodeID) {
	t.Helper()

	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	u1 := s.CreateUserForTest("u1")
	u2 := s.CreateUserForTest("u2")
	mk := key.NewMachine()

	reg := func(pakUser *types.User) types.NodeView {
		pak, err := s.CreatePreAuthKey(pakUser.TypedID(), true, false, nil, nil)
		require.NoError(t, err)
		n, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "multi"},
				Expiry:   time.Now().Add(24 * time.Hour),
			},
			mk.Public(),
		)
		require.NoError(t, err)

		return n
	}

	n1 := reg(u1)
	n2 := reg(u2)
	require.NotEqual(
		t,
		n1.ID(),
		n2.ID(),
		"precondition: two distinct nodes share the machine key",
	)
	require.Equal(t, 2, s.ListNodes().Len())

	return s, mk.Public(), n1.ID()
}

// TestAuthPathOnTaggedMachine: a login on a machine with a tagged node and
// another user's node re-authenticates the tagged node only for the user it
// was tagged from; anyone else gets a device of their own, even under the
// tagged node's node key.
func TestAuthPathOnTaggedMachine(t *testing.T) {
	s, mk, n1 := registerTwoUsersOnOneMachine(t)

	_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":["u1@"]}}`))
	require.NoError(t, err)
	tagged, err := s.SetNodeTags(n1, []string{"tag:foo"})
	require.NoError(t, err)
	require.True(t, tagged.IsTagged())

	login := func(user *types.User, nodeKey key.NodePublic) (types.NodeView, error) {
		t.Helper()

		authID := types.MustAuthID()
		require.NoError(
			t,
			s.SetAuthCacheEntry(
				authID,
				types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: mk,
					NodeKey:    nodeKey,
					Hostname:   "multi",
					Hostinfo:   &tailcfg.Hostinfo{Hostname: "multi"},
				}),
			),
		)

		node, err := s.HandleNodeFromAuthPath(
			authID,
			types.UserID(user.ID),
			nil,
			util.RegisterMethodOIDC,
		)

		return node, err
	}

	u3 := s.CreateUserForTest("u3")
	other, err := login(u3, tagged.NodeKey())
	require.NoError(t, err)
	assert.NotEqual(t, n1, other.ID(), "another user gets a device of their own")
	assert.Equal(t, u3.ID, other.UserID().Get())

	current, ok := s.GetNodeByID(n1)
	require.True(t, ok)
	assert.True(t, current.IsTagged(), "the tagged node is untouched")

	u1, err := s.GetUserByName("u1")
	require.NoError(t, err)

	claimed, err := login(u1, key.NewNode().Public())
	require.NoError(t, err)
	assert.Equal(t, n1, claimed.ID(), "the user it was tagged from takes it back")
	assert.False(t, claimed.IsTagged())
	assert.Equal(t, 3, s.ListNodes().Len())
}

// TestUserKeyOnLoginJoinedTaggedNode: an admin-tagged node that joined by
// login stays its user's to log in again. Under its
// own node key anyone's key only wakes it; under a new one another user gets a
// device of their own.
func TestUserKeyOnLoginJoinedTaggedNode(t *testing.T) {
	s := newRetagTestState(t)
	owner := s.CreateUserForTest("login-owner")
	machineKey := key.NewMachine().Public()
	nodeKey := key.NewNode().Public()

	authID := types.MustAuthID()
	require.NoError(
		t,
		s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&types.RegistrationData{
			MachineKey: machineKey,
			NodeKey:    nodeKey,
			Hostname:   "login-node",
			Hostinfo:   &tailcfg.Hostinfo{Hostname: "login-node"},
		})),
	)
	joined, err := s.HandleNodeFromAuthPath(
		authID,
		types.UserID(owner.ID),
		nil,
		util.RegisterMethodOIDC,
	)
	require.NoError(t, err)

	_, err = s.SetPolicy([]byte(`{"tagOwners":{"tag:prod":["login-owner@"]}}`))
	require.NoError(t, err)
	_, err = s.SetNodeTags(joined.ID(), []string{"tag:prod"})
	require.NoError(t, err)

	for _, user := range []*types.User{s.CreateUserForTest("login-other"), owner} {
		pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		register := func(nk key.NodePublic) types.NodeView {
			t.Helper()

			node, err := s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					NodeKey:  nk,
					Hostinfo: &tailcfg.Hostinfo{Hostname: "login-node"},
				},
				machineKey,
			)
			require.NoError(t, err)

			return node
		}

		woken := register(nodeKey)
		assert.Equal(
			t,
			joined.ID(),
			woken.ID(),
			"%s: its own node key wakes it",
			user.Name,
		)
		assert.True(t, woken.IsTagged())

		own := register(key.NewNode().Public())
		assert.Equal(t, user.ID, own.UserID().Get())
		assert.Equal(t, 2, s.ListNodes().Len())

		if user == owner {
			assert.Equal(t, joined.ID(), own.ID(), "the owner takes it back")

			continue
		}

		assert.NotEqual(t, joined.ID(), own.ID(), "a device of its own")

		current, ok := s.GetNodeByID(joined.ID())
		require.True(t, ok)
		assert.True(t, current.IsTagged(), "the tagged node is untouched")
		assert.Equal(t, nodeKey, current.NodeKey())
	}
}

// seededTaggedNode holds the identity of a node seeded into the genuinely
// tag-owned state, so re-auth tests can drive HandleNodeFromAuthPath and then
// re-read the node to assert its post-conditions.
type seededTaggedNode struct {
	s       *State
	regData *types.RegistrationData
	id      types.NodeID
	cfg     *types.Config
}

// seedTagOwnedNode registers a node under a seed user, then rewrites it into the
// genuinely tag-owned state that `tailscale up --advertise-tags` produces:
// tagged, with neither UserID nor User set. This is the shape the issue #3374
// DB dump shows (`user_id: None`), and the shape that CreateRegisteredNodeForTest
// alone does not produce (it leaves a real user attached).
//
// createdByName controls the retained "created by" user: "" reproduces the pure
// tag-owned state (issue #3374); a non-empty name reproduces a node that kept a
// created-by User (UserID still nil) — used to prove authorisation keys off the
// authenticating user, not the created-by user. When set, that user is created
// in the DB so it resolves in policy.
func seedTagOwnedNode(
	t *testing.T,
	tags []string,
	createdByName string,
) seededTaggedNode {
	t.Helper()

	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	seedUser := database.CreateUserForTest("seed")
	node := database.CreateRegisteredNodeForTest(seedUser, "tagged-node")

	var createdBy *types.User
	if createdByName != "" {
		createdBy = database.CreateUserForTest(createdByName)
	}

	regData := &types.RegistrationData{
		MachineKey: node.MachineKey,
		NodeKey:    node.NodeKey,
		DiscoKey:   node.DiscoKey,
		Hostname:   "tagged-node",
	}

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	// Genuinely tag-owned: tags set, UserID nil. UserID nil indexes the node
	// under userID 0, so HandleNodeFromAuthPath takes the convert-from-tag
	// branch — the path the issue exercises. User mirrors createdBy. It joined
	// by login, so it carries no auth key.
	seeded, ok := s.world.UpdateNode(node.ID, func(n *types.Node) {
		n.Tags = tags
		n.UserID = nil
		n.User = createdBy
		n.Expiry = nil
		n.KeyExpiryDisabled = true
		n.RegisterMethod = util.RegisterMethodOIDC
		n.AuthKeyID = nil
		n.AuthKey = nil
	})
	require.True(t, ok)
	require.True(t, seeded.IsTagged(), "precondition: node must be tagged")

	return seededTaggedNode{s: s, regData: regData, id: node.ID, cfg: cfg}
}

// reopen closes the current State and reloads it from the same database, so a
// test can assert that a mutation was actually persisted (not just applied to
// memory). Returns the reloaded node view.
func (n seededTaggedNode) reopen(t *testing.T) types.NodeView {
	t.Helper()

	require.NoError(t, n.s.Close())

	s2, err := NewState(t.Context(), n.cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s2.Close() })

	v, ok := s2.GetNodeByID(n.id)
	require.True(t, ok, "node must reload from DB after restart")

	return v
}

// reauth replays an interactive re-auth (OIDC/CLI) of the seeded tag-owned
// machine as authUser, advertising requestTags. clientExpiry is the expiry the
// tailscale client requests (nil for none); it must be ignored while the node
// stays tagged.
func (n seededTaggedNode) reauth(
	t *testing.T,
	authUser *types.User,
	requestTags []string,
	clientExpiry *time.Time,
) (types.NodeView, error) {
	t.Helper()

	// Sync the policy manager's user cache. Production keeps it current because
	// State.CreateUser refreshes it on every user creation; the CreateUserForTest
	// DB helper does not, so tests that create the authenticating user after
	// NewState must sync before tag authorisation can resolve them as a tag owner.
	require.NoError(t, n.s.UpdatePolicyManagerUsersForTest())

	rd := *n.regData
	rd.Hostinfo = &tailcfg.Hostinfo{
		Hostname:    n.regData.Hostname,
		RequestTags: requestTags,
	}
	rd.Expiry = clientExpiry

	authID := types.MustAuthID()
	require.NoError(t, n.s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&rd)))

	node, err := n.s.HandleNodeFromAuthPath(
		authID,
		types.UserID(authUser.ID),
		nil,
		util.RegisterMethodOIDC,
	)

	return node, err
}

// get re-reads the seeded node from the store.
func (n seededTaggedNode) get(t *testing.T) types.NodeView {
	t.Helper()

	v, ok := n.s.GetNodeByID(n.id)
	require.True(t, ok, "seeded node must still exist")

	return v
}

// TestTaggedReauthAddTagAsOwner reproduces issue #3374 with the issue's own
// scenario: a tag-owned node holding tag:tag1 re-authenticates with
// --advertise-tags=tag:tag1,tag:tag2, and the authenticating user (ci-admin,
// via group:ci) owns BOTH tags. Today headscale rejects the whole set as
// "invalid or not permitted", leaving the re-keyed node logged out.
//
// The user gives the tags, not the node, and the node must hold the whole set.
//
// https://github.com/juanfont/headscale/issues/3374
func TestTaggedReauthAddTagAsOwner(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:tag1"}, "")

	admin := n.s.CreateUserForTest("ci-admin")

	// Mirror the issue's acl.json: group:ci = [ci-admin], and group:ci owns
	// both tags. Ownership through a group is part of the reported scenario.
	policy := fmt.Sprintf(
		`{"groups":{"group:ci":["%s@"]},"tagOwners":{"tag:tag1":["group:ci"],"tag:tag2":["group:ci"]}}`,
		admin.Name,
	)
	_, err := n.s.SetPolicy([]byte(policy))
	require.NoError(t, err)

	// Key expiry is off and stays so; the expiry the client asks for is stored.
	clientExpiry := types.StoredExpiry(time.Now().Add(180 * 24 * time.Hour))
	finalNode, err := n.reauth(t, admin, []string{"tag:tag1", "tag:tag2"}, &clientExpiry)
	require.NoError(
		t,
		err,
		"tag owner re-authenticating a tagged node with owned tags must be permitted (issue #3374)",
	)
	require.True(t, finalNode.Valid())
	require.True(t, finalNode.IsTagged(), "node must remain tagged")

	require.ElementsMatch(
		t,
		[]string{"tag:tag1", "tag:tag2"},
		finalNode.Tags().AsSlice(),
		"node must hold the full re-advertised owned tag set, not a silently truncated one",
	)

	// Tag ownership invariants matching the issue's DB dump (user_id None,
	// expiry None): a tagged node stays user-less, with key expiry off.
	require.False(
		t,
		finalNode.User().Valid(),
		"tagged node must carry no user (user_id None)",
	)
	assert.True(t, finalNode.KeyExpiryDisabled())
	assert.True(t, clientExpiry.Equal(finalNode.Expiry().Get()))
}

// TestTaggedReauthSameTagAsOwner covers the issue's minimal claim: "at minimum,
// a device should be able to re-authenticate with the same tag set it already
// holds, which is also rejected today." Node is tag-owned (no user), tagger owns
// the tag, re-auth re-advertises exactly the held tag.
func TestTaggedReauthSameTagAsOwner(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	tagger := n.s.CreateUserForTest("tagger")
	_, err := n.s.SetPolicy(
		fmt.Appendf(nil, `{"tagOwners":{"tag:foo":["%s@"]}}`, tagger.Name),
	)
	require.NoError(t, err)

	finalNode, err := n.reauth(t, tagger, []string{"tag:foo"}, nil)
	require.NoError(
		t,
		err,
		"tagged node re-advertising the same owned tag must be permitted (issue #3374)",
	)
	require.True(t, finalNode.IsTagged(), "node must remain tagged")
	require.ElementsMatch(t, []string{"tag:foo"}, finalNode.Tags().AsSlice())
	require.False(t, finalNode.User().Valid(), "tagged node must carry no user")
	require.Nil(t, finalNode.AsStruct().Expiry, "tagged node keeps nil key expiry")
}

// TestTaggedReauthRemoveTagAsOwner is a P0 silent-data-loss guard: a tag-owned
// node holding [tag:tag1, tag:tag2] re-auths advertising only [tag:tag1]. The
// dropped tag must actually be removed. A fix that only relaxes the pre-check
// leaves processReauthTags rejecting every tag, so the node silently retains
// both — a success return with the wrong tag set.
func TestTaggedReauthRemoveTagAsOwner(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:tag1", "tag:tag2"}, "")

	owner := n.s.CreateUserForTest("owner")
	policy := fmt.Sprintf(
		`{"tagOwners":{"tag:tag1":["%s@"],"tag:tag2":["%s@"]}}`,
		owner.Name,
		owner.Name,
	)
	_, err := n.s.SetPolicy([]byte(policy))
	require.NoError(t, err)

	finalNode, err := n.reauth(t, owner, []string{"tag:tag1"}, nil)
	require.NoError(t, err, "owner narrowing an owned tag set must be permitted")
	require.True(t, finalNode.IsTagged(), "node still tagged (tag:tag1 remains)")
	require.ElementsMatch(
		t,
		[]string{"tag:tag1"},
		finalNode.Tags().AsSlice(),
		"tag:tag2 must be removed, not silently retained",
	)
	require.Nil(t, finalNode.AsStruct().Expiry, "tagged node keeps nil key expiry")
	require.Equal(t, 1, n.s.ListNodes().Len(), "machine must map to exactly one node")
}

// TestTaggedReauthReplaceTagSetAsOwner is a P0 silent-data-loss guard: a
// tag-owned node holding [tag:tag1] re-auths advertising an entirely different
// owned tag [tag:tag2]. The node must end up on tag:tag2 only, not silently keep
// tag:tag1.
func TestTaggedReauthReplaceTagSetAsOwner(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:tag1"}, "")

	owner := n.s.CreateUserForTest("owner")
	policy := fmt.Sprintf(
		`{"tagOwners":{"tag:tag1":["%s@"],"tag:tag2":["%s@"]}}`,
		owner.Name,
		owner.Name,
	)
	_, err := n.s.SetPolicy([]byte(policy))
	require.NoError(t, err)

	finalNode, err := n.reauth(t, owner, []string{"tag:tag2"}, nil)
	require.NoError(
		t,
		err,
		"owner replacing one owned tag with another must be permitted",
	)
	require.True(t, finalNode.IsTagged())
	require.ElementsMatch(
		t,
		[]string{"tag:tag2"},
		finalNode.Tags().AsSlice(),
		"node must switch to tag:tag2 only, not silently keep tag:tag1",
	)
}

// TestTaggedReauthAuthUserOwnsNotCreatedBy is the purest statement of the bug:
// the node retains a created-by User who does NOT own the tag, while the
// authenticating user DOES. Authorisation must key off the authenticating user,
// so this must be permitted.
func TestTaggedReauthAuthUserOwnsNotCreatedBy(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "creator")

	admin := n.s.CreateUserForTest("admin")

	// Only admin owns tag:foo; the created-by "creator" does not.
	_, err := n.s.SetPolicy(
		fmt.Appendf(nil, `{"tagOwners":{"tag:foo":["%s@"]}}`, admin.Name),
	)
	require.NoError(t, err)

	finalNode, err := n.reauth(t, admin, []string{"tag:foo"}, nil)
	require.NoError(
		t,
		err,
		"authorisation must key off the authenticating user, not the created-by user",
	)
	require.True(t, finalNode.IsTagged())
	require.ElementsMatch(t, []string{"tag:foo"}, finalNode.Tags().AsSlice())
}

// TestTaggedReauthAutogroupOwners: a user gives a node the tags autogroup:member
// owns. Those of autogroup:tagged are for tagged keys and clients, not for a
// user who takes over a tagged node: a login answers for itself, as with a
// user's auth key (servertest/testdata/steps/tag-tagged.hujson, tt-relogin).
func TestTaggedReauthAutogroupOwners(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:service"}, "")
	_, err := n.s.SetPolicy([]byte(`{"tagOwners":{
		"tag:service": ["autogroup:member"],
		"tag:agent": ["autogroup:tagged"]
	}}`))
	require.NoError(t, err)

	member := n.s.CreateUserForTest("member")
	before := n.get(t)

	_, err = n.reauth(t, member, []string{"tag:service", "tag:agent"}, nil)

	var refused *TagsNotPermittedError

	require.ErrorAs(t, err, &refused)
	require.Equal(t, []string{"tag:agent"}, refused.Tags)
	require.Equal(t, before.NodeKey(), n.get(t).NodeKey())

	node, err := n.reauth(t, member, []string{"tag:service"}, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"tag:service"}, node.Tags().AsSlice())
	require.False(t, node.UserID().Valid())
}

// TestTaggedReauthUntagReturnsToAuthUser covers tagged->user: re-auth with empty
// RequestTags untags the node and returns ownership to the authenticating user,
// with the client-requested expiry now applied (tagged nodes have no expiry;
// user-owned nodes do). The untagging user need not own the tag.
func TestTaggedReauthUntagReturnsToAuthUser(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	alice := n.s.CreateUserForTest("alice")
	// alice does not own tag:foo; untagging (empty RequestTags) is always allowed.
	_, err := n.s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":["someone-else@"]}}`))
	require.NoError(t, err)

	clientExpiry := types.StoredExpiry(time.Now().Add(90 * 24 * time.Hour))
	finalNode, err := n.reauth(t, alice, []string{}, &clientExpiry)
	require.NoError(t, err, "untagging via empty RequestTags must always be permitted")
	require.False(t, finalNode.IsTagged(), "node must become user-owned")
	require.Empty(t, finalNode.Tags().AsSlice())
	require.True(t, finalNode.User().Valid(), "ownership returns to a user")
	require.Equal(
		t,
		alice.ID,
		finalNode.User().ID(),
		"ownership returns to the authenticating user",
	)
	require.NotNil(
		t,
		finalNode.AsStruct().Expiry,
		"a now-user-owned node takes the client-requested expiry",
	)
}

// TestTaggedReauthRejectsUnownedTag pins the security boundary: the fix
// authorises the authenticating user, it must not skip authorisation. A tag the
// authenticating user does not own is still rejected, and the node is left
// byte-for-byte unchanged — same tags, same node key (NOT rotated), no user,
// nil expiry — matching the issue's post-rejection DB/nodes-list state.
func TestTaggedReauthRejectsUnownedTag(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	tagger := n.s.CreateUserForTest("tagger")
	other := n.s.CreateUserForTest("other")

	// tagger owns tag:foo; tag:bar is owned by a different user.
	policy := fmt.Sprintf(
		`{"tagOwners":{"tag:foo":["%s@"],"tag:bar":["%s@"]}}`,
		tagger.Name,
		other.Name,
	)
	_, err := n.s.SetPolicy([]byte(policy))
	require.NoError(t, err)

	before := n.get(t)
	beforeKey := before.NodeKey()

	_, err = n.reauth(t, tagger, []string{"tag:foo", "tag:bar"}, nil)
	require.Error(
		t,
		err,
		"a tag the authenticating user does not own must still be rejected",
	)
	require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted)

	// The rejected re-auth must not have mutated the node: its write puts the
	// node back, so tags, ownership, expiry and the node key are all preserved
	// (issue's nodes-list-after-failed-reauth still shows the old key).
	after := n.get(t)
	require.ElementsMatch(
		t,
		[]string{"tag:foo"},
		after.Tags().AsSlice(),
		"tags unchanged",
	)
	require.True(t, after.IsTagged())
	require.False(t, after.User().Valid(), "still no user (user_id None)")
	require.Nil(t, after.AsStruct().Expiry, "expiry unchanged")
	require.Equal(
		t,
		beforeKey,
		after.NodeKey(),
		"node key must not be rotated on a rejected re-auth",
	)
	require.Equal(
		t,
		1,
		n.s.ListNodes().Len(),
	)
}

// TestTaggedReauthRejectedTagKeepsKeyAndName re-authenticates with a
// rotated node key, a new hostname and a tag the user does not own: the
// write that rejects the tag must commit none of the rest either.
func TestTaggedReauthRejectedTagKeepsKeyAndName(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	owner := n.s.CreateUserForTest("owner")
	_, err := n.s.SetPolicy(
		fmt.Appendf(nil, `{"tagOwners":{"tag:foo":["%s@"]}}`, owner.Name),
	)
	require.NoError(t, err)

	before := n.get(t)

	rotated := *n.regData
	rotated.NodeKey = key.NewNode().Public()
	rotated.Hostname = "renamed"
	n.regData = &rotated

	_, err = n.reauth(t, owner, []string{"tag:undefined"}, nil)
	require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted)

	after := n.get(t)
	assert.Equal(
		t,
		before.NodeKey(),
		after.NodeKey(),
		"a rejected re-auth rotates no key",
	)
	assert.Equal(
		t,
		before.Hostname(),
		after.Hostname(),
		"nor renames the node",
	)
	assert.ElementsMatch(t, []string{"tag:foo"}, after.Tags().AsSlice())
}

// TestTaggedReauthChecksTagsWhenStaging removes permission before the candidate
// is authorized, so neither the tag nor the other registration fields may publish.
func TestTaggedReauthChecksTagsWhenStaging(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	owner := n.s.CreateUserForTest("owner")
	other := n.s.CreateUserForTest("other")

	_, err := n.s.SetPolicy(
		fmt.Appendf(
			nil,
			`{"tagOwners":{"tag:foo":["%s@"],"tag:bar":["%s@"]}}`,
			owner.Name,
			owner.Name,
		),
	)
	require.NoError(t, err)

	before := n.get(t)

	n.s.beforeAuthWrite = func() {
		_, err := n.s.SetPolicy(
			fmt.Appendf(
				nil,
				`{"tagOwners":{"tag:foo":["%s@"],"tag:bar":["%s@"]}}`,
				owner.Name,
				other.Name,
			),
		)
		require.NoError(t, err)
	}

	rotated := *n.regData
	rotated.NodeKey = key.NewNode().Public()
	n.regData = &rotated

	_, err = n.reauth(t, owner, []string{"tag:foo", "tag:bar"}, nil)
	require.ErrorIs(
		t,
		err,
		ErrRequestedTagsInvalidOrNotPermitted,
		"a tag no longer owned when staging must be refused, not dropped",
	)

	after := n.get(t)
	assert.Equal(
		t,
		before.NodeKey(),
		after.NodeKey(),
		"the refused write commits nothing",
	)
	assert.ElementsMatch(t, []string{"tag:foo"}, after.Tags().AsSlice())
}

// TestTaggedReauthUndefinedTagRejected covers the distinct branch
// where a requested tag is not defined in the policy at all (vs. defined but
// owned by another user). The owned tag alone would pass; the undefined tag must
// force rejection of the whole set.
func TestTaggedReauthUndefinedTagRejected(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	owner := n.s.CreateUserForTest("owner")
	_, err := n.s.SetPolicy(
		fmt.Appendf(nil, `{"tagOwners":{"tag:foo":["%s@"]}}`, owner.Name),
	)
	require.NoError(t, err)

	_, err = n.reauth(t, owner, []string{"tag:foo", "tag:undefined"}, nil)
	require.Error(t, err, "a tag not defined in policy must be rejected")
	require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted)

	after := n.get(t)
	require.ElementsMatch(
		t,
		[]string{"tag:foo"},
		after.Tags().AsSlice(),
		"node unchanged on rejection",
	)
}

// TestTaggedReauthDuplicateTagsDeduped guards the slices.Compact in
// processReauthTags: an owner re-advertising the same tag twice must succeed and
// the node must hold a single copy.
func TestTaggedReauthDuplicateTagsDeduped(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	owner := n.s.CreateUserForTest("owner")
	_, err := n.s.SetPolicy(
		fmt.Appendf(nil, `{"tagOwners":{"tag:foo":["%s@"]}}`, owner.Name),
	)
	require.NoError(t, err)

	finalNode, err := n.reauth(t, owner, []string{"tag:foo", "tag:foo"}, nil)
	require.NoError(t, err)
	require.ElementsMatch(
		t,
		[]string{"tag:foo"},
		finalNode.Tags().AsSlice(),
		"duplicate requested tags must be deduped to a single tag",
	)
}

// TestLogoutRechecksTaggedUnderTheNodeRowLock pins that LogoutNode's tagged
// guard is re-decided under the row lock. An admin retag landing between the
// unlocked checks and the expiry write would otherwise stamp a past expiry on
// a tagged node, and pakReregister requires a valid key for an expired
// node, so a spent key no longer clears such a stamp: the tagged device would
// stay locked out.
func TestLogoutRechecksTaggedUnderTheNodeRowLock(t *testing.T) {
	_, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:logout":["persist-user@"]}}`))
	require.NoError(t, err)

	node, ok := s.GetNodeByID(id)
	require.True(t, ok)
	require.False(t, node.IsTagged(), "precondition: the node starts user-owned")

	// An admin retag lands in the window between the unlocked checks and
	// the locked write.
	s.beforeLogoutWrite = func() {
		_, err := s.SetNodeTags(id, []string{"tag:logout"})
		require.NoError(t, err)
	}

	past := types.StoredExpiry(time.Now().Add(-time.Hour))
	loggedOut, err := s.LogoutNode(node, &past)
	require.NoError(t, err)

	live, ok := s.GetNodeByID(id)
	require.True(t, ok)
	assert.True(
		t,
		live.IsTagged(),
		"the admin's retag stands",
	)
	assert.True(
		t,
		loggedOut.IsExpired(),
		"the current authorized registration expires even after a concurrent retag",
	)
	assert.True(
		t,
		live.Expiry().Valid(),
	)
	assert.Equal(t, past.UnixNano(), live.Expiry().Get().UnixNano())
	assert.Equal(t, node.NodeKey(), live.NodeKey())

	durable, err := s.db.GetNodeByID(id)
	require.NoError(t, err)
	assert.True(
		t,
		durable.IsExpired(),
		"the durable row carries the authorized logout stamp",
	)
	assert.Equal(t, []string{"tag:logout"}, []string(durable.Tags))
}

// TestLogoutOfAReplacedRegistrationChangesNothing pins the stale-key branch
// of LogoutNode: a logout whose view no longer matches the node, because a
// reauthentication rotated its key before the logout took the registration
// lock or an admin deleted it in the window before the locked write, returns
// the error the handler answers with an expired node key, and writes nothing.
func TestLogoutOfAReplacedRegistrationChangesNothing(t *testing.T) {
	t.Run("rotated before the lock", func(t *testing.T) {
		_, s, id := persistTestSetup(t)
		t.Cleanup(func() { _ = s.Close() })

		stale, ok := s.GetNodeByID(id)
		require.True(t, ok)

		authID := types.MustAuthID()
		require.NoError(
			t,
			s.SetAuthCacheEntry(
				authID,
				types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: stale.MachineKey(),
					NodeKey:    key.NewNode().Public(),
					Hostname:   stale.Hostname(),
					Hostinfo:   &tailcfg.Hostinfo{Hostname: stale.Hostname()},
				}),
			),
		)
		fresh, err := s.HandleNodeFromAuthPath(
			authID,
			stale.TypedUserID(),
			nil,
			util.RegisterMethodOIDC,
		)
		require.NoError(t, err)
		require.NotEqual(t, stale.NodeKey(), fresh.NodeKey())

		before := s.Snapshot().Rev()
		past := types.StoredExpiry(time.Now().Add(-time.Hour))
		_, err = s.LogoutNode(stale, &past)
		require.ErrorIs(t, err, ErrNodeKeyChanged)
		assert.Equal(t, before, s.Snapshot().Rev(), "a refused logout must not publish")

		live, ok := s.GetNodeByID(id)
		require.True(t, ok)
		assert.Equal(
			t,
			fresh.AsStruct(),
			live.AsStruct(),
			"the replacement registration is untouched",
		)

		durable, err := s.db.GetNodeByID(id)
		require.NoError(t, err)
		assert.False(
			t,
			durable.IsExpired(),
			"the logout stamp must not reach the replacement's row",
		)
		assert.Equal(t, fresh.NodeKey(), durable.NodeKey)
	})

	t.Run("deleted before the locked write", func(t *testing.T) {
		_, s, id := persistTestSetup(t)
		t.Cleanup(func() { _ = s.Close() })

		node, ok := s.GetNodeByID(id)
		require.True(t, ok)

		s.beforeLogoutWrite = func() { require.NoError(t, s.DeleteNode(node)) }

		past := types.StoredExpiry(time.Now().Add(-time.Hour))
		_, err := s.LogoutNode(node, &past)
		require.ErrorIs(t, err, ErrNodeNotInNodeStore)

		_, ok = s.GetNodeByID(id)
		assert.False(t, ok, "the logout must not resurrect the deleted node")

		_, err = s.db.GetNodeByID(id)
		require.ErrorIs(t, err, gorm.ErrRecordNotFound, "nor its row")
	})
}

// TestTaggedReauthPreservesOnlineAndLastSeen pins the reauth side-effect
// invariants documented at applyAuthNodeUpdate: online status is owned by the
// poll lifecycle and must not be reset here, and LastSeen is refreshed.
func TestTaggedReauthPreservesOnlineAndLastSeen(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	owner := n.s.CreateUserForTest("owner")
	_, err := n.s.SetPolicy(
		fmt.Appendf(nil, `{"tagOwners":{"tag:foo":["%s@"]}}`, owner.Name),
	)
	require.NoError(t, err)

	require.NotZero(t, n.s.Connect(n.id))

	finalNode, err := n.reauth(t, owner, []string{"tag:foo"}, nil)
	require.NoError(t, err)
	require.True(
		t,
		finalNode.IsOnline().Get(),
		"re-auth must not reset online status (owned by the poll lifecycle)",
	)
	require.NotNil(t, finalNode.LastSeen().Get(), "LastSeen must be set on reauth")
}

// TestIssue3371_TaggedNodeInteractiveReloginAfterLogout reproduces the
// interactive/OIDC arm of https://github.com/juanfont/headscale/issues/3371
// ("With no key (interactive): the register URL is printed and the login never
// completes").
//
// A logout stamps a stale PAST expiry on a tagged node. When the node
// re-authenticates through the auth path (HandleNodeFromAuthPath ->
// applyAuthNodeUpdate), the tagged->tagged branch keeps the existing expiry
// ("Tagged → Tagged: keep existing expiry (nil) - no action needed",
// state.go). That comment assumes the existing expiry is nil; after a logout it
// is a past timestamp, so the node stays expired. The fix must clear a stale
// past expiry on a node that remains tagged (scoped to IsExpired(), so a
// deliberate future expiry is preserved).
func TestIssue3371_TaggedNodeInteractiveReloginAfterLogout(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("interactive-user")
	node := database.CreateRegisteredNodeForTest(user, "interactive-tagged")
	machineKey := node.MachineKey
	nodeID := node.ID
	discoKey := node.DiscoKey

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	// Make the node tagged with a stale PAST expiry (the state a `tailscale
	// logout` leaves behind). Leaving UserID nil but retaining User routes the
	// re-auth through the convert-from-tag branch and lets the tag
	// re-advertisement be permitted (mirrors TestTaggedReauthKeepsExpiryOff,
	// which seeds Expiry=nil; here the only change is a past expiry).
	past := types.StoredExpiry(time.Now().Add(-1 * time.Hour))
	seeded, ok := s.world.UpdateNode(nodeID, func(n *types.Node) {
		n.Tags = []string{"tag:foo"}
		n.UserID = nil
		n.User = user
		n.Expiry = &past
	})
	require.True(
		t,
		ok,
	)
	require.True(
		t,
		seeded.IsTagged(),
		"precondition: node is tagged",
	)
	require.True(
		t,
		seeded.IsExpired(),
		"precondition: logout left the tagged node expired",
	)

	policy := fmt.Sprintf(`{"tagOwners":{"tag:foo":["%s@"]}}`, user.Name)
	_, err = s.SetPolicy([]byte(policy))
	require.NoError(t, err)
	require.True(
		t,
		s.policyManager().UserCanHaveTag(user.View(), "tag:foo"),
		"precondition: the user who logs in may give tag:foo",
	)

	// Interactive/OIDC relogin: the client re-advertises the same tag (rotating
	// its node key, as a real client does). The node must come back not-expired.
	regData := &types.RegistrationData{
		MachineKey: machineKey,
		NodeKey:    key.NewNode().Public(),
		DiscoKey:   discoKey,
		Hostname:   "interactive-tagged",
		Hostinfo: &tailcfg.Hostinfo{
			Hostname:    "interactive-tagged",
			RequestTags: []string{"tag:foo"},
		},
	}
	authID := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(regData)))

	relogged, err := s.HandleNodeFromAuthPath(
		authID,
		types.UserID(user.ID),
		nil,
		util.RegisterMethodOIDC,
	)
	require.NoError(t, err)
	require.True(t, relogged.Valid())

	require.True(t, relogged.IsTagged(), "node stays tagged after interactive relogin")
	require.False(
		t,
		relogged.IsExpired(),
		"issue #3371: interactive relogin must clear the stale logout expiry",
	)
	require.Nil(
		t,
		relogged.AsStruct().Expiry,
		"issue #3371: tagged node must have key-expiry disabled after interactive relogin",
	)
}

// TestIssue3371_TaggedNodePastExpirySelfHealsOnReregister covers the 0.29.x
// upgrade path: a tagged node broken by an OLDER headscale carries a past
// expiry persisted in its DB row. After a restart (State reloads the row) it
// comes back expired, and its next auth-key re-registration must self-heal it
// by clearing the stale past expiry. This is the "part b" defensive clear.
func TestIssue3371_TaggedNodePastExpirySelfHealsOnReregister(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)

	_, err = s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":["tagger@"]}}`))
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(nil, true, false, nil, []string{"tag:foo"})
	require.NoError(t, err)

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "broken-tagged"},
	}
	node, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)

	nodeID := node.ID()

	// A prior (buggy) version persisted a past expiry on this tagged node.
	past := types.StoredExpiry(time.Now().Add(-1 * time.Hour))
	err = s.DB().NodeSetExpiry(nodeID, &past)
	require.NoError(t, err)

	// Restart: reload State from the same database file.
	require.NoError(t, s.Close())

	s2, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s2.Close() })

	reloaded, ok := s2.GetNodeByID(nodeID)
	require.True(t, ok)
	require.False(
		t,
		reloaded.IsExpired(),
		"a tagged node's key expiry is off, so a stale past expiry does not lock it out",
	)

	// Re-register (rotating the node key). The stale past expiry must be cleared.
	reregReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "broken-tagged"},
	}
	healed, err := s2.HandleNodeFromPreAuthKey(reregReq, machineKey.Public())
	require.NoError(t, err)
	require.True(t, healed.IsTagged(), "node stays tagged")
	require.False(
		t,
		healed.IsExpired(),
		"issue #3371: re-registration must self-heal a tagged node broken by an older version",
	)
	require.True(
		t,
		healed.KeyExpiryDisabled(),
		"issue #3371: a tagged node keeps key expiry off",
	)
	require.Equal(t, nodeID, healed.ID(), "must be the same node")
}

func TestExpiredTaggedNodeRejectsInvalidPAK(t *testing.T) {
	for _, invalid := range []string{"spent", "revoked", "expired"} {
		t.Run(invalid, func(t *testing.T) {
			s := newRetagTestState(t)

			pak, err := s.CreatePreAuthKey(
				nil,
				invalid != "spent",
				false,
				nil,
				[]string{"tag:foo"},
			)
			require.NoError(t, err)

			machineKey := key.NewMachine()
			nodeKey := key.NewNode()
			regReq := tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  nodeKey.Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "spent-tagged"},
			}
			node, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
			require.NoError(t, err)
			require.True(t, node.IsTagged())

			switch invalid {
			case "revoked":
				require.NoError(t, s.RevokePreAuthKey(pak.ID))
			case "expired":
				require.NoError(t, s.ExpirePreAuthKey(pak.ID))
			}

			past := types.StoredExpiry(time.Now().Add(-1 * time.Hour))
			_, err = s.ExpireNodeAt(node.ID(), past)
			require.NoError(t, err)

			before := s.Snapshot().Rev()
			_, err = s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
			require.Error(
				t,
				err,
				"admin expiration requires fresh authorization, including for tagged nodes",
			)
			assert.Equal(t, before, s.Snapshot().Rev())
			live, ok := s.GetNodeByID(node.ID())
			require.True(t, ok)
			assert.Equal(t, past.UnixNano(), live.Expiry().Get().UnixNano())

			durable, err := s.db.GetNodeByID(node.ID())
			require.NoError(t, err)
			require.NotNil(t, durable.Expiry)
			assert.Equal(t, past.UnixNano(), durable.Expiry.UnixNano())
		})
	}
}

func TestInvalidPAKRestartCannotExtendExpiry(t *testing.T) {
	for _, invalid := range []string{"spent", "revoked", "expired"} {
		t.Run(invalid, func(t *testing.T) {
			s := newRetagTestState(t)
			user := s.CreateUserForTest("owner")
			pak, err := s.CreatePreAuthKey(
				user.TypedID(),
				invalid != "spent",
				false,
				nil,
				nil,
			)
			require.NoError(t, err)

			c := registerForPAKRereg(t, s, pak)

			switch invalid {
			case "revoked":
				require.NoError(t, s.RevokePreAuthKey(pak.ID))
			case "expired":
				require.NoError(t, s.ExpirePreAuthKey(pak.ID))
			}

			for _, requested := range []time.Time{time.Now().Add(48 * time.Hour), {}} {
				c.regReq.Expiry = requested

				_, err := s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
				if requested.IsZero() {
					require.NoError(t, err, "unchanged-key restarts remain supported")
				} else {
					require.ErrorIs(t, err, ErrExpiryExtension)
				}

				live, ok := s.GetNodeByID(c.node.ID())
				require.True(t, ok)
				require.True(t, live.Expiry().Valid())
				assert.Equal(
					t,
					c.node.Expiry().Get().UnixNano(),
					live.Expiry().Get().UnixNano(),
				)
				durable, err := s.db.GetNodeByID(c.node.ID())
				require.NoError(t, err)
				require.NotNil(t, durable.Expiry)
				assert.Equal(
					t,
					c.node.Expiry().Get().UnixNano(),
					durable.Expiry.UnixNano(),
				)
			}
		})
	}
}

// TestTaggedPAKReauthRetagsExistingTaggedNode reproduces issue #3370: an
// already-tagged node re-authenticating with a *fresh, valid* tagged pre-auth
// key carrying *different* tags has that key validated and consumed, but its
// tags are silently discarded — the node keeps its old tags.
//
// Root cause: the in-place re-registration path in HandleNodeFromPreAuthKey
// only applies a key's tags when a tagged key converts a user-owned node
// (`pak.IsTagged() && !node.IsTagged()`). An already-tagged node fails
// `!node.IsTagged()`, so a differently-tagged key leaves the tags unchanged —
// while the single-use key is still marked used below (hsdb.UsePreAuthKey).
//
// Tagged-PAK tags are authorised by possession of the key (only syntactic
// `tag:` validation at creation; no tagOwners policy is required — the bug
// reproduces with an empty policy). Re-keying is Tailscale's documented method
// for changing an auth-key device's tags, so a fresh key's tags must be
// applied on re-registration.
//
// https://github.com/juanfont/headscale/issues/3370
func TestTaggedPAKReauthRetagsExistingTaggedNode(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	// Empty policy: tagged-PAK tags need no tagOwners entry (issue reproduces
	// with a completely empty policy).

	// KEY1: single-use tags-only key carrying tag:tag1.
	key1, err := s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:tag1"})
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: key1.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "retag-node"},
	}

	// Initial registration: node comes up tagged tag:tag1.
	first, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)
	require.True(t, first.IsTagged(), "precondition: node registered tagged")
	require.Equal(t, []string{"tag:tag1"}, first.Tags().AsSlice())
	nodeID := first.ID()
	firstIPv4 := first.IPv4()
	firstIPv6 := first.IPv6()

	// KEY2: fresh single-use tags-only key carrying tag:tag2.
	key2, err := s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:tag2"})
	require.NoError(t, err)

	// `tailscale up --force-reauth --auth-key KEY2`: same machine, rotated node
	// key, fresh valid key. This validates and consumes KEY2.
	reReg := regReq
	reReg.Auth = &tailcfg.RegisterResponseAuth{AuthKey: key2.Key}
	reReg.NodeKey = key.NewNode().Public()

	second, err := s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(t, err)
	require.Equal(t, nodeID, second.ID(), "must update in place, not duplicate")
	require.Equal(t, 1, s.ListNodes().Len(), "machine must map to exactly one node")
	require.True(t, second.IsTagged(), "node must remain tagged")

	// KEY2 was validated and consumed regardless of the outcome.
	consumed, err := s.GetPreAuthKeyByID(key2.ID)
	require.NoError(t, err)
	require.True(t, consumed.Used, "single-use key was consumed by the re-auth")

	// The consumed key's tags must be applied: re-keying retags the device
	// (Tailscale's documented behaviour). This is the assertion that fails
	// before the fix — the node keeps ["tag:tag1"].
	require.Equal(
		t,
		[]string{"tag:tag2"},
		second.Tags().AsSlice(),
		"re-authenticating with a differently-tagged key must retag the node, "+
			"not silently discard the tags of the consumed key",
	)

	// Identity continuity: the reporter stresses "same node, same IP". The
	// re-auth updates in place, so the machine key and both Tailscale IPs are
	// preserved while the node key rotates. A retag must not re-allocate IPs or
	// duplicate the node.
	require.Equal(
		t,
		machineKey.Public(),
		second.MachineKey(),
		"machine key is the stable identity across re-auth",
	)
	require.Equal(
		t,
		firstIPv4,
		second.IPv4(),
		"IPv4 preserved across retag",
	)
	require.Equal(
		t,
		firstIPv6,
		second.IPv6(),
		"IPv6 preserved across retag",
	)
	require.NotEqual(
		t,
		first.NodeKey(),
		second.NodeKey(),
		"--force-reauth rotates the node key",
	)

	// A retagged node stays a tagged node: user-less and key-expiry disabled.
	require.Nil(t, second.AsStruct().Expiry, "tagged node keeps nil key expiry")
}

// TestTaggedPAKReauthSpentKeySameNodeKeyRejected rejects the spent key as
// authorization for a new node key. Under its current key the node wakes
// without applying that credential or changing its identity.
func TestTaggedPAKReauthSpentKeySameNodeKeyRejected(t *testing.T) {
	s := newRetagTestState(t)

	// KEY1: single-use tag:tag1, used to register.
	key1, err := s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:tag1"})
	require.NoError(t, err)

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: key1.Key},
		NodeKey:  nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "retag-node"},
	}
	first, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)
	require.Equal(t, []string{"tag:tag1"}, first.Tags().AsSlice())

	// KEY2: single-use tag:tag2, spent elsewhere so it is already Used.
	key2, err := s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:tag2"})
	require.NoError(t, err)
	_, err = s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: key2.Key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "other-node"},
		},
		key.NewMachine().Public(),
	)
	require.NoError(t, err)

	// Re-register the FIRST node with the now-spent KEY2, REUSING its node key
	// (no rotation) so it targets the skip-validation fast path. A spent key must
	// be rejected, and the node's tags must be unchanged.
	reReg := regReq
	reReg.Auth = &tailcfg.RegisterResponseAuth{AuthKey: key2.Key}
	// reReg.NodeKey stays nodeKey (same) -> fast path.

	_, err = s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(
		t,
		err,
		"the current unexpired node key wakes without applying the spent key",
	)

	after, ok := s.GetNodeByID(first.ID())
	require.True(t, ok)
	require.Equal(
		t,
		[]string{"tag:tag1"},
		after.Tags().AsSlice(),
		"a spent key must not apply its tags while waking",
	)

	require.Equal(t, first.AuthKeyID().Get(), after.AuthKeyID().Get())
	require.Equal(t, first.NodeKey(), after.NodeKey())
	require.Equal(t, first.UserID().GetOr(0), after.UserID().GetOr(0))
	require.Equal(t, first.UserID().Valid(), after.UserID().Valid())
	require.Equal(t, first.IsEphemeral(), after.IsEphemeral())
	require.Equal(t, first.Expiry().GetOr(time.Time{}), after.Expiry().GetOr(time.Time{}))
	require.Equal(t, first.Expiry().Valid(), after.Expiry().Valid())
	rowBefore, err := s.db.GetNodeByID(first.ID())
	require.NoError(t, err)
	require.Equal(
		t,
		first.AuthKeyID().Get(),
		*rowBefore.AuthKeyID,
	)
	require.Equal(
		t,
		[]string{"tag:tag1"},
		[]string(rowBefore.Tags),
	)
	require.Equal(
		t,
		first.IsEphemeral(),
		rowBefore.IsEphemeral(),
	)
	require.Equal(
		t,
		first.NodeKey(),
		rowBefore.NodeKey,
	)
	require.Equal(
		t,
		first.UserID().GetOr(0),
		rowBefore.View().UserID().GetOr(0),
	)
	require.Equal(
		t,
		first.UserID().Valid(),
		rowBefore.View().UserID().Valid(),
	)
	require.Equal(
		t,
		first.Expiry().GetOr(time.Time{}),
		rowBefore.View().Expiry().GetOr(time.Time{}),
	)
	require.Equal(
		t,
		first.Expiry().Valid(),
		rowBefore.View().Expiry().Valid(),
	)

	spent, err := s.GetPreAuthKeyByID(key2.ID)
	require.NoError(t, err)
	require.True(t, spent.Used)
	// Rotating the node key is a new authorization, so the spent key must be refused.
	beforeRotation := s.Snapshot()
	reReg.NodeKey = key.NewNode().Public()
	_, err = s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.ErrorIs(t, err, types.PAKError("authkey already used"))
	require.Equal(
		t,
		beforeRotation.Rev(),
		s.Snapshot().Rev(),
		"refused rotation publishes nothing",
	)
	unchanged, ok := s.GetNodeByID(first.ID())
	require.True(t, ok)
	assert.Equal(t, after, unchanged)

	rowAfter, err := s.db.GetNodeByID(first.ID())
	require.NoError(t, err)
	assert.Equal(t, rowBefore, rowAfter)

	spent, err = s.GetPreAuthKeyByID(key2.ID)
	require.NoError(t, err)
	assert.True(t, spent.Used)
}

// retagReauthCase drives the #3370 retag scenario with configurable key shapes
// so the sibling cases below stay a few lines each. It registers a node with
// key1, then re-registers the same machine with key2, and returns the
// re-registered node. rotateNodeKey mirrors --force-reauth (the client rotates
// its node key); when false the client reuses its node key.
func retagReauthCase(
	t *testing.T,
	s *State,
	key1Tags, key2Tags []string,
	key1User, key2User *types.UserID,
	reusable, rotateNodeKey bool,
) (types.NodeView, types.NodeView) {
	t.Helper()

	key1, err := s.CreatePreAuthKey(key1User, reusable, false, nil, key1Tags)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	nodeKey := key.NewNode()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: key1.Key},
		NodeKey:  nodeKey.Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "retag-node"},
	}

	first, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)

	key2, err := s.CreatePreAuthKey(key2User, reusable, false, nil, key2Tags)
	require.NoError(t, err)

	reReg := regReq

	reReg.Auth = &tailcfg.RegisterResponseAuth{AuthKey: key2.Key}
	if rotateNodeKey {
		reReg.NodeKey = key.NewNode().Public()
	}

	second, err := s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(t, err)
	require.Equal(t, first.ID(), second.ID(), "must update in place, not duplicate")

	return first, second
}

// TestTaggedPAKReauthReusableKeyRetags: a *reusable* differently-tagged key
// must retag too. The retag must key on key identity, not on the single-use
// `Used` flag, so it cannot be coupled to single-use semantics.
func TestTaggedPAKReauthReusableKeyRetags(t *testing.T) {
	s := newRetagTestState(t)
	_, second := retagReauthCase(t, s,
		[]string{"tag:tag1"}, []string{"tag:tag2"}, nil, nil, true /*reusable*/, true)
	require.Equal(t, []string{"tag:tag2"}, second.Tags().AsSlice())
}

// TestTaggedPAKReauthDifferentKeySameNodeKey keeps the existing identity on
// wake. A valid replacement only applies during genuine node-key rotation.
func TestTaggedPAKReauthDifferentKeySameNodeKey(t *testing.T) {
	s := newRetagTestState(t)
	first, second := retagReauthCase(
		t,
		s,
		[]string{
			"tag:tag1",
		},
		[]string{"tag:tag2"},
		nil,
		nil,
		false,
		false, /*same node key*/
	)
	require.Equal(
		t,
		[]string{"tag:tag1"},
		second.Tags().AsSlice(),
	)
	require.Equal(
		t,
		first.AuthKeyID().Get(),
		second.AuthKeyID().Get(),
	)
	require.Equal(
		t,
		first.NodeKey(),
		second.NodeKey(),
	)
	require.Equal(
		t,
		first.UserID().GetOr(0),
		second.UserID().GetOr(0),
	)
	require.Equal(
		t,
		first.UserID().Valid(),
		second.UserID().Valid(),
	)
	require.Equal(
		t,
		first.IsEphemeral(),
		second.IsEphemeral(),
	)
	require.Equal(
		t,
		first.Expiry().GetOr(time.Time{}),
		second.Expiry().GetOr(time.Time{}),
	)
	require.Equal(
		t,
		first.Expiry().Valid(),
		second.Expiry().Valid(),
	)
	row, err := s.db.GetNodeByID(first.ID())
	require.NoError(t, err)
	require.Equal(
		t,
		first.AuthKeyID().Get(),
		*row.AuthKeyID,
	)
	require.Equal(
		t,
		[]string{"tag:tag1"},
		[]string(row.Tags),
	)
	require.Equal(
		t,
		first.IsEphemeral(),
		row.IsEphemeral(),
	)
	require.Equal(
		t,
		first.NodeKey(),
		row.NodeKey,
	)
	require.Equal(
		t,
		first.UserID().GetOr(0),
		row.View().UserID().GetOr(0),
	)
	require.Equal(
		t,
		first.UserID().Valid(),
		row.View().UserID().Valid(),
	)
	require.Equal(
		t,
		first.Expiry().GetOr(time.Time{}),
		row.View().Expiry().GetOr(time.Time{}),
	)
	require.Equal(
		t,
		first.Expiry().Valid(),
		row.View().Expiry().Valid(),
	)

	keys, err := s.ListPreAuthKeys()
	require.NoError(t, err)
	require.Len(t, keys, 2)

	for _, pak := range keys {
		if pak.ID != first.AuthKeyID().Get() {
			assert.False(t, pak.Used, "the replacement key is not consumed by a wake")
		}
	}
}

// TestTaggedPAKReauthSameSingleUseKeySameNodeKeyPreservesTags guards the #2830
// container-restart permutation for a tags-only single-use key: presenting the
// SAME (already-used) single-use key with the SAME node key must take the
// skip-validation fast path, succeed, and keep the node's tags — not reject
// with "authkey already used" and not spuriously retag. This confirms the
// keyChanged/isRetag additions never fire for a same-key restart, the exact
// property #2830/#3312 depend on. (The existing #3312 test uses a user-owned
// one-shot key; this covers the tags-only single-use key.)
func TestTaggedPAKReauthSameSingleUseKeySameNodeKeyPreservesTags(t *testing.T) {
	s := newRetagTestState(t)

	pak, err := s.CreatePreAuthKey(
		nil,
		false, /*single-use*/
		false,
		nil,
		[]string{"tag:tag1"},
	)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "restart-node"},
	}

	first, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)
	require.Equal(t, []string{"tag:tag1"}, first.Tags().AsSlice())

	// Container restart: same key, same node key, same machine. The single-use
	// key is already consumed, so re-validation would reject it.
	second, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(
		t,
		err,
		"same-key restart of a tagged node must skip validation, not reject a spent single-use key",
	)
	require.Equal(
		t,
		first.ID(),
		second.ID(),
		"must update in place",
	)
	require.Equal(
		t,
		[]string{"tag:tag1"},
		second.Tags().AsSlice(),
		"same-key restart must preserve tags (no spurious retag)",
	)
	require.Equal(
		t,
		1,
		s.ListNodes().Len(),
		"no duplicate node",
	)
}

// TestTaggedPAKReauthUserScopedKeyRetags: a user-scoped tagged key
// (User != nil, the shape 0.29's preauthkeys create made from a user and tags)
// exercises the pak.User != nil branch of nodeForKey, a different
// lookup path from tags-only keys. It must still retag.
func TestTaggedPAKReauthUserScopedKeyRetags(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("owner")
	uid := user.TypedID()
	_, second := retagReauthCase(
		t,
		s,
		[]string{"tag:tag1"},
		[]string{"tag:tag2"},
		uid,
		uid,
		false,
		true,
	)
	require.Equal(t, []string{"tag:tag2"}, second.Tags().AsSlice())
	require.True(t, second.IsTagged())
}

// TestTaggedPAKReauthReplacesNotMerges pins the Tailscale KB 1068 rule that
// re-keying *replaces* the tag set (it does not union). Re-keying a
// {tag1,tag2} node with a {tag1} key must drop tag2.
func TestTaggedPAKReauthReplacesNotMerges(t *testing.T) {
	s := newRetagTestState(t)
	_, second := retagReauthCase(
		t,
		s,
		[]string{"tag:tag1", "tag:tag2"},
		[]string{"tag:tag1"},
		nil,
		nil,
		false,
		true,
	)
	require.Equal(
		t,
		[]string{"tag:tag1"},
		second.Tags().AsSlice(),
		"re-keying replaces the tag set; tag:tag2 must be removed, not merged",
	)
}

// TestExpiredTaggedNodeReauthRetags: a tagged node that looks expired (a stale
// logout stamp — see #3371) re-authenticating with a fresh differently-tagged
// key must still retag. Combines the isExpired validation path with the retag.
func TestExpiredTaggedNodeReauthRetags(t *testing.T) {
	s := newRetagTestState(t)

	key1, err := s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:tag1"})
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: key1.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "retag-node"},
	}
	first, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)

	// Force a stale past expiry onto the tagged node.
	past := types.StoredExpiry(time.Now().Add(-1 * time.Hour))
	_, ok := s.world.UpdateNode(first.ID(), func(n *types.Node) {
		n.Expiry = &past
		n.KeyExpiryDisabled = false
	})
	require.True(t, ok)

	key2, err := s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:tag2"})
	require.NoError(t, err)

	reReg := regReq
	reReg.Auth = &tailcfg.RegisterResponseAuth{AuthKey: key2.Key}
	reReg.NodeKey = key.NewNode().Public()

	second, err := s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(t, err)
	require.Equal(
		t,
		[]string{"tag:tag2"},
		second.Tags().AsSlice(),
		"an expired (stale logout stamp) tagged node must retag on fresh-key re-auth",
	)
	require.True(
		t,
		second.KeyExpiryDisabled(),
		"a tagged key turns key expiry off, as on Tailscale SaaS",
	)
	require.False(t, second.IsExpired(), "a retagged node must not remain expired")
}

// newRetagTestState builds a State with an empty policy (tagged-PAK tags need
// no tagOwners entry).
func newRetagTestState(tb testing.TB) *State {
	tb.Helper()

	cfg := persistTestConfig(tb.TempDir() + "/headscale.db")
	s, err := NewState(tb.Context(), cfg)
	require.NoError(tb, err)
	tb.Cleanup(func() { _ = s.Close() })

	return s
}

// TestPreAuthKeyReauthPersistsAuthKeyID pins the root cause behind the
// ephemeral-flag revert bug found while auditing #3370: on re-registration
// with a *different* key, HandleNodeFromPreAuthKey updates node.AuthKeyID in
// memory (state.go, in the in-place closure) but AuthKeyID is excluded
// from nodeUpdateColumns (added for #2862 to avoid persisting a *deleted* key's
// stale reference on MapRequest). The exclusion is correct for MapRequest, but
// on the re-registration path the presented key is freshly loaded and valid, so
// the new auth_key_id must be persisted. Otherwise a control-plane restart
// reloads the OLD key, and any key-scoped property (notably Ephemeral) silently
// reverts — an ephemeral->non-ephemeral re-auth leaves a node that looks
// persistent in memory but is ephemeral again after restart and can be GC'd.
//
// Drives the real handler twice, then reopens the DB to prove the association
// survives the reload.
func TestPreAuthKeyReauthPersistsAuthKeyID(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)

	user := s.CreateUserForTest("rekey-user")

	// KEY A: ephemeral, single-use.
	keyA, err := s.CreatePreAuthKey(user.TypedID(), false, true /*ephemeral*/, nil, nil)
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: keyA.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "rekey-node"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}

	first, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)

	nodeID := first.ID()
	require.True(t, first.IsEphemeral(), "precondition: registered with an ephemeral key")

	// KEY B: non-ephemeral, single-use, same user. `--force-reauth` rotates the
	// node key so this is a genuine re-registration that consumes KEY B.
	keyB, err := s.CreatePreAuthKey(
		user.TypedID(),
		false,
		false, /*non-ephemeral*/
		nil,
		nil,
	)
	require.NoError(t, err)

	reReg := regReq
	reReg.Auth = &tailcfg.RegisterResponseAuth{AuthKey: keyB.Key}
	reReg.NodeKey = key.NewNode().Public()

	second, err := s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(t, err)
	require.Equal(t, nodeID, second.ID(), "must update in place")

	// In-memory, the node now tracks KEY B (non-ephemeral).
	require.NotNil(t, second.AuthKeyID().Get())
	require.Equal(
		t,
		keyB.ID,
		second.AuthKeyID().Get(),
		"NodeStore must reference the key just used to re-authenticate",
	)
	require.True(
		t,
		second.IsEphemeral(),
		"re-auth with another key keeps the ephemeral flag the node was created with",
	)

	// Restart the control plane: reload state from the database only.
	require.NoError(t, s.Close())

	s2, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s2.Close() })

	reloaded, ok := s2.GetNodeByID(nodeID)
	require.True(t, ok, "node must reload from DB after restart")

	require.NotNil(t, reloaded.AuthKeyID().Get())
	require.Equal(
		t,
		keyB.ID,
		reloaded.AuthKeyID().Get(),
		"auth_key_id must persist across restart, not revert to the old key",
	)
	require.True(
		t,
		reloaded.IsEphemeral(),
		"the ephemeral flag must survive a control-plane restart",
	)
}

// TestTaggedNodeCanHaveKeyExpiry matches Tailscale: a tagged node has key
// expiry disabled by default, but it can still be set explicitly (e.g. via
// `headscale nodes expire`).
func TestTaggedNodeCanHaveKeyExpiry(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	_, err = s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":["tagger@"]}}`))
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(nil, true, false, nil, []string{"tag:foo"})
	require.NoError(t, err)

	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "tagged-node"},
	}
	node, err := s.HandleNodeFromPreAuthKey(regReq, key.NewMachine().Public())
	require.NoError(t, err)
	require.True(t, node.IsTagged())
	require.Nil(
		t,
		node.AsStruct().Expiry,
		"key expiry is disabled by default for tagged nodes",
	)

	expiry := types.StoredExpiry(time.Now().Add(24 * time.Hour))
	after, err := s.SetNodeExpiry(node.ID(), &expiry)
	require.NoError(t, err)
	require.True(t, after.IsTagged(), "node stays tagged")
	require.NotNil(t, after.AsStruct().Expiry, "expiry can be set on a tagged node")
	require.Equal(t, expiry.Unix(), after.AsStruct().Expiry.Unix())
}

// TestTaggingPreservesNodeExpiry matches Tailscale: changing a node's tags does
// not alter its key expiry (expiry only changes on re-authentication).
func TestTaggingPreservesNodeExpiry(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user := s.CreateUserForTest("owner")

	_, err = s.SetPolicy(fmt.Appendf(nil, `{"tagOwners":{"tag:foo":["%s@"]}}`, user.Name))
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	expiry := types.StoredExpiry(time.Now().Add(24 * time.Hour))
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "owned-node"},
		Expiry:   expiry,
	}
	node, err := s.HandleNodeFromPreAuthKey(regReq, key.NewMachine().Public())
	require.NoError(t, err)
	require.NotNil(t, node.AsStruct().Expiry, "precondition: user node has an expiry")

	tagged, err := s.SetNodeTags(node.ID(), []string{"tag:foo"})
	require.NoError(t, err)
	require.True(t, tagged.IsTagged())
	require.NotNil(t, tagged.AsStruct().Expiry, "tag change must not clear expiry")
	require.Equal(t, expiry.Unix(), tagged.AsStruct().Expiry.Unix())
}

func TestPAKReplacementRequiresValidCredential(t *testing.T) {
	for _, ownership := range []string{"personal", "tagged"} {
		// Every same-key wake keeps creation-time lifetime. The rotated-key
		// companion requires a valid credential that speaks for the node.
		for _, direction := range []string{"make_permanent", "make_ephemeral", "keep_permanent"} {
			for _, validity := range []string{"spent", "revoked", "expired", "valid"} {
				t.Run(ownership+"/"+direction+"/"+validity, func(t *testing.T) {
					s := newRetagTestState(t)
					user := s.CreateUserForTest("owner")

					var tags []string

					owner := user.TypedID()

					if ownership == "tagged" {
						tags = []string{"tag:service"}
						owner = nil
					}

					wasEphemeral := direction == "make_permanent"
					replacementEphemeral := direction == "make_ephemeral"
					original, err := s.CreatePreAuthKey(
						owner,
						true,
						wasEphemeral,
						nil,
						tags,
					)
					require.NoError(t, err)
					c := registerForPAKRereg(t, s, original)
					replacement, err := s.CreatePreAuthKey(
						user.TypedID(),
						validity != "spent",
						replacementEphemeral,
						nil,
						nil,
					)
					require.NoError(t, err)

					switch validity {
					case "spent":
						registerForPAKRereg(t, s, replacement)
					case "revoked":
						require.NoError(t, s.RevokePreAuthKey(replacement.ID))
					case "expired":
						require.NoError(t, s.ExpirePreAuthKey(replacement.ID))
					}

					c.regReq.Auth = &tailcfg.RegisterResponseAuth{
						AuthKey: replacement.Key,
					}
					before, ok := s.GetNodeByID(c.node.ID())
					require.True(t, ok)

					beforeKey, err := s.GetPreAuthKeyByID(replacement.ID)
					require.NoError(t, err)
					_, err = s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
					wantID, wantEphemeral := original.ID, wasEphemeral

					require.NoError(
						t,
						err,
						"same current node key wakes without applying the replacement, even when valid",
					)

					live, ok := s.GetNodeByID(c.node.ID())
					require.True(t, ok)
					assert.Equal(
						t,
						wantID,
						live.AuthKeyID().Get(),
					)
					assert.Equal(
						t,
						wantEphemeral,
						live.IsEphemeral(),
					)
					assert.Equal(
						t,
						before.NodeKey(),
						live.NodeKey(),
					)
					assert.Equal(
						t,
						before.Tags().AsSlice(),
						live.Tags().AsSlice(),
					)
					assert.Equal(
						t,
						before.UserID().GetOr(0),
						live.UserID().GetOr(0),
					)
					assert.Equal(
						t,
						before.UserID().Valid(),
						live.UserID().Valid(),
					)
					assert.Equal(
						t,
						before.Expiry().GetOr(time.Time{}),
						live.Expiry().GetOr(time.Time{}),
					)
					assert.Equal(
						t,
						before.Expiry().Valid(),
						live.Expiry().Valid(),
					)

					durable, err := s.db.GetNodeByID(c.node.ID())
					require.NoError(t, err)
					require.NotNil(t, durable.AuthKeyID)
					assert.Equal(
						t,
						wantID,
						*durable.AuthKeyID,
					)
					assert.Equal(
						t,
						wantEphemeral,
						durable.IsEphemeral(),
					)
					assert.Equal(
						t,
						before.NodeKey(),
						durable.NodeKey,
					)
					assert.Equal(
						t,
						before.Tags().AsSlice(),
						[]string(durable.Tags),
					)
					assert.Equal(
						t,
						before.UserID().GetOr(0),
						durable.View().UserID().GetOr(0),
					)
					assert.Equal(
						t,
						before.UserID().Valid(),
						durable.View().UserID().Valid(),
					)
					assert.Equal(
						t,
						before.Expiry().GetOr(time.Time{}).UnixNano(),
						durable.View().Expiry().GetOr(time.Time{}).UnixNano(),
					)
					assert.Equal(
						t,
						before.Expiry().Valid(),
						durable.View().Expiry().Valid(),
					)

					afterKey, err := s.GetPreAuthKeyByID(replacement.ID)
					require.NoError(t, err)
					assert.Equal(
						t,
						beforeKey.Used,
						afterKey.Used,
						"wake does not consume the replacement",
					)
					// A new node key needs a valid key that speaks for this node.
					rotated := c.regReq
					rotated.NodeKey = key.NewNode().Public()
					beforeRotation := s.Snapshot()
					beforeFields, beforeRow := c.fields(t)

					_, rotateErr := c.reregister(live, afterKey, rotated)
					if validity == "valid" && ownership == "personal" {
						require.NoError(t, rotateErr)
						afterFields, afterRow := c.fields(t)
						assert.Equal(t, replacement.ID, *afterFields.AuthKeyID)
						assert.Equal(t, replacement.ID, *afterRow.AuthKeyID)

						assert.Equal(t, rotated.NodeKey, afterFields.NodeKey)
						assert.Equal(t, rotated.NodeKey, afterRow.NodeKey)
					} else {
						require.Error(
							t,
							rotateErr,
							"invalid or unauthorized replacement cannot rotate this node",
						)
						assert.Equal(t, beforeRotation.Rev(), s.Snapshot().Rev())
						afterFields, afterRow := c.fields(t)
						assert.Equal(t, beforeFields, afterFields)
						assert.Equal(t, beforeRow, afterRow)
					}

					lifetime, ok := s.GetNodeByID(c.node.ID())
					require.True(t, ok)
					assert.Equal(
						t,
						wasEphemeral,
						lifetime.IsEphemeral(),
						"reauth keeps creation-time lifetime",
					)

					lifetimeRow, readErr := s.db.GetNodeByID(c.node.ID())
					require.NoError(t, readErr)
					assert.Equal(t, wasEphemeral, lifetimeRow.IsEphemeral())
				})
			}
		}
	}
}

// TestPAKWakesUnderItsNodeKey: under its own, unexpired node key a node only
// wakes, whatever key it sends.
func TestPAKWakesUnderItsNodeKey(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)
	zero := time.Time{}
	oneNanoAgo := now.Add(-time.Nanosecond)

	nodeKey := key.NewNode().Public()
	otherNodeKey := key.NewNode().Public()
	ownerID, otherUserID := uint(1), uint(2)
	keyID, otherKeyID := uint64(10), uint64(11)

	userKey := &types.PreAuthKey{ID: keyID, User: &types.User{ID: ownerID}}
	otherUserKey := &types.PreAuthKey{ID: otherKeyID, User: &types.User{ID: ownerID}}
	taggedKey := &types.PreAuthKey{ID: keyID, Tags: []string{"tag:a"}}

	userNode := func(uid uint, expiry *time.Time) *types.Node {
		return &types.Node{
			AuthKeyID: &keyID,
			ID:        1,
			NodeKey:   nodeKey,
			UserID:    &uid,
			User:      &types.User{ID: uid},
			Expiry:    expiry,
		}
	}
	taggedNode := func(expiry *time.Time, authKeyID *uint64) *types.Node {
		return &types.Node{
			ID:        1,
			NodeKey:   nodeKey,
			Tags:      []string{"tag:a"},
			Expiry:    expiry,
			AuthKeyID: authKeyID,
		}
	}

	tests := []struct {
		name    string
		node    *types.Node
		pak     *types.PreAuthKey
		nodeKey key.NodePublic
		want    bool
	}{
		{
			"plain restart",
			userNode(ownerID, &future),
			userKey,
			nodeKey,
			true,
		},
		{
			"rotation",
			userNode(ownerID, &future),
			userKey,
			otherNodeKey,
			false,
		},
		{
			"expired user node",
			userNode(ownerID, &past),
			userKey,
			nodeKey,
			false,
		},
		{
			"zero expiry",
			userNode(ownerID, &zero),
			userKey,
			nodeKey,
			true,
		},
		{
			"nil expiry",
			userNode(ownerID, nil),
			userKey,
			nodeKey,
			true,
		},
		{
			"expired tagged node, same key",
			taggedNode(&past, &keyID),
			taggedKey,
			nodeKey,
			false,
		},
		{
			"tagged node with future expiry, same key",
			taggedNode(&future, &keyID),
			taggedKey,
			nodeKey,
			true,
		},
		{
			"conversion",
			userNode(ownerID, &future),
			taggedKey,
			nodeKey,
			true,
		},
		{
			"retag, AuthKeyID nil",
			taggedNode(nil, nil),
			taggedKey,
			nodeKey,
			true,
		},
		{
			"retag, other AuthKeyID",
			taggedNode(nil, &otherKeyID),
			taggedKey,
			nodeKey,
			true,
		},
		{
			"retag, same AuthKeyID",
			taggedNode(nil, &keyID),
			taggedKey,
			nodeKey,
			true,
		},
		{
			"tagged key, rotation",
			taggedNode(nil, &keyID),
			taggedKey,
			otherNodeKey,
			false,
		},
		{
			"user key wakes a tagged node",
			taggedNode(nil, &otherKeyID),
			userKey,
			nodeKey,
			true,
		},
		{
			"user key wakes a tagged node without an association",
			taggedNode(nil, nil),
			userKey,
			nodeKey,
			true,
		},
		{
			"user key on a tagged node, rotation",
			taggedNode(nil, &otherKeyID),
			userKey,
			otherNodeKey,
			false,
		},
		{
			"user key on an expired tagged node",
			taggedNode(&past, nil),
			userKey,
			nodeKey,
			false,
		},
		{
			"user key on another user's node",
			userNode(otherUserID, &future),
			userKey,
			nodeKey,
			true,
		},
		// Under the current node key, a different known auth key only wakes;
		// rotated-key authorization is covered by TestPAKReregister.
		{
			"different key of the same user, same node key",
			userNode(ownerID, &future),
			otherUserKey,
			nodeKey,
			true,
		},
		{
			"user node expiry equals now",
			userNode(ownerID, &now),
			userKey,
			nodeKey,
			true,
		},
		{
			"user node expired one nanosecond before now",
			userNode(ownerID, &oneNanoAgo),
			userKey,
			nodeKey,
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reauth, err := pakReregister(tt.node.View(), tt.pak, tt.nodeKey, true, now)
			require.Equal(t, tt.want, err == nil && !reauth)
		})
	}
}

// pakReregCase is a node registered with a pre-auth key as hostname "h0", and
// regReq, a re-registration of it with the same node key as hostname "h1".
type pakReregCase struct {
	s          *State
	machineKey key.MachinePublic
	node       types.NodeView
	regReq     tailcfg.RegisterRequest
}

func registerForPAKRereg(t *testing.T, s *State, k *types.PreAuthKeyNew) pakReregCase {
	t.Helper()

	machineKey := key.NewMachine().Public()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: k.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "h0"},
		Expiry:   time.Now().Add(24 * time.Hour),
	}

	node, err := s.HandleNodeFromPreAuthKey(regReq, machineKey)
	require.NoError(t, err)

	// A client that restarts asks for no expiry.
	regReq.Hostinfo, regReq.Expiry = &tailcfg.Hostinfo{Hostname: "h1"}, time.Time{}

	return pakReregCase{s: s, machineKey: machineKey, node: node, regReq: regReq}
}

// lookup runs the lookup half of a re-registration with keyStr, as
// HandleNodeFromPreAuthKey does, and requires that it only wakes the node.
// The returned view and key row go stale once the caller writes concurrently.
func (c pakReregCase) lookup(
	t *testing.T,
	keyStr string,
) (types.NodeView, *types.PreAuthKey) {
	t.Helper()

	pak, err := c.s.GetPreAuthKey(keyStr)
	require.NoError(t, err)

	view, ok := c.s.nodeForKey(c.machineKey, pak, c.regReq.NodeKey)
	require.True(t, ok)

	reauth, err := pakReregister(view, pak, c.regReq.NodeKey, true, time.Now())
	require.NoError(t, err)
	require.False(t, reauth, "precondition: the lookup wakes the node")

	return view, pak
}

// reregister runs the mutation half with the lookup's view and key row.
func (c pakReregCase) reregister(
	view types.NodeView,
	pak *types.PreAuthKey,
	regReq tailcfg.RegisterRequest,
) (types.NodeView, error) {
	hi := regReq.Hostinfo.Clone()
	node, _, err := c.s.reregisterNodeWithPAK(
		view,
		pak,
		nil,
		regReq,
		c.machineKey,
		hi.Hostname,
		hi,
	)

	return node, err
}

// pakNodeFields are the node fields a re-registration writes. Expiry is in
// Unix nanoseconds (0 for none) so memory and database values compare.
type pakNodeFields struct {
	NodeKey   key.NodePublic
	Hostname  string
	AuthKeyID *uint64
	Expiry    int64
	Tags      []string
	UserID    *uint
}

func pakFieldsOf(n *types.Node) pakNodeFields {
	f := pakNodeFields{
		NodeKey:   n.NodeKey,
		Hostname:  n.Hostname,
		AuthKeyID: n.AuthKeyID,
		Tags:      n.Tags,
		UserID:    n.UserID,
	}
	if n.Expiry != nil {
		f.Expiry = n.Expiry.UnixNano()
	}

	return f
}

// fields returns the node's fields in memory and in the database.
func (c pakReregCase) fields(t *testing.T) (pakNodeFields, pakNodeFields) {
	t.Helper()

	ns, ok := c.s.GetNodeByID(c.node.ID())
	require.True(t, ok)

	dbNode, err := c.s.db.GetNodeByID(c.node.ID())
	require.NoError(t, err)

	return pakFieldsOf(ns.AsStruct()), pakFieldsOf(dbNode)
}

// waitParkedOnWriter waits until a goroutine running fn is blocked on its
// node write, which proves that everything fn does before the write has
// already run.
func waitParkedOnWriter(t *testing.T, fn string) {
	t.Helper()

	buf := make([]byte, 1<<20)

	require.Eventually(t, func() bool {
		// A dump that fills the buffer is cut short and may miss the
		// frame, so it grows until the dump fits.
		n := runtime.Stack(buf, true)
		for n == len(buf) {
			buf = make([]byte, 2*len(buf))
			n = runtime.Stack(buf, true)
		}

		for g := range strings.SplitSeq(string(buf[:n]), "\n\n") {
			// A queued write waits for its group commit; one that leads
			// the next commit waits for the graph's lock.
			queued := strings.Contains(g, "[chan receive") &&
				strings.Contains(g, "(*world).update(")
			locked := strings.Contains(g, "[sync.Mutex.Lock") &&
				strings.Contains(g, "(*Graph).Update(")

			if (queued || locked) && strings.Contains(g, "."+fn+"(") {
				return true
			}
		}

		return false
	}, 5*time.Second, time.Millisecond)
}

// TestPAKReregisterRevalidatesAtMutation: a re-registration whose lookup
// skipped key validation must decide again on the node the world writer
// holds, because a concurrent write can land between lookup and mutation.
func TestPAKReregisterRevalidatesAtMutation(t *testing.T) {
	t.Run("admin_expire_spent_key", func(t *testing.T) {
		s := newRetagTestState(t)
		user := s.CreateUserForTest("pakuser")

		k, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k)
		view, pak := c.lookup(t, k.Key)
		require.True(t, pak.Used, "precondition: the single-use key is spent")

		tA := types.StoredExpiry(time.Now())
		_, err = s.SetNodeExpiry(c.node.ID(), &tA)
		require.NoError(t, err)

		nsBefore, dbBefore := c.fields(t)

		_, err = c.reregister(view, pak, c.regReq)
		require.ErrorIs(t, err, ErrNodeKeyExpired)

		nsAfter, dbAfter := c.fields(t)
		require.Equal(t, nsBefore, nsAfter, "in-memory node must be untouched")
		require.Equal(t, dbBefore, dbAfter, "database node must be untouched")
		require.Equal(t, tA.UnixNano(), nsAfter.Expiry)
		require.Equal(t, tA.UnixNano(), dbAfter.Expiry)
		require.Equal(t, "h0", nsAfter.Hostname)

		stored, err := s.GetPreAuthKey(k.Key)
		require.NoError(t, err)
		require.True(t, stored.Used, "the key is not consumed again")
	})

	t.Run("admin_expire_reusable_key", func(t *testing.T) {
		s := newRetagTestState(t)
		user := s.CreateUserForTest("pakuser")

		k, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k)
		view, pak := c.lookup(t, k.Key)

		tA := types.StoredExpiry(time.Now())
		_, err = s.SetNodeExpiry(c.node.ID(), &tA)
		require.NoError(t, err)

		nsBefore, dbBefore := c.fields(t)
		_, err = c.reregister(view, pak, c.regReq)
		require.ErrorIs(
			t,
			err,
			ErrNodeKeyExpired,
			"renewal requires a new node key, including with a reusable auth key",
		)

		ns, dbNode := c.fields(t)
		require.Equal(
			t,
			nsBefore,
			ns,
			"expired current-key wake cannot change identity",
		)
		require.Equal(
			t,
			dbBefore,
			dbNode,
			"expired current-key wake cannot change the durable row",
		)
		require.Equal(
			t,
			tA.UnixNano(),
			ns.Expiry,
		)
		require.Equal(
			t,
			tA.UnixNano(),
			dbNode.Expiry,
		)

		stored, err := s.GetPreAuthKey(k.Key)
		require.NoError(t, err)
		require.False(t, stored.Used, "refused renewal does not consume a reusable key")
	})

	t.Run("nodekey_changed_spent_key", func(t *testing.T) {
		s := newRetagTestState(t)
		user := s.CreateUserForTest("pakuser")

		k, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k)
		view, pak := c.lookup(t, k.Key)

		// Simulate an intervening registration replacing the node key.
		reconciled := key.NewNode().Public()
		_, ok := s.world.UpdateNode(c.node.ID(), func(n *types.Node) {
			n.NodeKey = reconciled
		})
		require.True(t, ok)

		nsBefore, dbBefore := c.fields(t)

		_, err = c.reregister(view, pak, c.regReq)
		require.ErrorIs(t, err, types.PAKError("authkey already used"))

		nsAfter, dbAfter := c.fields(t)
		require.Equal(t, nsBefore, nsAfter, "in-memory node must be untouched")
		require.Equal(t, dbBefore, dbAfter, "database node must be untouched")
		require.Equal(t, reconciled, nsAfter.NodeKey)
	})

	t.Run("retag_same_tagged_key", func(t *testing.T) {
		s := newRetagTestState(t)
		user := s.CreateUserForTest("pakuser")

		_, err := s.SetPolicy(fmt.Appendf(
			nil,
			`{"tagOwners":{"tag:a":["%s@"],"tag:b":["%s@"]}}`,
			user.Name,
			user.Name,
		))
		require.NoError(t, err)

		k, err := s.CreatePreAuthKey(nil, false, false, nil, []string{"tag:a"})
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k)
		view, pak := c.lookup(t, k.Key)

		_, err = s.SetNodeTags(c.node.ID(), []string{"tag:b"})
		require.NoError(t, err)

		_, err = c.reregister(view, pak, c.regReq)
		require.NoError(t, err)

		ns, dbNode := c.fields(t)
		require.Equal(t, []string{"tag:b"}, ns.Tags, "the admin's tags are kept")
		require.Equal(t, []string{"tag:b"}, dbNode.Tags)
	})

	t.Run("owner_to_tagged_user_key", func(t *testing.T) {
		s := newRetagTestState(t)
		user := s.CreateUserForTest("pakuser")

		_, err := s.SetPolicy(
			fmt.Appendf(nil, `{"tagOwners":{"tag:a":["%s@"]}}`, user.Name),
		)
		require.NoError(t, err)

		k, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k)
		view, pak := c.lookup(t, k.Key)
		require.False(
			t,
			view.IsTagged(),
			"precondition: the lookup saw a user-owned node",
		)

		_, err = s.SetNodeTags(c.node.ID(), []string{"tag:a"})
		require.NoError(t, err)

		got, err := c.reregister(view, pak, c.regReq)
		require.NoError(t, err, "a user key on a tagged node skips validation")
		require.True(t, got.IsTagged())

		ns, dbNode := c.fields(t)
		require.Nil(t, ns.UserID)
		require.Nil(t, dbNode.UserID)
		require.Equal(t, []string{"tag:a"}, dbNode.Tags)
	})

	t.Run("deleted", func(t *testing.T) {
		s := newRetagTestState(t)
		user := s.CreateUserForTest("pakuser")

		k, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k)
		view, pak := c.lookup(t, k.Key)

		err = s.DeleteNode(view)
		require.NoError(t, err)

		_, err = c.reregister(view, pak, c.regReq)
		require.ErrorIs(t, err, ErrNodeNotInNodeStore)

		_, err = s.db.GetNodeByID(c.node.ID())
		require.ErrorIs(t, err, gorm.ErrRecordNotFound, "no database row may be written")
	})

	// A synchronous graph has no stopped background writer. Closing storage
	// instead tests failure after private staging, before any publication.
	t.Run("storage_closed", func(t *testing.T) {
		dbPath, s, _ := persistTestSetup(t)
		user := s.CreateUserForTest("pakuser")
		k0, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)
		c := registerForPAKRereg(t, s, k0)
		k, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)
		view, pak := c.lookup(t, k.Key)
		require.False(t, pak.Used, "precondition: the lookup read a fresh single-use key")

		regReq := c.regReq
		regReq.Auth = &tailcfg.RegisterResponseAuth{AuthKey: k.Key}
		regReq.NodeKey = key.NewNode().Public()
		before := s.Snapshot()
		nsBefore, dbBefore := c.fields(t)

		require.NoError(t, s.Close())

		_, err = c.reregister(view, pak, regReq)
		require.ErrorContains(t, err, "sql: database is closed")

		after := s.Snapshot()
		require.Equal(
			t,
			before.Rev(),
			after.Rev(),
			"storage failure publishes no graph revision",
		)
		unchanged, ok := after.GetNode(c.node.ID())
		require.True(t, ok)
		require.Equal(
			t,
			nsBefore,
			pakFieldsOf(unchanged.AsStruct()),
			"failed staged identity remains private",
		)

		reopened := persistTestReopen(t, dbPath)
		durable, err := reopened.db.GetNodeByID(c.node.ID())
		require.NoError(t, err)
		require.Equal(
			t,
			dbBefore,
			pakFieldsOf(durable),
			"database node must be untouched",
		)

		stored, err := reopened.GetPreAuthKey(k.Key)
		require.NoError(t, err)
		require.False(t, stored.Used, "the fresh key must not be consumed")
	})

	// The node is expired after the lookup, then the key expires, then the
	// writer runs. The decision must be taken at the writer's own clock: any
	// validity or clock read taken before the node write lets the expired
	// key revive the node.
	t.Run("admin_expire_then_key_expires", func(t *testing.T) {
		s := newRetagTestState(t)
		user := s.CreateUserForTest("pakuser")

		k0, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		c := registerForPAKRereg(t, s, k0)

		// Wide enough that setup on a slow disk still stalls the writer
		// well before the key expires.
		expiration := time.Now().Add(3 * time.Second)
		k, err := s.CreatePreAuthKey(user.TypedID(), true, false, &expiration, nil)
		require.NoError(t, err)

		regReq := c.regReq
		regReq.Auth = &tailcfg.RegisterResponseAuth{AuthKey: k.Key}
		// actual renewal must validate the auth key
		regReq.NodeKey = key.NewNode().Public()

		view := c.node
		pak, err := s.GetPreAuthKey(k.Key)
		require.NoError(t, err)

		reauth, err := pakReregister(view, pak, regReq.NodeKey, true, time.Now())
		require.NoError(t, err)
		require.True(t, reauth)
		require.NoError(t, pak.ValidAt(time.Now()))

		tA := types.StoredExpiry(time.Now())
		_, err = s.SetNodeExpiry(c.node.ID(), &tA)
		require.NoError(t, err)

		// Stall the writer so the re-registration's write is applied later.
		entered, release := make(chan struct{}), make(chan struct{})

		releaseOnce := sync.OnceFunc(func() { close(release) })
		defer releaseOnce()

		stalled := make(chan struct{})

		go func() {
			defer close(stalled)

			s.world.UpdateNode(c.node.ID(), func(*types.Node) {
				close(entered)
				<-release
			})
		}()

		<-entered
		require.Greater(
			t,
			time.Until(expiration),
			time.Second,
			"setup must stall the writer well before the key expires",
		)

		type result struct {
			node types.NodeView
			err  error
		}

		done := make(chan result, 1)

		go func() {
			n, err := c.reregister(view, pak, regReq)
			done <- result{n, err}
		}()

		waitParkedOnWriter(t, "reregisterNodeWithPAK")
		require.True(
			t,
			time.Now().Before(expiration),
			"the re-registration must reach its node write before the key expires",
		)

		// Only now let the key expire, then let the writer run.
		require.Eventually(t, func() bool {
			return pak.ValidAt(time.Now()) != nil
		}, time.Until(expiration)+time.Second, time.Millisecond)
		releaseOnce()
		<-stalled

		res := <-done
		require.ErrorIs(t, res.err, types.PAKError("authkey expired"))

		ns, dbNode := c.fields(t)
		for _, f := range []pakNodeFields{ns, dbNode} {
			require.Equal(t, tA.UnixNano(), f.Expiry)
			require.Equal(t, c.regReq.NodeKey, f.NodeKey)
			require.Equal(t, &k0.ID, f.AuthKeyID)
			require.Equal(t, "h0", f.Hostname)
		}

		stored, err := s.GetPreAuthKey(k.Key)
		require.NoError(t, err)
		require.False(
			t,
			stored.Used,
			"an auth key that expires while queued is not consumed",
		)
	})
}

// TestPAKReregisterRollbackKeepsPriorWrite: when the database rejects a
// re-registration, discarding its private candidate must preserve the current
// node, including an admin expiry that landed after the lookup's older view.
func TestPAKReregisterRollbackKeepsPriorWrite(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("pakuser")

	k0, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, k0)

	k, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	regReq := c.regReq
	regReq.Auth = &tailcfg.RegisterResponseAuth{AuthKey: k.Key}
	regReq.NodeKey = key.NewNode().Public()

	view, pak := c.lookup(t, k.Key)
	require.False(t, pak.Used, "precondition: the lookup read a fresh single-use key")

	tA := types.StoredExpiry(time.Now().Add(time.Hour))
	_, err = s.SetNodeExpiry(c.node.ID(), &tA)
	require.NoError(t, err)

	// Another registration consumes the key after the lookup read its row, so
	// the transaction's compare-and-set fails.
	err = s.db.Write(func(tx *gorm.DB) error {
		return db.UsePreAuthKey(tx, &types.PreAuthKey{ID: pak.ID})
	})
	require.NoError(t, err)

	_, err = c.reregister(view, pak, regReq)
	require.ErrorIs(t, err, types.PAKError("authkey already used"))

	ns, _ := c.fields(t)
	require.Equal(t, tA.UnixNano(), ns.Expiry, "rollback must keep the admin expiry")
	require.Equal(t, &k0.ID, ns.AuthKeyID)
	require.Equal(t, "h0", ns.Hostname)
	require.Equal(t, c.regReq.NodeKey, ns.NodeKey)
}

// TestPAKReregisterConcurrentAdminExpire races a same-key restart with a spent
// key against an admin expiry. Either serial order leaves the node expired.
// The final memory check covers both serial orders; the node's row lock keeps their
// database writes in the same order.
func TestPAKReregisterConcurrentAdminExpire(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("pakuser")

	k, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, k)
	future := types.StoredExpiry(time.Now().Add(time.Hour))

	for i := range 100 {
		_, err := s.SetNodeExpiry(c.node.ID(), &future)
		require.NoError(t, err)

		var (
			wg        sync.WaitGroup
			expireErr error
		)

		start := make(chan struct{})

		wg.Go(func() {
			<-start

			_, _ = s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
		})
		wg.Go(func() {
			<-start

			now := time.Now()
			_, expireErr = s.SetNodeExpiry(c.node.ID(), &now)
		})
		close(start)
		wg.Wait()

		require.NoError(t, expireErr)

		n, ok := s.GetNodeByID(c.node.ID())
		require.True(
			t,
			ok,
		)
		require.True(
			t,
			n.IsExpired(),
			"iteration %d: the spent key revived an expired node",
			i,
		)

		stored, err := s.db.GetNodeByID(c.node.ID())
		require.NoError(t, err)
		require.True(
			t,
			stored.IsExpired(),
			"iteration %d: the row lost the admin expiry",
			i,
		)
		require.True(
			t,
			n.Expiry().Get().Equal(*stored.Expiry),
		)
	}
}

func TestPreAuthKeyRegistrationOwnsHostinfo(t *testing.T) {
	for _, name := range []string{"new", "reregister", "preserve NetInfo"} {
		t.Run(name, func(t *testing.T) {
			s := newRetagTestState(t)
			user := s.CreateUserForTest("hostinfo-user")
			pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			machineKey := key.NewMachine().Public()

			regReq := tailcfg.RegisterRequest{
				Auth:    &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey: key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{
					Hostname: "original",
					Services: []tailcfg.Service{{Proto: "tcp", Port: 80}},
					NetInfo:  &tailcfg.NetInfo{PreferredDERP: 1},
				},
			}
			if name != "new" {
				_, err = s.HandleNodeFromPreAuthKey(regReq, machineKey)
				require.NoError(t, err)
			}

			if name == "preserve NetInfo" {
				regReq.Hostinfo.NetInfo = nil
			}

			original := regReq.Hostinfo.Clone()
			node, err := s.HandleNodeFromPreAuthKey(regReq, machineKey)
			require.NoError(t, err)
			require.Equal(
				t,
				original,
				regReq.Hostinfo,
				"registration must not modify its request",
			)

			regReq.Hostinfo.Hostname = "changed"

			regReq.Hostinfo.Services[0].Port = 443
			if regReq.Hostinfo.NetInfo != nil {
				regReq.Hostinfo.NetInfo.PreferredDERP = 2
			}

			stored, ok := s.GetNodeByID(node.ID())
			require.True(t, ok)
			require.Equal(
				t,
				"original",
				stored.Hostinfo().Hostname(),
			)
			require.Equal(
				t,
				uint16(80),
				stored.Hostinfo().Services().At(0).Port,
			)
			require.Equal(
				t,
				tailcfg.DERPRegionID(1),
				stored.Hostinfo().NetInfo().PreferredDERP(),
			)
		})
	}
}

// TestUserKeyOnTaggedMachine: a user key on a tagged machine re-authenticates
// the tagged node only when it speaks for it (the user an admin tagged it
// from); another user's key wakes it, gets a device of its own beside it with
// a new node key, and cannot lift its expiry.
func TestUserKeyOnTaggedMachine(t *testing.T) {
	for _, adminTagged := range []bool{false, true} {
		for _, mode := range []string{"expired", "rotated", "wake"} {
			t.Run(fmt.Sprintf("admin=%t/%s", adminTagged, mode), func(t *testing.T) {
				s := newRetagTestState(t)
				user := s.CreateUserForTest("former-owner")

				var owner *types.UserID

				tags := []string{"tag:prod"}

				if adminTagged {
					owner = user.TypedID()
					tags = nil
				}

				original, err := s.CreatePreAuthKey(owner, true, true, nil, tags)
				require.NoError(t, err)

				c := registerForPAKRereg(t, s, original)
				if adminTagged {
					_, err = s.SetPolicy(
						[]byte(`{"tagOwners":{"tag:prod":["former-owner@"]}}`),
					)
					require.NoError(t, err)
					_, err = s.SetNodeTags(c.node.ID(), []string{"tag:prod"})
					require.NoError(t, err)
				} else {
					user = s.CreateUserForTest("guest")
				}

				presented, err := s.CreatePreAuthKey(
					user.TypedID(),
					false,
					false,
					nil,
					nil,
				)
				require.NoError(t, err)

				req := c.regReq
				req.Auth = &tailcfg.RegisterResponseAuth{AuthKey: presented.Key}

				switch mode {
				case "expired":
					past := types.StoredExpiry(time.Now().Add(-time.Hour))
					_, err = s.ExpireNodeAt(c.node.ID(), past)
					require.NoError(t, err)
				case "rotated":
					req.NodeKey = key.NewNode().Public()
				}

				beforeCache, beforeDB := c.fields(t)

				got, err := s.HandleNodeFromPreAuthKey(req, c.machineKey)

				afterCache, afterDB := c.fields(t)
				assert.Equal(t, afterCache, afterDB, "NodeStore and database agree")

				storedKey, keyErr := s.GetPreAuthKeyByID(presented.ID)
				require.NoError(t, keyErr)

				switch {
				case mode == "expired":
					require.ErrorIs(t, err, ErrNodeKeyExpired)
					assert.Equal(t, beforeCache, afterCache)
					assert.Equal(t, beforeDB, afterDB)
					assert.False(t, storedKey.Used)
					assert.Equal(t, 1, s.ListNodes().Len())
				case mode == "wake":
					require.NoError(t, err)
					assert.Equal(t, original.ID, *afterCache.AuthKeyID)
					assert.Equal(t, beforeCache.Tags, afterCache.Tags)
					assert.Equal(t, beforeCache.Expiry, afterCache.Expiry)
					assert.False(t, storedKey.Used)
					assert.Equal(t, 1, s.ListNodes().Len())
				case !adminTagged:
					require.NoError(t, err)
					assert.NotEqual(t, c.node.ID(), got.ID(), "a device of its own")
					assert.False(t, got.IsTagged())
					assert.Equal(t, user.ID, got.UserID().Get())
					assert.Equal(
						t,
						beforeCache.NodeKey,
						afterCache.NodeKey,
						"the tagged node is untouched",
					)
					assert.Equal(t, beforeCache.Tags, afterCache.Tags)
					assert.Equal(t, beforeCache.AuthKeyID, afterCache.AuthKeyID)
					assert.True(t, storedKey.Used)
					assert.Equal(t, 2, s.ListNodes().Len())
				default:
					require.NoError(t, err)
					assert.Equal(t, c.node.ID(), got.ID(), "converted in place")
					assert.Empty(t, afterCache.Tags)
					require.NotNil(t, afterCache.UserID)
					assert.Equal(t, user.ID, *afterCache.UserID)
					assert.Equal(t, req.NodeKey, afterCache.NodeKey)
					assert.Equal(t, 1, s.ListNodes().Len())
				}
			})
		}
	}
}

// TestPAKWakeRechecksAuthorityAtMutation: another user's key that wakes a
// live tagged node is refused when an expiry lands before the writer runs.
func TestPAKWakeRechecksAuthorityAtMutation(t *testing.T) {
	s := newRetagTestState(t)
	original, err := s.CreatePreAuthKey(nil, true, false, nil, []string{"tag:prod"})
	require.NoError(t, err)
	c := registerForPAKRereg(t, s, original)

	guest := s.CreateUserForTest("guest")
	guestKey, err := s.CreatePreAuthKey(guest.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	view, pak := c.lookup(t, guestKey.Key)

	past := types.StoredExpiry(time.Now().Add(-time.Hour))
	_, err = s.ExpireNodeAt(c.node.ID(), past)
	require.NoError(t, err)

	beforeCache, beforeDB := c.fields(t)
	_, err = c.reregister(view, pak, c.regReq)
	require.ErrorIs(t, err, ErrNodeKeyExpired)

	afterCache, afterDB := c.fields(t)
	assert.Equal(t, beforeCache, afterCache)
	assert.Equal(t, beforeDB, afterDB)
}

func TestExpiredTaggedNodeRequiresValidPreAuthKey(t *testing.T) {
	for _, reusable := range []bool{false, true} {
		t.Run(fmt.Sprintf("reusable=%t", reusable), func(t *testing.T) {
			s := newRetagTestState(t)
			pak, err := s.CreatePreAuthKey(nil, reusable, false, nil, []string{"tag:foo"})
			require.NoError(t, err)
			c := registerForPAKRereg(t, s, pak)
			past := types.StoredExpiry(time.Now().Add(-time.Hour))
			_, err = s.ExpireNodeAt(c.node.ID(), past)
			require.NoError(t, err)
			nsBefore, rowBefore := c.fields(t)
			require.Equal(t, past.UnixNano(), nsBefore.Expiry)
			require.Equal(t, nsBefore, rowBefore)

			_, err = s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
			require.ErrorIs(
				t,
				err,
				ErrNodeKeyExpired,
				"the old node key is answered first",
			)

			req := c.regReq
			req.NodeKey = key.NewNode().Public()

			node, err := s.HandleNodeFromPreAuthKey(req, c.machineKey)
			if !reusable {
				require.ErrorIs(t, err, types.PAKError("authkey already used"))
				nsAfter, rowAfter := c.fields(t)
				require.Equal(
					t,
					nsBefore,
					nsAfter,
					"a spent key must leave the node expired",
				)
				require.Equal(
					t,
					rowBefore,
					rowAfter,
					"a spent key must leave the row expired",
				)

				return
			}

			require.NoError(t, err)
			require.Equal(t, c.node.ID(), node.ID())
			require.True(
				t,
				node.KeyExpiryDisabled(),
				"a valid tagged key turns key expiry off",
			)
			require.False(t, node.IsExpired(), "a valid key renews the node")
			current, ok := s.GetNodeByID(c.node.ID())
			require.True(t, ok)
			require.False(t, current.IsExpired())

			stored, err := s.db.GetNodeByID(c.node.ID())
			require.NoError(t, err)
			require.False(t, stored.IsExpired())
		})
	}
}

func TestPAKRestartPresentingAnotherKey(t *testing.T) {
	tjoda, cache := []string{"tag:tjoda"}, []string{"tag:cache"}
	expire := func(t *testing.T, s *State, _, other uint64) {
		t.Helper()
		require.NoError(t, s.ExpirePreAuthKey(other))
	}
	revoke := func(t *testing.T, s *State, _, other uint64) {
		t.Helper()
		require.NoError(t, s.RevokePreAuthKey(other))
	}
	expireBoth := func(t *testing.T, s *State, join, other uint64) {
		t.Helper()
		require.NoError(t, s.ExpirePreAuthKey(join))
		require.NoError(t, s.ExpirePreAuthKey(other))
	}

	tests := []struct {
		name      string
		joinTags  []string // nil joins with a user key
		otherTags []string // nil with otherUser is a user's untagged key
		otherUser bool
		spend     bool // a sibling joins with the key first
		spoil     func(t *testing.T, s *State, join, other uint64)
	}{
		{
			"same tags, spent",
			tjoda,
			tjoda,
			false,
			true,
			nil,
		},
		{
			"same tags, spent and expired",
			tjoda,
			tjoda,
			false,
			true,
			expire,
		},
		{
			"same tags, expired",
			tjoda,
			tjoda,
			false,
			false,
			expire,
		},
		{
			"same tags, revoked",
			tjoda,
			tjoda,
			false,
			false,
			revoke,
		},
		{
			"same tags, user's tagged key spent and expired, own key expired",
			tjoda,
			tjoda,
			true,
			true,
			expireBoth,
		},
		{
			"same tags, unused",
			tjoda,
			tjoda,
			false,
			false,
			nil,
		},
		{
			"other tags, unused",
			tjoda,
			cache,
			false,
			false,
			nil,
		},
		{
			"other tags, spent",
			tjoda,
			cache,
			false,
			true,
			nil,
		},
		{
			"user's key on tagged node, unused",
			tjoda,
			nil,
			true,
			false,
			nil,
		},
		{
			"tagged key on user node, unused",
			nil,
			tjoda,
			false,
			false,
			nil,
		},
		{
			"tagged key on user node, spent",
			nil,
			tjoda,
			false,
			true,
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newRetagTestState(t)
			user := s.CreateUserForTest("owner").TypedID()

			var joinUser, otherUser *types.UserID
			if tt.joinTags == nil {
				joinUser = user
			}

			if tt.otherUser {
				otherUser = user
			}

			join, err := s.CreatePreAuthKey(joinUser, false, false, nil, tt.joinTags)
			require.NoError(t, err)

			c := registerForPAKRereg(t, s, join)

			other, err := s.CreatePreAuthKey(otherUser, false, false, nil, tt.otherTags)
			require.NoError(t, err)

			joinNew := func() error {
				_, err := s.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: other.Key},
						NodeKey:  key.NewNode().Public(),
						Hostinfo: &tailcfg.Hostinfo{Hostname: "new"},
					},
					key.NewMachine().Public(),
				)

				return err
			}

			if tt.spend {
				require.NoError(t, joinNew())
			}

			if tt.spoil != nil {
				tt.spoil(t, s, join.ID, other.ID)
			}

			restart := c.regReq
			restart.Hostinfo = &tailcfg.Hostinfo{Hostname: "h0"}
			restart.Auth = &tailcfg.RegisterResponseAuth{AuthKey: other.Key}
			nsBefore, rowBefore := c.fields(t)

			node, err := s.HandleNodeFromPreAuthKey(restart, c.machineKey)
			require.NoError(
				t,
				err,
				"a restart under the node's own node key must not judge the key it sends",
			)
			require.Equal(t, c.node.ID(), node.ID())

			nsAfter, rowAfter := c.fields(t)
			require.Equal(
				t,
				nsBefore,
				nsAfter,
				"the key a restart sends must not change the node",
			)
			require.Equal(
				t,
				rowBefore,
				rowAfter,
				"the key a restart sends must not change the row",
			)

			stored, err := s.GetPreAuthKeyByID(other.ID)
			require.NoError(t, err)
			require.Equal(
				t,
				tt.spend,
				stored.Used,
				"a restart must not spend the key it sends",
			)

			if !tt.spend && tt.spoil == nil {
				require.NoError(
					t,
					joinNew(),
					"the key a restart sent must still join a new device",
				)

				return
			}

			login := restart
			login.NodeKey = key.NewNode().Public()
			_, err = s.HandleNodeFromPreAuthKey(login, c.machineKey)
			require.ErrorAs(
				t,
				err,
				new(types.PAKError),
				"a new node key needs a valid key",
			)

			nsAfter, rowAfter = c.fields(t)
			require.Equal(
				t,
				nsBefore,
				nsAfter,
				"a refused login must not change the node",
			)
			require.Equal(
				t,
				rowBefore,
				rowAfter,
				"a refused login must not change the row",
			)
		})
	}
}

func TestPAKReregister(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)
	zero := time.Time{}
	oneNanoAgo := now.Add(-time.Nanosecond)

	nodeKey := key.NewNode().Public()
	otherNodeKey := key.NewNode().Public()
	ownerID, otherUserID := uint(1), uint(2)

	userNode := func(expiry *time.Time) *types.Node {
		return &types.Node{
			ID:      1,
			NodeKey: nodeKey,
			UserID:  &ownerID,
			User:    &types.User{ID: ownerID},
			Expiry:  expiry,
		}
	}
	taggedNode := func(expiry *time.Time) *types.Node {
		return &types.Node{
			ID:      1,
			NodeKey: nodeKey,
			Tags:    []string{"tag:a"},
			Expiry:  expiry,
		}
	}

	ownKey := &types.PreAuthKey{ID: 10, User: &types.User{ID: ownerID}}
	otherUserKey := &types.PreAuthKey{ID: 11, User: &types.User{ID: otherUserID}}
	otherTagsKey := &types.PreAuthKey{ID: 12, Tags: []string{"tag:b"}}
	spent := &types.PreAuthKey{ID: 13, Tags: []string{"tag:a"}, Used: true}
	expired := &types.PreAuthKey{ID: 14, Tags: []string{"tag:a"}, Expiration: &past}
	revoked := &types.PreAuthKey{ID: 15, Tags: []string{"tag:a"}, Revoked: &past}

	tests := []struct {
		name       string
		node       *types.Node
		pak        *types.PreAuthKey
		nodeKey    key.NodePublic
		wantReauth bool
		wantErr    error
	}{
		{
			"wake, own key",
			userNode(&future),
			ownKey,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, spent key",
			taggedNode(nil),
			spent,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, expired key",
			taggedNode(nil),
			expired,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, revoked key",
			taggedNode(nil),
			revoked,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, other tags",
			taggedNode(nil),
			otherTagsKey,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, tagged key on user node",
			userNode(nil),
			otherTagsKey,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, other user's key",
			userNode(nil),
			otherUserKey,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, zero expiry",
			userNode(&zero),
			spent,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, future admin expiry",
			taggedNode(&future),
			spent,
			nodeKey,
			false,
			nil,
		},
		{
			"wake, expiry equals now",
			userNode(&now),
			spent,
			nodeKey,
			false,
			nil,
		},
		{
			"expired node",
			userNode(&past),
			ownKey,
			nodeKey,
			false,
			ErrNodeKeyExpired,
		},
		{
			"expired one nanosecond before now",
			taggedNode(&oneNanoAgo),
			otherTagsKey,
			nodeKey,
			false,
			ErrNodeKeyExpired,
		},
		{
			"login, own key",
			userNode(&future),
			ownKey,
			otherNodeKey,
			true,
			nil,
		},
		{
			"login, other tags",
			taggedNode(nil),
			otherTagsKey,
			otherNodeKey,
			true,
			nil,
		},
		{
			"login on expired node",
			taggedNode(&past),
			otherTagsKey,
			otherNodeKey,
			true,
			nil,
		},
		{
			"login, spent key",
			taggedNode(nil),
			spent,
			otherNodeKey,
			false,
			types.PAKError("authkey already used"),
		},
		{
			"login, expired key",
			taggedNode(nil),
			expired,
			otherNodeKey,
			false,
			types.PAKError("authkey expired"),
		},
		{
			"login, revoked key",
			taggedNode(nil),
			revoked,
			otherNodeKey,
			false,
			types.PAKError("authkey revoked"),
		},
		{
			"login, other user's key",
			userNode(nil),
			otherUserKey,
			otherNodeKey,
			false,
			ErrLoginNodeChanged,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reauth, err := pakReregister(
				tt.node.View(),
				tt.pak,
				tt.nodeKey,
				tt.pak != otherUserKey,
				now,
			)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantReauth, reauth)
		})
	}
}

func waitParkedOnWriteQueue(t *testing.T, fn string) {
	t.Helper()
	waitParkedOnWriter(t, fn)
}

func (p *beforeNodeTransaction) BeginTx(
	ctx context.Context,
	opts *sql.TxOptions,
) (gorm.ConnPool, error) {
	if p.fired.CompareAndSwap(false, true) {
		p.before()
	}

	beginner, ok := p.ConnPool.(gorm.TxBeginner)
	if !ok {
		return nil, gorm.ErrInvalidTransaction
	}

	return beginner.BeginTx(ctx, opts)
}

func TestReauthPersistenceKeepsConcurrentExpiry(t *testing.T) {
	for _, interactive := range []bool{false, true} {
		t.Run(fmt.Sprintf("interactive=%t", interactive), func(t *testing.T) {
			dbPath, s, _ := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			user := s.CreateUserForTest("reauth-persist-user")
			k, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
			require.NoError(t, err)
			c := registerForPAKRereg(t, s, k)
			expiry := types.StoredExpiry(time.Now().Add(-time.Minute))
			expireDone := make(chan struct{})

			var expireErr error

			pool := s.db.DB.ConnPool
			barrier := &beforeNodeTransaction{ConnPool: pool, before: func() {
				go func() {
					defer close(expireDone)

					_, expireErr = s.SetNodeExpiry(c.node.ID(), &expiry)
				}()
				// The staged graph registration holds this node's row lock before SQL.
				// Expiry must either finish or be queued on that row; after the
				// registration releases it, expiry reaches memory and SQL together.
				buf := make([]byte, 1<<20)

				require.Eventually(t, func() bool {
					select {
					case <-expireDone:
						return true
					default:
					}

					stacks := string(buf[:runtime.Stack(buf, true)])
					for g := range strings.SplitSeq(stacks, "\n\n") {
						if strings.Contains(g, ".SetNodeExpiry(") &&
							strings.Contains(g, "(*rowLocks[...]).lock(") {
							return true
						}
					}

					return false
				}, 5*time.Second, time.Millisecond)
			}}
			s.db.DB.ConnPool = barrier
			s.db.DB.Statement.ConnPool = barrier

			restore := func() {
				s.db.DB.ConnPool = pool
				s.db.DB.Statement.ConnPool = pool
			}
			defer restore()

			if interactive {
				authID := types.MustAuthID()
				require.NoError(t, s.SetAuthCacheEntry(
					authID,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: c.machineKey,
						NodeKey:    c.regReq.NodeKey,
						Hostname:   "h1",
						Hostinfo:   c.regReq.Hostinfo,
						Expiry:     &c.regReq.Expiry,
					}),
				))
				_, err = s.HandleNodeFromAuthPath(
					authID,
					types.UserID(user.ID),
					nil,
					util.RegisterMethodOIDC,
				)
			} else {
				_, err = s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
			}

			require.NoError(t, err)
			<-expireDone
			require.NoError(t, expireErr)
			restore()

			ns, row := c.fields(t)
			require.Equal(t, expiry.UnixNano(), ns.Expiry)
			assert.Equal(
				t,
				ns.Expiry,
				row.Expiry,
				"the row must retain the concurrent admin expiry",
			)
			require.NoError(t, s.Close())
			reopened := persistTestReopen(t, dbPath)
			reloaded, ok := reopened.GetNodeByID(c.node.ID())
			require.True(t, ok)
			assert.True(t, reloaded.IsExpired(), "a restart must keep the node expired")
		})
	}
}

func TestPersistNodeIncludesCurrentExpiry(t *testing.T) {
	_, s, nodeID := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })

	stale, ok := s.GetNodeByID(nodeID)
	require.True(t, ok)

	expiry := types.StoredExpiry(time.Now().Add(-time.Minute))
	_, ok = s.world.UpdateNode(nodeID, func(n *types.Node) { n.Expiry = &expiry })
	require.True(t, ok)

	err := s.persistNode(stale)
	require.NoError(t, err)
	stored, err := s.db.GetNodeByID(nodeID)
	require.NoError(t, err)
	require.NotNil(t, stored.Expiry)
	require.True(t, expiry.Equal(*stored.Expiry))
}

func TestPAKReregisterRollbackKeepsSameBatchWrites(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("rollback-user")
	_, err := s.SetPolicy([]byte(`{"tagOwners":{
    "tag:prod":["rollback-user@"],"tag:quarantine":["rollback-user@"]}}`))
	require.NoError(t, err)
	originalKey, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)
	a := registerForPAKRereg(t, s, originalKey)
	b := registerForPAKRereg(t, s, originalKey)

	// Both rows are read unused; a spends the key, so b fails in the database.
	sharedKey, err := s.CreatePreAuthKey(
		user.TypedID(),
		false,
		false,
		nil,
		[]string{"tag:prod"},
	)
	require.NoError(t, err)
	pakA, err := s.GetPreAuthKeyByID(sharedKey.ID)
	require.NoError(t, err)
	pakB, err := s.GetPreAuthKeyByID(sharedKey.ID)
	require.NoError(t, err)

	// A login: only a new node key spends a key.
	reqA := a.regReq
	reqA.Auth = &tailcfg.RegisterResponseAuth{AuthKey: sharedKey.Key}
	reqA.NodeKey = key.NewNode().Public()
	_, err = a.reregister(a.node, pakA, reqA)
	require.NoError(t, err)

	reqB := b.regReq
	reqB.Auth = &tailcfg.RegisterResponseAuth{AuthKey: sharedKey.Key}
	reqB.NodeKey = key.NewNode().Public()

	// Hold staging while registration owns the row lock. Both admin writes
	// must wait for its failed transaction before publishing their changes.
	entered, release := make(chan struct{}), make(chan struct{})

	releaseOnce := sync.OnceFunc(func() { close(release) })
	defer releaseOnce()

	go s.world.UpdateNode(a.node.ID(), func(*types.Node) {
		close(entered)
		<-release
	})

	<-entered

	regDone := make(chan error, 1)

	go func() {
		_, err := b.reregister(b.node, pakB, reqB)
		regDone <- err
	}()

	waitParkedOnWriteQueue(t, "reregisterNodeWithPAK")

	waitRow := func(fn string) {
		t.Helper()

		buf := make([]byte, 1<<20)

		require.Eventually(t, func() bool {
			n := runtime.Stack(buf, true)
			for n == len(buf) {
				buf = make([]byte, 2*len(buf))
				n = runtime.Stack(buf, true)
			}

			for g := range strings.SplitSeq(string(buf[:n]), "\n\n") {
				if strings.Contains(g, "(*rowLocks[...]).lock(") &&
					strings.Contains(g, "."+fn+"(") {
					return true
				}
			}

			return false
		}, 5*time.Second, time.Millisecond)
	}

	tagsDone := make(chan error, 1)

	go func() {
		_, err := s.SetNodeTags(b.node.ID(), []string{"tag:quarantine"})
		tagsDone <- err
	}()

	waitRow("SetNodeTags")

	expiry := types.StoredExpiry(time.Now().Add(-time.Minute))
	expiryDone := make(chan error, 1)

	go func() {
		_, err := s.SetNodeExpiry(b.node.ID(), &expiry)
		expiryDone <- err
	}()

	waitRow("SetNodeExpiry")

	releaseOnce()

	require.ErrorIs(t, <-regDone, types.PAKError("authkey already used"))
	require.NoError(t, <-tagsDone)
	require.NoError(t, <-expiryDone)

	ns, row := b.fields(t)
	assert.Equal(t, []string{"tag:quarantine"}, ns.Tags, "admin tags must survive")
	assert.Equal(t, expiry.UnixNano(), ns.Expiry, "admin expiry must survive")
	assert.Equal(t, b.regReq.NodeKey, ns.NodeKey, "registration key must roll back")
	assert.Equal(t, ns, row, "row must match the published snapshot")
}

func TestPAKReregisterRollbackKeepsConcurrentWrites(t *testing.T) {
	for _, update := range []string{"persisted_grant", "admin", "map"} {
		t.Run(update, func(t *testing.T) {
			dbPath, s, _ := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			user := s.CreateUserForTest("rollback-user")
			_, err := s.SetPolicy([]byte(`{"tagOwners":{
    "tag:prod":["rollback-user@"],"tag:quarantine":["rollback-user@"]}}`))
			require.NoError(t, err)
			originalKey, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
			require.NoError(t, err)
			a := registerForPAKRereg(t, s, originalKey)
			b := registerForPAKRereg(t, s, originalKey)
			sharedKey, err := s.CreatePreAuthKey(
				user.TypedID(),
				false,
				false,
				nil,
				[]string{"tag:prod"},
			)
			require.NoError(t, err)
			pakA, err := s.GetPreAuthKeyByID(sharedKey.ID)
			require.NoError(t, err)
			pakB, err := s.GetPreAuthKeyByID(sharedKey.ID)
			require.NoError(t, err)
			require.False(t, pakA.Used)
			require.False(t, pakB.Used)

			// A login: only a new node key spends a key.
			reqA := a.regReq
			reqA.Auth = &tailcfg.RegisterResponseAuth{AuthKey: sharedKey.Key}
			reqA.NodeKey = key.NewNode().Public()
			_, err = a.reregister(a.node, pakA, reqA)
			require.NoError(t, err)

			reqB := b.regReq
			reqB.Auth = &tailcfg.RegisterResponseAuth{AuthKey: sharedKey.Key}
			reqB.NodeKey = key.NewNode().Public()
			want := pakFieldsOf(b.node.AsStruct())
			expiry := types.StoredExpiry(time.Now().Add(-time.Minute))
			endpoint := netip.MustParseAddrPort("192.0.2.1:1234")

			var pending []<-chan error

			pool := s.db.DB.ConnPool
			barrier := &beforeNodeTransaction{ConnPool: pool, before: func() {
				published, ok := s.GetNodeByID(b.node.ID())
				require.True(t, ok)
				require.Equal(
					t,
					want,
					pakFieldsOf(published.AsStruct()),
					"the failed candidate must stay private before SQL",
				)
				// Another persist can only observe the current committed identity.
				// Reproduce that concurrent row write at the transaction boundary.
				require.NoError(
					t,
					s.db.DB.Select(nodeUpdateColumns).Updates(published.AsStruct()).Error,
				)

				waitRow := func(fn string) {
					t.Helper()

					buf := make([]byte, 1<<20)

					require.Eventually(t, func() bool {
						n := runtime.Stack(buf, true)
						for n == len(buf) {
							buf = make([]byte, 2*len(buf))
							n = runtime.Stack(buf, true)
						}

						for g := range strings.SplitSeq(string(buf[:n]), "\n\n") {
							if strings.Contains(g, "(*rowLocks[...]).lock(") &&
								strings.Contains(g, "."+fn+"(") {
								return true
							}
						}

						return false
					}, 5*time.Second, time.Millisecond)
				}

				switch update {
				case "admin":
					tagsDone := make(chan error, 1)
					pending = append(pending, tagsDone)

					go func() {
						_, err := s.SetNodeTags(b.node.ID(), []string{"tag:quarantine"})
						tagsDone <- err
					}()

					waitRow("SetNodeTags")

					expiryDone := make(chan error, 1)
					pending = append(pending, expiryDone)

					go func() {
						_, err := s.SetNodeExpiry(b.node.ID(), &expiry)
						expiryDone <- err
					}()

					waitRow("SetNodeExpiry")

					want.Tags = []string{"tag:quarantine"}
					want.UserID = nil
					want.Expiry = expiry.UnixNano()
				case "map":
					mapDone := make(chan error, 1)
					pending = append(pending, mapDone)

					go func() {
						err := s.UpdateNodeFromMapRequest(
							t.Context(),
							b.node.ID(),
							tailcfg.MapRequest{
								NodeKey:   b.regReq.NodeKey,
								Endpoints: []netip.AddrPort{endpoint},
								Hostinfo: &tailcfg.Hostinfo{
									Hostname: "current-host",
									NetInfo:  &tailcfg.NetInfo{PreferredDERP: 7},
								},
							},
						)
						mapDone <- err
					}()

					require.Eventually(t, func() bool {
						n, ok := s.GetNodeByID(b.node.ID())
						return ok && n.Hostname() == "current-host"
					}, 5*time.Second, time.Millisecond)

					waitRow("persistNode")

					want.Hostname = "current-host"
				}
			}}
			s.db.DB.ConnPool = barrier
			s.db.DB.Statement.ConnPool = barrier

			restore := func() {
				s.db.DB.ConnPool = pool
				s.db.DB.Statement.ConnPool = pool
			}
			defer restore()

			_, err = b.reregister(b.node, pakB, reqB)
			require.ErrorIs(t, err, types.PAKError("authkey already used"))

			for _, done := range pending {
				require.NoError(t, <-done)
			}

			restore()

			ns, row := b.fields(t)
			assert.Equal(
				t,
				want,
				ns,
				"rollback must preserve newer writes",
			)
			assert.Equal(
				t,
				want,
				row,
				"failed private candidate must preserve the current durable identity",
			)

			if update == "map" {
				current, ok := s.GetNodeByID(b.node.ID())
				require.True(t, ok)
				require.True(t, current.Hostinfo().NetInfo().Valid())
				assert.Equal(
					t,
					tailcfg.DERPRegionID(7),
					current.Hostinfo().NetInfo().PreferredDERP(),
				)
				assert.Equal(
					t,
					[]netip.AddrPort{endpoint},
					current.Endpoints().AsSlice(),
				)

				stored, err := s.db.GetNodeByID(b.node.ID())
				require.NoError(t, err)
				assert.Equal(
					t,
					"current-host",
					stored.Hostinfo.Hostname,
				)
				assert.Equal(
					t,
					tailcfg.DERPRegionID(7),
					stored.Hostinfo.NetInfo.PreferredDERP,
				)
				assert.Equal(
					t,
					[]netip.AddrPort{endpoint},
					stored.Endpoints.List(),
				)
			}

			require.NoError(t, s.Close())
			reopened := persistTestReopen(t, dbPath)
			reloaded, ok := reopened.GetNodeByID(b.node.ID())
			require.True(t, ok)
			assert.Equal(
				t,
				want,
				pakFieldsOf(reloaded.AsStruct()),
				"restart must keep the rollback",
			)
		})
	}
}

// beginTogether is a pool whose first n transactions begin once all n have come.
type beginTogether struct {
	gorm.ConnPool

	n    int64
	came atomic.Int64
	all  chan struct{}
}

func (p *beginTogether) BeginTx(
	ctx context.Context,
	opts *sql.TxOptions,
) (gorm.ConnPool, error) {
	if p.came.Add(1) == p.n {
		close(p.all)
	}

	<-p.all

	pool, ok := p.ConnPool.(gorm.TxBeginner)
	if !ok {
		return nil, gorm.ErrInvalidTransaction
	}

	return pool.BeginTx(ctx, opts)
}

// TestSingleUseKeyTellsTheLosersItIsUsed: of machines that log in with one
// single-use key at once, all past the check of the key before any has used it,
// one gets in; the others are told that the key is used, and leave no node, no
// row and no change.
func TestSingleUseKeyTellsTheLosersItIsUsed(t *testing.T) {
	const machines = 4

	for _, known := range []bool{false, true} {
		t.Run(fmt.Sprintf("known=%t", known), func(t *testing.T) {
			eachDatabase(t, func(t *testing.T, s *State) {
				t.Helper()

				user := s.CreateUserForTest("alice")
				require.NoError(t, s.UpdatePolicyManagerUsersForTest())

				keys := make(map[key.MachinePublic]key.NodePublic, machines)

				for range machines {
					machine := key.NewMachine().Public()
					keys[machine] = key.NodePublic{}

					if known {
						node, err := s.loginForTest(machine, user)
						require.NoError(t, err)

						keys[machine] = node.NodeKey()
					}
				}

				once, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
				require.NoError(t, err)

				pool := s.db.DB.ConnPool
				together := &beginTogether{
					ConnPool: pool,
					n:        machines,
					all:      make(chan struct{}),
				}
				s.db.DB.ConnPool, s.db.DB.Statement.ConnPool = together, together

				var (
					wg  sync.WaitGroup
					won atomic.Pointer[types.NodeView]
				)

				for machine := range keys {
					wg.Go(func() {
						node, err := s.HandleNodeFromPreAuthKey(
							tailcfg.RegisterRequest{
								Auth: &tailcfg.RegisterResponseAuth{
									AuthKey: once.Key,
								},
								NodeKey:  key.NewNode().Public(),
								Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
							},
							machine,
						)
						if err == nil {
							assert.Nil(t, won.Swap(&node), "a second machine got in")

							return
						}

						refusal, ok := errors.AsType[types.PAKError](err)
						assert.True(t, ok, "%v", err)
						assert.Equal(t, "authkey already used", refusal.Error())
						assert.False(t, node.Valid())
					})
				}

				wg.Wait()

				s.db.DB.ConnPool, s.db.DB.Statement.ConnPool = pool, pool

				require.NotNil(t, won.Load(), "no machine got in")

				keys[won.Load().MachineKey()] = won.Load().NodeKey()

				rows, err := s.db.ListNodes()
				require.NoError(t, err)

				if known {
					require.Len(t, rows, machines)
				} else {
					require.Len(t, rows, 1)
				}

				require.Equal(t, len(rows), s.ListNodes().Len())

				for _, row := range rows {
					require.Equal(t, keys[row.MachineKey], row.NodeKey)

					node, ok := s.GetNodeByID(row.ID)
					require.True(t, ok)
					require.Equal(t, row.NodeKey, node.NodeKey())
				}
			})
		})
	}
}

func TestSingleUseKeyPublishesOnlyOneRegistration(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("single-use-user")
	original, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	const contenders = 4

	nodes := make([]pakReregCase, 0, contenders)
	for range contenders {
		nodes = append(nodes, registerForPAKRereg(t, s, original))
	}

	shared, err := s.CreatePreAuthKey(
		user.TypedID(),
		false,
		false,
		nil,
		[]string{"tag:prod"},
	)
	require.NoError(t, err)

	s.rows.all.Lock()
	unblock := sync.OnceFunc(s.rows.all.Unlock)

	var wg sync.WaitGroup

	defer func() { unblock(); wg.Wait() }()

	results := make(chan error, contenders)
	start := make(chan struct{})

	for _, c := range nodes {
		// Logins: only a new node key spends the key.
		req := c.regReq
		req.Auth = &tailcfg.RegisterResponseAuth{AuthKey: shared.Key}
		req.NodeKey = key.NewNode().Public()

		wg.Go(func() {
			<-start

			_, err := s.HandleNodeFromPreAuthKey(req, c.machineKey)
			results <- err
		})
	}

	close(start)

	maxTagged := 0
	sample := func() {
		tagged := 0

		for _, n := range s.ListNodes().All() {
			if slices.Contains(n.Tags().AsSlice(), "tag:prod") {
				tagged++
			}
		}

		maxTagged = max(maxTagged, tagged)
	}
	// Hold persistence until every contender has either published its write
	// or queued behind the key's first use, making transient grants observable.
	buf := make([]byte, 1<<20)

	require.Eventually(t, func() bool {
		sample()

		waiting := 0

		stacks := string(buf[:runtime.Stack(buf, true)])
		for g := range strings.SplitSeq(stacks, "\n\n") {
			if strings.Contains(g, ".HandleNodeFromPreAuthKey(") &&
				(strings.Contains(g, "[sync.RWMutex.RLock") || strings.Contains(g, "[sync.Mutex.Lock")) {
				waiting++
			}
		}

		return waiting == contenders
	}, 5*time.Second, time.Millisecond)
	sample()

	mapResults := make(chan error, contenders)
	endpoint := netip.MustParseAddrPort("192.0.2.1:1234")

	for _, c := range nodes {
		wg.Go(func() {
			// The winner polls under its new node key.
			cur, ok := s.GetNodeByID(c.node.ID())
			if !assert.True(t, ok, "node %d gone", c.node.ID()) {
				mapResults <- nil

				return
			}

			err := s.UpdateNodeFromMapRequest(
				t.Context(),
				c.node.ID(),
				tailcfg.MapRequest{
					NodeKey:   cur.NodeKey(),
					Endpoints: []netip.AddrPort{endpoint},
				},
			)
			mapResults <- err
		})
	}

	require.Eventually(t, func() bool {
		sample()

		for _, c := range nodes {
			n, ok := s.GetNodeByID(c.node.ID())
			if !ok || n.Endpoints().Len() != 1 {
				return false
			}
		}

		return true
	}, 5*time.Second, time.Millisecond)
	unblock()

	done := make(chan struct{})

	go func() { wg.Wait(); close(done) }()

	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()

	for running := true; running; {
		select {
		case <-ticker.C:
			sample()
		case <-done:
			sample()

			running = false
		}
	}

	accepted := 0
	taggedRows := 0

	for _, c := range nodes {
		err := <-results
		if err == nil {
			accepted++
		} else {
			require.ErrorIs(t, err, types.PAKError("authkey already used"))
		}

		require.NoError(t, <-mapResults)

		stored, err := s.db.GetNodeByID(c.node.ID())
		require.NoError(t, err)

		if stored.IsTagged() {
			taggedRows++
		}
	}

	assert.Equal(t, 1, accepted)
	assert.LessOrEqual(t, maxTagged, 1, "only the accepted registration may publish tags")
	assert.Equal(t, 1, taggedRows)
	assert.Equal(t, contenders, s.ListNodes().Len())
	storedKey, err := s.GetPreAuthKeyByID(shared.ID)
	require.NoError(t, err)
	assert.True(t, storedKey.Used)
}

func TestPAKWakeupKeepsEphemeralKey(t *testing.T) {
	s := newRetagTestState(t)
	original, err := s.CreatePreAuthKey(nil, false, true, nil, []string{"tag:prod"})
	require.NoError(t, err)
	c := registerForPAKRereg(t, s, original)
	err = s.UpdateNodeFromMapRequest(t.Context(), c.node.ID(), tailcfg.MapRequest{
		NodeKey: c.regReq.NodeKey,
		Hostinfo: &tailcfg.Hostinfo{
			Hostname: "h0",
			NetInfo:  &tailcfg.NetInfo{PreferredDERP: 8},
		},
	})
	require.NoError(t, err)

	user := s.CreateUserForTest("wake-guest")
	spent, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)
	registerForPAKRereg(t, s, spent)
	before, ok := s.GetNodeByID(c.node.ID())
	require.True(t, ok)

	req := c.regReq
	req.Auth = &tailcfg.RegisterResponseAuth{AuthKey: spent.Key}
	req.Hostinfo = &tailcfg.Hostinfo{Hostname: "h1", OS: "linux"}
	_, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
	require.NoError(t, err)

	current, ok := s.GetNodeByID(c.node.ID())
	require.True(t, ok)
	assert.Equal(t, original.ID, current.AuthKeyID().Get())
	assert.True(t, current.IsEphemeral())
	assert.Equal(t, before.Tags().AsSlice(), current.Tags().AsSlice())
	assert.Equal(t, "h1", current.Hostname())
	assert.Equal(t, "linux", current.Hostinfo().OS())
	assert.Equal(t, tailcfg.DERPRegionID(8), current.Hostinfo().NetInfo().PreferredDERP())
	assert.True(t, current.LastSeen().Get().After(before.LastSeen().Get()))

	stored, err := s.db.GetNodeByID(c.node.ID())
	require.NoError(t, err)
	require.NotNil(t, stored.AuthKeyID)
	assert.Equal(t, original.ID, *stored.AuthKeyID)
	assert.True(t, stored.IsEphemeral())
	assert.Equal(t, "h1", stored.Hostname)
	assert.Equal(t, "linux", stored.Hostinfo.OS)
	assert.Equal(t, tailcfg.DERPRegionID(8), stored.Hostinfo.NetInfo.PreferredDERP)
}

func TestPAKWakeupKeepsScheduledExpiry(t *testing.T) {
	for _, defaultExpiry := range []time.Duration{0, 24 * time.Hour} {
		for _, requestExpiry := range []bool{false, true} {
			t.Run(
				fmt.Sprintf("default=%s/request=%t", defaultExpiry, requestExpiry),
				func(t *testing.T) {
					s := newRetagTestState(t)
					s.cfg.Node.Expiry = defaultExpiry
					user := s.CreateUserForTest("wake-user")
					pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
					require.NoError(t, err)
					c := registerForPAKRereg(t, s, pak)
					scheduled := types.StoredExpiry(time.Now().Add(2 * time.Hour))
					_, err = s.SetNodeExpiry(c.node.ID(), &scheduled)
					require.NoError(t, err)

					req := c.regReq

					req.Expiry = time.Time{}
					if requestExpiry {
						req.Expiry = time.Now().AddDate(100, 0, 0)
					}

					_, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
					if requestExpiry {
						require.ErrorIs(t, err, ErrExpiryExtension)
					} else {
						require.NoError(t, err)
					}

					ns, row := c.fields(t)
					assert.Equal(t, scheduled.UnixNano(), ns.Expiry)
					assert.Equal(t, scheduled.UnixNano(), row.Expiry)
				},
			)
		}
	}
}

func TestPAKWakeupKeepsOIDCRegistration(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("wake-oidc-user")
	pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)
	registerForPAKRereg(t, s, pak)

	machineKey := key.NewMachine().Public()
	nodeKey := key.NewNode().Public()
	authID := types.MustAuthID()
	require.NoError(
		t,
		s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(&types.RegistrationData{
			MachineKey: machineKey,
			NodeKey:    nodeKey,
			Hostname:   "oidc-node",
			Hostinfo:   &tailcfg.Hostinfo{Hostname: "oidc-node"},
		})),
	)
	node, err := s.HandleNodeFromAuthPath(
		authID,
		types.UserID(user.ID),
		nil,
		util.RegisterMethodOIDC,
	)
	require.NoError(t, err)
	require.Equal(t, util.RegisterMethodOIDC, node.RegisterMethod())
	require.False(t, node.AuthKeyID().Valid())

	_, err = s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  nodeKey,
			Hostinfo: &tailcfg.Hostinfo{Hostname: "oidc-node"},
		},
		machineKey,
	)
	require.NoError(t, err)

	current, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.Equal(t, util.RegisterMethodOIDC, current.RegisterMethod())
	assert.False(t, current.AuthKeyID().Valid())

	stored, err := s.db.GetNodeByID(node.ID())
	require.NoError(t, err)
	assert.Equal(t, util.RegisterMethodOIDC, stored.RegisterMethod)
	assert.Nil(t, stored.AuthKeyID)
}

// TestPAKSameNodeKeyAsksExpiry: under a live node key an auth key logs nothing in, so
// the expiry sent with it is one that the client asks for, whoever saw the node live.
func TestPAKSameNodeKeyAsksExpiry(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("same-key-user")
	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, pak)
	scheduled := types.StoredExpiry(time.Now().Add(2 * time.Hour))
	_, err = s.SetNodeExpiry(c.node.ID(), &scheduled)
	require.NoError(t, err)

	req := c.regReq
	req.Expiry = scheduled.Add(-time.Hour)

	_, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
	require.NoError(t, err)

	sooner := req.Expiry
	ns, row := c.fields(t)
	assert.Equal(t, sooner.UnixNano(), ns.Expiry, "same node key, an earlier time")
	assert.Equal(t, sooner.UnixNano(), row.Expiry, "same node key, an earlier time")

	_, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
	require.NoError(t, err, "the same again, by a client that got no answer")

	// What else such a request brings is taken like that of any wake-up.
	for name, asked := range map[string]time.Time{
		"the-same":         sooner,
		"the-same-not-cut": sooner.Add(999 * time.Nanosecond),
	} {
		req.Expiry = asked
		req.Hostinfo = &tailcfg.Hostinfo{Hostname: name, OS: "plan9"}

		node, err := s.HandleNodeFromPreAuthKey(req, c.machineKey)
		require.NoError(t, err)
		assert.Equal(t, "plan9", node.Hostinfo().OS())

		ns, row = c.fields(t)
		assert.Equal(t, name, ns.Hostname)
		assert.Equal(t, name, row.Hostname)
		assert.Equal(t, sooner.UnixNano(), ns.Expiry, "the stored time stays")
		assert.Equal(t, sooner.UnixNano(), row.Expiry, "the stored time stays")
	}

	sooner = sooner.Add(-time.Minute)
	req.Expiry = sooner
	req.Hostinfo = &tailcfg.Hostinfo{Hostname: "sooner"}
	_, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
	require.NoError(t, err)

	ns, row = c.fields(t)
	assert.Equal(t, sooner.UnixNano(), ns.Expiry)
	assert.Equal(t, sooner.UnixNano(), row.Expiry)
	assert.Equal(t, "sooner", ns.Hostname)
	assert.Equal(t, "sooner", row.Hostname)

	req.Expiry = types.StoredExpiry(time.Now().AddDate(1, 0, 0))

	_, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
	require.ErrorIs(t, err, ErrExpiryExtension)

	ns, row = c.fields(t)
	assert.Equal(t, sooner.UnixNano(), ns.Expiry, "same node key, a later time")
	assert.Equal(t, sooner.UnixNano(), row.Expiry, "same node key, a later time")

	req.NodeKey = key.NewNode().Public()
	_, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
	require.NoError(t, err)

	ns, row = c.fields(t)
	assert.Equal(t, req.Expiry.UnixNano(), ns.Expiry, "new node key")
	assert.Equal(t, req.Expiry.UnixNano(), row.Expiry, "new node key")
}

// TestAskedExpiryThatPassed: the time a client asks for passes while its request
// waits for its turn. With an open session and an SSH approval it ends as expired,
// whether or not the request carries the auth key.
func TestAskedExpiryThatPassed(t *testing.T) {
	for _, withKey := range []bool{true, false} {
		t.Run(fmt.Sprintf("key=%t", withKey), func(t *testing.T) {
			s := newRetagTestState(t)
			user := s.CreateUserForTest("late-asker")
			pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			c := registerForPAKRereg(t, s, pak)
			id := c.node.ID()
			require.NotZero(t, s.Connect(id))
			s.SetLastSSHAuthForTest(id, id)
			_, approved := s.GetLastSSHAuth(id, id)
			require.True(t, approved)

			before, ok := s.GetNodeByID(id)
			require.True(t, ok)
			require.True(t, before.Online())

			passed := types.StoredExpiry(time.Now().Add(-time.Second))

			if withKey {
				req := c.regReq
				req.Expiry = passed
				_, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
			} else {
				_, err = s.BringNodeExpiryForward(c.machineKey, before.NodeKey(), passed)
			}

			require.NoError(t, err)

			node, ok := s.GetNodeByID(id)
			require.True(t, ok)
			assert.True(t, node.IsExpired())
			assert.False(t, node.Online(), "its peers must not see it online")

			_, approved = s.GetLastSSHAuth(id, id)
			assert.False(t, approved)

			ns, row := c.fields(t)
			assert.Equal(t, passed.UnixNano(), ns.Expiry)
			assert.Equal(t, passed.UnixNano(), row.Expiry)
		})
	}
}

// TestLoginAgainWithASession: a device whose key expired while its session was open is
// online again as soon as it logs in, not only when it opens another session.
func TestLoginAgainWithASession(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("returning")
	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, pak)
	id := c.node.ID()
	require.NotZero(t, s.Connect(id))

	expired, err := s.SetNodeExpiry(id, new(time.Now().Add(-time.Minute)))
	require.NoError(t, err)
	require.False(t, expired.Online())

	c.regReq.NodeKey = key.NewNode().Public()
	_, err = s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
	require.NoError(t, err)

	node, ok := s.GetNodeByID(id)
	require.True(t, ok)
	assert.False(t, node.IsExpired())
	assert.True(t, node.Online())
}

func TestPAKWakeAcceptsRequestedTags(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("wake-tags-user")
	spent, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	_, err = s.SetPolicy([]byte(`{"tagOwners": {"tag:prod": ["wake-tags-user@"]}}`))
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, spent)
	_, err = s.SetNodeTags(c.node.ID(), []string{"tag:prod"})
	require.NoError(t, err)

	req := c.regReq
	req.Hostinfo = &tailcfg.Hostinfo{Hostname: "h1", RequestTags: []string{"tag:prod"}}

	_, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
	require.NoError(t, err)

	ns, row := c.fields(t)
	assert.Equal(t, []string{"tag:prod"}, ns.Tags)
	assert.Equal(t, []string{"tag:prod"}, row.Tags)
	assert.Equal(t, "h1", ns.Hostname)

	// A good key: a spent one would be refused as the key, before the tag.
	good, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	req.Auth = &tailcfg.RegisterResponseAuth{AuthKey: good.Key}
	req.NodeKey = key.NewNode().Public()
	req.Hostinfo = &tailcfg.Hostinfo{Hostname: "h1", RequestTags: []string{"tag:other"}}
	_, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
	require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted)
}

func TestPAKLoginAppliesOwnedRequestTags(t *testing.T) {
	s := newRetagTestState(t)
	user, err := s.CreateUser(types.User{Name: "tag-req-user"})
	require.NoError(t, err)

	_, err = s.SetPolicy([]byte(`{"tagOwners": {
		"tag:service": ["autogroup:member"],
		"tag:agent": ["autogroup:tagged"],
		"tag:base": ["tag-req-user@"],
		"tag:mid":  ["tag:base"],
		"tag:top":  ["tag:mid"]
	}}`))
	require.NoError(t, err)

	userKey, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)
	baseKey, err := s.CreatePreAuthKey(nil, true, false, nil, []string{"tag:base"})
	require.NoError(t, err)

	join := func(k *types.PreAuthKeyNew, tags ...string) (types.NodeView, error) {
		node, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: k.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "h", RequestTags: tags},
			},
			key.NewMachine().Public(),
		)

		return node, err
	}

	node, err := join(userKey, "tag:service")
	require.NoError(t, err)
	assert.Equal(t, []string{"tag:service"}, node.Tags().AsSlice())
	assert.False(t, node.UserID().Valid())

	_, err = join(baseKey, "tag:service")
	require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted)

	node, err = join(baseKey, "tag:agent")
	require.NoError(t, err)
	assert.Equal(t, []string{"tag:agent"}, node.Tags().AsSlice())

	_, err = join(userKey, "tag:service", "tag:agent")
	require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted)

	node, err = join(userKey, "tag:base")
	require.NoError(t, err)
	assert.Equal(t, []string{"tag:base"}, node.Tags().AsSlice())
	assert.False(t, node.UserID().Valid())
	assert.False(t, node.Expiry().Valid())

	node, err = join(baseKey, "tag:mid")
	require.NoError(t, err)
	assert.Equal(t, []string{"tag:mid"}, node.Tags().AsSlice())

	_, err = join(userKey, "tag:mid")
	require.ErrorIs(
		t,
		err,
		ErrRequestedTagsInvalidOrNotPermitted,
		"a user owns only its tags",
	)
	_, err = join(baseKey, "tag:top")
	require.ErrorIs(t, err, ErrRequestedTagsInvalidOrNotPermitted, "two hops")

	c := registerForPAKRereg(t, s, userKey)
	req := c.regReq
	req.NodeKey = key.NewNode().Public()
	req.Hostinfo = &tailcfg.Hostinfo{Hostname: "h1", RequestTags: []string{"tag:base"}}
	_, err = s.HandleNodeFromPreAuthKey(req, c.machineKey)
	require.NoError(t, err)

	ns, row := c.fields(t)
	assert.Equal(t, []string{"tag:base"}, ns.Tags, "converted in place")
	assert.Equal(t, []string{"tag:base"}, row.Tags)
	assert.Nil(t, ns.UserID)
}

func TestExpiredNodeSameKeyLoginAsksForNewKey(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("tagged=%t", tagged), func(t *testing.T) {
			s := newRetagTestState(t)

			var (
				owner *types.UserID
				tags  []string
			)

			if tagged {
				tags = []string{"tag:prod"}
			} else {
				owner = s.CreateUserForTest("expired-user").TypedID()
			}

			pak, err := s.CreatePreAuthKey(owner, true, false, nil, tags)
			require.NoError(t, err)

			c := registerForPAKRereg(t, s, pak)
			past := types.StoredExpiry(time.Now().Add(-time.Hour))
			_, err = s.ExpireNodeAt(c.node.ID(), past)
			require.NoError(t, err)

			beforeCache, beforeDB := c.fields(t)

			_, err = s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
			require.ErrorIs(t, err, ErrNodeKeyExpired)

			afterCache, afterDB := c.fields(t)
			assert.Equal(t, beforeCache, afterCache)
			assert.Equal(t, beforeDB, afterDB)

			req := c.regReq
			req.NodeKey = key.NewNode().Public()
			node, err := s.HandleNodeFromPreAuthKey(req, c.machineKey)
			require.NoError(t, err)
			assert.Equal(t, c.node.ID(), node.ID())
			assert.False(t, node.IsExpired())
		})
	}
}

type beforeNodeTransaction struct {
	gorm.ConnPool

	fired  atomic.Bool
	before func()
}

func (p *inCommitLogin) BeginTx(
	ctx context.Context,
	opts *sql.TxOptions,
) (gorm.ConnPool, error) {
	buf := make([]byte, 1<<16)
	if strings.Contains(
		string(buf[:runtime.Stack(buf, false)]),
		".persistPAKReregistration(",
	) &&
		p.fired.CompareAndSwap(false, true) {
		p.before()
	}

	beginner, ok := p.ConnPool.(gorm.TxBeginner)
	if !ok {
		return nil, gorm.ErrInvalidTransaction
	}

	return beginner.BeginTx(ctx, opts)
}

// TestTaggedNodeClaimByKeyMaker covers both ways a user takes a tagged node
// back, a login and a key of the user's own: the maker of a key that tags
// owned from the start may, as /api/headscale/v0 records the maker apart
// from an owner; the maker of another user's key may not, once that user's
// node is tagged, and the owner still may.
func TestTaggedNodeClaimByKeyMaker(t *testing.T) {
	type joined struct {
		s       *State
		machine key.MachinePublic
		node    types.NodeView
		users   map[string]*types.User
	}

	// tagsKey: a key that tags own, made by maker's API key.
	tagsKey := func(t *testing.T) joined {
		t.Helper()

		s := newRetagTestState(t)
		users := map[string]*types.User{
			"maker": s.CreateUserForTest("maker"),
			"other": s.CreateUserForTest("other"),
		}
		_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:prod":["maker@"]}}`))
		require.NoError(t, err)

		_, made, err := s.CreateAuthKeyIf(
			db.NewPreAuthKey{
				Tags:      []string{"tag:prod"},
				CreatedBy: users["maker"].TypedID(),
			},
			func(TagPolicy) error { return nil },
		)
		require.NoError(t, err)

		machine := key.NewMachine().Public()
		node, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: made.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "tagged-node"},
			},
			machine,
		)
		require.NoError(t, err)
		require.True(t, node.IsTagged())

		return joined{s: s, machine: machine, node: node, users: users}
	}

	// ownerKey: owner's key, made by issuer's API key; the node is tagged
	// after it joins.
	ownerKey := func(t *testing.T) joined {
		t.Helper()

		s := newRetagTestState(t)
		users := map[string]*types.User{
			"owner":  s.CreateUserForTest("owner"),
			"issuer": s.CreateUserForTest("issuer"),
		}
		_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:prod":["owner@"]}}`))
		require.NoError(t, err)

		_, made, err := s.CreateAuthKeyIf(
			db.NewPreAuthKey{
				User:      users["owner"].TypedID(),
				CreatedBy: users["issuer"].TypedID(),
			},
			func(TagPolicy) error { return nil },
		)
		require.NoError(t, err)

		machine := key.NewMachine().Public()
		node, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: made.Key},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "owned-node"},
			},
			machine,
		)
		require.NoError(t, err)

		node, err = s.SetNodeTags(node.ID(), []string{"tag:prod"})
		require.NoError(t, err)
		require.True(t, node.IsTagged())

		return joined{s: s, machine: machine, node: node, users: users}
	}

	// Both ways to log in, under a new node key.
	paths := map[string]func(t *testing.T, j joined, user *types.User) types.NodeView{
		"login": func(t *testing.T, j joined, user *types.User) types.NodeView {
			t.Helper()

			authID := types.MustAuthID()
			require.NoError(
				t,
				j.s.SetAuthCacheEntry(
					authID,
					types.NewRegisterAuthRequest(&types.RegistrationData{
						MachineKey: j.machine,
						NodeKey:    key.NewNode().Public(),
						Hostname:   "relogin",
						Hostinfo:   &tailcfg.Hostinfo{Hostname: "relogin"},
					}),
				),
			)

			node, err := j.s.HandleNodeFromAuthPath(
				authID,
				types.UserID(user.ID),
				nil,
				util.RegisterMethodOIDC,
			)
			require.NoError(t, err)

			return node
		},
		"user's key": func(t *testing.T, j joined, user *types.User) types.NodeView {
			t.Helper()

			pak, err := j.s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			node, err := j.s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					NodeKey:  key.NewNode().Public(),
					Hostinfo: &tailcfg.Hostinfo{Hostname: "relogin"},
				},
				j.machine,
			)
			require.NoError(t, err)

			return node
		},
	}

	tests := []struct {
		name   string
		join   func(*testing.T) joined
		user   string
		claims bool
	}{
		{"the maker of a key for tags", tagsKey, "maker", true},
		{"another user, key for tags", tagsKey, "other", false},
		{"the issuer of the owner's key", ownerKey, "issuer", false},
		{"the owner of the key", ownerKey, "owner", true},
	}

	for _, tt := range tests {
		for path, login := range paths {
			t.Run(tt.name+"/"+path, func(t *testing.T) {
				j := tt.join(t)
				user := j.users[tt.user]

				got := login(t, j, user)
				assert.Equal(t, user.ID, got.UserID().Get(), "the device is the user's")

				if tt.claims {
					assert.Equal(
						t,
						j.node.ID(),
						got.ID(),
						"the user takes the tagged node back",
					)
					assert.Equal(
						t,
						1,
						j.s.ListNodes().Len(),
					)

					return
				}

				assert.NotEqual(
					t,
					j.node.ID(),
					got.ID(),
					"the user gets a device of their own",
				)

				current, ok := j.s.GetNodeByID(j.node.ID())
				require.True(t, ok)
				assert.True(t, current.IsTagged(), "the tagged node is untouched")
				assert.Equal(t, 2, j.s.ListNodes().Len())
			})
		}
	}
}

// TestUntaggingReauthStoresNilTags pins that a login which takes a tagged
// node back stores nil tags, like every other untagging path: a session
// rendered before the change holds nil, and a fresh one must not see a
// different empty list.
func TestUntaggingReauthStoresNilTags(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	database, err := db.NewHeadscaleDatabase(t.Context(), cfg)
	require.NoError(t, err)

	user := database.CreateUserForTest("untag-user")
	node := database.CreateRegisteredNodeForTest(user, "untag-node")
	machineKey := node.MachineKey
	nodeKey := node.NodeKey
	discoKey := node.DiscoKey

	require.NoError(t, database.Close())

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	seeded, ok := s.world.UpdateNode(node.ID, func(n *types.Node) {
		n.Tags = []string{"tag:foo"}
		n.UserID = nil
		n.User = user
	})
	require.True(t, ok)
	require.True(t, seeded.IsTagged(), "precondition: node must be tagged")

	policy := fmt.Sprintf(`{"tagOwners":{"tag:foo":["%s@"]}}`, user.Name)
	_, err = s.SetPolicy([]byte(policy))
	require.NoError(t, err)

	// A login with no requested tags takes the node back as the user's own.
	regData := &types.RegistrationData{
		MachineKey: machineKey,
		NodeKey:    nodeKey,
		DiscoKey:   discoKey,
		Hostname:   "untag-node",
		Hostinfo:   &tailcfg.Hostinfo{Hostname: "untag-node"},
	}

	authID := types.MustAuthID()
	require.NoError(t, s.SetAuthCacheEntry(authID, types.NewRegisterAuthRequest(regData)))

	finalNode, err := s.HandleNodeFromAuthPath(
		authID,
		types.UserID(user.ID),
		nil,
		util.RegisterMethodOIDC,
	)
	require.NoError(t, err)
	require.True(t, finalNode.Valid())

	require.False(t, finalNode.IsTagged(), "the login must take the node back")
	require.Nil(
		t,
		finalNode.AsStruct().Tags,
		"an untagging reauth must store nil tags, as every other untagging path does",
	)

	stored, ok := s.GetNodeByID(node.ID)
	require.True(t, ok)
	require.Nil(t, stored.AsStruct().Tags, "the stored node must carry nil tags")
}

// inCommitLogin runs before once, at the first transaction a login's
// commitLogin begins: after the login read the node, before its row commits.
type inCommitLogin struct {
	gorm.ConnPool

	fired  atomic.Bool
	before func()
}

// waitParked waits until a goroutine running fn is blocked in state, as the
// stack dump names it.
func waitParked(t *testing.T, state, fn string) {
	t.Helper()

	buf := make([]byte, 1<<22)

	require.Eventually(t, func() bool {
		stacks := string(buf[:runtime.Stack(buf, true)])
		for g := range strings.SplitSeq(stacks, "\n\n") {
			if strings.Contains(g, state) && strings.Contains(g, "."+fn+"(") {
				return true
			}
		}

		return false
	}, 5*time.Second, time.Millisecond)
}

// TestTaggedPAKWakesPresentedTaggedNode: a tagged key on a machine with two
// tagged nodes re-registers the one whose node key the client presents.
func TestTaggedPAKWakesPresentedTaggedNode(t *testing.T) {
	s, mk, _ := registerTwoUsersOnOneMachine(t)

	_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":[]}}`))
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(nil, true, false, nil, []string{"tag:foo"})
	require.NoError(t, err)

	nodes := s.ListNodes().AsSlice()
	for _, nv := range nodes {
		_, err := s.SetNodeTags(nv.ID(), []string{"tag:foo"})
		require.NoError(t, err)
	}

	for i := range 16 {
		want, ok := s.GetNodeByID(nodes[i%2].ID())
		require.True(t, ok)

		got, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:  want.NodeKey(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "multi"},
			},
			mk,
		)
		require.NoError(t, err)
		require.Equal(
			t,
			want.ID(),
			got.ID(),
			"registration %d wakes the node its client presents",
			i,
		)
	}

	assert.Equal(t, 2, s.ListNodes().Len())
}

// TestPAKRestartUnderSharedNodeKeyWakesResolvedNode: two nodes on one machine
// share a node key, as an older release could leave them. A restart under that
// key wakes the node the map path resolves it to, the newest, whichever auth
// key it sends, and touches no other: neither the older one, expired or not,
// nor a third with a key of its own.
func TestPAKRestartUnderSharedNodeKeyWakesResolvedNode(t *testing.T) {
	for _, tc := range []struct {
		name        string
		taggedFirst bool
		expireOlder bool
		restartWith string // "user", "owner" or "tagged"
	}{
		{"tagged-older", true, false, "user"},
		{"tagged-older-expired", true, true, "user"},
		{"tagged-newer", false, false, "user"},
		{"tagged-older/owner-key", true, false, "owner"},
		{"tagged-older-expired/owner-key", true, true, "owner"},
		{"tagged-newer/owner-key", false, false, "owner"},
		{"tagged-older/tagged-key", true, false, "tagged"},
		{"tagged-older-expired/tagged-key", true, true, "tagged"},
		{"tagged-newer/tagged-key", false, false, "tagged"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newRetagTestState(t)

			_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":[]}}`))
			require.NoError(t, err)

			owner := s.CreateUserForTest("owner").TypedID()
			keyUser := s.CreateUserForTest("keyuser").TypedID()
			mk := key.NewMachine().Public()
			nk := key.NewNode().Public()

			ownerPak, err := s.CreatePreAuthKey(owner, true, false, nil, nil)
			require.NoError(t, err)
			userPak, err := s.CreatePreAuthKey(keyUser, false, false, nil, nil)
			require.NoError(t, err)
			taggedPak, err := s.CreatePreAuthKey(
				nil,
				true,
				false,
				nil,
				[]string{"tag:foo"},
			)
			require.NoError(t, err)

			reg := func(authKey string, nk key.NodePublic, hostname string) (types.NodeView, error) {
				n, err := s.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: authKey},
						NodeKey:  nk,
						Hostinfo: &tailcfg.Hostinfo{Hostname: hostname},
					},
					mk,
				)

				return n, err
			}

			first, second := ownerPak.Key, userPak.Key
			if !tc.taggedFirst {
				first, second = second, first
			}

			third, err := reg(taggedPak.Key, key.NewNode().Public(), "third")
			require.NoError(t, err)
			older, err := reg(first, nk, "older")
			require.NoError(t, err)
			newer, err := reg(second, key.NewNode().Public(), "newer")
			require.NoError(t, err)
			require.Less(t, older.ID(), newer.ID(), "precondition: two nodes")

			_, ok := s.world.UpdateNode(
				newer.ID(),
				func(n *types.Node) { n.NodeKey = nk },
			)
			require.True(t, ok)

			tagged := older
			if !tc.taggedFirst {
				tagged = newer
			}

			_, err = s.SetNodeTags(tagged.ID(), []string{"tag:foo"})
			require.NoError(t, err)

			if tc.expireOlder {
				_, err = s.ExpireNodeAt(older.ID(), time.Now().Add(-time.Hour))
				require.NoError(t, err)
			}

			resolved, ok := s.GetNodeByNodeKey(nk)
			require.True(t, ok)
			require.Equal(t, newer.ID(), resolved.ID(), "the key resolves to the newest")

			olderBefore, ok := s.GetNodeByID(older.ID())
			require.True(t, ok)

			thirdBefore, ok := s.GetNodeByID(third.ID())
			require.True(t, ok)

			restartKey := map[string]string{
				"user":   userPak.Key,
				"owner":  ownerPak.Key,
				"tagged": taggedPak.Key,
			}[tc.restartWith]

			got, err := reg(restartKey, nk, "restart")
			require.NoError(t, err)
			require.Equal(t, "restart", got.Hostname())

			// The answer is the node the map path resolves the key to.
			afterResolved, ok := s.GetNodeByNodeKey(nk)
			require.True(t, ok)
			require.Equal(
				t,
				afterResolved.ID(),
				got.ID(),
				"answered node is the resolved node",
			)

			require.Equal(t, resolved.ID(), got.ID(), "wakes the resolved node")
			require.Equal(t, resolved.IsTagged(), got.IsTagged())
			require.Equal(t, resolved.UserID(), got.UserID())
			assert.Equal(t, 3, s.ListNodes().Len())

			for _, before := range []types.NodeView{thirdBefore, olderBefore} {
				after, ok := s.GetNodeByID(before.ID())
				require.True(t, ok)
				assert.Equal(t, before.Hostname(), after.Hostname())
				assert.Equal(t, before.LastSeen(), after.LastSeen())
				assert.Equal(t, before.Expiry(), after.Expiry())
				assert.Equal(t, before.IsTagged(), after.IsTagged())
				assert.Equal(t, before.NodeKey(), after.NodeKey())
			}
		})
	}
}

// TestTaggedPAKReauthOnMachineOfTwoUsers: a tagged key takes the node of the
// user who made it and leaves the other user's alone; one
// that records no maker takes neither.
func TestTaggedPAKReauthOnMachineOfTwoUsers(t *testing.T) {
	for _, withMaker := range []bool{false, true} {
		t.Run(fmt.Sprintf("maker=%t", withMaker), func(t *testing.T) {
			s, mk, n1 := registerTwoUsersOnOneMachine(t)

			var maker *types.UserID

			if withMaker {
				nv, ok := s.GetNodeByID(n1)
				require.True(t, ok)

				maker = new(types.UserID(nv.UserID().Get()))
			}

			pak, err := s.CreatePreAuthKey(maker, true, false, nil, []string{"tag:foo"})
			require.NoError(t, err)

			got, err := s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					NodeKey:  key.NewNode().Public(),
					Hostinfo: &tailcfg.Hostinfo{Hostname: "multi"},
				},
				mk,
			)
			require.NoError(t, err)
			require.True(t, got.IsTagged())

			owned := 0

			for _, nv := range s.ListNodes().All() {
				if !nv.IsTagged() {
					owned++
				}
			}

			if withMaker {
				require.Equal(t, n1, got.ID())
				require.Equal(t, 1, owned)
				require.Equal(t, 2, s.ListNodes().Len())
			} else {
				require.Equal(t, 2, owned)
				require.Equal(t, 3, s.ListNodes().Len())
			}
		})
	}
}

// TestTaggedReauthUntagClearsAuthKey: a node joined with a user's tagged
// ephemeral key, then untagged by a browser login, loses the reference to the
// key, also across a restart. It stays ephemeral.
func TestTaggedReauthUntagClearsAuthKey(t *testing.T) {
	n := seedTagOwnedNode(t, []string{"tag:foo"}, "")

	alice := n.s.CreateUserForTest("alice")
	_, err := n.s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":["someone-else@"]}}`))
	require.NoError(t, err)

	// Attach a tagged, ephemeral auth key to the seeded node (the shape a
	// `tailscale up --authkey <ephemeral tagged key>` node has).
	ephKey, err := n.s.CreatePreAuthKey(
		alice.TypedID(),
		false,
		true, /*ephemeral*/
		nil,
		[]string{"tag:foo"},
	)
	require.NoError(t, err)
	pak, err := n.s.GetPreAuthKeyByID(ephKey.ID)
	require.NoError(t, err)

	seeded, ok := n.s.world.UpdateNode(n.id, func(nd *types.Node) {
		nd.RegisterMethod = util.RegisterMethodAuthKey
		nd.AuthKey = pak.JoinKey()
		nd.AuthKeyID = &pak.ID
		nd.Ephemeral = pak.Ephemeral
	})
	require.True(
		t,
		ok,
	)
	require.True(
		t,
		seeded.IsEphemeral(),
		"precondition: node is ephemeral (tagged ephemeral key)",
	)

	// Untag via interactive re-auth (empty RequestTags).
	finalNode, err := n.reauth(t, alice, []string{}, nil)
	require.NoError(t, err)
	require.False(
		t,
		finalNode.IsTagged(),
		"node must become user-owned",
	)
	require.True(t, finalNode.IsEphemeral(), "it stays ephemeral")
	require.False(
		t,
		finalNode.AuthKeyID().Valid(),
		"auth key reference must be cleared when a node is untagged",
	)

	reloaded := n.reopen(t)
	require.True(t, reloaded.IsEphemeral())
	require.False(
		t,
		reloaded.AuthKeyID().Valid(),
		"cleared auth key reference must persist across restart",
	)
}

// TestTaggedPAKReauthSameKeySetsItsTags: a login with the tagged key a node
// joined with gives the node the key's tags again, whatever an admin set since,
// as any tagged key does. A restart keeps the admin's: only a
// login brings a new node key (#2830, #3312).
func TestTaggedPAKReauthSameKeySetsItsTags(t *testing.T) {
	dbPath := t.TempDir() + "/headscale.db"
	cfg := persistTestConfig(dbPath)

	s, err := NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	// tag:admin must be permitted for the admin SetNodeTags call, and the
	// key's tag:orig defined for the key to register.
	_, err = s.SetPolicy([]byte(`{"tagOwners":{"tag:admin":["admin@"],"tag:orig":[]}}`))
	require.NoError(t, err)

	// Reusable tagged key (the shape used by the admin-override integration
	// test) so the same key can be presented twice.
	pak, err := s.CreatePreAuthKey(nil, true, false, nil, []string{"tag:orig"})
	require.NoError(t, err)

	machineKey := key.NewMachine()
	regReq := tailcfg.RegisterRequest{
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
		NodeKey:  key.NewNode().Public(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: "sticky-node"},
	}

	first, err := s.HandleNodeFromPreAuthKey(regReq, machineKey.Public())
	require.NoError(t, err)
	require.Equal(t, []string{"tag:orig"}, first.Tags().AsSlice())
	nodeID := first.ID()

	// Admin retags the node out-of-band.
	tagged, err := s.SetNodeTags(nodeID, []string{"tag:admin"})
	require.NoError(t, err)
	require.Equal(t, []string{"tag:admin"}, tagged.Tags().AsSlice())

	// `--force-reauth` with the SAME key: the client makes a new node key.
	reReg := regReq
	reReg.NodeKey = key.NewNode().Public()

	second, err := s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(t, err)
	require.Equal(
		t,
		nodeID,
		second.ID(),
	)
	require.Equal(
		t,
		[]string{"tag:orig"},
		second.Tags().AsSlice(),
		"the key's tags again",
	)

	// A restart under the node's own key is no login: an admin's tags stay.
	_, err = s.SetNodeTags(nodeID, []string{"tag:admin"})
	require.NoError(t, err)

	woken, err := s.HandleNodeFromPreAuthKey(reReg, machineKey.Public())
	require.NoError(t, err)
	require.Equal(t, nodeID, woken.ID())
	require.Equal(t, []string{"tag:admin"}, woken.Tags().AsSlice())
}

// TestTakeoverExpiry: a login gives the node it takes over its own expiry, or
// none while key expiry is off, whatever time an admin had set, as on Tailscale
// SaaS (rules R5 and B7).
func TestTakeoverExpiry(t *testing.T) {
	const (
		byKey, byTaggedKey, byKeyTagged = "key", "tagged key", "key, tags"
		inBrowser, inBrowserTagged      = "browser", "browser, tags"
	)

	for _, tt := range []struct {
		name string
		// What the node was: joined with a tagged key or tagged by an admin
		// since, else untagged. off is the key expiry switch.
		tagged, off bool
		login       string
		wantTime    bool
		wantOff     bool
	}{
		{"untagged", false, false, byKey, true, false},
		{"untagged", false, false, inBrowser, true, false},
		{"untagged", false, false, byTaggedKey, true, true},
		{"untagged", false, false, byKeyTagged, true, true},
		{"untagged", false, false, inBrowserTagged, true, true},
		{"untagged, expiry off", false, true, byKey, false, true},
		{"untagged, expiry off", false, true, inBrowser, false, true},
		{"tagged", true, true, byKey, false, true},
		{"tagged", true, true, inBrowser, false, true},
		{"tagged", true, true, byTaggedKey, false, true},
		{"tagged", true, true, byKeyTagged, false, true},
		{"tagged", true, true, inBrowserTagged, false, true},
		{"tagged, expiry on", true, false, byKey, true, false},
		{"tagged, expiry on", true, false, inBrowser, true, false},
		{"tagged, expiry on", true, false, byTaggedKey, true, true},
		{"tagged, expiry on", true, false, byKeyTagged, true, true},
	} {
		t.Run(tt.name+"/"+tt.login, func(t *testing.T) {
			s, alice, _ := loginState(t)
			s.cfg.Node.Expiry = 180 * 24 * time.Hour

			keyWith := func(tags ...string) *types.PreAuthKeyNew {
				pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, tags)
				require.NoError(t, err)

				return pak
			}

			c := registerForPAKRereg(t, s, keyWith())
			id := c.node.ID()

			if tt.tagged {
				_, err := s.SetNodeTags(id, []string{"tag:alice"})
				require.NoError(t, err)
			}

			// An admin's date, which a login does not keep.
			admins := time.Now().Add(30 * 24 * time.Hour)
			_, err := s.ExpireNodeAt(id, admins)
			require.NoError(t, err)
			_, err = s.SetNodeKeyExpiryDisabled(id, tt.off)
			require.NoError(t, err)

			var got types.NodeView

			switch tt.login {
			case byKey:
				got, err = s.keyLoginForTest(c.machineKey, keyWith().Key)
			case byTaggedKey:
				got, err = s.keyLoginForTest(c.machineKey, keyWith("tag:member").Key)
			case byKeyTagged:
				got, err = s.keyLoginForTest(c.machineKey, keyWith().Key, "tag:member")
			case inBrowser:
				got, err = s.loginForTest(c.machineKey, alice)
			case inBrowserTagged:
				got, err = s.loginForTest(c.machineKey, alice, "tag:member")
			}

			require.NoError(t, err)
			require.Equal(t, id, got.ID())
			assert.Equal(t, tt.wantOff, got.KeyExpiryDisabled())
			require.Equal(t, tt.wantTime, got.Expiry().Valid())

			if tt.wantTime {
				assert.WithinDuration(
					t,
					time.Now().Add(s.cfg.Node.Expiry),
					got.Expiry().Get(),
					time.Minute,
				)
			}

			stored, err := s.db.GetNodeByID(id)
			require.NoError(t, err)
			assert.Equal(t, tt.wantTime, stored.Expiry != nil)
			assert.Equal(t, tt.wantOff, stored.KeyExpiryDisabled)
		})
	}
}

// TestLoginCutsTheAskedExpiry: a client that asks for an expiry with its login gets
// it if it is earlier than what the login gives by itself, else that, as recorded
// from Tailscale. While key expiry is off, a login has none by itself.
func TestLoginCutsTheAskedExpiry(t *testing.T) {
	const (
		day              = 24 * time.Hour
		byKey, inBrowser = "key", "browser"
		ends             = "browser, its token ends"
	)

	for _, login := range []string{byKey, inBrowser, ends} {
		for _, of := range []string{"new", "again", "again, expiry off", "tagged"} {
			for _, tt := range []struct{ configured, asked, want time.Duration }{
				{configured: 180 * day, asked: day, want: day},
				{configured: 180 * day, asked: 200 * day, want: 180 * day},
				{asked: 200 * day, want: 200 * day},
			} {
				t.Run(
					fmt.Sprintf("%s/%s/%s of %s", login, of, tt.asked, tt.configured),
					func(t *testing.T) {
						s, alice, _ := loginState(t)
						machine := key.NewMachine().Public()

						off := of == "again, expiry off" || of == "tagged"
						want := tt.want

						var (
							given *time.Time
							tags  []string
						)

						if login == ends {
							given = new(time.Now().Add(90 * day))
							want = min(tt.asked, 90*day)
						} else {
							s.cfg.Node.Expiry = tt.configured
						}

						if of != "new" {
							node, err := s.loginForTest(machine, alice)
							require.NoError(t, err)

							if off {
								want = tt.asked
								_, err = s.SetNodeKeyExpiryDisabled(node.ID(), true)
								require.NoError(t, err)
							}
						}

						if of == "tagged" {
							tags = []string{"tag:member"}
						}

						asked := time.Now().Add(tt.asked)
						hi := &tailcfg.Hostinfo{Hostname: "asker", RequestTags: tags}

						var (
							got types.NodeView
							err error
						)

						if login == byKey {
							var pak *types.PreAuthKeyNew

							pak, err = s.CreatePreAuthKey(
								alice.TypedID(),
								true,
								false,
								nil,
								nil,
							)
							require.NoError(t, err)

							got, err = s.HandleNodeFromPreAuthKey(
								tailcfg.RegisterRequest{
									Auth: &tailcfg.RegisterResponseAuth{
										AuthKey: pak.Key,
									},
									NodeKey:  key.NewNode().Public(),
									Hostinfo: hi,
									Expiry:   asked,
								},
								machine,
							)
						} else {
							id := types.MustAuthID()
							require.NoError(t, s.SetAuthCacheEntry(
								id,
								types.NewRegisterAuthRequest(&types.RegistrationData{
									MachineKey: machine,
									NodeKey:    key.NewNode().Public(),
									Hostname:   hi.Hostname,
									Hostinfo:   hi,
									Expiry:     &asked,
								}),
							))

							got, err = s.HandleNodeFromAuthPath(
								id,
								types.UserID(alice.ID),
								given,
								util.RegisterMethodOIDC,
							)
						}

						require.NoError(t, err)
						assert.Equal(t, off, got.KeyExpiryDisabled())
						assert.WithinDuration(
							t,
							time.Now().Add(want),
							got.Expiry().Get(),
							time.Minute,
						)

						row, err := s.db.GetNodeByID(got.ID())
						require.NoError(t, err)
						assert.True(t, got.Expiry().Get().Equal(*row.Expiry))
					},
				)
			}
		}
	}
}

// TestPAKClaimOfTaggedNodeKeepsEphemeral: a user's key taking an admin-tagged
// node back leaves it ephemeral, though the key is not. A
// claim the database rejects changes nothing.
func TestPAKClaimOfTaggedNodeKeepsEphemeral(t *testing.T) {
	s := newRetagTestState(t)
	user := s.CreateUserForTest("claim-user")

	k0, err := s.CreatePreAuthKey(user.TypedID(), true, true, nil, nil)
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, k0)
	_, err = s.SetPolicy([]byte(`{"tagOwners":{"tag:prod":["claim-user@"]}}`))
	require.NoError(t, err)
	_, err = s.SetNodeTags(c.node.ID(), []string{"tag:prod"})
	require.NoError(t, err)

	k, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	regReq := c.regReq
	regReq.Auth = &tailcfg.RegisterResponseAuth{AuthKey: k.Key}
	regReq.NodeKey = key.NewNode().Public()

	view, pak := c.lookup(t, k.Key)

	// Another registration consumes the key after the lookup read its row, so
	// the transaction's compare-and-set fails.
	err = s.db.Write(func(tx *gorm.DB) error {
		return db.UsePreAuthKey(tx, &types.PreAuthKey{ID: pak.ID})
	})
	require.NoError(t, err)

	_, err = c.reregister(view, pak, regReq)
	require.ErrorIs(t, err, types.PAKError("authkey already used"))

	node, ok := s.GetNodeByID(c.node.ID())
	require.True(t, ok)
	require.True(t, node.IsTagged(), "rollback keeps the node tagged")
	require.True(t, node.IsEphemeral(), "rollback keeps the flag")

	k2, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	regReq.Auth = &tailcfg.RegisterResponseAuth{AuthKey: k2.Key}
	_, err = s.HandleNodeFromPreAuthKey(regReq, c.machineKey)
	require.NoError(t, err)

	node, ok = s.GetNodeByID(c.node.ID())
	require.True(t, ok)
	require.False(t, node.IsTagged())
	require.True(t, node.IsEphemeral())

	row, err := s.db.GetNodeByID(c.node.ID())
	require.NoError(t, err)
	require.True(t, row.Ephemeral)
}

// TestAuthPathRenewsUsersTaggedNode: with two tagged nodes on one machine, a
// login renews the one its user may take, every time, not whichever the
// machine index happens to hold.
func TestAuthPathRenewsUsersTaggedNode(t *testing.T) {
	s, mk, n1 := registerTwoUsersOnOneMachine(t)

	_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":["u1@"],"tag:bar":["u2@"]}}`))
	require.NoError(t, err)

	var n2 types.NodeID

	for _, nv := range s.ListNodes().All() {
		if nv.ID() != n1 {
			n2 = nv.ID()
		}
	}

	u1, err := s.GetUserByName("u1")
	require.NoError(t, err)
	u2, err := s.GetUserByName("u2")
	require.NoError(t, err)

	nodes := []struct {
		id   types.NodeID
		user *types.User
		tag  string
	}{{n1, u1, "tag:foo"}, {n2, u2, "tag:bar"}}

	for _, n := range nodes {
		_, err := s.SetNodeTags(n.id, []string{n.tag})
		require.NoError(t, err)
	}

	for i := range 16 {
		n := nodes[i%2]

		authID := types.MustAuthID()
		require.NoError(
			t,
			s.SetAuthCacheEntry(
				authID,
				types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: mk,
					NodeKey:    key.NewNode().Public(),
					Hostname:   "multi",
					Hostinfo: &tailcfg.Hostinfo{
						Hostname:    "multi",
						RequestTags: []string{n.tag},
					},
				}),
			),
		)

		renewed, err := s.HandleNodeFromAuthPath(
			authID,
			types.UserID(n.user.ID),
			nil,
			util.RegisterMethodOIDC,
		)
		require.NoError(t, err)
		require.Equal(
			t,
			n.id,
			renewed.ID(),
			"login %d renews its user's node",
			i,
		)
		require.True(t, renewed.IsTagged())
	}

	assert.Equal(t, 2, s.ListNodes().Len())
}

// TestPAKRestartBesideKeyUsersNode: a client that starts under the node key of
// a node is that node, tagged or not, also when the auth key it sends would
// log its user in to an older node beside it. The key
// is not used and the older node is untouched.
func TestPAKRestartBesideKeyUsersNode(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("tagged=%t", tagged), func(t *testing.T) {
			s, mk, older := registerTwoUsersOnOneMachine(t)

			_, err := s.SetPolicy([]byte(`{"tagOwners":{"tag:foo":["u2@"]}}`))
			require.NoError(t, err)

			before, ok := s.GetNodeByID(older)
			require.True(t, ok)

			restarting := s.ListNodes().At(0)
			if restarting.ID() == older {
				restarting = s.ListNodes().At(1)
			}

			if tagged {
				restarting, err = s.SetNodeTags(restarting.ID(), []string{"tag:foo"})
				require.NoError(t, err)
			}

			pak, err := s.CreatePreAuthKey(
				new(types.UserID(before.UserID().Get())),
				false,
				false,
				nil,
				nil,
			)
			require.NoError(t, err)

			got, err := s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					NodeKey:  restarting.NodeKey(),
					Hostinfo: &tailcfg.Hostinfo{Hostname: "multi"},
				},
				mk,
			)
			require.NoError(t, err)
			assert.Equal(t, restarting.ID(), got.ID())
			assert.Equal(t, tagged, got.IsTagged())
			assert.Equal(t, restarting.UserID(), got.UserID())

			stored, err := s.GetPreAuthKeyByID(pak.ID)
			require.NoError(t, err)
			assert.False(t, stored.Used)

			after, ok := s.GetNodeByID(older)
			require.True(t, ok)
			assert.Equal(t, before.NodeKey(), after.NodeKey())
			assert.Equal(t, before.LastSeen(), after.LastSeen())
			assert.Equal(t, 2, s.ListNodes().Len())
		})
	}
}
