package state

import (
	"encoding/json"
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
	"github.com/juanfont/headscale/hscontrol/loginmodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

const loginPolicy = `{
	"groups": {"group:a": ["alice@"]},
	"tagOwners": {
		"tag:alice":  ["alice@"],
		"tag:bob":    ["bob@"],
		"tag:group":  ["group:a"],
		"tag:member": ["autogroup:member"],
		"tag:owned":  ["tag:alice"],
		"tag:none":   []
	}
}`

// loginState is a server with the policy above and the users it names.
func loginState(tb testing.TB) (*State, *types.User, *types.User) {
	tb.Helper()

	s := newRetagTestState(tb)
	alice, bob := s.CreateUserForTest("alice"), s.CreateUserForTest("bob")
	require.NoError(tb, s.UpdatePolicyManagerUsersForTest())

	_, err := s.SetPolicy([]byte(loginPolicy))
	require.NoError(tb, err)

	return s, alice, bob
}

func TestMayTake(t *testing.T) {
	s, alice, bob := loginState(t)

	const authKey, login = util.RegisterMethodAuthKey, util.RegisterMethodOIDC

	tagged := func(by *types.User, tags ...string) types.Node {
		n := types.Node{Tags: tags, RegisterMethod: login}
		if by != nil {
			n.CreatedByUserID = &by.ID
		}

		return n
	}
	withKey := func(n types.Node, k *types.JoinKey) types.Node {
		n.RegisterMethod, n.AuthKey = authKey, k

		return n
	}

	forTags := []string{"tag:none"}
	operators := withKey(tagged(nil, "tag:alice"), &types.JoinKey{Tags: forTags})

	tests := []struct {
		name string
		node types.Node
		// Who may take it.
		alice, operator bool
	}{
		{
			"R3 her own",
			types.Node{UserID: &alice.ID},
			true,
			false,
		},
		{
			"R3 another user's untagged",
			types.Node{UserID: &bob.ID},
			false,
			false,
		},
		{
			"R3 tagged, she logged it in, owns no tag",
			tagged(alice, "tag:bob"),
			true,
			false,
		},
		{
			"R3 a former user keeps no claim",
			tagged(bob, "tag:bob"),
			false,
			false,
		},
		{
			"R3 owns the only tag",
			tagged(bob, "tag:alice"),
			true,
			false,
		},
		{
			"R3 owns every tag",
			tagged(bob, "tag:alice", "tag:group", "tag:member"),
			true,
			false,
		},
		{
			"R3 owns all tags but one",
			tagged(bob, "tag:alice", "tag:none"),
			false,
			false,
		},
		{
			"R3 the first tag is not hers",
			tagged(bob, "tag:none", "tag:alice"),
			false,
			false,
		},
		{
			"7b a tag she owns owns the tag",
			tagged(bob, "tag:owned"),
			false,
			false,
		},
		{
			"a tag the policy dropped has no owner",
			tagged(bob, "tag:gone"),
			false,
			false,
		},
		{
			"R6 an OAuth client's, she owns the tag",
			withKey(
				tagged(nil, "tag:alice"),
				&types.JoinKey{Tags: forTags, CreatedByToken: true},
			),
			true,
			false,
		},
		{
			"R6 an OAuth client's, she does not",
			withKey(
				tagged(nil, "tag:none"),
				&types.JoinKey{Tags: forTags, CreatedByToken: true},
			),
			false,
			false,
		},
		{
			"the operator's, she owns the tag",
			operators,
			true,
			true,
		},
		{
			"the operator's, she does not",
			withKey(tagged(nil, "tag:none"), &types.JoinKey{Tags: forTags}),
			false,
			true,
		},
		{
			"the operator's until a user took it",
			withKey(tagged(bob, "tag:none"), &types.JoinKey{Tags: forTags}),
			false,
			false,
		},
		{
			"its key is gone, so is who it was for",
			withKey(tagged(nil, "tag:none"), nil),
			false,
			false,
		},
		{
			"a tagged node nobody is known for",
			tagged(nil, "tag:none"),
			false,
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node := tt.node.View()
			assert.Equal(
				t,
				tt.alice,
				mayTake(s.policyManager(), userActor(alice.View()), node),
				"alice",
			)
			assert.Equal(
				t,
				tt.operator,
				mayTake(s.policyManager(), loginActor{operator: true}, node),
				"operator",
			)
			assert.False(t, mayTake(s.policyManager(), loginActor{}, node), "nobody")
		})
	}

	_, err := s.SetPolicy([]byte(`{"tagOwners": {"tag:alice": ["bob@"]}}`))
	require.NoError(t, err)

	node := new(tagged(bob, "tag:alice"))
	assert.False(
		t,
		mayTake(s.policyManager(), userActor(alice.View()), node.View()),
		"R3 asks the policy of now",
	)
}

func TestKeyActor(t *testing.T) {
	alice, bob := uint(1), uint(2)
	tags := []string{"tag:a"}

	for _, tt := range []struct {
		name     string
		key      types.PreAuthKey
		user     uint
		operator bool
	}{
		{
			"R2 a user's key",
			types.PreAuthKey{UserID: &alice},
			alice,
			false,
		},
		{
			"R2 a user's key someone else made",
			types.PreAuthKey{UserID: &alice, CreatedByUserID: &bob},
			alice,
			false,
		},
		{
			"R2 a tagged key's maker",
			types.PreAuthKey{Tags: tags, CreatedByUserID: &alice},
			alice,
			false,
		},
		{
			"R2 a tagged key of the older APIs",
			types.PreAuthKey{Tags: tags, UserID: &alice},
			alice,
			false,
		},
		{
			"R6 an OAuth client's key",
			types.PreAuthKey{Tags: tags, CreatedByToken: true},
			0,
			false,
		},
		{
			"R6 an OAuth client's key, whoever made the client",
			types.PreAuthKey{Tags: tags, CreatedByToken: true, CreatedByUserID: &alice},
			0,
			false,
		},
		{
			"a tagged key without a maker",
			types.PreAuthKey{Tags: tags},
			0,
			true,
		},
		{
			"a key with neither",
			types.PreAuthKey{},
			0,
			false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			who := keyActor(&tt.key)
			assert.Equal(t, tt.operator, who.operator)
			require.Equal(t, tt.user != 0, who.user.Valid())

			if tt.user != 0 {
				assert.Equal(t, tt.user, who.user.ID())
			}
		})
	}
}

func loginNodeAddr(id types.NodeID) *netip.Addr {
	//nolint:gosec // test node IDs are small
	return new(netip.AddrFrom4([4]byte{100, 100, byte(id >> 8), byte(id)}))
}

// loginNodes puts nodes on one machine, as rows an older release left.
func loginNodes(s *State, nodes ...types.Node) key.MachinePublic {
	mk := key.NewMachine().Public()

	for _, n := range nodes {
		n.MachineKey, n.NodeKey = mk, key.NewNode().Public()
		n.Hostname = fmt.Sprintf("n%d", n.ID)
		n.IPv4 = loginNodeAddr(n.ID)
		s.PutNodeInStoreForTest(n)
	}

	return mk
}

// TestNodeForLoginTakesOldest is rules R1 and R4: of every node that
// qualifies the lowest ID, compared as a number, whatever makes it qualify.
func TestNodeForLoginTakesOldest(t *testing.T) {
	s, alice, bob := loginState(t)

	own := func(id types.NodeID) types.Node { return types.Node{ID: id, UserID: &alice.ID} }
	held := func(id types.NodeID) types.Node {
		return types.Node{ID: id, Tags: []string{"tag:alice"}, CreatedByUserID: &bob.ID}
	}
	other := func(id types.NodeID) types.Node { return types.Node{ID: id, UserID: &bob.ID} }
	expired := func(n types.Node) types.Node {
		n.Expiry = new(time.Now().Add(-time.Hour))

		return n
	}

	for _, tt := range []struct {
		name  string
		nodes []types.Node
		want  types.NodeID
	}{
		{
			"none",
			nil,
			0,
		},
		{
			"none of hers",
			[]types.Node{other(201)},
			0,
		},
		{
			"a number, not a text",
			[]types.Node{own(1000), own(999)},
			999,
		},
		{
			"tagged before untagged",
			[]types.Node{own(303), held(302)},
			302,
		},
		{
			"untagged before tagged",
			[]types.Node{held(403), own(402)},
			402,
		},
		{
			"two untagged of one user",
			[]types.Node{own(503), own(502)},
			502,
		},
		{
			"not another's older one",
			[]types.Node{other(601), own(602), held(603)},
			602,
		},
		{
			"expired before live",
			[]types.Node{expired(own(701)), own(702)},
			701,
		},
		{
			"expired behind another's",
			[]types.Node{other(801), expired(own(802))},
			802,
		},
		{
			"expired between another's and a live one",
			[]types.Node{other(901), expired(own(902)), own(903)},
			902,
		},
		{
			"expired and tagged",
			[]types.Node{other(1101), expired(held(1102)), own(1103)},
			1102,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mk := loginNodes(s, tt.nodes...)

			got, ok := s.LoginNode(mk, alice.View())
			require.Equal(t, tt.want != 0, ok)

			if ok {
				assert.Equal(t, tt.want, got.ID())
			}
		})
	}
}

// TestNodeForLoginAfterDelete: a deleted node is no candidate, so the next
// oldest is taken.
func TestNodeForLoginAfterDelete(t *testing.T) {
	s, alice, _ := loginState(t)
	mk := key.NewMachine().Public()

	oldest, err := s.loginForTest(mk, alice)
	require.NoError(t, err)

	next := s.PutNodeInStoreForTest(types.Node{
		ID:         oldest.ID() + 1,
		UserID:     &alice.ID,
		MachineKey: mk,
		NodeKey:    key.NewNode().Public(),
		Hostname:   "next",
		IPv4:       loginNodeAddr(oldest.ID() + 1),
	})

	got, ok := s.LoginNode(mk, alice.View())
	require.True(t, ok)
	require.Equal(t, oldest.ID(), got.ID())

	err = s.DeleteNode(oldest)
	require.NoError(t, err)

	got, ok = s.LoginNode(mk, alice.View())
	require.True(t, ok)
	assert.Equal(t, next.ID(), got.ID())
}

// TestMayTakeAfterRename: tagOwners names users, so a rename takes a tag from
// one user and can give it to another.
func TestMayTakeAfterRename(t *testing.T) {
	s, alice, bob := loginState(t)
	mk := loginNodes(s, types.Node{ID: 1, Tags: []string{"tag:alice", "tag:group"}})

	takes := func(user *types.User) bool {
		_, ok := s.LoginNode(mk, user.View())

		return ok
	}

	require.True(t, takes(alice))
	require.False(t, takes(bob))

	_, err := s.RenameUser(types.UserID(alice.ID), "carol")
	require.NoError(t, err)
	assert.False(t, takes(alice))

	_, err = s.RenameUser(types.UserID(bob.ID), "alice")
	require.NoError(t, err)
	assert.True(t, takes(bob))
}

// TestNodeForLoginEveryTriple holds the choice to the reference for every one,
// two and three nodes a machine can hold, in every order.
func TestNodeForLoginEveryTriple(t *testing.T) {
	s, alice, bob := loginState(t)

	w := loginmodel.NewWorld()
	policy := map[string]map[string][]string{"groups": {}, "tagOwners": {}}

	for group := range w.Groups {
		policy["groups"][group] = []string{"alice@"}
	}

	for tag, owners := range w.Owners {
		policy["tagOwners"][tag] = []string{}

		for _, owner := range owners {
			if !strings.Contains(owner, ":") {
				owner += "@"
			}

			policy["tagOwners"][tag] = append(policy["tagOwners"][tag], owner)
		}
	}

	text, err := json.Marshal(policy)
	require.NoError(t, err)
	_, err = s.SetPolicy(text)
	require.NoError(t, err)

	users := map[loginmodel.Who]*uint{
		loginmodel.Alice: &alice.ID,
		loginmodel.Bob:   &bob.ID,
	}

	var (
		nodes    types.Nodes
		machines []key.MachinePublic
	)

	var (
		last   loginmodel.Cell
		worlds []*loginmodel.World
	)

	for c := range loginmodel.Cells([]int{0, 0, 0, 0}) {
		if len(machines) > 0 && last.SameMachine(c) {
			continue
		}

		last = c
		mk := key.NewMachine().Public()
		machines = append(machines, mk)

		world := *w
		world.Nodes = map[int]*loginmodel.Node{}
		worlds = append(worlds, &world)

		for _, n := range c.States() {
			row := &types.Node{
				ID: types.NodeID(
					len(nodes) + 1,
				),
				MachineKey:      mk,
				NodeKey:         key.NewNode().Public(),
				IPv4:            loginNodeAddr(types.NodeID(len(nodes) + 1)),
				Tags:            n.Tags,
				CreatedByUserID: users[n.User],
				RegisterMethod:  util.RegisterMethodAuthKey,
				AuthKey: &types.JoinKey{
					Tags: []string{"tag:any"}, CreatedByToken: n.User == loginmodel.OAuth,
				},
			}

			if len(n.Tags) == 0 {
				row.UserID = users[n.User]
			}

			nodes = append(nodes, row)

			id := len(nodes)
			world.Nodes[id] = &loginmodel.Node{ID: id, User: n.User, Tags: n.Tags}
		}
	}

	snap := newTestWorldFromPointers(t, nodes).snapshot()

	for i, mk := range machines {
		for who, actor := range map[loginmodel.Who]loginActor{
			loginmodel.Alice:    userActor(alice.View()),
			loginmodel.Bob:      userActor(bob.View()),
			loginmodel.OAuth:    {},
			loginmodel.Operator: {operator: true},
		} {
			w := worlds[i]
			want := w.Choose(0, who)
			got, ok := nodeForLogin(snap, s.policyManager(), mk, actor)

			require.Equal(t, want != nil, ok, "%s on %s", who, w)

			if want != nil {
				require.EqualValues(t, want.ID, got.ID(), "%s on %s", who, w)
			}
		}
	}

	t.Logf("%d machines, %d nodes", len(machines), len(nodes))
}

// TestNodeForKeyRestart is rule R8, and that a node key of another machine
// proves nothing.
func TestNodeForKeyRestart(t *testing.T) {
	s, alice, bob := loginState(t)
	mk := loginNodes(
		s,
		types.Node{ID: 701, UserID: &alice.ID},
		types.Node{ID: 702, UserID: &bob.ID},
	)
	elsewhere := loginNodes(
		s,
		types.Node{ID: 703, UserID: &alice.ID},
	)
	pak := &types.PreAuthKey{UserID: &alice.ID}

	bobs, ok := s.GetNodeByID(702)
	require.True(t, ok)

	got, ok := s.nodeForKey(mk, pak, bobs.NodeKey())
	require.True(t, ok)
	assert.Equal(t, types.NodeID(702), got.ID(), "the node its key names")

	got, ok = s.nodeForKey(mk, pak, key.NewNode().Public())
	require.True(t, ok)
	assert.Equal(t, types.NodeID(701), got.ID())

	got, ok = s.nodeForKey(elsewhere, pak, bobs.NodeKey())
	require.True(t, ok)
	assert.Equal(t, types.NodeID(703), got.ID())
}

// TestOldNodeKeyChoosesNothing is rule R7: a login that replaces the key of the
// user's newer node still takes the older one, and one that replaces another
// user's node takes neither.
func TestOldNodeKeyChoosesNothing(t *testing.T) {
	s, alice, bob := loginState(t)
	mk := key.NewMachine().Public()

	login := func(user *types.User, old key.NodePublic) types.NodeView {
		t.Helper()

		pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		nv, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:       &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				NodeKey:    key.NewNode().Public(),
				OldNodeKey: old,
				Hostinfo:   &tailcfg.Hostinfo{Hostname: "login"},
			},
			mk,
		)
		require.NoError(t, err)

		return nv
	}

	bobs, err := s.loginForTest(mk, bob, "tag:bob")
	require.NoError(t, err)

	alices := login(alice, bobs.NodeKey())
	require.NotEqual(t, bobs.ID(), alices.ID())

	// Hers too now, and the older.
	_, err = s.SetNodeTags(bobs.ID(), []string{"tag:alice"})
	require.NoError(t, err)
	assert.Equal(t, bobs.ID(), login(alice, alices.NodeKey()).ID())
}

// TestDeletedNodeKeyIsForgotten is rule R9: the node key of a deleted node logs
// in like any new one, to a new node.
func TestDeletedNodeKeyIsForgotten(t *testing.T) {
	s, alice, _ := loginState(t)
	pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, pak)
	err = s.DeleteNode(c.node)
	require.NoError(t, err)

	got, err := s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
	require.NoError(t, err)
	assert.NotEqual(t, c.node.ID(), got.ID())
	assert.Equal(t, c.node.NodeKey(), got.NodeKey())
}

func (s *State) loginForTest(
	mk key.MachinePublic,
	user *types.User,
	tags ...string,
) (types.NodeView, error) {
	authID := types.MustAuthID()

	err := s.SetAuthCacheEntry(
		authID,
		types.NewRegisterAuthRequest(&types.RegistrationData{
			MachineKey: mk,
			NodeKey:    key.NewNode().Public(),
			Hostname:   "login",
			Hostinfo:   &tailcfg.Hostinfo{Hostname: "login", RequestTags: tags},
		}),
	)
	if err != nil {
		return types.NodeView{}, err
	}

	nv, err := s.HandleNodeFromAuthPath(
		authID,
		types.UserID(user.ID),
		nil,
		util.RegisterMethodOIDC,
	)

	return nv, err
}

func (s *State) keyLoginForTest(
	mk key.MachinePublic,
	authKey string,
	tags ...string,
) (types.NodeView, error) {
	nv, err := s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: authKey},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "login", RequestTags: tags},
		},
		mk,
	)

	return nv, err
}

// TestRefusedLoginChangesNothing: a login that is refused leaves the node it
// would have taken as it was, node key and all, and makes none.
func TestRefusedLoginChangesNothing(t *testing.T) {
	for _, tt := range []struct {
		name  string
		login func(*testing.T, *State, *types.User, key.MachinePublic) error
		want  error
	}{
		{
			"browser, a tag of another's",
			func(_ *testing.T, s *State, alice *types.User, mk key.MachinePublic) error {
				_, err := s.loginForTest(mk, alice, "tag:alice", "tag:bob")

				return err
			},
			ErrRequestedTagsInvalidOrNotPermitted,
		},
		{
			"key, a tag of another's",
			func(t *testing.T, s *State, alice *types.User, mk key.MachinePublic) error {
				t.Helper()

				pak, err := s.CreatePreAuthKey(alice.TypedID(), false, false, nil, nil)
				require.NoError(t, err)

				_, err = s.keyLoginForTest(mk, pak.Key, "tag:bob")

				stored, readErr := s.GetPreAuthKeyByID(pak.ID)
				require.NoError(t, readErr)
				assert.False(t, stored.Used, "nor is the key spent")

				return err
			},
			ErrRequestedTagsInvalidOrNotPermitted,
		},
		{
			"key, expired",
			func(t *testing.T, s *State, alice *types.User, mk key.MachinePublic) error {
				t.Helper()

				past := time.Now().Add(-time.Hour)
				pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, &past, nil)
				require.NoError(t, err)

				_, err = s.keyLoginForTest(mk, pak.Key)

				return err
			},
			types.PAKError("authkey expired"),
		},
	} {
		for _, tags := range [][]string{nil, {"tag:alice"}} {
			t.Run(fmt.Sprintf("%s/%v", tt.name, tags), func(t *testing.T) {
				s, alice, _ := loginState(t)
				mk := key.NewMachine().Public()

				before, err := s.loginForTest(mk, alice, tags...)
				require.NoError(t, err)

				row, err := s.db.GetNodeByID(before.ID())
				require.NoError(t, err)

				require.ErrorIs(t, tt.login(t, s, alice, mk), tt.want)

				after, ok := s.GetNodeByID(before.ID())
				require.True(t, ok)
				assert.Equal(t, before.AsStruct(), after.AsStruct())

				rowAfter, err := s.db.GetNodeByID(before.ID())
				require.NoError(t, err)
				assert.Equal(t, row, rowAfter)

				assert.Equal(t, 1, s.ListNodes().Len())
			})
		}
	}
}

// TestLoginRefusedWhenNodeChanged: a tag change that lands between the choice
// and the write takes the node away from the login, which then writes
// nothing and spends no key.
func TestLoginRefusedWhenNodeChanged(t *testing.T) {
	s, alice, bob := loginState(t)
	mk := key.NewMachine().Public()

	_, err := s.loginForTest(mk, bob, "tag:bob")
	require.NoError(t, err)

	node, err := s.SetNodeTags(
		s.GetNodesByMachineKey(mk)[0].ID(),
		[]string{"tag:alice"},
	)
	require.NoError(t, err)

	made, err := s.CreatePreAuthKey(alice.TypedID(), false, false, nil, nil)
	require.NoError(t, err)
	pak, err := s.GetPreAuthKeyByID(made.ID)
	require.NoError(t, err)

	chosen, ok := s.nodeForKey(mk, pak, key.NewNode().Public())
	require.True(t, ok)
	require.Equal(t, node.ID(), chosen.ID())

	before, err := s.SetNodeTags(node.ID(), []string{"tag:none"})
	require.NoError(t, err)

	hi := &tailcfg.Hostinfo{Hostname: "late"}
	_, _, err = s.reregisterNodeWithPAK(
		chosen,
		pak,
		nil,
		tailcfg.RegisterRequest{NodeKey: key.NewNode().Public(), Hostinfo: hi},
		mk,
		hi.Hostname,
		hi,
	)
	require.ErrorIs(t, err, ErrLoginNodeChanged)

	_, err = s.applyAuthNodeUpdate(authNodeUpdateParams{
		ExistingNode: chosen,
		RegData: &types.RegistrationData{
			MachineKey: mk,
			NodeKey:    key.NewNode().Public(),
		},
		Hostname:       "late",
		User:           alice,
		RegisterMethod: util.RegisterMethodOIDC,
	})
	require.ErrorIs(t, err, ErrLoginNodeChanged)

	after, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.Equal(t, before.AsStruct(), after.AsStruct())

	pak, err = s.GetPreAuthKeyByID(made.ID)
	require.NoError(t, err)
	assert.False(t, pak.Used)
}

// TestLoginChoosesAgain: a node retagged between a login's choice and its write
// is no longer the login's: it ends as if it came after, with a new node.
func TestLoginChoosesAgain(t *testing.T) {
	for _, by := range []string{"browser", "key"} {
		t.Run(by, func(t *testing.T) {
			s, alice, bob := loginState(t)
			mk := key.NewMachine().Public()

			old, err := s.loginForTest(mk, alice)
			require.NoError(t, err)

			pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			unlock := s.rows.lock(old.ID())
			free := sync.OnceFunc(unlock)
			t.Cleanup(free)

			type result struct {
				node types.NodeView
				err  error
			}

			login := make(chan result, 1)

			go func() {
				var r result
				if by == "browser" {
					r.node, r.err = s.loginForTest(mk, alice)
				} else {
					r.node, r.err = s.keyLoginForTest(mk, pak.Key)
				}

				login <- r
			}()

			// The login has chosen the node and waits for its row.
			waitParked(t, "(*rowLocks[...]).lock(", "takeOver")

			_, ok := s.world.UpdateNode(old.ID(), func(n *types.Node) {
				n.Tags, n.UserID, n.User = []string{"tag:bob"}, nil, nil
				n.CreatedByUserID = &bob.ID
			})
			require.True(t, ok)
			free()

			got := <-login
			require.NoError(t, got.err)
			assert.NotEqual(t, old.ID(), got.node.ID())

			kept, ok := s.GetNodeByID(old.ID())
			require.True(t, ok)
			assert.Equal(t, old.NodeKey(), kept.NodeKey())
		})
	}
}

// TestLoginDecidesOnNodeItReplaces: a tag change that lands between the choice
// and the write makes the login one of a tagged node, whose key no longer says
// who logged it in.
func TestLoginDecidesOnNodeItReplaces(t *testing.T) {
	s, alice, _ := loginState(t)

	pak, err := s.CreatePreAuthKey(alice.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, pak)
	_, err = s.SetNodeTags(c.node.ID(), []string{"tag:none"})
	require.NoError(t, err)

	got, err := s.applyAuthNodeUpdate(authNodeUpdateParams{
		ExistingNode: c.node, // untagged still
		RegData: &types.RegistrationData{
			MachineKey: c.machineKey,
			NodeKey:    key.NewNode().Public(),
		},
		Hostname:       "login",
		User:           alice,
		RegisterMethod: util.RegisterMethodOIDC,
	})
	require.NoError(t, err)
	assert.False(t, got.IsTagged())
	assert.Equal(t, util.RegisterMethodOIDC, got.RegisterMethod())
}

// TestParallelLoginsOnOneMachine: logins at once on one machine make one node
// for each user, and never take the other's.
func TestParallelLoginsOnOneMachine(t *testing.T) {
	s, alice, bob := loginState(t)
	users := []*types.User{alice, bob}
	keys := map[uint]string{}

	for _, user := range users {
		pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		keys[user.ID] = pak.Key
	}

	for range 10 {
		mk := key.NewMachine().Public()

		var wg sync.WaitGroup

		for i := range 8 {
			user := users[i%2]

			wg.Go(func() {
				var err error

				if i < 4 {
					_, err = s.keyLoginForTest(mk, keys[user.ID])
				} else {
					_, err = s.loginForTest(mk, user)
				}

				assert.NoError(t, err)
			})
		}

		wg.Wait()

		owners := map[uint]int{}
		for _, n := range s.GetNodesByMachineKey(mk) {
			owners[n.UserID().Get()]++
		}

		require.Equal(t, map[uint]int{alice.ID: 1, bob.ID: 1}, owners)
	}
}

// TestTaggedNodeKeepsLoginUser: a tag change by an admin leaves the user the
// right to log the node in, after a restart and for a node older than the
// record too; a takeover ends it.
func TestTaggedNodeKeepsLoginUser(t *testing.T) {
	for _, tt := range []struct{ older, byKey bool }{{false, false}, {true, false}, {false, true}} {
		t.Run(fmt.Sprintf("older=%t/by key=%t", tt.older, tt.byKey), func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.db")
			s, err := NewState(t.Context(), cfg)
			require.NoError(t, err)

			alice, bob := s.CreateUserForTest("alice"), s.CreateUserForTest("bob")
			require.NoError(t, s.UpdatePolicyManagerUsersForTest())
			_, err = s.SetPolicy([]byte(loginPolicy))
			require.NoError(t, err)

			mk := key.NewMachine().Public()
			node, err := s.loginForTest(mk, alice)
			require.NoError(t, err)

			if tt.older {
				s.world.UpdateNode(
					node.ID(),
					func(n *types.Node) { n.CreatedByUserID = nil },
				)
				require.NoError(
					t,
					s.db.DB.Model(&types.Node{}).Where("id = ?", node.ID()).
						Update("created_by_user_id", nil).Error,
				)
			}

			_, err = s.SetNodeTags(node.ID(), []string{"tag:bob"})
			require.NoError(t, err)
			require.NoError(t, s.Close())

			s, err = NewState(t.Context(), cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Close() })

			_, err = s.SetPolicy([]byte(loginPolicy))
			require.NoError(t, err)

			got, ok := s.LoginNode(mk, alice.View())
			require.True(t, ok)
			assert.Equal(t, node.ID(), got.ID())

			var taken types.NodeView

			if tt.byKey {
				pak, err := s.CreatePreAuthKey(
					bob.TypedID(),
					false,
					false,
					nil,
					[]string{"tag:bob"},
				)
				require.NoError(t, err)

				taken, err = s.keyLoginForTest(mk, pak.Key)
				require.NoError(t, err)
			} else {
				taken, err = s.loginForTest(mk, bob, "tag:bob")
				require.NoError(t, err)
			}

			require.Equal(t, node.ID(), taken.ID(), "bob owns its tag")

			_, ok = s.LoginNode(mk, alice.View())
			assert.False(t, ok, "it is bob's now")
		})
	}
}

// TestLoginAfterUserDeleted: the tagged node of a deleted user is nobody's to
// take by having logged it in; an owner of its tags still may.
func TestLoginAfterUserDeleted(t *testing.T) {
	s, alice, bob := loginState(t)
	mk := key.NewMachine().Public()

	_, made, err := s.CreateAuthKeyIf(
		db.NewPreAuthKey{Tags: []string{"tag:none"}, CreatedBy: alice.TypedID()},
		func(TagPolicy) error { return nil },
	)
	require.NoError(t, err)

	node, err := s.keyLoginForTest(mk, made.Key)
	require.NoError(t, err)

	_, err = s.SetPolicy([]byte(`{"tagOwners": {"tag:none": [], "tag:bob": ["bob@"]}}`))
	require.NoError(t, err)
	_, err = s.DeleteUserIf(types.UserID(alice.ID), false, false, "")
	require.NoError(t, err)

	_, ok := s.LoginNode(mk, bob.View())
	assert.False(t, ok)

	_, err = s.SetNodeTags(node.ID(), []string{"tag:bob"})
	require.NoError(t, err)

	got, ok := s.LoginNode(mk, bob.View())
	require.True(t, ok, "the owner of its tags still may")
	assert.Equal(t, node.ID(), got.ID())
}

// TestStartWithSameKeyKeepsNode: a container that keeps its state and sends
// the same auth key on every start stays its node, spent, expired or revoked
// key alike.
func TestStartWithSameKeyKeepsNode(t *testing.T) {
	past := time.Now().Add(-time.Hour)

	for _, end := range []string{"used", "expired", "revoked"} {
		for _, tags := range [][]string{nil, {"tag:none"}} {
			for _, byToken := range []bool{false, true} {
				if byToken && tags == nil {
					continue
				}

				t.Run(
					fmt.Sprintf("%s/tags=%v/oauth=%t", end, tags, byToken),
					func(t *testing.T) {
						s, alice, _ := loginState(t)
						k := db.NewPreAuthKey{Tags: tags, ByToken: byToken}

						if tags == nil {
							k.User = alice.TypedID()
						}

						_, made, err := s.CreateAuthKeyIf(
							k,
							func(TagPolicy) error { return nil },
						)
						require.NoError(t, err)

						c := registerForPAKRereg(t, s, made)

						switch end {
						case "expired":
							require.NoError(t, s.db.DB.Model(&types.JoinKey{}).
								Where("id = ?", made.ID).Update("expiration", past).Error)
						case "revoked":
							require.NoError(t, s.RevokePreAuthKey(made.ID))
						}

						got, err := s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
						require.NoError(t, err)
						assert.Equal(t, c.node.ID(), got.ID())
						assert.Equal(t, 1, s.ListNodes().Len())
					},
				)
			}
		}
	}
}

// TestLoginWhileItsUserIsDeleted: a deletion whose COMMIT got no answer is stored while a
// login of the user reads its key. The key is gone with the user.
func TestLoginWhileItsUserIsDeleted(t *testing.T) {
	s, alice, _ := loginState(t)
	mk := key.NewMachine().Public()

	node, err := s.loginForTest(mk, alice)
	require.NoError(t, err)
	_, err = s.SetNodeTags(node.ID(), []string{"tag:alice"})
	require.NoError(t, err)

	pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	var deleted atomic.Bool

	require.NoError(t, s.db.DB.Callback().Query().Before("gorm:query").Register(
		"user deleted",
		func(tx *gorm.DB) {
			if tx.Statement.Table != "users" || deleted.Swap(true) {
				return
			}

			assert.NoError(t, s.db.Write(func(tx *gorm.DB) error {
				c, err := db.LockUserContents(tx, types.UserID(alice.ID))
				if err != nil {
					return err
				}

				return db.DestroyUserContents(tx, c)
			}))
		},
	))

	_, err = s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  key.NewNode().Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
		},
		mk,
	)
	require.ErrorIs(t, err, db.ErrPreAuthKeyNotFound)

	got, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.True(t, got.IsTagged(), "the refused login takes nothing")
}

// TestLogoutWaitsForLogin: a logout under the old node key that meets a login
// of its machine under a new one does not log the new one out.
func TestLogoutWaitsForLogin(t *testing.T) {
	s, alice, _ := loginState(t)
	mk := key.NewMachine().Public()

	old, err := s.loginForTest(mk, alice)
	require.NoError(t, err)

	unlock := s.lockRegistration(mk)
	logout := make(chan error, 1)

	go func() {
		_, err := s.LogoutNode(old, new(time.Now()))
		logout <- err
	}()

	require.Never(
		t,
		func() bool { return len(logout) > 0 },
		50*time.Millisecond,
		time.Millisecond,
	)

	// What a login under the lock writes.
	_, ok := s.world.UpdateNode(old.ID(), func(n *types.Node) {
		n.NodeKey = key.NewNode().Public()
	})
	require.True(t, ok)
	unlock()

	require.ErrorIs(t, <-logout, ErrNodeKeyNotCurrent)

	node, ok := s.GetNodeByID(old.ID())
	require.True(t, ok)
	assert.False(t, node.IsExpired())
}

// TestLoginDuringDelete: a login that comes while the node it would take over
// is being deleted adds a new one, as after the delete. The delete is held
// where the row is gone and the graph still has the node.
func TestLoginDuringDelete(t *testing.T) {
	for _, how := range []string{"DeleteNode", "DeleteNodeIf"} {
		for _, by := range []string{"browser", "key"} {
			t.Run(how+"/"+by, func(t *testing.T) {
				s, alice, _ := loginState(t)
				mk := key.NewMachine().Public()

				old, err := s.loginForTest(mk, alice)
				require.NoError(t, err)

				pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, nil)
				require.NoError(t, err)

				held, release := make(chan struct{}), make(chan struct{})
				letGo := sync.OnceFunc(func() { close(release) })

				t.Cleanup(letGo)

				go s.world.update(func(*nodeEdit) {
					select {
					case <-held:
					default:
						close(held)
					}

					<-release
				})

				<-held

				deleted := make(chan error, 1)

				go func() {
					var err error
					if how == "DeleteNode" {
						err = s.DeleteNode(old)
					} else {
						err = s.DeleteNodeIf(old.ID(), "")
					}

					deleted <- err
				}()

				waitParkedOnWriter(t, how)

				_, err = s.db.GetNodeByID(old.ID())
				require.ErrorIs(t, err, gorm.ErrRecordNotFound)

				_, ok := s.GetNodeByID(old.ID())
				require.True(t, ok)

				type result struct {
					node types.NodeView
					err  error
				}

				login := make(chan result, 1)

				go func() {
					var r result
					if by == "browser" {
						r.node, r.err = s.loginForTest(mk, alice)
					} else {
						r.node, r.err = s.keyLoginForTest(mk, pak.Key)
					}

					login <- r
				}()

				// Long enough for a login that does not wait to give up.
				time.AfterFunc(50*time.Millisecond, letGo)
				require.NoError(t, <-deleted)

				got := <-login
				require.NoError(t, got.err)
				assert.NotEqual(t, old.ID(), got.node.ID())

				_, ok = s.GetNodeByID(old.ID())
				assert.False(t, ok)

				_, err = s.db.GetNodeByID(old.ID())
				assert.ErrorIs(t, err, gorm.ErrRecordNotFound, "nor is its row back")
			})
		}
	}
}

// TestExpiredNodeKeyReturnsItsNode: the refusal of an expired node key comes
// with the node it was decided on, so its answer needs no second look, by when
// a delete may have taken the node.
func TestExpiredNodeKeyReturnsItsNode(t *testing.T) {
	s, alice, _ := loginState(t)
	pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, pak)
	view, stored := c.lookup(t, pak.Key)
	_, err = s.ExpireNodeAt(c.node.ID(), time.Now().Add(-time.Hour))
	require.NoError(t, err)

	refused := func(node types.NodeView, err error) {
		t.Helper()
		require.ErrorIs(t, err, ErrNodeKeyExpired)
		require.True(t, node.Valid())
		assert.Equal(t, c.node.ID(), node.ID())
		assert.True(t, node.Approved())
	}

	node, err := s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
	refused(node, err)

	// The write decides too, for a node that expires after the lookup.
	refused(c.reregister(view, stored, c.regReq))
}

// TestLoginOfAGoneRow: between a delete's row and its graph write a login still
// finds the node. It must not write the row anew, which the next start would
// load, nor wait for the delete: it adds a node, as after it.
func TestLoginOfAGoneRow(t *testing.T) {
	for _, by := range []string{"browser", "key"} {
		t.Run(by, func(t *testing.T) {
			s, alice, _ := loginState(t)
			mk := key.NewMachine().Public()

			old, err := s.loginForTest(mk, alice)
			require.NoError(t, err)

			require.NoError(t, s.deleteNodeRow(old))

			_, ok := s.GetNodeByID(old.ID())
			require.True(t, ok, "precondition: the graph still has it")

			var got types.NodeView

			if by == "browser" {
				got, err = s.loginForTest(mk, alice)
			} else {
				pak, kerr := s.CreatePreAuthKey(alice.TypedID(), false, false, nil, nil)
				require.NoError(t, kerr)

				got, err = s.keyLoginForTest(mk, pak.Key)
			}

			require.NoError(t, err)
			require.NotEqual(t, old.ID(), got.ID())

			// The delete goes on where it was.
			s.removeNode(old.ID())

			_, err = s.db.GetNodeByID(old.ID())
			require.ErrorIs(t, err, gorm.ErrRecordNotFound)

			_, ok = s.GetNodeByID(old.ID())
			assert.False(t, ok)

			_, err = s.db.GetNodeByID(got.ID())
			require.NoError(t, err)

			_, ok = s.GetNodeByID(got.ID())
			assert.True(t, ok)
			assert.NotEqual(t, old.IPv4(), got.IPv4())
		})
	}
}

// TestBrowserLoginAskingForTagsTurnsKeyExpiryOff pins what no recording of
// Tailscale answers: a tagged node with key expiry on, taken over by a browser
// login that asks for tags. It is held to what an auth key does there, as
// browser and key agree wherever both were seen.
func TestBrowserLoginAskingForTagsTurnsKeyExpiryOff(t *testing.T) {
	s, alice, _ := loginState(t)
	s.cfg.Node.Expiry = 24 * time.Hour
	mk := key.NewMachine().Public()

	node, err := s.loginForTest(mk, alice, "tag:alice")
	require.NoError(t, err)
	_, err = s.SetNodeKeyExpiryDisabled(node.ID(), false)
	require.NoError(t, err)

	got, err := s.loginForTest(mk, alice, "tag:member")
	require.NoError(t, err)
	require.Equal(t, node.ID(), got.ID())
	assert.Equal(t, []string{"tag:member"}, got.Tags().AsSlice())
	assert.True(t, got.KeyExpiryDisabled())
	assert.WithinDuration(
		t,
		time.Now().Add(s.cfg.Node.Expiry),
		got.Expiry().Get(),
		time.Minute,
	)
}

// TestTakeoverKeepsTheRest: a login that takes a node over keeps its addresses,
// name and approved routes, and leaves the other nodes of the machine as they
// are, those the user could have taken too (rules R4, R5 and R12).
func TestTakeoverKeepsTheRest(t *testing.T) {
	for _, tt := range []struct {
		by string
		// The tags of the node before the login, and those the login asks for.
		had, asks []string
	}{
		{"browser", nil, nil},
		{"browser", nil, []string{"tag:member"}},
		{"browser", []string{"tag:alice"}, nil},
		{"browser", []string{"tag:alice"}, []string{"tag:member"}},
		{"key", nil, nil},
		{"key", nil, []string{"tag:member"}},
		{"key", []string{"tag:alice"}, nil},
		{"key", []string{"tag:alice"}, []string{"tag:member"}},
	} {
		t.Run(fmt.Sprintf("%s/%v to %v", tt.by, tt.had, tt.asks), func(t *testing.T) {
			s, alice, bob := loginState(t)
			mk := key.NewMachine().Public()

			// Logged in on a machine each, then put on one.
			add := func(user *types.User, tags ...string) types.NodeID {
				t.Helper()

				nv, err := s.loginForTest(key.NewMachine().Public(), user, tags...)
				require.NoError(t, err)

				_, ok := s.world.UpdateNode(nv.ID(), func(n *types.Node) {
					n.MachineKey = mk
				})
				require.True(t, ok)
				require.NoError(t, s.db.DB.Model(&types.Node{ID: nv.ID()}).
					Select("MachineKey").Updates(&types.Node{MachineKey: mk}).Error)

				return nv.ID()
			}
			look := func(id types.NodeID) (*types.Node, *types.Node) {
				t.Helper()

				nv, ok := s.GetNodeByID(id)
				require.True(t, ok)

				row, err := s.db.GetNodeByID(id)
				require.NoError(t, err)

				return nv.AsStruct(), row
			}

			taken := add(alice, tt.had...)
			others := []types.NodeID{
				add(alice), add(alice, "tag:alice"), add(bob), add(bob, "tag:bob"),
			}

			_, err := s.RenameNode(taken, "chosen")
			require.NoError(t, err)

			routes := types.Prefixes{netip.MustParsePrefix("10.1.0.0/24")}
			_, err = s.SetApprovedRoutes(taken, routes)
			require.NoError(t, err)

			before, _ := look(taken)

			type both struct{ node, row *types.Node }

			was := make([]both, len(others))
			for i, id := range others {
				was[i].node, was[i].row = look(id)
			}

			var got types.NodeView

			if tt.by == "browser" {
				got, err = s.loginForTest(mk, alice, tt.asks...)
			} else {
				pak, kerr := s.CreatePreAuthKey(alice.TypedID(), false, false, nil, nil)
				require.NoError(t, kerr)

				got, err = s.keyLoginForTest(mk, pak.Key, tt.asks...)
			}

			require.NoError(t, err)
			require.Equal(t, taken, got.ID())
			require.NotEqual(t, before.NodeKey, got.NodeKey())
			require.ElementsMatch(t, tt.asks, got.Tags().AsSlice())

			node, row := look(taken)
			for _, n := range []*types.Node{node, row} {
				assert.Equal(t, "chosen", n.GivenName)
				assert.Equal(t, routes, n.ApprovedRoutes)
				assert.Equal(t, before.IPs(), n.IPs())
				assert.True(t, before.CreatedAt.Equal(n.CreatedAt))
			}

			require.Equal(t, 1+len(others), s.ListNodes().Len())

			for i, id := range others {
				node, row := look(id)
				assert.Equal(t, both{node, row}, was[i], "node %d", id)
			}
		})
	}
}

// TestOAuthKeyAlwaysAddsNode is rule R6: a key an OAuth client made takes no
// node, neither one such a key made nor a user's, and leaves them as they are.
func TestOAuthKeyAlwaysAddsNode(t *testing.T) {
	s, alice, _ := loginState(t)
	mk := key.NewMachine().Public()

	_, err := s.loginForTest(mk, alice)
	require.NoError(t, err)

	_, pak, err := s.CreateAuthKeyIf(
		db.NewPreAuthKey{Tags: []string{"tag:alice"}, Reusable: true, ByToken: true},
		func(TagPolicy) error { return nil },
	)
	require.NoError(t, err)

	for want := 2; want <= 4; want++ {
		before := s.ListNodes()

		got, err := s.keyLoginForTest(mk, pak.Key)
		require.NoError(t, err)
		require.Len(t, s.GetNodesByMachineKey(mk), want)

		for _, n := range before.All() {
			require.NotEqual(t, n.ID(), got.ID())

			after, ok := s.GetNodeByID(n.ID())
			require.True(t, ok)
			assert.Equal(t, n.AsStruct(), after.AsStruct())
		}
	}
}

// TestLoginDecidesOnOneState: what a login may take follows from the nodes, the
// users and the policy of one moment, and of the moment it writes.
func TestLoginDecidesOnOneState(t *testing.T) {
	route := netip.MustParsePrefix("10.0.1.0/24")

	retag := func(t *testing.T, s *State, id types.NodeID, tag string) {
		t.Helper()

		_, err := s.SetNodeTags(id, []string{tag})
		require.NoError(t, err)
	}

	// during runs f in another goroutine, once, as a login reads a snapshot in
	// fn: point is the yield before or after the read.
	during := func(t *testing.T, point, fn string, f func()) {
		t.Helper()

		var once sync.Once

		t.Cleanup(util.SetYield(func(at string) {
			buf := make([]byte, 1<<16)
			if at != point ||
				!strings.Contains(string(buf[:runtime.Stack(buf, false)]), "."+fn+"(") {
				return
			}

			once.Do(func() {
				done := make(chan struct{})

				go func() {
					defer close(done)

					f()
				}()

				<-done
			})
		}))
	}

	t.Run("candidates and policy", func(t *testing.T) {
		s, alice, _ := loginState(t)
		_, err := s.SetPolicy([]byte(
			`{"tagOwners": {"tag:named": ["alice@"], "tag:all": ["autogroup:member"]}}`,
		))
		require.NoError(t, err)

		mk := loginNodes(s, types.Node{ID: 901, Tags: []string{"tag:named"}})

		// Alice may take it before, between and after.
		during(t, "state: snapshot read", "LoginNode", func() {
			_, ok := s.world.UpdateNode(901, func(n *types.Node) {
				n.Tags = []string{"tag:all"}
			})
			assert.True(t, ok)

			_, err := s.RenameUser(types.UserID(alice.ID), "alicia")
			assert.NoError(t, err)
		})

		got, ok := s.LoginNode(mk, alice.View())
		require.True(t, ok)
		assert.Equal(t, types.NodeID(901), got.ID())
	})

	for _, by := range []string{"key", "browser"} {
		login := func(t *testing.T, s *State, mk key.MachinePublic, user *types.User) types.NodeID {
			t.Helper()

			if by == "browser" {
				node, err := s.loginForTest(mk, user)
				require.NoError(t, err)

				return node.ID()
			}

			pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
			require.NoError(t, err)
			node, err := s.keyLoginForTest(mk, pak.Key)
			require.NoError(t, err)

			return node.ID()
		}

		for _, has := range []bool{true, false} {
			t.Run(
				fmt.Sprintf("older node by %s, has another=%t", by, has),
				func(t *testing.T) {
					s, alice, bob := loginState(t)
					mk := key.NewMachine().Public()

					older, err := s.loginForTest(mk, bob, "tag:bob")
					require.NoError(t, err)

					if has {
						own, err := s.loginForTest(mk, alice)
						require.NoError(t, err)
						require.Less(t, older.ID(), own.ID())
					}

					// As the login has chosen, and before it writes.
					in := map[string]string{
						"key":     "registerNodeWithPAK",
						"browser": "createNewNodeFromAuth",
					}[by]
					if has && by == "browser" {
						in = "applyAuthNodeUpdate"
					}

					during(
						t,
						"state: snapshot",
						in,
						func() { retag(t, s, older.ID(), "tag:alice") },
					)

					assert.Equal(t, older.ID(), login(t, s, mk, alice))
				},
			)
		}
	}

	t.Run("approver renamed", func(t *testing.T) {
		s, alice, _ := loginState(t)
		_, err := s.SetPolicy([]byte(
			`{"autoApprovers": {"routes": {"10.0.0.0/8": ["alice@"]}}}`,
		))
		require.NoError(t, err)

		pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		during(t, "state: snapshot", "registerNodeWithPAK", func() {
			_, err := s.RenameUser(types.UserID(alice.ID), "alicia")
			assert.NoError(t, err)
		})

		node, err := s.HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				NodeKey: key.NewNode().Public(),
				Auth:    &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
				Hostinfo: &tailcfg.Hostinfo{
					Hostname:    "router",
					RoutableIPs: []netip.Prefix{route},
				},
			},
			key.NewMachine().Public(),
		)
		require.NoError(t, err)
		assert.Empty(t, node.ApprovedRoutes().AsSlice())
	})
}

// TestKeyOfADeletedMakerActsForNobody: a tagged key whose maker was deleted is
// not one that the operator made: it takes over none of the operator's nodes, and
// the operator's keys none of its nodes.
func TestKeyOfADeletedMakerActsForNobody(t *testing.T) {
	for _, record := range []string{"maker", "owner"} {
		t.Run(record, func(t *testing.T) {
			s, alice, _ := loginState(t)

			_, orphan, err := s.CreateAuthKeyIf(
				db.NewPreAuthKey{
					Tags:      []string{"tag:none"},
					CreatedBy: alice.TypedID(),
					Reusable:  true,
				},
				func(TagPolicy) error { return nil },
			)
			require.NoError(t, err)

			if record == "owner" {
				// As /api/v1 and older releases record it.
				require.NoError(t, s.db.DB.Model(&types.JoinKey{}).
					Where("id = ?", orphan.ID).
					Updates(map[string]any{
						"user_id": alice.ID, "created_by_user_id": nil,
					}).Error)
			}

			operators, err := s.CreatePreAuthKey(
				nil,
				true,
				false,
				nil,
				[]string{"tag:none"},
			)
			require.NoError(t, err)

			mine, theirs := key.NewMachine().Public(), key.NewMachine().Public()
			before, err := s.keyLoginForTest(theirs, orphan.Key)
			require.NoError(t, err)
			operated, err := s.keyLoginForTest(mine, operators.Key)
			require.NoError(t, err)

			_, err = s.DeleteUserIf(types.UserID(alice.ID), false, false, "")
			require.NoError(t, err)

			got, err := s.keyLoginForTest(mine, orphan.Key)
			require.NoError(t, err)
			assert.NotEqual(t, operated.ID(), got.ID(), "the operator's node")

			_, ok := got.LoginUser()
			assert.False(t, ok)

			got, err = s.keyLoginForTest(theirs, operators.Key)
			require.NoError(t, err)
			assert.NotEqual(t, before.ID(), got.ID(), "a node of the key")

			again, err := s.keyLoginForTest(mine, operators.Key)
			require.NoError(t, err)
			assert.Equal(t, operated.ID(), again.ID(), "the operator's keys keep theirs")
		})
	}
}

// TestReportWritesTheNameThatALoginGot: another node takes the name of a login while
// that is stored. The second name, which the login could not store, is stored by the
// node's next report, though it says nothing new.
func TestReportWritesTheNameThatALoginGot(t *testing.T) {
	s, _, bob := loginState(t)

	machine := key.NewMachine().Public()
	_, err := s.loginForTest(machine, bob)
	require.NoError(t, err)

	_, made, err := s.CreateAuthKeyIf(
		db.NewPreAuthKey{User: bob.TypedID()},
		func(TagPolicy) error { return nil },
	)
	require.NoError(t, err)

	var writes atomic.Int32

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("fail_second", func(tx *gorm.DB) {
			if tx.Statement.Table != "nodes" ||
				!slices.Contains(tx.Statement.Selects, "GivenName") {
				return
			}

			switch writes.Add(1) {
			case 1:
				reserveName(s, "taken")
			case 2:
				_ = tx.AddError(errInjectedNodeUpdate)
			}
		}))

	hostinfo, nodeKey := &tailcfg.Hostinfo{Hostname: "taken"}, key.NewNode().Public()
	node, err := s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			NodeKey:  nodeKey,
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: made.Key},
			Hostinfo: hostinfo,
		},
		machine,
	)
	require.NoError(t, err)
	require.EqualValues(t, 2, writes.Load())

	req := tailcfg.MapRequest{NodeKey: nodeKey, Hostinfo: hostinfo}
	require.NoError(t, s.UpdateNodeFromMapRequest(t.Context(), node.ID(), req))

	row, err := s.db.GetNodeByID(node.ID())
	require.NoError(t, err)
	assert.NotEqual(t, "taken", node.GivenName())
	assert.Equal(t, node.GivenName(), row.GivenName)

	stored := writes.Load()

	require.NoError(t, s.UpdateNodeFromMapRequest(t.Context(), node.ID(), req))
	assert.Equal(t, stored, writes.Load(), "once")
}

// TestRestartEndsWithoutAKey: a node restarts with an auth key that is not
// there, and goes away or gets another node key meanwhile. The client is told
// what it is told of such a key when it has no node.
func TestRestartEndsWithoutAKey(t *testing.T) {
	for _, deleted := range []bool{true, false} {
		for _, mistyped := range []bool{false, true} {
			for _, tags := range [][]string{nil, {"tag:none"}} {
				name := fmt.Sprintf("deleted %t mistyped %t %v", deleted, mistyped, tags)
				t.Run(name, func(t *testing.T) {
					testRestartWithoutAKey(t, deleted, mistyped, tags)
				})
			}
		}
	}
}

func testRestartWithoutAKey(t *testing.T, deleted, mistyped bool, tags []string) {
	t.Helper()

	s, alice, _ := loginState(t)
	pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	c := registerForPAKRereg(t, s, pak)
	require.NoError(t, s.DeletePreAuthKey(pak.ID))

	c.regReq.Hostinfo.RequestTags = tags
	if mistyped {
		c.regReq.Auth.AuthKey = "hskey-auth-mistyped"
	}

	node, err := s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
	require.NoError(t, err, "a restart needs no key")

	unlock := sync.OnceFunc(s.rows.lock(node.ID()))
	defer unlock()

	restarted := make(chan error, 1)

	go func() {
		_, err := s.HandleNodeFromPreAuthKey(c.regReq, c.machineKey)
		restarted <- err
	}()

	require.Eventually(t, func() bool {
		return parkedIn("(*State).reregisterNodeWithPAK", "sync.Mutex.Lock")
	}, 5*time.Second, time.Millisecond)

	if deleted {
		s.DeleteNodeFromStoreForTest(node.ID())
	} else {
		next := node.AsStruct()
		next.NodeKey = key.NewNode().Public()
		s.PutNodeInStoreForTest(*next)
	}

	unlock()

	_, want := s.HandleNodeFromPreAuthKey(c.regReq, key.NewMachine().Public())
	require.Error(t, want)
	assert.Equal(t, want, <-restarted)
}
