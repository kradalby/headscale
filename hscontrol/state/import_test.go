package state

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

const importPolicy = `{
	"tagOwners": {"tag:server": ["alice@"]},
	"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
}`

// importNode is a user-owned node of alice at the first addresses the
// sequential allocator would hand out, so a node made after it shows
// whether the allocator learnt them.
func importNode(name string, n int) ImportNode {
	return ImportNode{
		MachineKey: key.NewMachine().Public(),
		NodeKey:    key.NewNode().Public(),
		Name:       name,
		Hostname:   name,
		IPv4:       netip.MustParseAddr("100.64.0." + strconv.Itoa(n)),
		IPv6:       netip.MustParseAddr("fd7a:115c:a1e0::" + strconv.Itoa(n)),
		User:       "alice",
		Created:    time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC),
		Expiry:     time.Now().Add(time.Hour).UTC().Truncate(time.Second),
		Approved:   true,
	}
}

func tailnetImport() Import {
	server := importNode("server", 2)
	server.User, server.Tags, server.KeyExpiryDisabled = "", []string{"tag:server"}, true
	server.Expiry = time.Time{}
	server.ApprovedRoutes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}

	// The laptop keeps an ID shaped like Tailscale's; the server has none
	// and gets one of this server.
	laptop := importNode("laptop", 1)
	laptop.ID = 4867598326464975

	return Import{
		Users: []ImportUser{
			{Name: "alice", DisplayName: "Alice", Email: "alice@example.com"},
		},
		Policy: new(importPolicy),
		Nodes:  []ImportNode{laptop, server},
	}
}

// registerAt registers a node of user on machine through an auth key, as a
// client does.
func registerAt(
	t *testing.T,
	s *State,
	user *types.User,
	machine key.MachinePublic,
	nodeKey key.NodePublic,
	name string,
) types.NodeView {
	t.Helper()

	pak, err := s.CreatePreAuthKey(user.TypedID(), false, false, nil, nil)
	require.NoError(t, err)

	nv, _, err := s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  nodeKey,
			Hostinfo: &tailcfg.Hostinfo{Hostname: name},
		},
		machine,
	)
	require.NoError(t, err)

	return nv
}

// importTrace is what an import leaves in the database, the NodeStore and
// the allocator.
type importTrace struct {
	Users, Nodes, Stored int
	Policy               string
	Held                 []bool
}

func traceOf(t *testing.T, s *State, in Import) importTrace {
	t.Helper()

	users, err := s.ListAllUsers()
	require.NoError(t, err)

	nodes, err := s.db.ListNodes()
	require.NoError(t, err)

	tr := importTrace{
		Users:  len(users),
		Nodes:  s.ListNodes().Len(),
		Stored: len(nodes),
		Policy: s.Policy().Data,
	}

	for _, n := range in.Nodes {
		tr.Held = append(tr.Held, s.ipAlloc.InUseForTesting(n.IPv4))
	}

	return tr
}

func TestImportTailnet(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		in := tailnetImport()

		res, changes, err := s.ImportTailnet(t.Context(), in, false)
		require.NoError(t, err)
		require.NotEmpty(t, changes)
		require.True(t, res.PolicySet)
		require.Len(t, res.Users, 1)
		require.True(t, res.Users[0].Created)
		require.Len(t, res.Nodes, 2)

		alice, err := s.GetUserByID(res.Users[0].ID)
		require.NoError(t, err)
		require.Equal(t, "alice@example.com", alice.Email)

		type got struct {
			Name, Hostname      string
			Machine, NodeKey    string
			IPs                 []netip.Addr
			Owner               uint
			Tags                []string
			Routes              []netip.Prefix
			KeyExpiryDisabled   bool
			Created             time.Time
			Approved, HasExpiry bool
		}

		of := func(n types.NodeView) got {
			var owner uint
			if n.UserID().Valid() {
				owner = n.UserID().Get()
			}

			return got{
				Name:              n.GivenName(),
				Hostname:          n.Hostname(),
				Machine:           n.MachineKey().String(),
				NodeKey:           n.NodeKey().String(),
				IPs:               n.IPs(),
				Owner:             owner,
				Tags:              n.Tags().AsSlice(),
				Routes:            n.ApprovedRoutes().AsSlice(),
				KeyExpiryDisabled: n.KeyExpiryDisabled(),
				Created:           n.CreatedAt().UTC(),
				Approved:          n.Approved(),
				HasExpiry:         n.Expiry().Valid(),
			}
		}

		for i, want := range in.Nodes {
			wantOwner := alice.ID
			if want.User == "" {
				wantOwner = 0
			}

			w := got{
				Name:              want.Name,
				Hostname:          want.Hostname,
				Machine:           want.MachineKey.String(),
				NodeKey:           want.NodeKey.String(),
				IPs:               []netip.Addr{want.IPv4, want.IPv6},
				Owner:             wantOwner,
				Tags:              want.Tags,
				Routes:            want.ApprovedRoutes,
				KeyExpiryDisabled: want.KeyExpiryDisabled,
				Created:           want.Created,
				Approved:          want.Approved,
				HasExpiry:         !want.Expiry.IsZero(),
			}

			live, ok := s.GetNodeByID(res.Nodes[i].ID())
			require.True(t, ok)

			stored, err := s.db.GetNodeByID(res.Nodes[i].ID())
			require.NoError(t, err)

			if diff := cmp.Diff(
				w,
				of(live),
				cmpopts.EquateComparable(netip.Addr{}, netip.Prefix{}),
			); diff != "" {
				t.Errorf("NodeStore %s (-want +got):\n%s", want.Name, diff)
			}

			if diff := cmp.Diff(
				w,
				of(stored.View()),
				cmpopts.EquateComparable(netip.Addr{}, netip.Prefix{}),
			); diff != "" {
				t.Errorf("database %s (-want +got):\n%s", want.Name, diff)
			}

			require.True(t, s.ipAlloc.InUseForTesting(want.IPv4))
			require.True(t, s.ipAlloc.InUseForTesting(want.IPv6))
		}

		require.True(t, s.polMan.TagExists("tag:server"))

		require.Equal(t, in.Nodes[0].ID, res.Nodes[0].ID(), "the ID is kept")
		require.Greater(
			t,
			res.Nodes[1].ID(),
			in.Nodes[0].ID,
			"a picked ID comes after the kept ones",
		)

		// The next node gets addresses of its own, not the imported ones,
		// and an ID past them all.
		fresh := registerAt(
			t,
			s,
			alice,
			key.NewMachine().Public(),
			key.NewNode().Public(),
			"fresh",
		)
		for _, n := range in.Nodes {
			require.NotContains(t, fresh.IPs(), n.IPv4)
			require.NotContains(t, fresh.IPs(), n.IPv6)
		}

		require.Greater(t, fresh.ID(), res.Nodes[1].ID())

		// Sent again, the import reuses alice and refuses every node.
		_, _, err = s.ImportTailnet(t.Context(), in, false)
		refused, ok := errors.AsType[*ImportRefusedError](err)
		require.True(t, ok, "%v", err)
		require.Contains(t, refused.Refusals, ImportRefusal{
			Path:   "nodes[0].machineKey",
			Reason: ImportMachineKeyInUse,
			Node:   res.Nodes[0],
		})

		again := in
		again.Nodes = nil
		res, _, err = s.ImportTailnet(t.Context(), again, false)
		require.NoError(t, err)
		require.Equal(t, []ImportedUser{{ID: types.UserID(alice.ID)}}, res.Users)
	})
}

func TestImportTailnetRefused(t *testing.T) {
	type holder struct{ node, user bool }

	tests := []struct {
		name string
		// change makes in collide with what the server holds: bob, his
		// node and the policy of importPolicy.
		change func(in *Import, held types.NodeView)
		want   []ImportRefusal
		holder []holder
	}{
		{
			name: "id",
			change: func(in *Import, held types.NodeView) {
				in.Nodes[0].ID = held.ID()
			},
			want:   []ImportRefusal{{Path: "nodes[0].id", Reason: ImportIDInUse}},
			holder: []holder{{node: true}},
		},
		{
			name: "machine key",
			change: func(in *Import, held types.NodeView) {
				in.Nodes[0].MachineKey = held.MachineKey()
			},
			want: []ImportRefusal{
				{Path: "nodes[0].machineKey", Reason: ImportMachineKeyInUse},
			},
			holder: []holder{{node: true}},
		},
		{
			name: "node key",
			change: func(in *Import, held types.NodeView) {
				in.Nodes[0].NodeKey = held.NodeKey()
			},
			want: []ImportRefusal{
				{Path: "nodes[0].nodeKey", Reason: ImportNodeKeyInUse},
			},
			holder: []holder{{node: true}},
		},
		{
			name: "address of a node",
			change: func(in *Import, held types.NodeView) {
				in.Nodes[0].IPv4 = held.IPs()[0]
			},
			want:   []ImportRefusal{{Path: "nodes[0].ipv4", Reason: ImportAddressInUse}},
			holder: []holder{{node: true}},
		},
		{
			name: "address outside the prefixes",
			change: func(in *Import, _ types.NodeView) {
				in.Nodes[0].IPv4 = netip.MustParseAddr("10.1.2.3")
				in.Nodes[1].IPv6 = netip.MustParseAddr("fd00::1")
			},
			want: []ImportRefusal{
				{Path: "nodes[0].ipv4", Reason: ImportAddressOutsidePrefixes},
				{Path: "nodes[1].ipv6", Reason: ImportAddressOutsidePrefixes},
			},
			holder: []holder{{}, {}},
		},
		{
			name: "reserved address",
			change: func(in *Import, _ types.NodeView) {
				in.Nodes[0].IPv4 = netip.MustParseAddr("100.100.100.100")
			},
			want: []ImportRefusal{
				{Path: "nodes[0].ipv4", Reason: ImportAddressReserved},
			},
			holder: []holder{{}},
		},
		{
			name: "name, without regard to case",
			change: func(in *Import, held types.NodeView) {
				in.Nodes[0].Name = strings.ToUpper(held.GivenName())
			},
			want:   []ImportRefusal{{Path: "nodes[0].name", Reason: ImportNameTaken}},
			holder: []holder{{node: true}},
		},
		{
			name: "name not a DNS label",
			change: func(in *Import, _ types.NodeView) {
				in.Nodes[0].Name = "not a label"
			},
			want:   []ImportRefusal{{Path: "nodes[0].name", Reason: ImportNameInvalid}},
			holder: []holder{{}},
		},
		{
			name: "tag the policy does not name",
			change: func(in *Import, _ types.NodeView) {
				in.Nodes[1].Tags = []string{"tag:server", "tag:nope"}
			},
			want: []ImportRefusal{
				{Path: "nodes[1].tags[1]", Reason: ImportTagNotInPolicy},
			},
			holder: []holder{{}},
		},
		{
			name: "user name is another user's email",
			change: func(in *Import, _ types.NodeView) {
				in.Users[0].Name = "bob@example.com"
				in.Nodes[0].User = "bob@example.com"
			},
			want:   []ImportRefusal{{Path: "users[0].name", Reason: ImportUserNameTaken}},
			holder: []holder{{user: true}},
		},
		{
			name: "user email is another user's",
			change: func(in *Import, _ types.NodeView) {
				in.Users[0].Email = "bob@example.com"
			},
			want: []ImportRefusal{
				{Path: "users[0].email", Reason: ImportUserEmailTaken},
			},
			holder: []holder{{user: true}},
		},
		{
			name: "user of a held name with another email",
			change: func(in *Import, _ types.NodeView) {
				in.Users[0].Name = "bob"
				in.Users[0].Email = "other@example.com"
				in.Nodes[0].User = "bob"
			},
			want:   []ImportRefusal{{Path: "users[0].name", Reason: ImportUserNameTaken}},
			holder: []holder{{user: true}},
		},
		{
			name: "two users of the import with one email",
			change: func(in *Import, _ types.NodeView) {
				in.Users = append(
					in.Users,
					ImportUser{Name: "carol", Email: "ALICE@example.com"},
				)
			},
			want: []ImportRefusal{
				{Path: "users[1].email", Reason: ImportUserEmailTaken},
			},
			// alice has no ID yet to point at.
			holder: []holder{{}},
		},
		{
			name: "user provider identifier is another user's text",
			change: func(in *Import, _ types.NodeView) {
				in.Users[0].ProviderIdentifier = "bob@example.com"
			},
			want: []ImportRefusal{
				{Path: "users[0].providerId", Reason: ImportUserProviderIDTaken},
			},
			holder: []holder{{user: true}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eachDatabase(t, func(t *testing.T, s *State) {
				t.Helper()

				bob, _, err := s.CreateLocalUser(
					types.User{Name: "bob", Email: "bob@example.com"},
				)
				require.NoError(t, err)

				held := registerAt(
					t,
					s,
					bob,
					key.NewMachine().Public(),
					key.NewNode().Public(),
					"desktop",
				)

				in := tailnetImport()
				// Clear of the addresses bob's node took.
				in.Nodes[0].IPv4 = netip.MustParseAddr("100.64.1.1")
				in.Nodes[1].IPv4 = netip.MustParseAddr("100.64.1.2")
				in.Nodes[0].IPv6 = netip.MustParseAddr("fd7a:115c:a1e0::1:1")
				in.Nodes[1].IPv6 = netip.MustParseAddr("fd7a:115c:a1e0::1:2")
				tt.change(&in, held)

				before := traceOf(t, s, in)

				for _, dryRun := range []bool{true, false} {
					_, changes, err := s.ImportTailnet(t.Context(), in, dryRun)
					require.Empty(t, changes)

					refused, ok := errors.AsType[*ImportRefusedError](err)
					require.True(t, ok, "%v", err)

					want := make([]ImportRefusal, len(tt.want))
					for i, r := range tt.want {
						want[i] = r
						if tt.holder[i].node {
							want[i].Node = held
						}

						if tt.holder[i].user {
							want[i].User = bob.View()
						}
					}

					require.Len(t, refused.Refusals, len(want))

					for i := range want {
						require.Equal(
							t,
							want[i].Path,
							refused.Refusals[i].Path,
						)
						require.Equal(
							t,
							want[i].Reason,
							refused.Refusals[i].Reason,
						)
						require.Equal(
							t,
							want[i].Node.Valid(),
							refused.Refusals[i].Node.Valid(),
						)

						if want[i].Node.Valid() {
							require.Equal(t, held.ID(), refused.Refusals[i].Node.ID())
						}

						require.Equal(
							t,
							want[i].User.Valid(),
							refused.Refusals[i].User.Valid(),
						)
					}

					require.Equal(t, before, traceOf(t, s, in), "nothing was written")
				}
			})
		})
	}
}

// A user imported with a provider identifier is the one a login with that
// identity finds; sent again, the import reuses it.
func TestImportTailnetProviderIdentifier(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		const identity = "https://idp.example.com/alice"

		in := tailnetImport()
		in.Nodes = nil
		in.Users[0].ProviderIdentifier = identity
		in.Users = append(in.Users, ImportUser{Name: "bob"})

		res, _, err := s.ImportTailnet(t.Context(), in, false)
		require.NoError(t, err)

		alice, err := s.GetUserByOIDCIdentifier(identity)
		require.NoError(t, err)
		require.Equal(t, res.Users[0].ID, types.UserID(alice.ID))
		require.Equal(t, util.RegisterMethodOIDC, alice.Provider)

		bob, err := s.GetUserByID(res.Users[1].ID)
		require.NoError(t, err)
		require.False(t, bob.FromIdentityProvider())

		res, _, err = s.ImportTailnet(t.Context(), in, false)
		require.NoError(t, err)
		require.Equal(
			t,
			[]ImportedUser{{ID: types.UserID(alice.ID)}, {ID: types.UserID(bob.ID)}},
			res.Users,
		)

		// Another user with the identity is refused.
		in.Users = []ImportUser{{Name: "carol", ProviderIdentifier: identity}}
		_, _, err = s.ImportTailnet(t.Context(), in, false)
		refused, ok := errors.AsType[*ImportRefusedError](err)
		require.True(t, ok, "%v", err)
		require.Equal(t, ImportUserProviderIDTaken, refused.Refusals[0].Reason)
		require.Equal(t, alice.ID, refused.Refusals[0].User.ID())
	})
}

func TestImportTailnetDryRun(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		in := tailnetImport()
		before := traceOf(t, s, in)
		batches := s.NodeStoreBatchesForTest()

		res, changes, err := s.ImportTailnet(t.Context(), in, true)
		require.NoError(t, err)
		require.Empty(t, changes)
		require.Equal(
			t,
			&ImportResult{
				Users:     []ImportedUser{{Created: true}},
				PolicySet: true,
			},
			res,
		)

		require.Equal(t, before, traceOf(t, s, in))
		require.Equal(t, batches, s.NodeStoreBatchesForTest(), "no NodeStore write")
		require.False(t, s.polMan.TagExists("tag:server"))
	})
}

func TestImportTailnetPolicy(t *testing.T) {
	t.Run("invalid", func(t *testing.T) {
		eachDatabase(t, func(t *testing.T, s *State) {
			t.Helper()

			in := tailnetImport()
			in.Policy = new(
				`{"acls": [{"action": "accept", "src": ["nobody@"], "dst": ["*:*"]}],` +
					` "tests": [{"src": "alice@", "accept": ["laptop:22"]}]}`,
			)
			before := traceOf(t, s, in)

			_, _, err := s.ImportTailnet(t.Context(), in, false)
			require.ErrorIs(t, err, ErrInvalidPolicy)
			require.Equal(t, before, traceOf(t, s, in))
		})
	})

	t.Run("checked against the imported tailnet", func(t *testing.T) {
		eachDatabase(t, func(t *testing.T, s *State) {
			t.Helper()

			in := tailnetImport()
			// The test holds only with alice and her laptop in.
			in.Policy = new(`{
				"tagOwners": {"tag:server": ["alice@"]},
				"acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:server:22"]}],
				"tests": [{"src": "alice@", "accept": ["tag:server:22"]}]
			}`)

			_, _, err := s.ImportTailnet(t.Context(), in, true)
			require.NoError(t, err)
		})
	})

	t.Run("routes judged as announced", func(t *testing.T) {
		eachDatabase(t, func(t *testing.T, s *State) {
			t.Helper()

			in := tailnetImport()
			// The server routes 10.0.0.0/24, and serves it once it announces it.
			in.Policy = new(`{
				"tagOwners": {"tag:server": ["alice@"]},
				"grants": [{"src": ["alice@"], "dst": ["10.0.0.0/24"], "ip": ["22"],
					"via": ["tag:server"]}],
				"tests": [{"src": "alice@", "accept": ["10.0.0.1:22"]}]
			}`)

			_, _, err := s.ImportTailnet(t.Context(), in, false)
			require.NoError(t, err)

			server, ok := s.GetNodeByNodeKey(in.Nodes[1].NodeKey)
			require.True(t, ok)
			require.Equal(
				t,
				in.Nodes[1].ApprovedRoutes,
				s.GetNodePrimaryRoutes(server.ID()),
				"as an offline router with no other for the route",
			)

			// An edit before the router is back is judged alike.
			_, _, err = s.UpdatePolicy([]byte(*in.Policy + "// edited"))
			require.NoError(t, err)
		})
	})

	t.Run("routes it did not announce", func(t *testing.T) {
		eachDatabase(t, func(t *testing.T, s *State) {
			t.Helper()

			in := tailnetImport()
			// Approved, but withdrawn elsewhere: nothing serves it.
			in.Nodes[1].AnnouncedRoutes = []netip.Prefix{}
			in.Policy = new(`{
				"tagOwners": {"tag:server": ["alice@"]},
				"grants": [{"src": ["alice@"], "dst": ["10.0.0.0/24"], "ip": ["22"],
					"via": ["tag:server"]}],
				"tests": [{"src": "alice@", "accept": ["10.0.0.1:22"]}]
			}`)

			_, _, err := s.ImportTailnet(t.Context(), in, true)
			_, invalid := errors.AsType[*InvalidPolicyError](err)
			require.True(t, invalid, "%v", err)
		})
	})

	t.Run("file mode", func(t *testing.T) {
		eachDatabaseWith(t, func(cfg *types.Config) {
			cfg.Policy = types.PolicyConfig{Mode: types.PolicyModeFile}
		}, func(t *testing.T, s *State) {
			t.Helper()

			_, _, err := s.ImportTailnet(t.Context(), tailnetImport(), true)
			require.ErrorIs(t, err, ErrPolicyReadOnly)
		})
	})
}

// TestImportTailnetBatchesPuts holds that the nodes of an import enter the
// NodeStore in shared batches, not one snapshot rebuild each.
func TestImportTailnetBatchesPuts(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		in := tailnetImport()
		in.Policy = nil
		in.Nodes = nil

		for i := range 40 {
			in.Nodes = append(in.Nodes, importNode("n"+strconv.Itoa(i), i+1))
		}

		batches := s.NodeStoreBatchesForTest()

		_, _, err := s.ImportTailnet(t.Context(), in, false)
		require.NoError(t, err)
		require.Less(t, s.NodeStoreBatchesForTest()-batches, uint64(len(in.Nodes)))
		require.Equal(t, len(in.Nodes), s.ListNodes().Len())
	})
}

// TestImportTailnetStableID: a node keeps the stable ID it had elsewhere, in
// the database too, and a second node cannot take it.
func TestImportTailnetStableID(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		const stable = "nGQCKpWBxX11CNTRL"

		in := tailnetImport()
		in.Nodes[0].StableID = stable

		res, _, err := s.ImportTailnet(t.Context(), in, false)
		require.NoError(t, err)

		laptop, server := res.Nodes[0], res.Nodes[1]
		require.Equal(t, tailcfg.StableNodeID(stable), laptop.StableID())
		require.Equal(t, server.ID().StableID(), server.StableID(), "none given")

		byStable, ok := s.GetNodeByStableID(stable)
		require.True(t, ok)
		require.Equal(t, laptop.ID(), byStable.ID())

		stored, err := s.db.GetNodeByID(laptop.ID())
		require.NoError(t, err)
		require.Equal(t, tailcfg.StableNodeID(stable), stored.StableID())

		again := importNode("phone", 3)
		again.StableID = stable

		for _, dryRun := range []bool{true, false} {
			_, _, err = s.ImportTailnet(
				t.Context(),
				Import{Users: in.Users, Nodes: []ImportNode{again}},
				dryRun,
			)

			refused, ok := errors.AsType[*ImportRefusedError](err)
			require.True(t, ok, "%v", err)
			require.Len(t, refused.Refusals, 1)
			require.Equal(t, "nodes[0].stableId", refused.Refusals[0].Path)
			require.Equal(t, ImportStableIDInUse, refused.Refusals[0].Reason)
			require.Equal(t, laptop.ID(), refused.Refusals[0].Node.ID())
		}
	})
}

// TestImportTailnetRacesRegistration: a registration has written its row and
// the NodeStore has yet to learn of the node when an import asks for its ID.
// The import waits for the registration, is refused as any ID in use is,
// and writes nothing: not its new user, not its policy.
func TestImportTailnetRacesRegistration(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		alice, _, err := s.CreateLocalUser(
			types.User{Name: "alice", Email: "alice@example.com"},
		)
		require.NoError(t, err)

		inserted, release := make(chan struct{}), make(chan struct{})

		s.SetNodeInsertedHookForTesting(func() {
			close(inserted)
			<-release
		})

		pak, err := s.CreatePreAuthKey(alice.TypedID(), false, false, nil, nil)
		require.NoError(t, err)

		registered := make(chan error)

		go func() {
			_, _, err := s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					NodeKey:  key.NewNode().Public(),
					Hostinfo: &tailcfg.Hostinfo{Hostname: "desktop"},
				},
				key.NewMachine().Public(),
			)
			registered <- err
		}()

		<-inserted
		s.SetNodeInsertedHookForTesting(nil)

		stored, err := s.db.ListNodes()
		require.NoError(t, err)
		require.Len(t, stored, 1)
		require.Zero(t, s.ListNodes().Len(), "the NodeStore has yet to learn of it")

		laptop := importNode("laptop", 9)
		laptop.ID = stored[0].ID
		in := Import{
			Users:  []ImportUser{{Name: "alice"}, {Name: "bob"}},
			Policy: new(importPolicy),
			Nodes:  []ImportNode{laptop},
		}
		before := traceOf(t, s, in)

		imported := make(chan error)

		go func() {
			_, _, err := s.ImportTailnet(t.Context(), in, false)
			imported <- err
		}()

		select {
		case err := <-imported:
			t.Fatalf("the import did not wait for the registration: %v", err)
		case <-time.After(100 * time.Millisecond):
		}

		close(release)
		require.NoError(t, <-registered)

		err = <-imported
		refused, ok := errors.AsType[*ImportRefusedError](err)
		require.True(t, ok, "%v", err)
		require.Len(t, refused.Refusals, 1)
		require.Equal(t, "nodes[0].id", refused.Refusals[0].Path)
		require.Equal(t, ImportIDInUse, refused.Refusals[0].Reason)

		before.Nodes, before.Stored = 1, 1
		require.Equal(t, before, traceOf(t, s, in), "no user, policy or address")

		desktop, ok := s.GetNodeByID(stored[0].ID)
		require.True(t, ok)
		require.Equal(t, "desktop", desktop.Hostname())
	})
}

// TestImportTailnetRepeats: a field two nodes of one import ask for is
// refused on the second, though no node holds it yet, as the API refuses
// it; the allocator never hands one address to both.
func TestImportTailnetRepeats(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		first, second := importNode("laptop", 1), importNode("Laptop", 2)
		first.ID, second.ID = 7, 7
		first.StableID, second.StableID = "s1", "s1"
		second.MachineKey = first.MachineKey
		second.NodeKey = first.NodeKey
		second.IPv6 = first.IPv6

		in := Import{
			Users: []ImportUser{{Name: "alice"}},
			Nodes: []ImportNode{first, second},
		}
		before := traceOf(t, s, in)

		for _, dryRun := range []bool{true, false} {
			_, _, err := s.ImportTailnet(t.Context(), in, dryRun)

			refused, ok := errors.AsType[*ImportRefusedError](err)
			require.True(t, ok, "%v", err)

			var paths []string
			for _, r := range refused.Refusals {
				paths = append(paths, r.Path)
				require.False(t, r.Node.Valid(), "no node holds %s", r.Path)
			}

			require.Equal(
				t,
				[]string{
					"nodes[1].id",
					"nodes[1].stableId",
					"nodes[1].machineKey",
					"nodes[1].nodeKey",
					"nodes[1].ipv6",
					"nodes[1].name",
				},
				paths,
			)
			require.Equal(
				t,
				before,
				traceOf(t, s, in),
			)
		}
	})
}

// TestImportTailnetAllOrNothing: a node that fails at its insert, after the
// users and the policy were written in the same transaction, leaves none of
// them, and holds no address or name; the import then goes through.
func TestImportTailnetAllOrNothing(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		alice, _, err := s.CreateLocalUser(
			types.User{Name: "alice", Email: "alice@example.com"},
		)
		require.NoError(t, err)

		in := tailnetImport()
		in.Users = append(in.Users, ImportUser{Name: "bob"})
		in.Nodes[0].ID = 9

		// A row only the database knows holds the laptop's ID.
		ghost := types.Node{
			ID:         in.Nodes[0].ID,
			MachineKey: key.NewMachine().Public(),
			NodeKey:    key.NewNode().Public(),
			Hostname:   "ghost",
			GivenName:  "ghost",
			UserID:     &alice.ID,
		}
		require.NoError(t, s.db.DB.Create(&ghost).Error)

		before := traceOf(t, s, in)

		_, _, err = s.ImportTailnet(t.Context(), in, false)
		require.Error(t, err)
		require.Equal(t, before, traceOf(t, s, in))
		require.False(t, s.polMan.TagExists("tag:server"))

		require.NoError(t, s.db.DB.Unscoped().Delete(&ghost).Error)

		res, _, err := s.ImportTailnet(t.Context(), in, false)
		require.NoError(t, err)
		require.Equal(t, "laptop", res.Nodes[0].GivenName(), "the name was given back")
		require.Equal(t, "server", res.Nodes[1].GivenName())
		require.True(t, s.polMan.TagExists("tag:server"))
	})
}

// TestImportTailnetReusesTheSameUser: a user of a held name is reused only
// when every identity the import gives is that user's, a provider
// identifier exactly; an identity another user holds is refused.
func TestImportTailnetReusesTheSameUser(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		_, _, err := s.CreateLocalUser(types.User{Name: "bob", Email: "bob@example.com"})
		require.NoError(t, err)

		dave, _, err := s.CreateLocalUser(types.User{Name: "dave"})
		require.NoError(t, err)

		erin, _, err := s.CreateUser(types.User{
			Name:  "erin",
			Email: "erin@example.com",
			ProviderIdentifier: sql.NullString{
				String: "https://idp.example.com/Erin",
				Valid:  true,
			},
			Provider: util.RegisterMethodOIDC,
		})
		require.NoError(t, err)

		refusals := []struct {
			user   ImportUser
			path   string
			reason ImportReason
			holder string
		}{
			{
				ImportUser{Name: "dave", Email: "bob@example.com"},
				"users[0].email",
				ImportUserEmailTaken,
				"bob",
			},
			{
				ImportUser{Name: "dave", Email: "dave@example.com"},
				"users[0].name",
				ImportUserNameTaken,
				"dave",
			},
			{
				ImportUser{
					Name:               "dave",
					ProviderIdentifier: "https://idp.example.com/dave",
				},
				"users[0].name",
				ImportUserNameTaken,
				"dave",
			},
			{
				ImportUser{
					Name:               "dave",
					ProviderIdentifier: "https://idp.example.com/Erin",
				},
				"users[0].providerId",
				ImportUserProviderIDTaken,
				"erin",
			},
			{
				ImportUser{
					Name:               "erin",
					ProviderIdentifier: "https://idp.example.com/erin",
				},
				"users[0].name",
				ImportUserNameTaken,
				"erin",
			},
			{
				// The policy and a login compare emails exactly.
				ImportUser{Name: "erin", Email: "ERIN@example.com"},
				"users[0].name",
				ImportUserNameTaken,
				"erin",
			},
		}

		for _, r := range refusals {
			_, _, err := s.ImportTailnet(
				t.Context(),
				Import{Users: []ImportUser{r.user}},
				false,
			)

			refused, ok := errors.AsType[*ImportRefusedError](err)
			require.True(t, ok, "%+v: %v", r.user, err)
			require.Len(t, refused.Refusals, 1, "%+v", r.user)
			require.Equal(t, r.path, refused.Refusals[0].Path, "%+v", r.user)
			require.Equal(t, r.reason, refused.Refusals[0].Reason, "%+v", r.user)
			require.Equal(t, r.holder, refused.Refusals[0].User.Name(), "%+v", r.user)
		}

		res, _, err := s.ImportTailnet(
			t.Context(),
			Import{Users: []ImportUser{
				{Name: "dave"},
				{Name: "erin", Email: "erin@example.com"},
			}},
			false,
		)
		require.NoError(t, err)
		require.Equal(
			t,
			[]ImportedUser{{ID: types.UserID(dave.ID)}, {ID: types.UserID(erin.ID)}},
			res.Users,
		)

		res, _, err = s.ImportTailnet(
			t.Context(),
			Import{Users: []ImportUser{
				{Name: "erin", ProviderIdentifier: "https://idp.example.com/Erin"},
			}},
			false,
		)
		require.NoError(t, err)
		require.Equal(t, []ImportedUser{{ID: types.UserID(erin.ID)}}, res.Users)
	})
}

// TestImportTailnetRetiredID: the ID of a node deleted since the start is
// refused: a session or an SSH check of the deleted node would pass to the
// new one.
func TestImportTailnetRetiredID(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		bob, _, err := s.CreateLocalUser(types.User{Name: "bob"})
		require.NoError(t, err)

		gone := registerAt(
			t,
			s,
			bob,
			key.NewMachine().Public(),
			key.NewNode().Public(),
			"gone",
		)
		_, err = s.DeleteNode(gone)
		require.NoError(t, err)

		in := tailnetImport()
		in.Nodes[0].ID = gone.ID()
		in.Nodes[1].ID = gone.ID()
		in.Nodes[0].IPv4 = netip.MustParseAddr("100.64.1.1")
		in.Nodes[1].IPv4 = netip.MustParseAddr("100.64.1.2")
		in.Nodes[0].IPv6 = netip.MustParseAddr("fd7a:115c:a1e0::1:1")
		in.Nodes[1].IPv6 = netip.MustParseAddr("fd7a:115c:a1e0::1:2")

		_, _, err = s.ImportTailnet(t.Context(), in, true)

		refused, ok := errors.AsType[*ImportRefusedError](err)
		require.True(t, ok, "%v", err)
		// One reason per field, the retirement, for the second too.
		require.Len(t, refused.Refusals, 2)

		for i, r := range refused.Refusals {
			require.Equal(t, "nodes["+strconv.Itoa(i)+"].id", r.Path)
			require.Equal(t, ImportIDRetired, r.Reason)
			require.False(t, r.Node.Valid())
		}

		// A client may hold the stable ID as its exit node.
		in.Nodes[0].ID, in.Nodes[1].ID = 0, 0
		in.Nodes[0].StableID = string(gone.StableID())

		_, _, err = s.ImportTailnet(t.Context(), in, true)

		refused, ok = errors.AsType[*ImportRefusedError](err)
		require.True(t, ok, "%v", err)
		require.Len(t, refused.Refusals, 1)
		require.Equal(t, "nodes[0].stableId", refused.Refusals[0].Path)
		require.Equal(t, ImportIDRetired, refused.Refusals[0].Reason)
	})
}

// TestImportTailnetRefusalBeforePolicy: a node that collides is refused as
// such, not as the failure of a policy judged with it in the tailnet.
func TestImportTailnetRefusalBeforePolicy(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		bob, _, err := s.CreateLocalUser(types.User{Name: "bob"})
		require.NoError(t, err)

		in := tailnetImport()
		held := registerAt(
			t,
			s,
			bob,
			in.Nodes[0].MachineKey,
			key.NewNode().Public(),
			"held",
		)
		in.Policy = new(`{
			"tagOwners": {"tag:server": ["alice@example.com"]},
			"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
			"tests": [{"src": "alice@example.com", "deny": ["tag:server:22"]}]
		}`)

		_, _, err = s.ImportTailnet(t.Context(), in, true)

		refused, ok := errors.AsType[*ImportRefusedError](err)
		require.True(t, ok, "%v", err)
		// The registration took the laptop's addresses too.
		require.Equal(t, "nodes[0].machineKey", refused.Refusals[0].Path)
		require.Equal(t, held.ID(), refused.Refusals[0].Node.ID())

		_, err = s.DeleteNode(held)
		require.NoError(t, err)
		_, _, err = s.ImportTailnet(t.Context(), in, true)
		require.ErrorIs(t, err, ErrInvalidPolicy, "control: the policy fails alone")
	})
}

// TestImportTailnetCanceled: a caller that left while the import waited
// for its locks gets nothing written.
func TestImportTailnetCanceled(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		in := tailnetImport()
		in.Policy = nil
		in.Nodes = in.Nodes[:1]
		before := traceOf(t, s, in)

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		_, _, err := s.ImportTailnet(ctx, in, false)
		require.ErrorIs(t, err, context.Canceled)
		require.Equal(t, before, traceOf(t, s, in))
	})
}

var errImportRead = errors.New("injected read failure")

// TestImportTailnetUnsettled: an import that fails once written, or that
// may have been, says so, and holds the addresses it may have stored.
func TestImportTailnetUnsettled(t *testing.T) {
	// afterNodes runs fn once the nodes of the import are inserted.
	afterNodes := func(t *testing.T, s *State, fn func()) {
		t.Helper()

		require.NoError(t, s.db.DB.Callback().Create().After("gorm:create").
			Register("test:after_nodes", func(db *gorm.DB) {
				if db.Statement.Table == "nodes" {
					fn()
				}
			}))
	}

	t.Run("no read after the commit", func(t *testing.T) {
		eachDatabase(t, func(t *testing.T, s *State) {
			t.Helper()

			// Such a read would hold every registration back while the
			// database stalls.
			var armed atomic.Bool

			afterNodes(t, s, func() { armed.Store(true) })
			require.NoError(t, s.db.DB.Callback().Query().Before("gorm:query").
				Register("test:fail", func(db *gorm.DB) {
					if armed.CompareAndSwap(true, false) {
						_ = db.AddError(errImportRead)
					}
				}))

			in := tailnetImport()
			_, _, err := s.ImportTailnet(t.Context(), in, false)
			require.NoError(t, err)
			require.True(t, armed.Load(), "nothing was read")
		})
	})

	t.Run("caller left before the commit", func(t *testing.T) {
		eachDatabase(t, func(t *testing.T, s *State) {
			t.Helper()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			afterNodes(t, s, cancel)

			in := tailnetImport()
			in.Policy = nil

			for i := range in.Nodes {
				// One insert, so the cancel comes after every node.
				in.Nodes[i].ID = 0
				in.Nodes[i].User, in.Nodes[i].Tags = "alice", nil
			}

			before := traceOf(t, s, in)

			_, _, err := s.ImportTailnet(ctx, in, false)
			require.ErrorIs(t, err, context.Canceled)
			require.NotErrorIs(t, err, ErrImportUnsettled)
			require.Equal(t, before, traceOf(t, s, in), "rolled back, all given back")

			require.NoError(t, s.db.DB.Callback().Create().Remove("test:after_nodes"))

			_, _, err = s.ImportTailnet(t.Context(), in, false)
			require.NoError(t, err)
		})
	})

	t.Run("commit whose reply was lost", func(t *testing.T) {
		eachDatabase(t, func(t *testing.T, s *State) {
			t.Helper()

			s.importCommitted = func() error { return errImportRead }

			in := tailnetImport()
			_, _, err := s.ImportTailnet(t.Context(), in, false)
			require.ErrorIs(t, err, ErrImportUnsettled)

			s.importCommitted = nil

			tr := traceOf(t, s, in)
			require.Equal(t, len(in.Nodes), tr.Stored)
			require.Zero(t, tr.Nodes, "in the database, not in force")
			require.Equal(t, []bool{true, true}, tr.Held, "addresses stay held")
			require.False(
				t,
				s.CatchUpPolicyUsers().IsEmpty(),
				"its users reach the policy",
			)

			other := key.NewMachine().Public()

			// A returning client would get a second row of its machine.
			alice, err := s.GetUserByName("alice")
			require.NoError(t, err)

			pak, err := s.CreatePreAuthKey(alice.TypedID(), true, false, nil, nil)
			require.NoError(t, err)

			_, _, err = s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
					NodeKey:  in.Nodes[0].NodeKey,
					Hostinfo: &tailcfg.Hostinfo{Hostname: "laptop"},
				},
				in.Nodes[0].MachineKey,
			)
			require.ErrorIs(t, err, errMachineUnsettled)

			// Another machine must not take the node key either.
			register := func(nk key.NodePublic) error {
				_, _, err := s.HandleNodeFromPreAuthKey(
					tailcfg.RegisterRequest{
						Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
						NodeKey:  nk,
						Hostinfo: &tailcfg.Hostinfo{Hostname: "other"},
					},
					other,
				)

				return err
			}
			require.ErrorIs(t, register(in.Nodes[0].NodeKey), ErrNodeKeyInUse)
			require.NoError(t, register(key.NewNode().Public()), "control")
			require.ErrorIs(
				t,
				register(in.Nodes[0].NodeKey),
				ErrNodeKeyInUse,
				"a rotation",
			)

			// Nothing can be checked against what is not known, not even
			// an import that collides with nothing.
			for _, dryRun := range []bool{true, false} {
				_, _, err = s.ImportTailnet(t.Context(), Import{}, dryRun)
				require.ErrorIs(t, err, ErrImportUnsettled)
			}

			require.Equal(t, len(in.Nodes)+1, traceOf(t, s, in).Stored, "and the control")

			require.True(t, s.PolicyNotStored(), "a restart may install the import's")
		})
	})
}

// TestImportTailnetMalformed: State refuses a node without its owner,
// addresses or keys also for a caller that skipped the API's checks.
func TestImportTailnetMalformed(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		for name, change := range map[string]func(n *ImportNode){
			"unknown user":   func(n *ImportNode) { n.User = "nobody" },
			"user and tags":  func(n *ImportNode) { n.Tags = []string{"tag:server"} },
			"no owner":       func(n *ImportNode) { n.User = "" },
			"IPv4 as IPv6":   func(n *ImportNode) { n.IPv6 = netip.MustParseAddr("100.64.0.9") },
			"unknown tagged": func(n *ImportNode) { n.User, n.Tags = "nobody", []string{"tag:server"} },
			"no address":     func(n *ImportNode) { n.IPv4, n.IPv6 = netip.Addr{}, netip.Addr{} },
			"zero machine":   func(n *ImportNode) { n.MachineKey = key.MachinePublic{} },
			"zero node key":  func(n *ImportNode) { n.NodeKey = key.NodePublic{} },
			"ID too high":    func(n *ImportNode) { n.ID = MaxImportNodeID + 1 },
		} {
			for _, dryRun := range []bool{true, false} {
				in := tailnetImport()
				change(&in.Nodes[0])

				_, _, err := s.ImportTailnet(t.Context(), in, dryRun)
				require.ErrorIs(t, err, ErrImportMalformed, name)
			}
		}
	})
}

// TestImportTailnetNameOfExtraRecord: a name an extra DNS record holds is
// refused, with no node holding it.
func TestImportTailnetNameOfExtraRecord(t *testing.T) {
	eachDatabaseWith(t, func(cfg *types.Config) {
		cfg.DNSConfig.BaseDomain = "example.com"
		cfg.DNSConfig.ExtraRecords = []tailcfg.DNSRecord{
			{Name: "laptop.example.com", Type: "A", Value: "100.64.9.9"},
		}
	}, func(t *testing.T, s *State) {
		t.Helper()

		_, _, err := s.ImportTailnet(t.Context(), tailnetImport(), true)

		refused, ok := errors.AsType[*ImportRefusedError](err)
		require.True(t, ok, "%v", err)
		require.Len(t, refused.Refusals, 1)
		require.Equal(t, "nodes[0].name", refused.Refusals[0].Path)
		require.Equal(t, ImportNameTaken, refused.Refusals[0].Reason)
		require.False(t, refused.Refusals[0].Node.Valid())
	})
}

// TestImportTailnetPanicReleases: a panic before the commit gives back the
// names and addresses the import held.
func TestImportTailnetPanicReleases(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		require.NoError(t, s.db.DB.Callback().Create().Before("gorm:create").
			Register("test:panic", func(db *gorm.DB) {
				if db.Statement.Table == "nodes" {
					panic("injected")
				}
			}))

		in := tailnetImport()
		before := traceOf(t, s, in)

		require.Panics(t, func() { _, _, _ = s.ImportTailnet(t.Context(), in, false) })
		require.Equal(t, before, traceOf(t, s, in))

		require.NoError(t, s.db.DB.Callback().Create().Remove("test:panic"))

		res, _, err := s.ImportTailnet(t.Context(), in, false)
		require.NoError(t, err)
		require.Equal(t, "laptop", res.Nodes[0].GivenName(), "the name was given back")
	})
}

// TestImportTailnetDeadline: whatever an import asks of the database while it
// holds registrations back ends by itself, for a caller without a deadline
// too.
func TestImportTailnetDeadline(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		var bounded, unbounded atomic.Int32

		count := func(db *gorm.DB) {
			if _, ok := db.Statement.Context.Deadline(); ok {
				bounded.Add(1)
			} else {
				unbounded.Add(1)
			}
		}

		cb := s.db.DB.Callback()
		require.NoError(t, cb.Query().Before("gorm:query").Register("test:q", count))
		require.NoError(t, cb.Create().Before("gorm:create").Register("test:c", count))

		_, _, err := s.ImportTailnet(
			context.WithoutCancel(t.Context()),
			tailnetImport(),
			false,
		)
		require.NoError(t, err)
		require.Positive(t, bounded.Load())
		require.Zero(t, unbounded.Load())
	})
}

// TestImportTailnetNoConnection: an import that waits for a connection of the
// pool leaves with its caller, and the outcome is known.
func TestImportTailnetNoConnection(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		in := tailnetImport()
		in.Policy = nil
		in.Nodes = in.Nodes[:1]

		sqlDB, err := s.db.DB.DB()
		require.NoError(t, err)

		// PostgreSQL has one in use for good, which holds the server's lock.
		sqlDB.SetMaxOpenConns(sqlDB.Stats().InUse + 1)
		t.Cleanup(func() { sqlDB.SetMaxOpenConns(0) })

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		// Taken once the first check has read, so it is the transaction
		// that waits.
		var held *sql.Conn

		require.NoError(t, s.db.DB.Callback().Query().After("gorm:after_query").
			Register("test:hold", func(*gorm.DB) {
				if held == nil {
					held, err = sqlDB.Conn(t.Context())

					time.AfterFunc(50*time.Millisecond, cancel)
				}
			}))

		_, _, importErr := s.ImportTailnet(ctx, in, false)

		require.NoError(t, err)
		require.NoError(t, held.Close())
		require.ErrorIs(t, importErr, context.Canceled)
		require.NotErrorIs(t, importErr, ErrImportUnsettled)

		_, _, err = s.ImportTailnet(t.Context(), in, false)
		require.NoError(t, err)
	})
}

// TestImportTailnetStaleUsers: an import that makes no user still brings the
// policy up to the users an earlier refresh missed.
func TestImportTailnetStaleUsers(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		in := tailnetImport()
		require.NoError(t, s.db.DB.Create(new(in.Users[0].user())).Error)
		s.policyUsersStale.Store(true)

		_, _, err := s.ImportTailnet(t.Context(), in, false)
		require.NoError(t, err)
		require.False(t, s.policyUsersStale.Load())
		require.Contains(t, s.policyUsers, "alice@example.com")
	})
}

// TestImportTailnetDefaultExpiry: a node without an expiry gets the default of
// the server, but not when its key expiry is off.
func TestImportTailnetDefaultExpiry(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		s.cfg.Node.Expiry = 24 * time.Hour

		in := tailnetImport()
		in.Nodes[0].Expiry = time.Time{}

		res, _, err := s.ImportTailnet(t.Context(), in, false)
		require.NoError(t, err)
		require.True(t, res.Nodes[0].Expiry().Valid())
		require.True(t, res.Nodes[1].KeyExpiryDisabled())
		require.False(t, res.Nodes[1].Expiry().Valid())
	})
}

// TestImportTailnetPreviewWaits: a dry run beside an import whose commit
// reply is lost sees the server before it or the unsettled import, never the
// users of one and the nodes of the other.
func TestImportTailnetPreviewWaits(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		in := tailnetImport()
		preview := make(chan error, 1)

		s.importCommitted = func() error {
			go func() {
				_, _, err := s.ImportTailnet(t.Context(), in, true)
				preview <- err
			}()

			// It would have answered by now, from what was just committed.
			select {
			case err := <-preview:
				preview <- err
			case <-time.After(100 * time.Millisecond):
			}

			return errImportRead
		}

		_, _, err := s.ImportTailnet(t.Context(), in, false)
		require.ErrorIs(t, err, ErrImportUnsettled)
		require.ErrorIs(t, <-preview, ErrImportUnsettled)
	})
}

// TestImportTailnetNotInForce: an import that committed and is not all in
// force stops the next one too.
func TestImportTailnetNotInForce(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		pm := s.polMan
		s.polMan = failingUsersPM{PolicyManager: pm}

		in := tailnetImport()
		res, _, err := s.ImportTailnet(t.Context(), in, false)
		require.ErrorIs(t, err, ErrImportUnsettled)
		require.Len(t, res.Nodes, len(in.Nodes))
		require.Equal(
			t,
			len(in.Nodes),
			traceOf(t, s, in).Nodes,
			"put in force all the same",
		)

		s.polMan = pm

		_, _, err = s.ImportTailnet(t.Context(), Import{}, true)
		require.ErrorIs(t, err, ErrImportUnsettled)
	})
}

// TestPolicyUsersStaleMark: a mark set while a refresh runs outlives it, as
// the refresh may have read the users before the write that is marked.
func TestPolicyUsersStaleMark(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		resume := make(chan struct{})
		pm := &blockingSetUsersPolicyManager{
			PolicyManager: s.polMan,
			reached:       make(chan struct{}),
			resume:        resume,
		}
		s.polMan = pm

		done := make(chan error, 1)

		go func() {
			_, _, err := s.CreateUser(types.User{Name: "bob"})
			done <- err
		}()

		<-pm.reached
		require.NoError(t, s.db.DB.Create(&types.User{Name: "alice"}).Error)
		s.policyUsersStale.Store(true)
		close(resume)
		require.NoError(t, <-done)

		s.CatchUpPolicyUsers()
		require.Len(t, pm.last, 2)
	})
}

// TestPolicyUsersReadBounded: an import waits for this read with every
// registration behind it.
func TestPolicyUsersReadBounded(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		var bounded bool

		require.NoError(t, s.db.DB.Callback().Query().Before("gorm:query").
			Register("test:deadline", func(db *gorm.DB) {
				_, bounded = db.Statement.Context.Deadline()
			}))

		_, err := s.updatePolicyManagerUsers()
		require.NoError(t, err)
		require.True(t, bounded)
	})
}

// TestImportedTaggedNodeNotClaimed: nobody is known to have joined an
// imported tagged node, so a login on its machine adds a device beside it.
func TestImportedTaggedNodeNotClaimed(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		in := tailnetImport()
		_, _, err := s.ImportTailnet(t.Context(), in, false)
		require.NoError(t, err)

		bob, _, err := s.CreateUser(types.User{Name: "bob"})
		require.NoError(t, err)

		server := in.Nodes[1]
		got := approvalLoginAs(
			t,
			s,
			bob,
			loginManual,
			server.MachineKey,
			key.NewNode().Public(),
		)
		require.NotEqual(t, server.IPv4, got.IPv4().Get())

		tagged, ok := s.GetNodeByNodeKey(server.NodeKey)
		require.True(t, ok)
		require.True(t, tagged.IsTagged())
	})
}
