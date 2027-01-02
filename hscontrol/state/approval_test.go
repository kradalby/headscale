package state

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/puzpuzpuz/xsync/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestDeviceApproval runs each scenario on one State per database, with
// device approval on when it starts. A scenario makes its own users and
// machines, so none sees another's.
func TestDeviceApproval(t *testing.T) {
	scenarios := []struct {
		name string
		test func(*testing.T, *State)
	}{
		{"new device", approvalNewDevice},
		{"known device", approvalKnownDevice},
		{"profiles share the decision", approvalProfiles},
		{"registration change", approvalRegistrationChange},
		{"concurrent writes", approvalConcurrentWrites},
		{"guarded write", approvalGuardedWrite},
		{"expired node", approvalExpiredNode},
		{"router", approvalRouter},
		{"unapprove waits for a registration", approvalWaitsForRegistration},
		{"registration rolls back", approvalRollsBack},
		{"auto-approved router", approvalAutoApprovedRouter},
	}

	eachDatabaseWith(
		t,
		func(cfg *types.Config) { cfg.Node.DeviceApproval = true },
		func(t *testing.T, s *State) {
			t.Helper()

			for _, sc := range scenarios {
				t.Run(sc.name, func(t *testing.T) {
					s.SetDeviceApprovalForTesting(true)
					sc.test(t, s)
				})
			}
		},
	)
}

// approvalLogin is one way a device logs in.
type approvalLogin int

const (
	loginKey approvalLogin = iota
	loginPreapprovedKey
	loginOIDC
	loginManual
)

// approvalNewDevice holds who decides for a device no profile exists of.
func approvalNewDevice(t *testing.T, s *State) {
	t.Helper()

	tests := []struct {
		name    string
		setting bool
		login   approvalLogin
		want    bool
	}{
		{"auth key waits when on", true, loginKey, false},
		{"oidc waits when on", true, loginOIDC, false},
		{"pre-approved key approves when on", true, loginPreapprovedKey, true},
		{"manual registration approves when on", true, loginManual, true},
		{"auth key is approved when off", false, loginKey, true},
		{"oidc is approved when off", false, loginOIDC, true},
		{"pre-approved key approves when off", false, loginPreapprovedKey, true},
		{"manual registration approves when off", false, loginManual, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s.SetDeviceApprovalForTesting(tt.setting)

			node := approvalLoginAs(
				t,
				s,
				approvalUser(t, s),
				tt.login,
				key.NewMachine().Public(),
				key.NewNode().Public(),
			)

			require.Equal(t, tt.want, node.Approved())
			requireApproval(t, s, tt.want, node.ID())

			// The setting decides at registration only.
			s.SetDeviceApprovalForTesting(!tt.setting)
			requireApproval(t, s, tt.want, node.ID())
		})
	}
}

// approvalKnownDevice holds what a later login of the same profile does to
// a decision already made.
func approvalKnownDevice(t *testing.T, s *State) {
	t.Helper()

	tests := []struct {
		name string
		// first is the login that makes the profile, and unapprove revokes
		// what it gave.
		first     approvalLogin
		unapprove bool
		// again is the second login; rotate gives it a new node key, which
		// makes it a re-authentication rather than a restart.
		again  approvalLogin
		rotate bool
		want   bool
	}{
		{
			name:   "re-auth with a pre-approved key approves",
			first:  loginKey,
			again:  loginPreapprovedKey,
			rotate: true,
			want:   true,
		},
		{
			name:   "re-auth with an ordinary key stays pending",
			first:  loginKey,
			again:  loginKey,
			rotate: true,
		},
		{
			name:  "restart with a pre-approved key stays pending",
			first: loginKey,
			again: loginPreapprovedKey,
		},
		{
			name:   "oidc login again stays pending",
			first:  loginOIDC,
			again:  loginOIDC,
			rotate: true,
		},
		{
			name:   "manual registration approves a pending profile",
			first:  loginOIDC,
			again:  loginManual,
			rotate: true,
			want:   true,
		},
		{
			name:      "re-auth of a revoked device with an ordinary key stays revoked",
			first:     loginPreapprovedKey,
			unapprove: true,
			again:     loginKey,
			rotate:    true,
		},
		{
			name:      "re-auth of a revoked device with a pre-approved key approves",
			first:     loginPreapprovedKey,
			unapprove: true,
			again:     loginPreapprovedKey,
			rotate:    true,
			want:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := approvalUser(t, s)
			machine, nodeKey := key.NewMachine().Public(), key.NewNode().Public()

			first := approvalLoginAs(t, s, user, tt.first, machine, nodeKey)
			if tt.unapprove {
				_, err := s.SetNodeApproval(first.ID(), "", false)
				require.NoError(t, err)
			}

			if tt.rotate {
				nodeKey = key.NewNode().Public()
			}

			again := approvalLoginAs(t, s, user, tt.again, machine, nodeKey)
			require.Equal(t, first.ID(), again.ID(), "the profile logs in again")
			require.Equal(t, tt.want, again.Approved())
			requireApproval(t, s, tt.want, again.ID())
		})
	}

	// A container sends its one-shot key on every start. Spent, it must not
	// undo an administrator's revocation.
	t.Run("restart with its used pre-approved key stays revoked", func(t *testing.T) {
		uid := types.UserID(approvalUser(t, s).ID)
		secret := approvalKey(t, s, hsdb.NewPreAuthKey{User: &uid, Preapproved: true})
		machine, nodeKey := key.NewMachine().Public(), key.NewNode().Public()

		node := approvalEnroll(t, s, secret, machine, nodeKey)
		requireApproval(t, s, true, node.ID())

		_, err := s.SetNodeApproval(node.ID(), "", false)
		require.NoError(t, err)

		again := approvalEnroll(t, s, secret, machine, nodeKey)
		require.Equal(t, node.ID(), again.ID())
		requireApproval(t, s, false, node.ID())
	})
}

// approvalProfiles holds that the profiles of one machine key are one
// device: they are approved and unapproved together, in the database and in
// the NodeStore, and nothing else is.
func approvalProfiles(t *testing.T, s *State) {
	t.Helper()

	owner := approvalUser(t, s)
	machine := key.NewMachine().Public()

	a := approvalLoginAs(
		t,
		s,
		owner,
		loginKey,
		machine,
		key.NewNode().Public(),
	)
	b := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginOIDC,
		machine,
		key.NewNode().Public(),
	)
	other := approvalLoginAs(
		t,
		s,
		owner,
		loginKey,
		key.NewMachine().Public(),
		key.NewNode().Public(),
	)

	require.NotEqual(t, a.ID(), b.ID(), "a second user gets a profile of their own")
	requireApproval(t, s, false, a.ID(), b.ID(), other.ID())

	// Approving through either profile approves the device.
	got, err := s.SetNodeApproval(b.ID(), b.Revision(), true)
	require.NoError(t, err)
	require.True(t, got.Approved())
	require.True(t, approvalVisible(s, a.ID(), b.ID()))
	requireApproval(t, s, true, a.ID(), b.ID())
	requireApproval(t, s, false, other.ID())

	// A profile made now takes the decision of the device, not the setting's.
	third := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginKey,
		machine,
		key.NewNode().Public(),
	)
	requireApproval(t, s, true, third.ID())

	_, err = s.SetNodeApproval(other.ID(), "", true)
	require.NoError(t, err)

	_, err = s.SetNodeApproval(a.ID(), "", false)
	require.NoError(t, err)
	require.False(t, approvalVisible(s, a.ID()))
	require.False(t, approvalVisible(s, b.ID()))
	requireApproval(t, s, false, a.ID(), b.ID(), third.ID())
	requireApproval(t, s, true, other.ID())

	// And a pending device takes it too, however the setting stands.
	s.SetDeviceApprovalForTesting(false)

	fourth := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginOIDC,
		machine,
		key.NewNode().Public(),
	)
	requireApproval(t, s, false, fourth.ID())

	// A pre-approved key approves the device it logs in from, not only the
	// profile it makes.
	s.SetDeviceApprovalForTesting(true)

	fifth, err := s.HandleNodeFromPreAuthKey(
		approvalRegisterRequest(
			approvalKey(t, s, hsdb.NewPreAuthKey{
				User: new(types.UserID(approvalUser(t, s).ID)), Preapproved: true,
			}),
			key.NewNode().Public(),
		),
		machine,
	)
	require.NoError(t, err)
	require.True(
		t,
		approvalVisible(s, a.ID(), b.ID(), fifth.ID()),
		"peers learn of the profiles approved with it",
	)
	requireApproval(t, s, true, a.ID(), b.ID(), third.ID(), fourth.ID(), fifth.ID())
	requireApproval(t, s, true, other.ID())
}

// approvalRegistrationChange holds what a login shows the peers: a device
// that stops waiting becomes visible to every peer it has, and one that
// keeps waiting stays out of sight. Main asserts the change each login
// sends; the graph derives who learns of what, so this asserts what the
// peers are served.
func approvalRegistrationChange(t *testing.T, s *State) {
	t.Helper()

	user := approvalUser(t, s)
	login := func(preapproved bool, machine key.MachinePublic) types.NodeView {
		t.Helper()

		secret := approvalKey(t, s, hsdb.NewPreAuthKey{
			User: new(types.UserID(user.ID)), Reusable: true, Preapproved: preapproved,
		})

		nv, err := s.HandleNodeFromPreAuthKey(
			approvalRegisterRequest(secret, key.NewNode().Public()),
			machine,
		)
		require.NoError(t, err)

		return nv
	}

	joined := key.NewMachine().Public()
	nv := login(true, joined)
	requireApproval(t, s, true, nv.ID())
	require.True(t, approvalVisible(s, nv.ID()), "the peers learn of the new node")

	login(true, joined)
	require.True(
		t,
		approvalVisible(s, nv.ID()),
		"an approved device that logs in again stays visible",
	)

	waiting := key.NewMachine().Public()
	nv = login(false, waiting)
	requireApproval(t, s, false, nv.ID())
	require.False(
		t,
		approvalVisible(s, nv.ID()),
		"a device that starts to wait is no one's peer",
	)

	login(false, waiting)
	requireApproval(t, s, false, nv.ID())
	require.False(
		t,
		approvalVisible(s, nv.ID()),
		"a device that keeps waiting stays out of sight",
	)

	login(true, waiting)
	requireApproval(t, s, true, nv.ID())
	require.True(
		t,
		approvalVisible(s, nv.ID()),
		"a device that stops waiting becomes visible",
	)

	// With the setting off no device waits.
	s.SetDeviceApprovalForTesting(false)

	for _, preapproved := range []bool{false, true} {
		nv = login(preapproved, key.NewMachine().Public())
		requireApproval(t, s, true, nv.ID())
		require.True(t, approvalVisible(s, nv.ID()))
	}
}

// approvalConcurrentWrites holds that the decision survives the other
// writers of a node: sessions that come and go, renames, route approvals
// and expiry all persist the node while approval flips, and none of them
// may write a stale decision back. The profiles of the device agree, in
// the database and in memory, with the last decision written.
func approvalConcurrentWrites(t *testing.T, s *State) {
	t.Helper()

	machine := key.NewMachine().Public()
	a := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginKey,
		machine,
		key.NewNode().Public(),
	)
	b := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginKey,
		machine,
		key.NewNode().Public(),
	)
	ids := []types.NodeID{a.ID(), b.ID()}

	const rounds = 40

	var wg sync.WaitGroup

	writer := func(write func(round int, id types.NodeID)) {
		wg.Go(func() {
			for round := range rounds {
				write(round, ids[round%len(ids)])
			}
		})
	}

	writer(func(_ int, id types.NodeID) {
		epoch := s.Connect(id)
		_ = s.Disconnect(id, epoch)
	})
	writer(func(round int, id types.NodeID) {
		_, _ = s.RenameNode(id, fmt.Sprintf("device-%d-%d", id, round))
	})
	writer(func(round int, id types.NodeID) {
		var routes []netip.Prefix
		if round%2 == 0 {
			routes = []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}
		}

		_, _ = s.SetApprovedRoutes(id, routes)
	})
	writer(func(round int, id types.NodeID) {
		_, _ = s.SetNodeExpiry(
			id,
			new(time.Now().Add(time.Duration(round+1)*time.Hour)),
		)
	})

	// One writer decides, so the last decision is known.
	var last bool

	wg.Go(func() {
		for round := range rounds {
			last = round%2 == 0

			_, err := s.SetNodeApproval(ids[round%len(ids)], "", last)
			assert.NoError(t, err)
		}
	})

	wg.Wait()

	requireApproval(t, s, last, ids...)
}

// approvalGuardedWrite holds the answers of [State.SetNodeApproval] that
// change nothing.
func approvalGuardedWrite(t *testing.T, s *State) {
	t.Helper()

	node := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginKey,
		key.NewMachine().Public(),
		key.NewNode().Public(),
	)

	_, err := s.SetNodeApproval(node.ID(), "stale", true)
	require.ErrorIs(t, err, ErrNodeRevisionChanged)
	requireApproval(t, s, false, node.ID())

	_, err = s.SetNodeApproval(node.ID()+1000, "", true)
	require.ErrorIs(t, err, ErrNodeNotInNodeStore)

	// Writing the decision the device has is not a change, nor a new
	// revision for a client holding the old one.
	rev := s.Snapshot().Rev()
	got, err := s.SetNodeApproval(node.ID(), node.Revision(), false)
	require.NoError(t, err)
	require.Equal(t, rev, s.Snapshot().Rev(), "nothing is published")
	require.Equal(t, node.Revision(), got.Revision())

	got, err = s.SetNodeApproval(node.ID(), node.Revision(), true)
	require.NoError(t, err)
	require.True(t, approvalVisible(s, node.ID()))
	require.True(t, got.Approved())
	require.NotEqual(t, node.Revision(), got.Revision())

	_, err = s.SetNodeApproval(node.ID(), node.Revision(), false)
	require.ErrorIs(t, err, ErrNodeRevisionChanged, "the approval is a new revision")
	requireApproval(t, s, true, node.ID())
}

// approvalExpiredNode holds that approval and key expiry do not stand in for
// each other.
func approvalExpiredNode(t *testing.T, s *State) {
	t.Helper()

	node := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginKey,
		key.NewMachine().Public(),
		key.NewNode().Public(),
	)

	expired, err := s.ExpireNodeAt(node.ID(), time.Now().Add(-time.Hour))
	require.NoError(t, err)
	require.True(t, expired.IsExpired())
	requireApproval(t, s, false, node.ID())

	approved, err := s.SetNodeApproval(node.ID(), "", true)
	require.NoError(t, err)
	require.True(t, approved.Approved())
	require.True(t, approved.IsExpired(), "approval does not renew the key")
	require.Empty(t, cmp.Diff(expired.Expiry().Get(), approved.Expiry().Get()))

	row, err := s.db.GetNodeByID(node.ID())
	require.NoError(t, err)
	require.True(t, row.Approved)
	require.True(t, row.IsExpired())
}

// approvalRouter holds that a pending device serves no route: its approved
// routes wait with it.
func approvalRouter(t *testing.T, s *State) {
	t.Helper()

	route := netip.MustParsePrefix("192.0.2.0/24")
	uid := types.UserID(approvalUser(t, s).ID)

	req := approvalRegisterRequest(
		approvalKey(t, s, hsdb.NewPreAuthKey{User: &uid}),
		key.NewNode().Public(),
	)
	req.Hostinfo.RoutableIPs = []netip.Prefix{route}

	node, err := s.HandleNodeFromPreAuthKey(req, key.NewMachine().Public())
	require.NoError(t, err)

	_, err = s.SetApprovedRoutes(node.ID(), []netip.Prefix{route})
	require.NoError(t, err)

	epoch := s.Connect(node.ID())
	require.NotZero(t, epoch)
	require.Empty(
		t,
		s.GetNodePrimaryRoutes(node.ID()),
		"a pending router is not elected",
	)

	_, err = s.SetNodeApproval(node.ID(), "", true)
	require.NoError(t, err)
	require.Equal(t, []netip.Prefix{route}, s.GetNodePrimaryRoutes(node.ID()))

	_, err = s.SetNodeApproval(node.ID(), "", false)
	require.NoError(t, err)
	require.Empty(
		t,
		s.GetNodePrimaryRoutes(node.ID()),
		"an unapproved router stops serving",
	)
}

// approvalAutoApprovedRouter holds that the auto-approvers meet what a
// waiting device announces when it announces it, as Tailscale's do (KB
// 1337): approval then serves the route at once, and the client sends no
// new report on approval. While the device waits the approval is a record
// only; nothing is elected.
func approvalAutoApprovedRouter(t *testing.T, s *State) {
	t.Helper()

	route := netip.MustParsePrefix("198.51.100.0/24")
	user := approvalUser(t, s)
	uid := types.UserID(user.ID)

	_, err := s.SetPolicy(fmt.Appendf(
		nil,
		`{
		"autoApprovers": {"routes": {%q: [%q]}},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`,
		route,
		user.Name+"@",
	))
	require.NoError(t, err)

	node := approvalEnroll(
		t,
		s,
		approvalKey(t, s, hsdb.NewPreAuthKey{User: &uid}),
		key.NewMachine().Public(),
		key.NewNode().Public(),
	)
	require.False(t, node.Approved())

	require.NoError(
		t,
		s.UpdateNodeFromMapRequest(t.Context(), node.ID(), tailcfg.MapRequest{
			NodeKey: node.NodeKey(),
			Hostinfo: &tailcfg.Hostinfo{
				Hostname:    "device",
				RoutableIPs: []netip.Prefix{route},
			},
		}),
	)

	waiting, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	require.Equal(
		t,
		[]netip.Prefix{route},
		waiting.ApprovedRoutes().AsSlice(),
		"announced while waiting, approved by the auto-approvers",
	)

	row, err := s.db.GetNodeByID(node.ID())
	require.NoError(t, err)
	require.Equal(t, []netip.Prefix{route}, []netip.Prefix(row.ApprovedRoutes))

	require.NotZero(t, s.Connect(node.ID()))
	require.Empty(t, s.GetNodePrimaryRoutes(node.ID()), "a waiting router is not elected")

	_, err = s.SetNodeApproval(node.ID(), "", true)
	require.NoError(t, err)
	require.Equal(
		t,
		[]netip.Prefix{route},
		s.GetNodePrimaryRoutes(node.ID()),
		"approval serves the route with no new report",
	)
}

// approvalWaitsForRegistration holds a new profile between its row and its
// place in memory, where an unapproval that did not wait would reach
// the row and miss the NodeStore, leaving the profile approved in memory.
func approvalWaitsForRegistration(t *testing.T, s *State) {
	t.Helper()

	machine := key.NewMachine().Public()
	a := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginPreapprovedKey,
		machine,
		key.NewNode().Public(),
	)
	uid := types.UserID(approvalUser(t, s).ID)
	secret := approvalKey(t, s, hsdb.NewPreAuthKey{User: &uid})

	inserted, release := make(chan struct{}), make(chan struct{})

	s.SetNodeInsertedHookForTesting(func() { close(inserted); <-release })
	defer s.SetNodeInsertedHookForTesting(nil)

	var (
		wg                  sync.WaitGroup
		b                   types.NodeView
		enrollErr, unappErr error
	)

	wg.Go(func() {
		b, enrollErr = s.HandleNodeFromPreAuthKey(
			approvalRegisterRequest(secret, key.NewNode().Public()),
			machine,
		)
	})
	<-inserted

	wg.Go(func() { _, unappErr = s.SetNodeApproval(a.ID(), "", false) })

	// The registration holds the device; the unapproval queues behind it.
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var refs int

		s.registerLocks.Compute(
			machine,
			func(l *registrationLock, loaded bool) (*registrationLock, xsync.ComputeOp) {
				if loaded {
					refs = l.refs
				}

				return l, xsync.CancelOp
			},
		)
		assert.Equal(c, 2, refs)
	}, 10*time.Second, time.Millisecond)

	close(release)
	wg.Wait()

	require.NoError(t, enrollErr)
	require.NoError(t, unappErr)
	require.True(t, b.Approved(), "the registration saw the device approved")
	requireApproval(t, s, false, a.ID(), b.ID())
}

var errApprovalInsert = errors.New("reject registration insert")

// approvalRollsBack holds that the approval a pre-approved key gives the
// other profiles of its device is part of its registration: neither survives
// without the other, and the key is not spent.
func approvalRollsBack(t *testing.T, s *State) {
	t.Helper()

	machine := key.NewMachine().Public()
	a := approvalLoginAs(
		t,
		s,
		approvalUser(t, s),
		loginKey,
		machine,
		key.NewNode().Public(),
	)

	uid := types.UserID(approvalUser(t, s).ID)
	stored, secret, err := s.CreateAuthKeyIf(
		hsdb.NewPreAuthKey{User: &uid, Preapproved: true},
		func(TagPolicy) error { return nil },
	)
	require.NoError(t, err)

	const failInsert = "test:approval_fail_insert"

	require.NoError(t, s.db.DB.Callback().Create().Before("gorm:create").
		Register(failInsert, func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" {
				_ = tx.AddError(errApprovalInsert)
			}
		}))

	req := approvalRegisterRequest(secret.Key, key.NewNode().Public())
	_, err = s.HandleNodeFromPreAuthKey(req, machine)

	require.NoError(t, s.db.DB.Callback().Create().Remove(failInsert))
	require.ErrorIs(t, err, errApprovalInsert)
	requireApproval(t, s, false, a.ID())

	pak, err := s.GetPreAuthKeyByID(stored.ID)
	require.NoError(t, err)
	require.False(t, pak.Used)

	b, err := s.HandleNodeFromPreAuthKey(req, machine)
	require.NoError(t, err)
	requireApproval(t, s, true, a.ID(), b.ID())
}

// TestDeviceApprovalSurvivesSettingAndRestart turns the setting off under
// pending devices: they wait for an administrator all the same, also once
// the server starts without it.
func TestDeviceApprovalSurvivesSettingAndRestart(t *testing.T) {
	eachDatabaseWith(
		t,
		func(cfg *types.Config) { cfg.Node.DeviceApproval = true },
		func(t *testing.T, s *State) {
			t.Helper()

			require.True(t, s.DeviceApproval())

			user := approvalUser(t, s)
			pending := approvalLoginAs(
				t,
				s,
				user,
				loginKey,
				key.NewMachine().Public(),
				key.NewNode().Public(),
			)
			approved := approvalLoginAs(
				t,
				s,
				user,
				loginPreapprovedKey,
				key.NewMachine().Public(),
				key.NewNode().Public(),
			)

			s.SetDeviceApprovalForTesting(false)
			requireApproval(t, s, false, pending.ID())

			require.NoError(t, s.Close())

			cfg := *s.cfg
			cfg.Node.DeviceApproval = false

			reopened, err := NewState(t.Context(), &cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = reopened.Close() })

			require.False(t, reopened.DeviceApproval())
			requireApproval(t, reopened, false, pending.ID())
			requireApproval(t, reopened, true, approved.ID())

			for _, want := range []types.NodeView{pending, approved} {
				got, ok := reopened.GetNodeByID(want.ID())
				require.True(t, ok)
				require.Equal(t, want.Revision(), got.Revision())
			}
		},
	)
}

var approvalUsers atomic.Uint64

// approvalUser is a new user, named apart from every other.
func approvalUser(tb testing.TB, s *State) *types.User {
	tb.Helper()

	return s.CreateUserForTest(fmt.Sprintf("approval%d", approvalUsers.Add(1)))
}

// approvalKey makes the key k describes and returns its secret.
func approvalKey(tb testing.TB, s *State, k hsdb.NewPreAuthKey) string {
	tb.Helper()

	_, secret, err := s.CreateAuthKeyIf(k, func(TagPolicy) error { return nil })
	require.NoError(tb, err)

	return secret.Key
}

func approvalRegisterRequest(
	secret string,
	node key.NodePublic,
) tailcfg.RegisterRequest {
	return tailcfg.RegisterRequest{
		NodeKey:  node,
		Auth:     &tailcfg.RegisterResponseAuth{AuthKey: secret},
		Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
	}
}

func approvalEnroll(
	tb testing.TB,
	s *State,
	secret string,
	machine key.MachinePublic,
	node key.NodePublic,
) types.NodeView {
	tb.Helper()

	n, err := s.HandleNodeFromPreAuthKey(
		approvalRegisterRequest(secret, node),
		machine,
	)
	require.NoError(tb, err)

	return n
}

// approvalLoginAs logs machine in to user the way login names, with a key
// of the user's made for it.
func approvalLoginAs(
	tb testing.TB,
	s *State,
	user *types.User,
	login approvalLogin,
	machine key.MachinePublic,
	node key.NodePublic,
) types.NodeView {
	tb.Helper()

	uid := types.UserID(user.ID)

	if login == loginKey || login == loginPreapprovedKey {
		secret := approvalKey(tb, s, hsdb.NewPreAuthKey{
			User: &uid, Preapproved: login == loginPreapprovedKey,
		})

		return approvalEnroll(tb, s, secret, machine, node)
	}

	method := util.RegisterMethodOIDC
	if login == loginManual {
		method = util.RegisterMethodCLI
	}

	id := types.MustAuthID()
	require.NoError(tb, s.SetAuthCacheEntry(id, types.NewRegisterAuthRequest(
		&types.RegistrationData{
			MachineKey: machine,
			NodeKey:    node,
			Hostname:   "device",
			Hostinfo:   &tailcfg.Hostinfo{Hostname: "device"},
		},
	)))

	n, err := s.HandleNodeFromAuthPath(id, uid, nil, method)
	require.NoError(tb, err)

	return n
}

// approvalVisible reports whether every one of ids is some other node's
// peer in the snapshot served now.
func approvalVisible(s *State, ids ...types.NodeID) bool {
	snap := s.Snapshot()

	for _, id := range ids {
		seen := false

		for _, n := range snap.ListNodes().All() {
			if n.ID() != id && slices.Contains(snap.ListPeerIDs(n.ID()), id) {
				seen = true

				break
			}
		}

		if !seen {
			return false
		}
	}

	return true
}

// requireApproval holds the decision of each node to want, in memory
// and in its row.
func requireApproval(tb testing.TB, s *State, want bool, ids ...types.NodeID) {
	tb.Helper()

	for _, id := range ids {
		n, ok := s.GetNodeByID(id)
		require.True(tb, ok, "node %d", id)
		require.Equal(tb, want, n.Approved(), "node %d in memory", id)

		row, err := s.db.GetNodeByID(id)
		require.NoError(tb, err)
		require.Equal(tb, want, row.Approved, "node %d in the database", id)
	}
}

// TestDeviceApprovalAnswersForADeletedNode: a decision holds for every profile
// of a device, so it is answered as made though the node it named is deleted
// before it is published.
func TestDeviceApprovalAnswersForADeletedNode(t *testing.T) {
	s, alice, bob := loginState(t)
	mk := key.NewMachine().Public()

	named, err := s.loginForTest(mk, alice)
	require.NoError(t, err)
	other, err := s.loginForTest(mk, bob)
	require.NoError(t, err)
	require.NotEqual(t, named.ID(), other.ID())

	require.NoError(t, s.db.DB.Callback().Update().After("gorm:update").Register(
		"delete",
		func(*gorm.DB) { s.world.DeleteNode(named.ID()) },
	))

	got, err := s.SetNodeApproval(named.ID(), "", false)
	require.NoError(t, err)
	require.True(t, got.Valid())
	assert.Equal(t, named.ID(), got.ID())
	assert.False(t, got.Approved())

	left, ok := s.GetNodeByID(other.ID())
	require.True(t, ok)
	assert.False(t, left.Approved(), "the decision holds for the other profile")
}

// TestApprovalWhileANodeIsDeleted: a node is served until its deletion took it out of
// memory, which is after its row is gone. A decision on its device that comes between is
// shown for it as for the others, whichever of them it names, or no order of the two
// gives what a read shows.
func TestApprovalWhileANodeIsDeleted(t *testing.T) {
	for name, tt := range map[string]struct {
		alone, namesOther bool
	}{
		"names the node":  {},
		"names the other": {namesOther: true},
		"no other":        {alone: true},
	} {
		t.Run(name, func(t *testing.T) {
			s, alice, bob := loginState(t)
			mk := key.NewMachine().Public()

			leaves, err := s.loginForTest(mk, alice)
			require.NoError(t, err)

			named := leaves
			ids := []types.NodeID{leaves.ID()}

			if !tt.alone {
				other, err := s.loginForTest(mk, bob)
				require.NoError(t, err)

				ids = append(ids, other.ID())
				if tt.namesOther {
					named = other
				}
			}

			require.NoError(t, s.deleteNodeRow(leaves))

			got, err := s.SetNodeApproval(named.ID(), "", false)
			require.NoError(t, err)
			assert.False(t, got.Approved())

			for _, id := range ids {
				n, ok := s.GetNodeByID(id)
				require.True(t, ok)
				assert.False(t, n.Approved(), "node %d", id)
			}

			require.True(t, s.removeNode(leaves.ID()))

			_, err = s.SetNodeApproval(leaves.ID(), "", true)
			require.ErrorIs(t, err, ErrNodeNotInNodeStore)
		})
	}
}

// TestLoginApprovesADeviceWhileANodeIsDeleted: as [TestApprovalWhileANodeIsDeleted], of
// the decision that a login with a pre-approved key brings.
func TestLoginApprovesADeviceWhileANodeIsDeleted(t *testing.T) {
	for name, joins := range map[string]bool{"a new node": true, "a node again": false} {
		t.Run(name, func(t *testing.T) {
			s, alice, bob := loginState(t)
			s.SetDeviceApprovalForTesting(true)

			mk := key.NewMachine().Public()
			leaves, err := s.loginForTest(mk, bob)
			require.NoError(t, err)
			require.False(t, leaves.Approved())

			if !joins {
				_, err = s.loginForTest(mk, alice)
				require.NoError(t, err)
			}

			_, made, err := s.CreateAuthKeyIf(
				hsdb.NewPreAuthKey{User: alice.TypedID(), Preapproved: true},
				func(TagPolicy) error { return nil },
			)
			require.NoError(t, err)
			require.NoError(t, s.deleteNodeRow(leaves))

			got, err := s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					NodeKey:  key.NewNode().Public(),
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: made.Key},
					Hostinfo: &tailcfg.Hostinfo{Hostname: "approved"},
				},
				mk,
			)
			require.NoError(t, err)
			assert.True(t, got.Approved())

			n, ok := s.GetNodeByID(leaves.ID())
			require.True(t, ok)
			assert.True(t, n.Approved())
		})
	}
}

// TestLoginWhoseNameIsNotStored: another node takes the name of a login while that is
// stored, so the graph gives it a second one. A failure to store that does not undo the
// login, nor the approval it gave the other profiles of the device.
func TestLoginWhoseNameIsNotStored(t *testing.T) {
	s, alice, bob := loginState(t)
	s.SetDeviceApprovalForTesting(true)

	mk := key.NewMachine().Public()
	mine, err := s.loginForTest(mk, alice)
	require.NoError(t, err)
	theirs, err := s.loginForTest(mk, bob)
	require.NoError(t, err)
	require.False(t, theirs.Approved())

	_, made, err := s.CreateAuthKeyIf(
		hsdb.NewPreAuthKey{User: alice.TypedID(), Preapproved: true},
		func(TagPolicy) error { return nil },
	)
	require.NoError(t, err)

	// The login writes the row, then the second name.
	var writes atomic.Int32

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").Register(
		"fail",
		func(tx *gorm.DB) {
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
		},
	))

	nodeKey := key.NewNode().Public()
	got, err := s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			NodeKey:  nodeKey,
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: made.Key},
			Hostinfo: &tailcfg.Hostinfo{Hostname: "taken"},
		},
		mk,
	)
	require.NoError(t, err)
	require.EqualValues(t, 2, writes.Load(), "precondition: the name was written again")
	assert.Equal(t, mine.ID(), got.ID())
	assert.True(t, got.Approved())

	other, ok := s.GetNodeByID(theirs.ID())
	require.True(t, ok)
	assert.True(t, other.Approved(), "the approval is for the device")
}

// TestApprovalAndRenameWithOneRevision: of a decision on a device and a rename
// that both name the revision they read, only one holds.
func TestApprovalAndRenameWithOneRevision(t *testing.T) {
	s, alice, _ := loginState(t)

	node, err := s.loginForTest(key.NewMachine().Public(), alice)
	require.NoError(t, err)

	renamed := make(chan error, 1)

	var once sync.Once

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").Register(
		"rename",
		func(*gorm.DB) {
			once.Do(func() {
				go func() {
					_, err := s.PatchNode(
						node.ID(),
						node.Revision(),
						NodePatch{Name: new("other")},
					)
					renamed <- err
				}()

				waitParked(t, "(*State).PatchNode(", "PatchNode")
			})
		},
	))

	_, err = s.SetNodeApproval(node.ID(), node.Revision(), false)
	require.NoError(t, err)
	require.ErrorIs(t, <-renamed, ErrNodeRevisionChanged)

	after, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.False(t, after.Approved())
	assert.Equal(t, node.GivenName(), after.GivenName())
}

// TestJoinBesideTheDeleteOfTheLastNode: a node that joins a device as its only
// other node is deleted comes before the delete or after it, by its approval and
// by its name alike.
func TestJoinBesideTheDeleteOfTheLastNode(t *testing.T) {
	for _, rowGone := range []string{"before the join", "during the join"} {
		t.Run(rowGone, func(t *testing.T) {
			s, alice, bob := loginState(t)
			mk := key.NewMachine().Public()

			last, err := s.loginForTest(mk, alice)
			require.NoError(t, err)
			require.True(t, last.Approved())
			s.SetDeviceApprovalForTesting(true)

			drop := func() {
				done := make(chan error, 1)

				go func() {
					err := s.deleteNodeRow(last)
					done <- err
				}()

				assert.NoError(t, <-done)
			}

			if rowGone == "before the join" {
				drop()
			}

			s.nodeInserted = func() {
				if rowGone == "during the join" {
					drop()
				}

				s.world.DeleteNode(last.ID())
			}

			joined, err := s.loginForTest(mk, bob)
			require.NoError(t, err)

			row, err := s.db.GetNodeByID(joined.ID())
			require.NoError(t, err)

			// The delete ends after the join began, so it can come second.
			assert.True(t, joined.Approved())
			assert.True(t, row.Approved)
			assert.Equal(t, last.GivenName()+"-1", joined.GivenName())
			assert.Equal(t, joined.GivenName(), row.GivenName)
		})
	}
}

// TestJoinThatGetsAnotherName: a node that joins a device loses the name it chose
// to a DNS record, after the device's only other node was deleted. The name it gets
// is of a moment after the delete, so its approval is too.
func TestJoinThatGetsAnotherName(t *testing.T) {
	for _, sibling := range []string{"deleted", "kept"} {
		for _, preapproved := range []bool{false, true} {
			name := fmt.Sprintf("%s/preapproved=%t", sibling, preapproved)
			t.Run(name, func(t *testing.T) {
				s, alice, bob := loginState(t)
				mk := key.NewMachine().Public()

				last, err := s.loginForTest(mk, alice)
				require.NoError(t, err)

				s.SetDeviceApprovalForTesting(true)

				taken := last.GivenName() + "-1"
				s.nodeInserted = func() {
					done := make(chan struct{})

					// Requests of others, which hold no lock of the join.
					go func() {
						defer close(done)

						if sibling == "deleted" {
							assert.NoError(t, s.DeleteNodeIf(last.ID(), ""))
						}

						reserveName(s, taken)
					}()

					<-done
				}

				_, pak, err := s.CreateAuthKeyIf(
					hsdb.NewPreAuthKey{User: bob.TypedID(), Preapproved: preapproved},
					func(TagPolicy) error { return nil },
				)
				require.NoError(t, err)

				joined, err := s.keyLoginForTest(mk, pak.Key)
				require.NoError(t, err)

				row, err := s.db.GetNodeByID(joined.ID())
				require.NoError(t, err)

				assert.NotEqual(t, taken, joined.GivenName())
				assert.Equal(t, sibling == "kept" || preapproved, joined.Approved())
				assert.Equal(t, joined.Approved(), row.Approved)
				assert.Equal(t, joined.GivenName(), row.GivenName)
			})
		}
	}
}

// TestJoinWhoseSecondApprovalIsNotStored: a new node is decided on again as it
// gets another name. If that is not stored at once, the device waits all the same
// though its row was approved, and the row has that in the end.
func TestJoinWhoseSecondApprovalIsNotStored(t *testing.T) {
	s, alice, bob := loginState(t)
	mk := key.NewMachine().Public()

	last, err := s.loginForTest(mk, alice)
	require.NoError(t, err)

	s.SetDeviceApprovalForTesting(true)

	s.nodeInserted = func() {
		done := make(chan struct{})

		go func() {
			defer close(done)

			assert.NoError(t, s.DeleteNodeIf(last.ID(), ""))
			reserveName(s, last.GivenName()+"-1")
		}()

		<-done

		var failed atomic.Bool

		assert.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
			Register("fail_second_approval", func(tx *gorm.DB) {
				if tx.Statement.Table == "nodes" && !failed.Swap(true) {
					_ = tx.AddError(errInjectedNodeUpdate)
				}
			}))
	}

	_, err = s.loginForTest(mk, bob)
	require.ErrorIs(t, err, errInjectedNodeUpdate)

	profiles := s.Snapshot().profiles(mk)
	require.Len(t, profiles, 1)

	require.NoError(t, onceSettled(t, func() error {
		_, err := s.RenameNode(profiles[0], "renamed")

		return err
	}))

	held, ok := s.GetNodeByID(profiles[0])
	require.True(t, ok)

	row, err := s.db.GetNodeByID(profiles[0])
	require.NoError(t, err)
	assert.False(t, held.Approved())
	assert.False(t, row.Approved)
	assert.Equal(t, "renamed", row.GivenName)
}

// TestLoginApprovesADeviceAtOnce: a login that approves its device gives every
// profile of it the decision in one step, so no reader sees half a device
// approved.
func TestLoginApprovesADeviceAtOnce(t *testing.T) {
	for _, known := range []bool{false, true} {
		for _, login := range []approvalLogin{loginPreapprovedKey, loginManual} {
			t.Run(fmt.Sprintf("%v/known=%t", login, known), func(t *testing.T) {
				s, alice, bob := loginState(t)
				s.SetDeviceApprovalForTesting(true)

				// The reader may miss the moment, so it gets several.
				for range 20 {
					requireOneDecision(t, s, alice, bob, login, known)
				}
			})
		}
	}
}

// requireOneDecision logs alice in on a waiting device of bob's, and of hers if
// it is known, beside a reader that compares its profiles.
func requireOneDecision(
	t *testing.T,
	s *State,
	alice, bob *types.User,
	login approvalLogin,
	known bool,
) {
	t.Helper()

	mk := key.NewMachine().Public()
	other, err := s.loginForTest(mk, bob)
	require.NoError(t, err)

	if known {
		_, err := s.loginForTest(mk, alice)
		require.NoError(t, err)
	}

	requireApproval(t, s, false, other.ID())

	stop, half := make(chan struct{}), make(chan bool, 1)

	go func() {
		for {
			approved := map[bool]bool{}
			for _, n := range s.Snapshot().GetNodesByMachineKey(mk) {
				approved[n.Approved()] = true
			}

			if len(approved) > 1 {
				half <- true

				return
			}

			select {
			case <-stop:
				half <- false

				return
			default:
			}
		}
	}()

	node := approvalLoginAs(t, s, alice, login, mk, key.NewNode().Public())

	close(stop)
	require.False(t, <-half, "half a device is approved")
	requireApproval(t, s, true, node.ID(), other.ID())
}
