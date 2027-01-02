package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

var errAway = errors.New("the database is away")

// backgroundReads are the reads by which the server learns in the background how a
// write ended. While away is set they fail, and the server asks again later: they
// come at any time, as another operation does.
type backgroundReads struct{ away atomic.Bool }

func readsLate(t *testing.T, s *State) *backgroundReads {
	t.Helper()

	b := &backgroundReads{}

	require.NoError(t, s.db.DB.Callback().Query().Before("*").
		Register("background", func(tx *gorm.DB) {
			if b.away.Load() &&
				strings.Contains(string(debug.Stack()), ".untilAnswered(") {
				_ = tx.AddError(errAway)
			}
		}))

	return b
}

// over lets them come and waits for what they start. Memory then has what the rows
// have, of the nodes with an ID after before.
func (b *backgroundReads) over(rt *rapid.T, s *State, before types.NodeID) {
	b.away.Store(false)
	s.WaitLearnedForTest()
	require.Empty(rt, memoryDiff(s, before))
}

// memoryDiff is how the nodes in memory with an ID after before differ from their
// rows, or "".
func memoryDiff(s *State, before types.NodeID) string {
	rows, err := s.db.ListNodes()
	if err != nil {
		return err.Error()
	}

	stored, served := map[types.NodeID]map[string]string{}, map[types.NodeID]map[string]string{}

	for _, n := range rows {
		if n.ID > before {
			stored[n.ID] = rowOf(n)
		}
	}

	for _, n := range s.ListNodes().All() {
		if n.ID() > before {
			served[n.ID()] = rowOf(n.AsStruct())
		}
	}

	var out []string

	ids := slices.AppendSeq(slices.Collect(maps.Keys(stored)), maps.Keys(served))
	slices.Sort(ids)

	for _, id := range slices.Compact(ids) {
		row, node := stored[id], served[id]

		switch {
		case row == nil && node != nil:
			out = append(out, fmt.Sprintf("n%d is served and not stored", id))
		case row != nil && node == nil:
			out = append(out, fmt.Sprintf("n%d is stored and not served", id))
		}

		for field, is := range row {
			if node != nil && node[field] != is {
				out = append(
					out,
					fmt.Sprintf(
						"n%d: %s is %s, in memory %s",
						id,
						field,
						is,
						node[field],
					),
				)
			}
		}
	}

	return strings.Join(out, "; ")
}

// againIfUnreached does what an admin does whose request met a connection of the
// pool from when the database was away: it does do again. Such a request
// must have stored nothing.
func againIfUnreached(rt require.TestingT, s *State, do func() error) error {
	unreached := func(err error) bool {
		_, is := errors.AsType[*pgconn.ConnectError](err)

		return is || pgconn.SafeToRetry(err)
	}

	// The pool can hold several of them.
	const tries = 20

	stored := func() []string {
		tables := []string{"users", "nodes", "credentials"}
		out := make([]string, 0, len(tables))

		for _, table := range tables {
			var ids []string

			err := s.db.DB.Table(table).Order("id").Pluck("id", &ids).Error
			for i := 0; unreached(err) && i < tries; i++ {
				err = s.db.DB.Table(table).Order("id").Pluck("id", &ids).Error
			}

			require.NoError(rt, err)

			out = append(out, table+": "+strings.Join(ids, " "))
		}

		return out
	}

	var err error

	for range tries {
		before := stored()

		err = do()
		if !unreached(err) {
			return err
		}

		require.Equal(rt, before, stored(), "a request that reached no database: %v", err)
	}

	return err
}

// rowOf is what the database holds of n, by field, without the times that say when
// it was written.
func rowOf(n *types.Node) map[string]string {
	out := map[string]string{}
	not := []string{"User", "AuthKey", "CreatedAt", "UpdatedAt", "LastSeen"}

	for f := range reflect.TypeFor[types.Node]().Fields() {
		if f.Tag.Get("gorm") == "-" || slices.Contains(not, f.Name) {
			continue
		}

		v := reflect.ValueOf(n).Elem().FieldByIndex(f.Index).Interface()
		if at, ok := v.(*time.Time); ok && at != nil {
			v = at.UTC().Truncate(time.Microsecond)
		}

		text, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}

		out[f.Name] = string(text)
		if out[f.Name] == "[]" {
			out[f.Name] = "null"
		}
	}

	return out
}

// drawLost draws what becomes of a COMMIT that gets no answer: PostgreSQL makes it, never
// sees it, or takes it back for the cancel request of the client that lost it.
func drawLost(rt *rapid.T) commitFault {
	how := rapid.SampledFrom([]string{"stored", "stored", "not sent", "cancelled"}).
		Draw(rt, "the lost COMMIT is")

	return commitFault{drop: how == "not sent", cancelled: how == "cancelled"}
}

// TestRapidUserDeletionOfUnknownEnd: however the COMMIT of a user's deletion is
// lost, what is served is what is stored in the end, without a restart and without
// a repeat, whatever else happens before the server asks how it ended.
func TestRapidUserDeletionOfUnknownEnd(t *testing.T) {
	s, p, cfg := lostCommitState(t, nil)
	s = withoutCommitStatus(t, s, cfg)
	background := readsLate(t, s)
	other := key.NewMachine().Public()

	var users int

	_, pak, err := s.CreateAuthKeyIf(
		db.NewPreAuthKey{Reusable: true, Tags: []string{"tag:a"}},
		func(TagPolicy) error { return nil },
	)
	require.NoError(t, err)

	rapid.Check(t, func(rt *rapid.T) {
		users++

		// The cases share a server: starting one takes most of a case's time.
		var before types.NodeID
		for _, n := range s.ListNodes().All() {
			before = max(before, n.ID())
		}

		l := lostCommitLogins{
			t: t, s: s, user: s.CreateUserForTest(fmt.Sprintf("user%d", users)),
		}
		uid := types.UserID(l.user.ID)

		require.NoError(rt, s.UpdatePolicyManagerUsersForTest())

		_, err := s.SetPolicy(
			fmt.Appendf(nil, `{"tagOwners": {"tag:a": ["%s@"]}}`, l.user.Name),
		)
		require.NoError(rt, err)

		keys := []string{
			l.key(true),
			l.keyFrom(db.NewPreAuthKey{Reusable: true, Tags: []string{"tag:a"}}),
		}

		var nodes []types.NodeView

		join := func(what string, authKey string) {
			for range rapid.IntRange(0, 2).Draw(rt, what) {
				node, err := l.join(key.NewMachine().Public(), authKey)
				require.NoError(rt, err)

				nodes = append(nodes, node)
			}
		}
		join("nodes of the user", keys[0])
		join("tagged nodes that the user made", keys[1])

		// A login beside the deletion: of a new device or one of those, with
		// either key or in a browser.
		machine := key.NewMachine().Public()
		if len(nodes) > 0 && rapid.Bool().Draw(rt, "a known device") {
			machine = rapid.SampledFrom(nodes).Draw(rt, "device").MachineKey()
		}

		how := rapid.IntRange(0, len(keys)).Draw(rt, "the login's key")
		login := func() {
			if how == len(keys) {
				_ = l.browser(machine)
			} else {
				_, _ = l.join(machine, keys[how])
			}
		}

		var logins sync.WaitGroup

		// met is told once the deletion comes to its COMMIT, and closed if it never does.
		met := make(chan bool, 1)

		fault := drawLost(rt)
		fault.down = rapid.Bool().Draw(rt, "the database is away")

		switch rapid.IntRange(0, 2).Draw(rt, "a login comes") {
		case 1:
			// The deletion's locks are held.
			fault.seen = func() { met <- true }

			logins.Go(func() {
				if <-met {
					login()
				}
			})
		case 2:
			logins.Go(login)
		}

		withNodes := rapid.Bool().Draw(rt, "with its nodes")

		background.away.Store(true)
		p.fault(fault)

		_, err = s.DeleteUserIf(uid, withNodes, false, "")

		if !p.happened() {
			require.ErrorIs(rt, err, db.ErrUserStillHasNodes)
			require.False(rt, withNodes)
			p.take([]byte("commit\x00"), "", p.database)
			close(met)
		}

		p.reach(true)
		logins.Wait()

		// The fault can have met the login, and taken the database away only now.
		p.reach(true)

		// What each finds depends on how the deletion ended.
		others := []func(){
			func() { background.away.Store(false) },
			func() {
				withNodes := rapid.Bool().Draw(rt, "again with its nodes")

				err := againIfUnreached(rt, s, func() error {
					_, err := s.DeleteUserIf(uid, withNodes, false, "")

					return err
				})
				if !errors.Is(err, db.ErrUserNotFound) &&
					!errors.Is(err, db.ErrUserStillHasNodes) &&
					!errors.Is(err, ErrDeviceUnsure) {
					require.NoError(rt, err)
				}
			},
			func() {
				if len(nodes) > 0 {
					node := rapid.SampledFrom(nodes).Draw(rt, "tagged")
					_, _ = s.SetNodeTags(node.ID(), []string{"tag:a"})
				}
			},
			func() { _, _ = s.BackfillNodeIPs() },
		}

		then := rapid.SliceOfN(rapid.IntRange(0, len(others)-1), 0, 6)
		for _, i := range then.Draw(rt, "then") {
			others[i]()
		}

		background.over(rt, s, before)

		// A device that comes now gets none of the addresses that are taken.
		join("devices after it", pak.Key)

		held := map[netip.Addr]bool{}

		for _, n := range s.ListNodes().All() {
			if n.ID() <= before {
				continue
			}

			for _, ip := range n.IPs() {
				require.False(rt, held[ip], "two nodes have %s", ip)
				require.True(rt, s.ipAlloc.InUseForTesting(ip), "%s is free", ip)
				held[ip] = true
			}
		}

		// What a node had that is gone is free again.
		for _, n := range nodes {
			if _, ok := s.GetNodeByID(n.ID()); ok {
				continue
			}

			require.False(rt, s.nodeKeyTaken(n.NodeKey(), other), "its node key is taken")

			for _, ip := range n.IPs() {
				if !held[ip] {
					require.False(rt, s.ipAlloc.InUseForTesting(ip), "%s is taken", ip)
				}
			}
		}
	})
}

// TestRapidLostLoginIsTakenWhole: a login that was stored though the answer to its
// COMMIT was lost is in memory as a whole in the end, and one that was not stored
// is not at all, whatever else writes the row before the server reads it.
func TestRapidLostLoginIsTakenWhole(t *testing.T) {
	s, p, cfg := lostCommitState(
		t, func(cfg *types.Config) { cfg.Node.DeviceApproval = true },
	)
	s = withoutCommitStatus(t, s, cfg)
	background := readsLate(t, s)

	var users int

	user := func(name string) lostCommitLogins {
		return lostCommitLogins{
			t: t, s: s, user: s.CreateUserForTest(fmt.Sprintf("%s%d", name, users)),
		}
	}

	rapid.Check(t, func(rt *rapid.T) {
		users++

		owner, maker := user("owner"), user("maker")

		require.NoError(rt, s.UpdatePolicyManagerUsersForTest())

		_, err := s.SetPolicy(
			fmt.Appendf(nil, `{"tagOwners": {"tag:a": ["%s@"]}}`, maker.user.Name),
		)
		require.NoError(rt, err)

		var before types.NodeID
		for _, n := range s.ListNodes().All() {
			before = max(before, n.ID())
		}

		// A tagged node outlives the user who made its key.
		tags := rapid.IntRange(0, 2).Draw(rt, "no tags, its key's, or later ones")
		tagged, later := tags > 0, tags == 2

		authKey := owner.key(true)

		switch {
		case later:
			authKey = maker.key(true)
		case tagged:
			authKey = maker.keyFrom(
				db.NewPreAuthKey{Reusable: true, Tags: []string{"tag:a"}},
			)
		}

		machine := key.NewMachine().Public()
		node, err := owner.join(machine, authKey)
		require.NoError(rt, err)

		id := node.ID()

		if later {
			_, err = s.SetNodeTags(id, []string{"tag:a"})
			require.NoError(rt, err)
		}

		if rapid.Bool().Draw(rt, "it is approved") {
			_, err = s.SetNodeApproval(id, "", true)
			require.NoError(rt, err)
		}

		if rapid.Bool().Draw(rt, "it has no IPv6 address") {
			stripIPv6(t, s, id)
		}

		nodeKey := node.NodeKey()
		if rapid.Bool().Draw(rt, "a new node key") {
			nodeKey = key.NewNode().Public()
		}

		hostinfo := &tailcfg.Hostinfo{Hostname: "device", OS: "plan9"}
		method := rapid.SampledFrom([]string{
			util.RegisterMethodAuthKey, util.RegisterMethodCLI, util.RegisterMethodOIDC,
		}).Draw(rt, "the login")

		login := func() error {
			if method == util.RegisterMethodAuthKey {
				req := tailcfg.RegisterRequest{
					NodeKey:  nodeKey,
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: authKey},
					Hostinfo: hostinfo,
				}
				_, err := s.HandleNodeFromPreAuthKey(req, machine)

				return err
			}

			until := time.Now().Add(42 * time.Hour).Truncate(time.Second)
			asked := types.MustAuthID()
			require.NoError(rt, s.SetAuthCacheEntry(
				asked,
				types.NewRegisterAuthRequest(&types.RegistrationData{
					MachineKey: machine, NodeKey: nodeKey,
					Hostname: "device", Hostinfo: hostinfo,
				}),
			))

			uid := types.UserID(owner.user.ID)
			_, err := s.HandleNodeFromAuthPath(asked, uid, &until, method)

			return err
		}

		background.away.Store(true)
		p.fault(drawLost(rt))

		err = login()

		if !p.happened() {
			p.take([]byte("commit\x00"), "", p.database)
			require.NoError(rt, err)
		} else {
			require.True(rt, errorIsUnknown(err), "%v", err)
		}

		// Nobody else changes these of a node in doubt.
		of := func() map[string]string {
			row, err := s.db.GetNodeByID(id)
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}

			require.NoError(rt, err)

			out := rowOf(row)
			for _, may := range []string{
				"IPv4", "IPv6", "AuthKeyID", "CreatedByUserID", "Approved", "GivenName",
			} {
				delete(out, may)
			}

			return out
		}
		want := of()
		require.NotNil(rt, want, "the login leaves no node")

		// Only the end of its user takes the node.
		ended := false
		ends := func(u *types.User) {
			_, err := s.DeleteUserIf(types.UserID(u.ID), true, false, "")
			ended = ended || err == nil && want["Tags"] == "null" &&
				want["UserID"] == strconv.FormatUint(uint64(u.ID), 10)
		}

		others := []func(){
			func() { background.away.Store(false) },
			func() { _, _ = s.BackfillNodeIPs() },
			func() { _, _ = s.SetNodeApproval(id, "", true) },
			func() { _, _ = s.RenameNode(id, "renamed") },
			func() { ends(maker.user) },
			func() {
				if !tagged && rapid.Bool().Draw(rt, "the owner ends") {
					ends(owner.user)
				}
			},
		}

		then := rapid.SliceOfN(rapid.IntRange(0, len(others)-1), 0, 6)
		for _, i := range then.Draw(rt, "then") {
			others[i]()
		}

		background.over(rt, s, before)

		if ended {
			want = nil
		}

		// The login can have made a node of its own, which took the node key.
		got := of()

		holder, ok := s.Snapshot().GetNodeByNodeKey(node.NodeKey())
		if want != nil && got != nil && ok && holder.ID() != id {
			want["NodeKey"] = got["NodeKey"]
		}

		require.Equal(rt, want, got, "the login")
	})
}

// TestRapidUserWriteOfUnknownEnd: whenever the COMMIT of a new or renamed user
// arrives, the policy knows the users that are stored in the end.
func TestRapidUserWriteOfUnknownEnd(t *testing.T) {
	s, p, cfg := lostCommitState(t, nil)
	s = withoutCommitStatus(t, s, cfg)

	var round int

	names := func(us []types.User) []string {
		var out []string

		for _, u := range us {
			if strings.HasSuffix(u.Name, fmt.Sprintf("-%d", round)) {
				out = append(out, u.Name)
			}
		}

		slices.Sort(out)

		return out
	}

	// A refresh that has read the users waits for write before it publishes them.
	var write atomic.Pointer[chan struct{}]

	read := make(chan struct{})
	s.beforeUsersPublish = func() {
		if w := write.Swap(nil); w != nil {
			read <- struct{}{}

			<-*w
		}
	}

	rapid.Check(t, func(rt *rapid.T) {
		round++

		user := s.CreateUserForTest(fmt.Sprintf("user-%d", round))
		require.NoError(rt, s.UpdatePolicyManagerUsersForTest())

		ended, refreshed := make(chan struct{}), make(chan error, 1)
		if rapid.Bool().Draw(rt, "a refresh is under way") {
			write.Store(&ended)

			go func() { refreshed <- s.refreshUsers() }()

			<-read
		} else {
			refreshed <- nil
		}

		fault := drawLost(rt)

		arrives := make(chan struct{})
		if rapid.Bool().Draw(rt, "it is late") {
			fault.lands = arrives
		}

		p.fault(fault)

		var err error
		if rapid.Bool().Draw(rt, "a rename") {
			_, err = s.RenameUser(types.UserID(user.ID), fmt.Sprintf("renamed-%d", round))
		} else {
			_, err = s.CreateUser(types.User{Name: fmt.Sprintf("new-%d", round)})
		}

		close(ended)
		require.NoError(rt, <-refreshed)
		require.True(rt, p.happened())
		require.True(rt, errorIsUnknown(err), "%v", err)

		for range rapid.IntRange(0, 2).Draw(rt, "sweeps before it arrives") {
			s.CatchUpPolicyUsers()
		}

		// Until the write has ended another one is refused, and it can come again.
		other := func() error {
			_, err := s.CreateUser(types.User{Name: fmt.Sprintf("other-%d", round)})

			return err
		}
		again, wanted := false, false

		if rapid.Bool().Draw(rt, "another user comes") {
			err = other()
			again = err != nil
			wanted = again || fault.lands != nil && !fault.drop
		}

		close(arrives)

		s.WaitLearnedForTest()

		if wanted {
			require.ErrorIs(rt, err, ErrUserUnsure)
		}

		if again {
			require.NoError(rt, other())
		}

		rows, err := s.ListAllUsers()
		require.NoError(rt, err)
		require.Equal(
			rt,
			names(rows),
			names(s.Snapshot().Users()),
			"the users that the policy knows",
		)
	})
}

// TestRapidSSHApprovalsFollowThePolicy: an approved SSH check counts until the
// policy it was given under is replaced, whichever follow-ups of other checks end
// meanwhile, and one given under an earlier policy never counts.
func TestRapidSSHApprovalsFollowThePolicy(t *testing.T) {
	s, alice, _ := loginState(t)

	src, err := s.loginForTest(key.NewMachine().Public(), alice)
	require.NoError(t, err)
	dst, err := s.loginForTest(key.NewMachine().Public(), alice)
	require.NoError(t, err)

	var version int

	rapid.Check(t, func(rt *rapid.T) {
		// Checks that were asked and are not recorded yet.
		type followUp struct {
			// asked is the revision of the policy, of its version.
			asked uint64
			of    int
		}

		var (
			open     []followUp
			approved bool
		)

		policy := func(*rapid.T) {
			version++

			const doc = `{"ssh": [{
				"action": "check", "checkPeriod": "%dm",
				"src": ["autogroup:member"], "dst": ["autogroup:self"], "users": ["root"]
			}]}`

			_, err := s.SetPolicy(fmt.Appendf(nil, doc, 1+version%1000))
			require.NoError(rt, err)

			approved = false
		}
		policy(rt)

		rt.Repeat(map[string]func(*rapid.T){
			"a policy": policy,
			"a check is asked": func(*rapid.T) {
				open = append(open, followUp{s.Snapshot().policyRevision(), version})
			},
			"a follow-up records": func(rt *rapid.T) {
				if len(open) == 0 {
					rt.Skip("none is open")
				}

				i := rapid.IntRange(0, len(open)-1).Draw(rt, "which")
				f := open[i]
				open = slices.Delete(open, i, i+1)

				require.True(rt, s.AcceptSSHCheck(&types.SSHCheckBinding{
					SrcNodeID: src.ID(), DstNodeID: dst.ID(), Src: src, Policy: f.asked,
				}))

				approved = approved || f.of == version
			},
			"": func(rt *rapid.T) {
				_, ok := s.GetLastSSHAuth(src.ID(), dst.ID())
				require.Equal(rt, approved, ok, "an approval of the policy in force")
			},
		})
	})
}
