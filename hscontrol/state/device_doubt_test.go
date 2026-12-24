package state

import (
	"net/netip"
	"runtime/debug"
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

// doubtNode is loginState with a node of alice.
type doubtNode struct {
	*State

	node types.NodeView
	dev  device
	bob  *types.User
}

// newDoubtNode has only the test end a doubt of the node.
func newDoubtNode(t *testing.T) doubtNode {
	t.Helper()

	s, alice, bob := loginState(t)
	s.beforeLearn = func() { <-s.closing.Done() }

	node, err := s.loginForTest(key.NewMachine().Public(), alice)
	require.NoError(t, err)

	return doubtNode{
		State: s,
		node:  node,
		dev:   device{machine: node.MachineKey()},
		bob:   bob,
	}
}

// start has the outcome of a write of the node, which was to give it nodeKey,
// unknown.
func (d doubtNode) start(nodeKey key.NodePublic) {
	d.deviceWriteEnded(d.node.MachineKey(), d.node.ID(), nodeKey, db.ErrCommitUnknown)
}

// setRow changes a column of the node's row, as a lost write did.
func setRow(t *testing.T, s *State, id types.NodeID, column string, value any) {
	t.Helper()

	require.NoError(t, s.db.DB.Model(&types.Node{}).Where("id = ?", id).
		Update(column, value).Error)
}

// failNodeWrite has the next write of a node fail.
func failNodeWrite(t *testing.T, s *State) {
	t.Helper()

	var failed atomic.Bool

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register(t.Name(), func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" && !failed.Swap(true) {
				_ = tx.AddError(errInjectedNodeUpdate)
			}
		}))
}

// stored waits until nothing of node id is left to store, and returns its row.
func (d doubtNode) stored(t *testing.T, id types.NodeID) types.NodeView {
	t.Helper()

	require.Eventually(t, func() bool {
		held, ok := d.GetNodeByID(id)

		return ok && d.isDurable(held)
	}, 5*time.Second, time.Millisecond)

	row, err := d.db.GetNodeByID(id)
	require.NoError(t, err)

	return row.View()
}

// onYield runs do once, as a goroutine with the function in on its stack comes
// to the yield point at.
func onYield(t *testing.T, at, in string, do func()) {
	t.Helper()

	var done atomic.Bool

	t.Cleanup(util.SetYield(func(now string) {
		if now == at && !done.Load() &&
			strings.Contains(string(debug.Stack()), in) &&
			done.CompareAndSwap(false, true) {
			do()
		}
	}))
	t.Cleanup(func() { assert.True(t, done.Load(), "%s in %s", at, in) })
}

func inTime(t *testing.T, what string, do func() error) {
	t.Helper()

	done := make(chan error, 1)

	go func() { done <- do() }()

	select {
	case err := <-done:
		require.NoError(t, err, what)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "stalled", what)
	}
}

// TestSettledNameIsStoredWithoutTheLocks: the name of a lost login that another
// node took meanwhile becomes another one, whose write holds up nobody else.
func TestSettledNameIsStoredWithoutTheLocks(t *testing.T) {
	d := newDoubtNode(t)
	s, node, dev, bob, start := d.State, d.node, d.dev, d.bob, d.start
	s.beforeLearn = nil

	other, err := s.loginForTest(key.NewMachine().Public(), bob)
	require.NoError(t, err)

	setRow(t, s, node.ID(), "given_name", "wanted")
	s.world.UpdateNodes(map[types.NodeID]UpdateNodeFunc{
		other.ID(): func(n *types.Node) { n.GivenName = "wanted" },
	})

	unlock := sync.OnceFunc(s.rows.lock(node.ID()))
	defer unlock()

	start(key.NewNode().Public())
	require.Eventually(t, func() bool {
		return stackContains("(*State).storeDevice(", "[sync.Mutex.Lock")
	}, 5*time.Second, time.Millisecond, "the name is about to be stored")
	require.False(t, s.stillInDoubt(dev))

	inTime(t, "a policy write", func() error {
		_, err := s.SetPolicy([]byte(loginPolicy))

		return err
	})
	inTime(t, "the end of a user", func() error {
		user, err := s.CreateUser(types.User{Name: "carol"})
		if err != nil {
			return err
		}

		_, err = s.DeleteUserIf(types.UserID(user.ID), true, false, "")

		return err
	})
	inTime(t, "another device", func() error {
		_, err := s.loginForTest(key.NewMachine().Public(), bob)

		return err
	})
	unlock()

	held, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.NotEqual(t, "wanted", held.GivenName())
	require.Eventually(t, func() bool {
		row, err := s.db.GetNodeByID(node.ID())

		return err == nil && row.GivenName == held.GivenName()
	}, 5*time.Second, 5*time.Millisecond)
}

// TestLearnedNodeOutlivesItsOldTimer: the collector, whose timer ran out before
// a lost ephemeral login is known, finds it in doubt until it has a new timer.
func TestLearnedNodeOutlivesItsOldTimer(t *testing.T) {
	d := newDoubtNode(t)
	s, node, dev, start := d.State, d.node, d.dev, d.start
	setRow(t, s, node.ID(), "ephemeral", true)

	armed := false

	s.UseEphemeralTimers(EphemeralTimers{
		Arm: func(id types.NodeID) {
			ended := make(chan struct{})

			// The collector does not have the locks of this call.
			go func() {
				defer close(ended)

				gone, err := s.DeleteEphemeralNode(id)

				assert.False(t, gone)
				assert.ErrorIs(t, err, ErrDeviceUnsure)
			}()

			<-ended

			armed = true
		},
		Armed: func(types.NodeID) bool { return armed },
	})
	start(key.NewNode().Public())
	require.NoError(t, s.tryLearn(dev))
	require.True(t, armed)

	gone, err := s.DeleteEphemeralNode(node.ID())
	require.NoError(t, err)
	assert.False(t, gone)

	held, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.True(t, held.IsEphemeral())
}

// TestNoRefusedChangeStaysBesideALostLogin: what a client reports while a login
// of its device is lost is refused, and memory does not keep it. Sent again, it
// is stored.
func TestNoRefusedChangeStaysBesideALostLogin(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.10")

	for name, tt := range map[string]struct {
		send func(*State, types.NodeView) error
		has  func(types.NodeView) bool
	}{
		"report": {
			send: func(s *State, n types.NodeView) error {
				return s.UpdateNodeFromMapRequest(
					t.Context(),
					n.ID(),
					tailcfg.MapRequest{
						NodeKey:  n.NodeKey(),
						Hostinfo: &tailcfg.Hostinfo{Hostname: "login", OS: "plan9"},
					},
				)
			},
			has: func(n types.NodeView) bool { return n.Hostinfo().OS() == "plan9" },
		},
		"control-address": {
			send: func(s *State, n types.NodeView) error {
				return s.SetLastControlAddress(n.ID(), addr)
			},
			has: func(n types.NodeView) bool {
				return n.LastControlAddress().Valid() && n.LastControlAddress().Get() == addr
			},
		},
	} {
		sendAgain := func(t *testing.T, s *State, id types.NodeID) {
			t.Helper()

			held, ok := s.GetNodeByID(id)
			require.True(t, ok)
			require.False(t, tt.has(held), "memory keeps no refused change")
			require.NoError(t, tt.send(s, held))

			held, ok = s.GetNodeByID(id)
			require.True(t, ok)
			assert.True(t, tt.has(held))

			row, err := s.db.GetNodeByID(id)
			require.NoError(t, err)
			assert.True(t, tt.has(row.View()))
		}

		// The change is in memory, and waits for the row that the login holds.
		t.Run(name+"/before-the-doubt", func(t *testing.T) {
			d := newDoubtNode(t)
			s, node, dev, start := d.State, d.node, d.dev, d.start
			nodeKey := key.NewNode().Public()

			unlock := sync.OnceFunc(s.rows.lock(node.ID()))
			defer unlock()

			sent := make(chan error, 1)

			go func() { sent <- tt.send(s, node) }()

			require.Eventually(t, func() bool {
				held, ok := s.GetNodeByID(node.ID())

				return ok && tt.has(held)
			}, 5*time.Second, time.Millisecond)

			setRow(t, s, node.ID(), "node_key", nodeKey.String())
			start(nodeKey)
			unlock()

			require.ErrorIs(t, <-sent, ErrDeviceUnsure)
			require.NoError(t, s.tryLearn(dev))

			held, ok := s.GetNodeByID(node.ID())
			require.True(t, ok)
			assert.Equal(t, nodeKey, held.NodeKey())
			sendAgain(t, s, node.ID())
		})

		// The change waits for the graph as the doubt starts.
		t.Run(name+"/after-the-doubt", func(t *testing.T) {
			d := newDoubtNode(t)
			s, node, dev, start := d.State, d.node, d.dev, d.start

			entered, release := make(chan struct{}), make(chan struct{})

			go s.world.update(func(*nodeEdit) { close(entered); <-release })

			<-entered

			sent := make(chan error, 1)

			go func() { sent <- tt.send(s, node) }()

			require.Eventually(t, func() bool {
				s.world.writeMu.Lock()
				defer s.world.writeMu.Unlock()

				return len(s.world.writes) > 0
			}, 5*time.Second, time.Millisecond)

			start(node.NodeKey())
			close(release)

			require.ErrorIs(t, <-sent, ErrDeviceUnsure)

			held, ok := s.GetNodeByID(node.ID())
			require.True(t, ok)
			assert.False(t, tt.has(held))
			require.NoError(t, s.tryLearn(dev))
			sendAgain(t, s, node.ID())
		})
	}
}

// TestDoubtOfOneLegacyNode: a doubt of a node without a machine key is of that
// node alone.
func TestDoubtOfOneLegacyNode(t *testing.T) {
	d := newDoubtNode(t)
	s, node, bob := d.State, d.node, d.bob

	other, err := s.loginForTest(key.NewMachine().Public(), bob)
	require.NoError(t, err)

	for _, id := range []types.NodeID{node.ID(), other.ID()} {
		setRow(t, s, id, "machine_key", nil)
		s.world.UpdateNodes(map[types.NodeID]UpdateNodeFunc{
			id: func(n *types.Node) { n.MachineKey = key.MachinePublic{} },
		})
	}

	s.deviceWriteEnded(
		key.MachinePublic{},
		node.ID(),
		key.NodePublic{},
		db.ErrCommitUnknown,
	)

	_, err = s.SetNodeKeyExpiryDisabled(node.ID(), true)
	require.ErrorIs(t, err, ErrDeviceUnsure)

	_, err = s.SetNodeKeyExpiryDisabled(other.ID(), true)
	require.NoError(t, err)
}

// TestNodeKeyIsTakenAsItsDoubtEnds: a node key that a doubt holds is still taken
// for one who asks while the doubt ends.
func TestNodeKeyIsTakenAsItsDoubtEnds(t *testing.T) {
	d := newDoubtNode(t)
	s, node, dev, start := d.State, d.node, d.dev, d.start
	nodeKey := key.NewNode().Public()

	setRow(t, s, node.ID(), "node_key", nodeKey.String())
	start(nodeKey)
	require.True(t, s.nodeKeyTaken(nodeKey, key.NewMachine().Public()))

	// The first read finds nothing, as if the doubt were not there yet.
	doubt, ok := s.doubts.LoadAndDelete(dev)
	require.True(t, ok)

	s.betweenKeyReads = func() {
		s.doubts.Store(dev, doubt)
		require.NoError(t, s.tryLearn(dev))
	}

	assert.True(t, s.nodeKeyTaken(nodeKey, key.NewMachine().Public()))
}

// TestCloseWaitsForTheLearners: nothing reads the database once it is closed.
func TestCloseWaitsForTheLearners(t *testing.T) {
	d := newDoubtNode(t)
	s, start := d.State, d.start

	var ended atomic.Bool

	s.beforeLearn = func() {
		<-s.closing.Done()
		<-time.After(50 * time.Millisecond)
		ended.Store(true)
	}

	start(key.NewNode().Public())
	require.NoError(t, s.Close())
	assert.True(t, ended.Load())
}

// TestStoringALearnedNodeSurvivesAPanic: a panic below the write that follows a
// doubt ends neither the server nor its use of the database.
func TestStoringALearnedNodeSurvivesAPanic(t *testing.T) {
	d := newDoubtNode(t)
	s, node, dev, start := d.State, d.node, d.dev, d.start

	var panicked atomic.Bool

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("panic_once", func(*gorm.DB) {
			if !panicked.Swap(true) {
				panic("once")
			}
		}))
	start(key.NewNode().Public())
	require.NoError(t, s.tryLearn(dev))
	s.rowBehind(node.ID())
	inTime(t, "the write", func() error {
		s.storeDevice(dev)

		return nil
	})
	require.True(t, panicked.Load())
	inTime(t, "another write", func() error {
		_, err := s.SetNodeKeyExpiryDisabled(node.ID(), true)

		return err
	})
}

// TestReportLostAsItsDoubtEnds: a report that is in memory before a doubt and
// is stored after it is refused, as the end of the doubt took it out.
func TestReportLostAsItsDoubtEnds(t *testing.T) {
	d := newDoubtNode(t)
	s, node, dev, start := d.State, d.node, d.dev, d.start

	reported, ok := s.world.UpdateNode(node.ID(), func(n *types.Node) {
		n.Hostinfo.OS = "plan9"
		n.ReportGen = s.reportSeq.Add(1)
	})
	require.True(t, ok)

	start(node.NodeKey())
	require.NoError(t, s.tryLearn(dev))
	require.ErrorIs(t, s.persistReport(reported), ErrDeviceUnsure)
}

// TestSessionEndsDuringADoubt: the time at which a session ended while the row
// could not be written is stored after the doubt.
func TestSessionEndsDuringADoubt(t *testing.T) {
	d := newDoubtNode(t)
	s, node := d.State, d.node
	epoch := s.Connect(node.ID())

	setRow(t, s, node.ID(), "last_seen", time.Unix(0, 0))
	d.start(node.NodeKey())
	require.NoError(t, s.Disconnect(node.ID(), epoch))

	row, err := s.db.GetNodeByID(node.ID())
	require.NoError(t, err)
	require.True(t, row.LastSeen.Equal(time.Unix(0, 0)), "refused")
	require.NoError(t, s.tryLearn(d.dev))

	held, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	require.False(t, held.Online())
	require.Eventually(t, func() bool {
		row, err := s.db.GetNodeByID(node.ID())

		return err == nil && row.LastSeen.Equal(held.LastSeen().Get())
	}, 5*time.Second, 5*time.Millisecond)
}

// TestJoinStoresTheNameItGot: the name of a new node is taken while its row
// commits, and the write of its second name fails. It is stored without anyone
// asking.
func TestJoinStoresTheNameItGot(t *testing.T) {
	s, _, bob := loginState(t)

	holder, err := s.loginForTest(key.NewMachine().Public(), bob)
	require.NoError(t, err)

	_, made, err := s.CreateAuthKeyIf(
		db.NewPreAuthKey{User: bob.TypedID()},
		func(TagPolicy) error { return nil },
	)
	require.NoError(t, err)

	var armed, failed atomic.Bool

	s.nodeInserted = func() {
		if armed.Load() || failed.Load() {
			return
		}

		renamed := make(chan error)

		// It does not run with the locks of the login.
		go func() {
			_, err := s.RenameNode(holder.ID(), "taken")

			renamed <- err
		}()

		require.NoError(t, <-renamed)
		armed.Store(true)
	}

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("fail_name", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" &&
				slices.Contains(tx.Statement.Selects, "GivenName") &&
				armed.CompareAndSwap(true, false) {
				failed.Store(true)

				_ = tx.AddError(errInjectedNodeUpdate)
			}
		}))

	nodeKey := key.NewNode().Public()
	_, err = s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			NodeKey:  nodeKey,
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: made.Key},
			Hostinfo: &tailcfg.Hostinfo{Hostname: "taken"},
		},
		key.NewMachine().Public(),
	)
	require.Error(t, err)
	require.True(t, failed.Load())

	held, ok := s.GetNodeByNodeKey(nodeKey)
	require.True(t, ok)
	require.NotEqual(t, "taken", held.GivenName())
	require.Eventually(t, func() bool {
		row, err := s.db.GetNodeByID(held.ID())

		return err == nil && row.GivenName == held.GivenName()
	}, 5*time.Second, 5*time.Millisecond)
}

// TestBackfillThatFailsGivesNoAddress: the addresses of a backfill that is rolled
// back can be given again.
func TestBackfillThatFailsGivesNoAddress(t *testing.T) {
	d := newDoubtNode(t)
	old := d.node.IPv6().Get()
	stripIPv6(t, d.State, d.node.ID())
	d.ipAlloc.FreeIPs([]netip.Addr{old})

	var given netip.Addr

	require.NoError(t, d.db.DB.Callback().Update().Before("gorm:update").
		Register("fail_backfill", func(tx *gorm.DB) {
			if n, ok := tx.Statement.Model.(*types.Node); ok && n.IPv6 != nil {
				given = *n.IPv6
				_ = tx.AddError(errInjectedNodeUpdate)
			}
		}))

	_, err := d.BackfillNodeIPs()
	require.ErrorIs(t, err, errInjectedNodeUpdate)
	require.True(t, given.IsValid())
	assert.False(t, d.ipAlloc.InUseForTesting(given))
}

// TestExpiryThatIsNotStoredIsStoredLater: the next report stores an expiry whose
// own write failed, also if it has nothing new itself.
func TestExpiryThatIsNotStoredIsStoredLater(t *testing.T) {
	d := newDoubtNode(t)
	id := d.node.ID()
	until := time.Now().UTC().Truncate(time.Second).Add(time.Hour)

	failNodeWrite(t, d.State)

	_, err := d.ExpireNodeAt(id, until)
	require.ErrorIs(t, err, errInjectedNodeUpdate)
	require.NoError(t, d.UpdateNodeFromMapRequest(
		t.Context(),
		id,
		tailcfg.MapRequest{NodeKey: d.node.NodeKey()},
	))

	row, err := d.db.GetNodeByID(id)
	require.NoError(t, err)
	require.NotNil(t, row.Expiry)
	assert.True(t, row.Expiry.Equal(until))
}

// TestCreatorIsStoredWithTheTags: the write that stores the tags of a node after
// their own write failed stores who may take the node back.
func TestCreatorIsStoredWithTheTags(t *testing.T) {
	d := newDoubtNode(t)
	id := d.node.ID()

	// A node from before the creator was recorded.
	setRow(t, d.State, id, "created_by_user_id", nil)
	d.world.UpdateNodes(map[types.NodeID]UpdateNodeFunc{
		id: func(n *types.Node) { n.CreatedByUserID = nil },
	})
	failNodeWrite(t, d.State)

	_, err := d.SetNodeTags(id, []string{"tag:alice"})
	require.ErrorIs(t, err, errInjectedNodeUpdate)

	_, err = d.RenameNode(id, "after")
	require.NoError(t, err)

	row := d.stored(t, id)
	require.True(t, row.IsTagged())
	require.True(t, row.CreatedByUserID().Valid())
	assert.Equal(t, d.node.UserID().Get(), row.CreatedByUserID().Get())
}

// TestCreatorIsNotStoredAfterItsEnd: a write that read the creator of a node
// before that user ended, and stores it after, does not leave it there.
func TestCreatorIsNotStoredAfterItsEnd(t *testing.T) {
	d := newDoubtNode(t)
	id, uid := d.node.ID(), types.UserID(d.node.UserID().Get())

	_, err := d.SetNodeTags(id, []string{"tag:alice"})
	require.NoError(t, err)
	failNodeWrite(t, d.State)

	_, err = d.RenameNode(id, "failed")
	require.ErrorIs(t, err, errInjectedNodeUpdate)

	ended := make(chan error, 1)

	onYield(t, "state: snapshot read", ".persistNodeLocked(", func() {
		go func() {
			_, err := d.DeleteUserIf(uid, true, false, "")

			ended <- err
		}()

		require.Eventually(t, func() bool {
			held, _ := d.GetNodeByID(id)

			return !held.CreatedByUserID().Valid()
		}, 5*time.Second, time.Millisecond)
	})

	_, err = d.RenameNode(id, "after")
	require.NoError(t, err)
	require.NoError(t, <-ended)

	held, _ := d.GetNodeByID(id)
	require.NoError(t, d.UpdateNodeFromMapRequest(
		t.Context(),
		id,
		tailcfg.MapRequest{NodeKey: held.NodeKey()},
	))
	assert.False(t, d.stored(t, id).CreatedByUserID().Valid())
}
