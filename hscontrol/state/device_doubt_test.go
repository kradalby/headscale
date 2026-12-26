package state

import (
	"fmt"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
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
func newDoubtNode(tb testing.TB) doubtNode {
	tb.Helper()

	s, alice, bob := loginState(tb)
	s.beforeLearn = func() { <-s.stopping.Done() }

	node, err := s.loginForTest(key.NewMachine().Public(), alice)
	require.NoError(tb, err)

	return doubtNode{
		State: s,
		node:  node,
		dev:   device{machine: node.MachineKey()},
		bob:   bob,
	}
}

// start has the outcome of a login unknown that was to give the node nodeKey. It
// is stored if the row has a new one.
func (d doubtNode) start(nodeKey key.NodePublic) {
	candidate := d.node.AsStruct()
	candidate.NodeKey, candidate.UpdatedAt = nodeKey, time.Now()

	d.deviceWriteEnded(
		d.node.MachineKey(),
		d.node.ID(),
		&lostLogin{prior: d.node.AsStruct(), candidate: candidate},
		db.ErrCommitUnknown,
	)
}

// startOther has the outcome of a write unknown that is not a login.
func (d doubtNode) startOther() {
	d.deviceWriteEnded(d.node.MachineKey(), d.node.ID(), nil, db.ErrCommitUnknown)
}

// login stores a login that gives the node a new key, and has its outcome
// unknown.
func (d doubtNode) login(t *testing.T) {
	t.Helper()

	nodeKey := key.NewNode().Public()
	setRow(t, d.State, d.node.ID(), "node_key", nodeKey.String())
	d.start(nodeKey)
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

// setRow changes a column of the node's row, as a lost write did.
func setRow(t *testing.T, s *State, id types.NodeID, column string, value any) {
	t.Helper()

	require.NoError(t, s.db.DB.Model(&types.Node{}).Where("id = ?", id).
		Update(column, value).Error)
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
	s, node, dev, bob := d.State, d.node, d.dev, d.bob
	s.beforeLearn = nil

	other, err := s.loginForTest(key.NewMachine().Public(), bob)
	require.NoError(t, err)

	setRow(t, s, node.ID(), "given_name", "wanted")
	s.world.UpdateNodes(map[types.NodeID]UpdateNodeFunc{
		other.ID(): func(n *types.Node) { n.GivenName = "wanted" },
	})

	unlock := sync.OnceFunc(s.rows.lock(node.ID()))
	defer unlock()

	d.login(t)
	require.Eventually(t, func() bool {
		return stackContains("(*State).tryStoreRows(", "[sync.Mutex.Lock")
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
	s, node, dev := d.State, d.node, d.dev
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
	d.login(t)
	require.NoError(t, s.tryLearn(dev))
	require.True(t, armed)

	gone, err := s.DeleteEphemeralNode(node.ID())
	require.NoError(t, err)
	assert.False(t, gone)

	held, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.True(t, held.IsEphemeral())
}

// TestReportBesideALostLogin: what a client reports while a login of its device
// is lost is refused, and memory does not keep it. What memory had before is in
// force, and is stored after the login is known.
func TestReportBesideALostLogin(t *testing.T) {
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

			require.ErrorIs(t, <-sent, ErrStoredLater)
			require.NoError(t, s.tryLearn(dev))

			row := d.stored(t, node.ID())
			assert.Equal(t, nodeKey, row.NodeKey())
			assert.True(t, tt.has(row))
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
		nil,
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
	s := d.State

	var ended atomic.Bool

	s.beforeLearn = func() {
		<-s.stopping.Done()
		<-time.After(50 * time.Millisecond)
		ended.Store(true)
	}

	d.startOther()
	require.NoError(t, s.Close())
	assert.True(t, ended.Load())
}

// TestNoLearnerStartsAfterTheEnd: a write that ends as the server does has nobody
// ask how, as nobody waits for that one.
func TestNoLearnerStartsAfterTheEnd(t *testing.T) {
	d := newDoubtNode(t)

	var started atomic.Bool

	d.beforeLearn = func() { started.Store(true) }

	require.NoError(t, d.Close())
	d.startOther()
	d.WaitLearnedForTest()
	assert.False(t, started.Load())
}

// TestStoringSurvivesAPanic: a panic below the write of what a row lacks
// ends neither the server nor its use of the database.
func TestStoringSurvivesAPanic(t *testing.T) {
	d := newDoubtNode(t)
	s, node := d.State, d.node

	var panicked atomic.Bool

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("panic_once", func(*gorm.DB) {
			if !panicked.Swap(true) {
				panic("once")
			}
		}))
	s.rowBehind(node.ID())
	d.stored(t, node.ID())
	require.True(t, panicked.Load())
	inTime(t, "another write", func() error {
		_, err := s.SetNodeKeyExpiryDisabled(node.ID(), true)

		return err
	})
}

// TestLaterReportDoesNotAnswerForAnEarlier: the end of a doubt keeps a report
// that is in memory and not yet in the row. That a later one is stored first,
// which says nothing of the hostinfo, does not make the earlier one stored.
func TestLaterReportDoesNotAnswerForAnEarlier(t *testing.T) {
	d := newDoubtNode(t)
	s, id := d.State, d.node.ID()

	reported, ok := s.world.UpdateNode(id, func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{Hostname: n.Hostname, OS: "plan9"}
		n.ReportGen = s.reportSeq.Add(1)
	})
	require.True(t, ok)

	d.start(d.node.NodeKey())
	require.NoError(t, s.tryLearn(d.dev))
	require.NoError(t, s.UpdateNodeFromMapRequest(t.Context(), id, tailcfg.MapRequest{
		NodeKey:   d.node.NodeKey(),
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1")},
	}))
	require.NoError(t, s.persistReport(reported))

	row, err := s.db.GetNodeByID(id)
	require.NoError(t, err)
	assert.Equal(t, "plan9", row.Hostinfo.OS)
}

// TestEndOfADoubtKeepsOtherChanges: a lost write says nothing of what it did not
// change, or was not stored at all. A name whose own write failed, and what
// another profile reported, outlive it and are stored.
func TestEndOfADoubtKeepsOtherChanges(t *testing.T) {
	for name, lose := range map[string]func(doubtNode){
		"decision or deletion": doubtNode.startOther,
		"login not stored":     func(d doubtNode) { d.start(key.NewNode().Public()) },
		"restart not stored":   func(d doubtNode) { d.start(d.node.NodeKey()) },
	} {
		t.Run(name, func(t *testing.T) {
			d := newDoubtNode(t)
			other, err := d.loginForTest(d.node.MachineKey(), d.bob)
			require.NoError(t, err)
			require.NotEqual(t, d.node.ID(), other.ID())

			failNodeWrite(t, d.State)

			_, err = d.RenameNode(d.node.ID(), "renamed")
			require.ErrorIs(t, err, errInjectedNodeUpdate)

			unlock := sync.OnceFunc(d.rows.lock(other.ID()))
			defer unlock()

			sent := make(chan error, 1)

			go func() {
				sent <- d.UpdateNodeFromMapRequest(
					t.Context(),
					other.ID(),
					tailcfg.MapRequest{
						NodeKey:  other.NodeKey(),
						Hostinfo: &tailcfg.Hostinfo{Hostname: "login", OS: "plan9"},
					},
				)
			}()

			require.Eventually(t, func() bool {
				held, _ := d.GetNodeByID(other.ID())

				return held.Hostinfo().OS() == "plan9"
			}, 5*time.Second, time.Millisecond)

			lose(d)
			unlock()
			require.ErrorIs(t, <-sent, ErrStoredLater)
			require.NoError(t, d.tryLearn(d.dev))

			row := d.stored(t, d.node.ID())
			assert.Equal(t, "renamed", row.GivenName())
			assert.Equal(t, d.node.NodeKey(), row.NodeKey())
			assert.Equal(t, "plan9", d.stored(t, other.ID()).Hostinfo().OS())
		})
	}
}

// TestBackfillAsADoubtEnds: an address given between the read of a row and the
// end of its doubt stays.
func TestBackfillAsADoubtEnds(t *testing.T) {
	for name, lose := range map[string]func(*testing.T, doubtNode){
		"decision": func(_ *testing.T, d doubtNode) { d.startOther() },
		"login":    func(t *testing.T, d doubtNode) { t.Helper(); d.login(t) },
	} {
		t.Run(name, func(t *testing.T) {
			d := newDoubtNode(t)
			id := d.node.ID()
			stripIPv6(t, d.State, id)
			lose(t, d)

			// The first snapshot after the read.
			onYield(t, "state: snapshot", ".settleDevice(", func() {
				inTime(t, "the backfill", func() error {
					_, err := d.BackfillNodeIPs()

					return err
				})
			})
			require.NoError(t, d.tryLearn(d.dev))

			held, _ := d.GetNodeByID(id)
			require.True(t, held.IPv6().Valid())

			_, err := d.RenameNode(id, "after")
			require.NoError(t, err)
			assert.Equal(t, held.IPv6(), d.stored(t, id).IPv6())
		})
	}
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

// TestExpiryThatIsNotStoredIsStoredLater: an expiry whose own write failed is
// stored without anyone asking.
func TestExpiryThatIsNotStoredIsStoredLater(t *testing.T) {
	d := newDoubtNode(t)
	id := d.node.ID()
	until := time.Now().UTC().Truncate(time.Second).Add(time.Hour)

	failNodeWrite(t, d.State)

	_, err := d.ExpireNodeAt(id, until)
	require.ErrorIs(t, err, errInjectedNodeUpdate)

	expiry := d.stored(t, id).Expiry()
	require.True(t, expiry.Valid())
	assert.True(t, expiry.Get().Equal(until))
}

// TestOneRowKeepsNoOtherUnstored: a node whose row cannot be written keeps none
// of the others from theirs, and gets its own once it can.
func TestOneRowKeepsNoOtherUnstored(t *testing.T) {
	d := newDoubtNode(t)
	broken := d.node.ID()
	ids := make([]types.NodeID, 21)
	ids[0] = broken

	for i := range ids[1:] {
		node, err := d.loginForTest(key.NewMachine().Public(), d.bob)
		require.NoError(t, err)

		ids[i+1] = node.ID()
	}

	var fixed atomic.Bool

	require.NoError(t, d.db.DB.Callback().Update().Before("gorm:update").
		Register("broken", func(tx *gorm.DB) {
			n, ok := tx.Statement.Dest.(*types.Node)
			if ok && n.ID == broken && !fixed.Load() {
				_ = tx.AddError(errInjectedNodeUpdate)
			}
		}))

	for _, id := range ids {
		d.rowBehind(id)
	}

	for _, id := range ids[1:] {
		d.stored(t, id)
	}

	assert.True(t, d.isBehind(broken))
	fixed.Store(true)
	d.stored(t, broken)
}

// TestStoredLoginIsKnownAfterOtherWrites: a login under the node key that the node
// had is known to be stored, whatever else wrote the row since.
func TestStoredLoginIsKnownAfterOtherWrites(t *testing.T) {
	for name, write := range map[string]func(t *testing.T, tx *gorm.DB, n *types.Node){
		"approval": func(t *testing.T, tx *gorm.DB, n *types.Node) {
			t.Helper()

			_, err := db.SetDeviceApproved(tx, n.MachineKey, n.ID, false)
			require.NoError(t, err)
			_, err = db.SetDeviceApproved(tx, n.MachineKey, n.ID, true)
			require.NoError(t, err)
		},
		"addresses": func(t *testing.T, tx *gorm.DB, n *types.Node) {
			t.Helper()
			require.NoError(t, tx.Model(n).Select("ipv4", "ipv6").Updates(n).Error)
		},
		"key deletion": func(t *testing.T, tx *gorm.DB, n *types.Node) {
			t.Helper()
			require.NoError(
				t,
				tx.Model(&types.Node{}).Where("id = ?", n.ID).
					Update("auth_key_id", nil).
					Error,
			)
		},
		"all of the row": func(t *testing.T, tx *gorm.DB, n *types.Node) {
			t.Helper()

			var row types.Node

			require.NoError(t, tx.First(&row, n.ID).Error)
			require.NoError(t, tx.Save(&row).Error)
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDoubtNode(t)
			prior := d.node.AsStruct()
			candidate := prior.Clone()
			candidate.Hostname = "renamed"

			_, err := db.Write(d.db.DB, func(tx *gorm.DB) (struct{}, error) {
				return struct{}{}, writeLoginRow(
					tx,
					nodeUpdateColumns,
					prior,
					candidate,
				)
			})
			require.NoError(t, err)
			d.deviceWriteEnded(
				prior.MachineKey,
				prior.ID,
				&lostLogin{prior: prior, candidate: candidate},
				db.ErrCommitUnknown,
			)
			write(t, d.db.DB, prior)
			require.NoError(t, d.tryLearn(d.dev))

			held, ok := d.GetNodeByID(prior.ID)
			require.True(t, ok)
			assert.Equal(t, "renamed", held.Hostname())
		})
	}
}

// TestLostLoginWhileTheClockStands: a login under the old node key that was not stored
// is told from one that was, also if the clock stands still or was set back since the
// last login. What a report brought meanwhile stays.
func TestLostLoginWhileTheClockStands(t *testing.T) {
	for name, back := range map[string]time.Duration{
		"stands":              0,
		"set back by a bit":   700 * time.Nanosecond,
		"set back by an hour": time.Hour,
	} {
		for _, stored := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, stored %v", name, stored), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					d := newDoubtNode(t)
					id, last := d.node.ID(), time.Now().Add(back)
					setRow(t, d.State, id, "updated_at", last)

					disco := key.NewDisco().Public()

					d.world.update(func(nodes *nodeEdit) {
						nodes.update(id, func(n *types.Node) {
							n.UpdatedAt, n.DiscoKey = last, disco
						})
					})

					held, _ := d.GetNodeByID(id)
					prior, candidate := held.AsStruct(), held.AsStruct()
					candidate.Hostname = "renamed"

					_, err := db.Write(d.db.DB, func(tx *gorm.DB) (struct{}, error) {
						err := writeLoginRow(tx, nodeUpdateColumns, prior, candidate)
						if err == nil && !stored {
							err = errRowRefused
						}

						return struct{}{}, err
					})
					require.Equal(t, stored, err == nil)
					assert.Greater(
						t,
						candidate.UpdatedAt.UnixMicro(),
						prior.UpdatedAt.UnixMicro(),
					)

					d.deviceWriteEnded(
						prior.MachineKey,
						id,
						&lostLogin{prior: prior, candidate: candidate},
						db.ErrCommitUnknown,
					)
					require.NoError(t, d.settleDevice(d.dev))

					held, _ = d.GetNodeByID(id)
					assert.Equal(t, stored, held.Hostname() == "renamed")
					assert.Equal(t, disco, held.DiscoKey())
				})
			})
		}
	}
}

// TestEndOfAUserKeepsWhatHasARow: a user whose first deletion was not stored is
// deleted again, after a node got tags. Who asks how the first one ended leaves
// that node alone.
func TestEndOfAUserKeepsWhatHasARow(t *testing.T) {
	d := newDoubtNode(t)
	id, alice := d.node.ID(), types.UserID(d.node.UserID().Get())

	contents, err := db.ReadUserContents(d.db.DB, alice)
	require.NoError(t, err)
	require.Len(t, contents.Nodes, 1)

	lost := &UserDeletion{UserContents: *contents}

	setRow(t, d.State, id, "user_id", nil)
	setRow(t, d.State, id, "tags", `["tag:a"]`)
	d.world.UpdateNodes(map[types.NodeID]UpdateNodeFunc{
		id: func(n *types.Node) {
			n.UserID, n.User, n.Tags = nil, nil, []string{"tag:a"}
		},
	})

	_, err = d.DeleteUserIf(alice, true, false, "")
	require.NoError(t, err)

	// Nothing is known of the rows: it asks again.
	var fixed atomic.Bool

	require.NoError(t, d.db.DB.Callback().Query().Before("gorm:query").
		Register("broken", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" && !fixed.Load() {
				_ = tx.AddError(errInjectedNodeUpdate)
			}
		}))
	require.ErrorIs(t, d.tryLearnUserDeletion(lost), errInjectedNodeUpdate)

	fixed.Store(true)

	require.NoError(t, d.tryLearnUserDeletion(lost))

	_, ok := d.GetNodeByID(id)
	assert.True(t, ok)
	assert.True(t, d.ipAlloc.InUseForTesting(d.node.IPv4().Get()))
}

// TestDeletedCreatorLeavesTheRow: a tagged node gets other tags while nobody knows
// that the user who made it is gone. That write puts the user back in the row.
func TestDeletedCreatorLeavesTheRow(t *testing.T) {
	d := newDoubtNode(t)
	id, alice := d.node.ID(), types.UserID(d.node.UserID().Get())

	_, err := d.SetNodeTags(id, []string{"tag:alice"})
	require.NoError(t, err)

	lost, err := d.destroyUser(alice, true, "")
	require.NoError(t, err)
	_, err = d.SetNodeTags(id, []string{"tag:alice"})
	require.NoError(t, err)
	require.NoError(t, d.tryLearnUserDeletion(lost))
	assert.False(t, d.stored(t, id).CreatedByUserID().Valid())
}

// TestRepeatedControlAddressIsStored: a control address whose write failed is not
// taken for a stored one when it comes again.
func TestRepeatedControlAddressIsStored(t *testing.T) {
	d := newDoubtNode(t)
	id, addr := d.node.ID(), netip.MustParseAddr("192.0.2.7")

	held, ok := d.world.UpdateNode(
		id,
		func(n *types.Node) { n.LastControlAddress = &addr },
	)
	require.True(t, ok)
	require.True(t, held.Valid())

	// The write that failed, before anyone else came to store it.
	d.durableMu.Lock()
	d.storing = true
	d.durableMu.Unlock()
	d.rowBehind(id)

	require.NoError(t, d.SetLastControlAddress(id, addr))

	row, err := d.db.GetNodeByID(id)
	require.NoError(t, err)
	require.NotNil(t, row.LastControlAddress)
	assert.Equal(t, addr, *row.LastControlAddress)
}

// TestOlderSSHCheckReplacesNoNewerOne: a check judged under a policy that has
// been replaced lets its source in, and leaves the approval under the later one.
func TestOlderSSHCheckReplacesNoNewerOne(t *testing.T) {
	d := newDoubtNode(t)
	id := d.node.ID()
	now := d.Snapshot().policyRevision()

	require.Positive(t, now)

	for _, asked := range []uint64{now, now - 1} {
		require.True(t, d.AcceptSSHCheck(&types.SSHCheckBinding{
			SrcNodeID: id, DstNodeID: id, Src: d.node, Policy: asked,
		}))
	}

	_, ok := d.GetLastSSHAuth(id, id)
	assert.True(t, ok)
}

// TestUserReadKeepsALaterMark: a mark that the users changed, which comes as they
// are read, outlives that read.
func TestUserReadKeepsALaterMark(t *testing.T) {
	d := newDoubtNode(t)
	d.beforeUsersPublish = func() { d.policyUsersStale.Store(true) }

	require.NoError(t, d.refreshUsers())
	assert.True(t, d.policyUsersStale.Load())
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

// TestStoringWaitsForWhoEndedTheDoubt: the write that follows a doubt does not
// take the database from the login that ended it, which holds up all others.
func TestStoringWaitsForWhoEndedTheDoubt(t *testing.T) {
	d := newDoubtNode(t)
	d.startOther()

	var writing atomic.Bool

	require.NoError(t, d.db.DB.Callback().Update().Before("gorm:update").
		Register("writing", func(*gorm.DB) { writing.Store(true) }))

	unlock := sync.OnceFunc(d.lockRegistration(d.dev.machine))
	defer unlock()

	d.rowBehind(d.node.ID())
	require.NoError(t, d.settleDevice(d.dev))
	require.Eventually(t, func() bool {
		return stackContains("(*State).tryStoreRows(", "[sync.Mutex.Lock")
	}, 5*time.Second, time.Millisecond)
	assert.False(t, writing.Load())
	unlock()
	d.stored(t, d.node.ID())
	assert.True(t, writing.Load())
}

// TestCloseEndsTheStoring: the write that follows a doubt does not hold up the
// end of the server while it waits for a connection.
func TestCloseEndsTheStoring(t *testing.T) {
	d := newDoubtNode(t)
	d.storeLastFor = 100 * time.Millisecond

	pool, err := d.db.DB.DB()
	require.NoError(t, err)
	pool.SetMaxOpenConns(1)

	conn, err := pool.Conn(t.Context())
	require.NoError(t, err)

	defer conn.Close()

	waited := pool.Stats().WaitCount

	d.rowBehind(d.node.ID())
	require.Eventually(t, func() bool {
		return pool.Stats().WaitCount > waited
	}, 5*time.Second, time.Millisecond)
	inTime(t, "the end of the server", d.Close)
}

// TestUserOfANodeInDoubtStays: a user is not deleted, with nodes or without,
// while the row of one may have tags already, or be gone: the node would be served
// without an owner. The deletion works once the doubt has ended.
func TestUserOfANodeInDoubtStays(t *testing.T) {
	for _, withNodes := range []bool{false, true} {
		for what, write := range map[string]func(*testing.T, doubtNode){
			"tags": func(t *testing.T, d doubtNode) {
				t.Helper()
				setRow(t, d.State, d.node.ID(), "user_id", nil)
				setRow(t, d.State, d.node.ID(), "tags", `["tag:alice"]`)
				d.login(t)
			},
			"deletion": func(t *testing.T, d doubtNode) {
				t.Helper()
				require.NoError(t, d.db.DB.Delete(&types.Node{}, d.node.ID()).Error)
				d.startOther()
			},
		} {
			t.Run(fmt.Sprintf("%s, with nodes %v", what, withNodes), func(t *testing.T) {
				d := newDoubtNode(t)
				uid := types.UserID(d.node.UserID().Get())
				write(t, d)

				_, err := d.DeleteUserIf(uid, withNodes, false, "")
				require.ErrorIs(t, err, ErrDeviceUnsure)

				held, ok := d.GetNodeByID(d.node.ID())
				require.True(t, ok)
				assert.True(t, held.User().Valid())

				_, err = d.GetUserByID(uid)
				require.NoError(t, err)

				require.NoError(t, d.tryLearn(d.dev))
				_, err = d.DeleteUserIf(uid, withNodes, false, "")
				require.NoError(t, err)

				held, ok = d.GetNodeByID(d.node.ID())
				assert.Equal(t, what == "tags", ok)
				assert.Equal(t, ok, ok && held.IsTagged())
			})
		}
	}
}

// TestUserDeletionLeavesATaggedNode: a node has tags which its row lacks, as the
// write failed. Its former user is deleted once the row has them, without the node.
func TestUserDeletionLeavesATaggedNode(t *testing.T) {
	for _, withNodes := range []bool{false, true} {
		t.Run(fmt.Sprintf("with nodes %v", withNodes), func(t *testing.T) {
			d := newDoubtNode(t)
			id, uid := d.node.ID(), types.UserID(d.node.UserID().Get())

			d.world.UpdateNodes(map[types.NodeID]UpdateNodeFunc{
				id: func(n *types.Node) {
					n.UserID, n.User, n.Tags = nil, nil, []string{"tag:alice"}
				},
			})

			_, err := d.DeleteUserIf(uid, withNodes, false, "")
			require.ErrorIs(t, err, ErrDeviceUnsure)

			held, ok := d.GetNodeByID(id)
			require.True(t, ok)

			require.NoError(t, d.persistNode(held))
			_, err = d.DeleteUserIf(uid, withNodes, false, "")
			require.NoError(t, err)

			row, err := d.db.GetNodeByID(id)
			require.NoError(t, err)
			assert.True(t, row.IsTagged())
		})
	}
}

// TestNodeKeepsItsUserUntilItLeaves: the users are read again after the deletion
// of one was stored, before the server knows of it and takes the nodes along.
func TestNodeKeepsItsUserUntilItLeaves(t *testing.T) {
	d := newDoubtNode(t)
	uid := types.UserID(d.node.UserID().Get())

	del, err := d.destroyUser(uid, true, "")
	require.NoError(t, err)
	require.NoError(t, d.refreshUsers())

	held, ok := d.GetNodeByID(d.node.ID())
	require.True(t, ok)
	assert.True(t, held.User().Valid())

	require.NoError(t, d.tryLearnUserDeletion(del))

	_, ok = d.GetNodeByID(d.node.ID())
	assert.False(t, ok)
	assert.False(t, slices.ContainsFunc(
		d.Snapshot().Users(),
		func(u types.User) bool { return u.ID == uint(uid) },
	))
}

// TestNothingIsLeftToStoreOfADeletedNode: a change that is refused as its node
// ends does not have the node remembered.
func TestNothingIsLeftToStoreOfADeletedNode(t *testing.T) {
	d := newDoubtNode(t)
	id := d.node.ID()
	d.startOther()

	onYield(t, "state: snapshot read", ".inDoubt(", func() {
		inTime(t, "the end of the node", func() error {
			err := d.db.DB.Delete(&types.Node{}, id).Error
			if err != nil {
				return err
			}

			return d.tryLearn(d.dev)
		})
	})
	require.ErrorIs(t, d.persistNode(d.node), ErrNodeNotInNodeStore)
	require.NoError(t, d.tryLearn(d.dev))
	assert.False(t, d.isBehind(id))
}

// TestChangeAsItsDoubtEnds: a change that finds a doubt, which ends before the
// row is known to lack it, is stored at once, as nobody else comes to do it.
func TestChangeAsItsDoubtEnds(t *testing.T) {
	d := newDoubtNode(t)
	d.startOther()

	held, ok := d.world.UpdateNode(d.node.ID(), func(n *types.Node) {
		n.Hostinfo = &tailcfg.Hostinfo{OS: "plan9"}
	})
	require.True(t, ok)

	// Nobody can record what a row lacks.
	d.durableMu.Lock()

	unlock := sync.OnceFunc(d.durableMu.Unlock)
	defer unlock()

	stored := make(chan error, 1)

	go func() { stored <- d.persistNode(held) }()

	require.Eventually(t, func() bool {
		return stackContains("(*State).rowBehind(", "[sync.Mutex.Lock")
	}, 5*time.Second, time.Millisecond)
	d.doubts.Delete(d.dev)
	unlock()
	require.NoError(t, <-stored)
	assert.Equal(t, "plan9", d.stored(t, d.node.ID()).Hostinfo().OS())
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

// TestJoinStoresTheNameItGot: a DNS record takes the name of a new node while its
// row commits, and the write of its second name fails. It is stored without anyone
// asking.
func TestJoinStoresTheNameItGot(t *testing.T) {
	s, _, bob := loginState(t)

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

		reserveName(s, "taken")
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
