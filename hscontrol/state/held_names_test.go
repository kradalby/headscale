package state

import (
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// reserveName takes name from every node with a DNS record.
func reserveName(s *State, name string) {
	s.SetExtraRecords([]tailcfg.DNSRecord{
		{
			Name:  name + "." + s.Snapshot().DNS().BaseDomain(),
			Type:  "A",
			Value: "100.64.0.100",
		},
	})
}

// namedDevice is a device that logs in with a hostname.
type namedDevice struct {
	s       *State
	secret  string
	machine key.MachinePublic
}

func namedDevices(tb testing.TB, s *State, user *types.User) func() namedDevice {
	tb.Helper()

	pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(tb, err)

	return func() namedDevice {
		return namedDevice{s: s, secret: pak.Key, machine: key.NewMachine().Public()}
	}
}

func (d namedDevice) login(hostname string) (types.NodeView, error) {
	return d.loginAs(key.NewNode().Public(), hostname)
}

func (d namedDevice) loginAs(
	nodeKey key.NodePublic,
	hostname string,
) (types.NodeView, error) {
	return d.s.HandleNodeFromPreAuthKey(
		tailcfg.RegisterRequest{
			NodeKey:  nodeKey,
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: d.secret},
			Hostinfo: &tailcfg.Hostinfo{Hostname: hostname},
		},
		d.machine,
	)
}

// onNodeWrite runs fn before each write of a node's row.
func onNodeWrite(tb testing.TB, s *State, fn func(tx *gorm.DB)) {
	tb.Helper()

	hook := func(tx *gorm.DB) {
		if tx.Statement.Table == "nodes" {
			fn(tx)
		}
	}
	callbacks := s.db.DB.Callback()

	require.NoError(
		tb,
		callbacks.Create().Before("gorm:create").Register("node_write", hook),
	)
	require.NoError(
		tb,
		callbacks.Update().Before("gorm:update").Register("node_write", hook),
	)
}

// requireOwnNames holds that rows and memory name each node alike, no two the same,
// and that no name is held.
func requireOwnNames(t rapid.TB, s *State) {
	t.Helper()

	rows, err := s.db.ListNodes()
	require.NoError(t, err)

	names := map[string]bool{}

	for _, row := range rows {
		node, ok := s.GetNodeByID(row.ID)
		require.True(t, ok)
		assert.Equal(t, row.GivenName, node.GivenName())

		names[row.GivenName] = true
	}

	assert.Len(t, names, len(rows))
	assert.Empty(t, s.HeldNamesForTest())
}

// TestLoginsAtOnceForOneName: of two logins that write their rows at the same time under
// one hostname, each stores a name of its own at once.
func TestLoginsAtOnceForOneName(t *testing.T) {
	for _, known := range [][2]bool{{false, false}, {false, true}, {true, false}, {true, true}} {
		t.Run(fmt.Sprintf("known devices %v", known), func(t *testing.T) {
			s := newPostgresStateForTest(t)
			device := namedDevices(t, s, s.CreateUserForTest("alice"))
			devices := [2]namedDevice{device(), device()}

			for i, d := range devices {
				if known[i] {
					_, err := d.login(fmt.Sprintf("before-%d", i))
					require.NoError(t, err)
				}
			}

			var writes atomic.Int32

			second := make(chan error, 1)

			onNodeWrite(t, s, func(*gorm.DB) {
				if writes.Add(1) == 1 {
					go func() {
						_, err := devices[1].login("laptop")
						second <- err
					}()

					// The other has chosen its name too.
					assert.Eventually(t, func() bool {
						return writes.Load() == 2
					}, 5*time.Second, time.Millisecond)
				}
			})

			first, err := devices[0].login("laptop")
			require.NoError(t, err)
			require.NoError(t, <-second)

			assert.Equal(t, "laptop", first.GivenName())
			assert.EqualValues(t, 2, writes.Load(), "one for each login")
			requireOwnNames(t, s)
		})
	}
}

// TestNameIsHeldUntilTheRowHasTheNext: a node has another name but its row could not be
// written. Nobody gets the name that the row still has, so a restart renames no node.
func TestNameIsHeldUntilTheRowHasTheNext(t *testing.T) {
	for by, change := range map[string]func(*testing.T, *State, types.NodeView) error{
		"rename": func(_ *testing.T, s *State, n types.NodeView) error {
			_, err := s.RenameNode(n.ID(), "next")

			return err
		},
		"patch": func(_ *testing.T, s *State, n types.NodeView) error {
			_, err := s.PatchNode(n.ID(), n.Revision(), NodePatch{Name: new("next")})

			return err
		},
		"report": func(t *testing.T, s *State, n types.NodeView) error {
			t.Helper()

			return s.UpdateNodeFromMapRequest(
				t.Context(),
				n.ID(),
				tailcfg.MapRequest{
					NodeKey:  n.NodeKey(),
					Hostinfo: &tailcfg.Hostinfo{Hostname: "next"},
				},
			)
		},
	} {
		for _, then := range []string{"restart", "stored", "deleted"} {
			t.Run(by+"/"+then, func(t *testing.T) {
				cfg := persistTestConfig(t.TempDir() + "/headscale.db")
				s, err := NewState(t.Context(), cfg)
				require.NoError(t, err)
				t.Cleanup(func() { _ = s.Close() })

				device := namedDevices(t, s, s.CreateUserForTest("alice"))
				node, err := device().login("laptop")
				require.NoError(t, err)

				var broken atomic.Bool

				broken.Store(true)
				onNodeWrite(t, s, func(tx *gorm.DB) {
					if broken.Load() &&
						slices.Contains(tx.Statement.Selects, "GivenName") {
						_ = tx.AddError(errInjectedNodeUpdate)
					}
				})

				require.ErrorIs(t, change(t, s, node), errInjectedNodeUpdate)

				renamed, _ := s.GetNodeByID(node.ID())
				require.Equal(t, "next", renamed.GivenName())

				other, err := device().login("laptop")
				require.NoError(t, err)
				assert.Equal(t, "laptop-1", other.GivenName())

				switch then {
				case "restart":
					require.NoError(t, s.Close())

					s, err = NewState(t.Context(), cfg)
					require.NoError(t, err)

					after, _ := s.GetNodeByID(node.ID())
					assert.Equal(t, "laptop", after.GivenName())

					after, _ = s.GetNodeByID(other.ID())
					assert.Equal(t, "laptop-1", after.GivenName())
				case "stored":
					broken.Store(false)
					require.Eventually(t, func() bool {
						return len(s.HeldNamesForTest()) == 0
					}, 15*time.Second, 10*time.Millisecond)
				case "deleted":
					require.NoError(t, s.DeleteNode(renamed))
				}

				requireOwnNames(t, s)
			})
		}
	}
}

// TestNameOfAStoredLoginIsHeld: a login stored a name, but its node has another in memory
// by then and that is not stored. Nobody gets the name of the row, and once the row has
// the other, it is free.
func TestNameOfAStoredLoginIsHeld(t *testing.T) {
	for _, known := range []bool{false, true} {
		t.Run(fmt.Sprintf("known device %t", known), func(t *testing.T) {
			s, alice, _ := loginState(t)
			device := namedDevices(t, s, alice)
			d := device()

			var (
				broken atomic.Bool
				node   types.NodeView
				err    error
			)

			if known {
				node, err = d.login("before")
				require.NoError(t, err)

				onRename(t, s, func(tx *gorm.DB) {
					if broken.Swap(true) {
						_ = tx.AddError(errInjectedNodeUpdate)

						return
					}

					// A report during the write of the login.
					go func() { _ = report(t, s, node, "reported") }()

					assert.Eventually(t, func() bool {
						nv, _ := s.GetNodeByID(node.ID())

						return nv.GivenName() == "reported"
					}, 5*time.Second, time.Millisecond)
				})

				_, err = d.login("laptop")
				require.NoError(t, err)
			} else {
				failRenames(t, s, &broken)

				s.nodeInserted = func() {
					s.nodeInserted = nil

					reserveName(s, "laptop")
					broken.Store(true)
				}

				node, err = d.login("laptop")
				require.ErrorIs(t, err, errInjectedNodeUpdate)
				s.SetExtraRecords(nil)
			}

			requireRowKeepsLaptop(t, s, node, device)

			// Back to a database that works.
			require.NoError(t, s.db.DB.Callback().Update().Remove("rename"))
			requireOwnNamesInTheEnd(t, s)
		})
	}
}

// TestNameOfASettledLoginIsHeld: the same for a login that nobody knew to be stored, also
// after the device logs in for that name again, in vain.
func TestNameOfASettledLoginIsHeld(t *testing.T) {
	t.Parallel()

	for _, known := range []bool{false, true} {
		for _, again := range []bool{false, true} {
			name := fmt.Sprintf("known device %t/again %t", known, again)
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				s, p, alice, _ := doubtfulState(t)
				device := namedDevices(t, s, alice.user)
				d := device()

				if known {
					_, err := d.login("before")
					require.NoError(t, err)
				}

				p.fault(commitFault{})

				_, err := d.login("laptop")
				require.True(t, errorIsUnknown(err), "%v", err)

				var broken atomic.Bool

				broken.Store(true)
				failRenames(t, s, &broken)
				reserveName(s, "laptop")
				require.NoError(t, s.tryLearn(deviceOf(d.machine, 0)))
				s.SetExtraRecords(nil)

				node := s.Snapshot().GetNodesByMachineKey(d.machine)[0]
				require.Equal(t, "laptop-1", node.GivenName())

				if again {
					require.Error(t, report(t, s, node, "reported"))

					_, err = d.login("laptop")
					require.ErrorIs(t, err, errInjectedNodeUpdate)
				}

				requireRowKeepsLaptop(t, s, node, device)
				broken.Store(false)
				requireOwnNamesInTheEnd(t, s)
			})
		}
	}
}

// onRename runs fn before each write of a node's row that has its name, but for inserts.
func onRename(t *testing.T, s *State, fn func(tx *gorm.DB)) {
	t.Helper()

	require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
		Register("rename", func(tx *gorm.DB) {
			if tx.Statement.Table == "nodes" &&
				slices.Contains(tx.Statement.Selects, "GivenName") {
				fn(tx)
			}
		}))
}

// TestReportStoresTheNameItGives: versions before 0.29 stored a hostname they had
// rewritten beside the Hostinfo as reported, so a report equal to the stored Hostinfo can
// rename the node. The new name is in the row, and later reports write nothing.
func TestReportStoresTheNameItGives(t *testing.T) {
	path := t.TempDir() + "/headscale.db"
	s := persistTestReopen(t, path)
	node, err := namedDevices(t, s, s.CreateUserForTest("alice"))().login("Joe's PC")
	require.NoError(t, err)
	require.NoError(t, s.db.DB.Exec(
		"UPDATE nodes SET hostname = 'invalid-abc', given_name = 'invalid-abc'",
	).Error)
	require.NoError(t, s.Close())

	s = persistTestReopen(t, path)

	var writes atomic.Int32

	onNodeWrite(t, s, func(*gorm.DB) { writes.Add(1) })

	old, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	require.Equal(t, "invalid-abc", old.GivenName())
	require.Equal(t, "Joe's PC", old.Hostinfo().Hostname())

	for range 3 {
		require.NoError(t, report(t, s, node, "Joe's PC"))
	}

	assert.EqualValues(t, 1, writes.Load(), "only the first report renames")
	requireOwnNames(t, s)
	require.NoError(t, s.Close())

	s = persistTestReopen(t, path)
	now, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	assert.Equal(t, "Joe's PC", now.Hostname())
	assert.Equal(t, "joes-pc", now.GivenName())
}

func failRenames(t *testing.T, s *State, broken *atomic.Bool) {
	t.Helper()

	onRename(t, s, func(tx *gorm.DB) {
		if broken.Load() {
			_ = tx.AddError(errInjectedNodeUpdate)
		}
	})
}

func report(tb testing.TB, s *State, node types.NodeView, hostname string) error {
	tb.Helper()

	return s.UpdateNodeFromMapRequest(tb.Context(), node.ID(), tailcfg.MapRequest{
		NodeKey:  node.NodeKey(),
		Hostinfo: &tailcfg.Hostinfo{Hostname: hostname},
	})
}

// requireRowKeepsLaptop holds that another device does not get the name "laptop" of node's
// row, which memory does not show.
func requireRowKeepsLaptop(
	t *testing.T,
	s *State,
	node types.NodeView,
	device func() namedDevice,
) {
	t.Helper()

	row, err := s.db.GetNodeByID(node.ID())
	require.NoError(t, err)
	require.Equal(t, "laptop", row.GivenName)

	now, ok := s.GetNodeByID(node.ID())
	require.True(t, ok)
	require.NotEqual(t, "laptop", now.GivenName())

	other, err := device().login("laptop")
	require.NoError(t, err)
	assert.NotEqual(t, "laptop", other.GivenName())
}

func requireOwnNamesInTheEnd(t *testing.T, s *State) {
	t.Helper()

	require.Eventually(t, func() bool {
		return len(s.HeldNamesForTest()) == 0
	}, 15*time.Second, 10*time.Millisecond)
	requireOwnNames(t, s)
}

// TestEndedLoginGivesItsNameBack: a login that stores nothing holds no name after it,
// however it ends.
func TestEndedLoginGivesItsNameBack(t *testing.T) {
	for _, known := range []bool{false, true} {
		for end, fail := range map[string]func(tx *gorm.DB){
			"error": func(tx *gorm.DB) { _ = tx.AddError(errInjectedNodeUpdate) },
			"panic": func(*gorm.DB) { panic(errInjectedNodeUpdate) },
		} {
			t.Run(fmt.Sprintf("%s/known device %t", end, known), func(t *testing.T) {
				s, alice, _ := loginState(t)
				device := namedDevices(t, s, alice)
				d := device()

				if known {
					_, err := d.login("before")
					require.NoError(t, err)
				}

				var ended atomic.Bool

				onNodeWrite(t, s, func(tx *gorm.DB) {
					if !ended.Swap(true) {
						assert.Equal(t, []string{"laptop"}, s.HeldNamesForTest())
						fail(tx)
					}
				})

				func() {
					defer func() {
						assert.Equal(t, end == "panic", recover() != nil)
					}()

					_, err := d.login("laptop")
					assert.ErrorIs(t, err, errInjectedNodeUpdate)
				}()

				assert.True(t, ended.Load())
				assert.Empty(t, s.HeldNamesForTest())

				other, err := device().login("laptop")
				require.NoError(t, err)
				assert.Equal(t, "laptop", other.GivenName())
				requireOwnNames(t, s)
			})
		}
	}
}

// TestLoginOfADeletedNodeHoldsNoName: the node of a login goes away as the login writes
// its row.
func TestLoginOfADeletedNodeHoldsNoName(t *testing.T) {
	s, alice, _ := loginState(t)
	d := namedDevices(t, s, alice)()

	node, err := d.login("before")
	require.NoError(t, err)

	var deleted atomic.Bool

	onNodeWrite(t, s, func(tx *gorm.DB) {
		if !deleted.Swap(true) {
			_ = tx.AddError(tx.Session(&gorm.Session{NewDB: true}).
				Exec("DELETE FROM nodes WHERE id = ?", node.ID()).Error)

			s.world.DeleteNode(node.ID())
		}
	})

	_, err = d.login("laptop")
	require.NoError(t, err)
	assert.Empty(t, s.HeldNamesForTest())
}

// TestUnansweredLoginHoldsItsName: while nobody knows whether a login is stored, its
// name is no other node's, and the end of the doubt gives back what no row has.
func TestUnansweredLoginHoldsItsName(t *testing.T) {
	t.Parallel()

	for _, known := range []bool{false, true} {
		for _, stored := range []bool{false, true} {
			t.Run(
				fmt.Sprintf("known device %t/stored %t", known, stored),
				func(t *testing.T) {
					t.Parallel()

					s, p, alice, _ := doubtfulState(t)
					device := namedDevices(t, s, alice.user)
					d := device()

					if known {
						_, err := d.login("before")
						require.NoError(t, err)
					}

					p.fault(commitFault{drop: !stored})

					_, err := d.login("laptop")
					require.True(t, errorIsUnknown(err), "%v", err)

					other, err := device().login("laptop")
					require.NoError(t, err)
					assert.Equal(t, "laptop-1", other.GivenName())

					require.NoError(t, s.tryLearn(deviceOf(d.machine, 0)))
					require.Eventually(t, func() bool {
						return len(s.HeldNamesForTest()) == 0
					}, 15*time.Second, 10*time.Millisecond)

					third, err := device().login("laptop")
					require.NoError(t, err)
					assert.Equal(t, !stored, third.GivenName() == "laptop")
					requireOwnNames(t, s)
				},
			)
		}
	}
}

// TestUnansweredJoinOfADeletedUserHoldsNoName: the node of the join ends with its user.
func TestUnansweredJoinOfADeletedUserHoldsNoName(t *testing.T) {
	t.Parallel()

	s, p, alice, _ := doubtfulState(t)
	d := namedDevices(t, s, alice.user)()

	p.fault(commitFault{})

	_, err := d.login("laptop")
	require.True(t, errorIsUnknown(err), "%v", err)
	require.Equal(t, []string{"laptop"}, s.HeldNamesForTest())

	_, err = s.DeleteUserIf(types.UserID(alice.user.ID), true, false, "")
	require.NoError(t, err)
	assert.Empty(t, s.HeldNamesForTest())
}

// TestHeldNamesOfAWriteThatPanics: the names go with the write.
func TestHeldNamesOfAWriteThatPanics(t *testing.T) {
	s, alice, _ := loginState(t)
	node, err := namedDevices(t, s, alice)().login("laptop")
	require.NoError(t, err)

	require.Panics(t, func() {
		s.world.UpdateNode(node.ID(), func(n *types.Node) { n.GivenName = "next" })
		s.world.update(func(nodes *nodeEdit) {
			nodes.holdName("other", nameHolder{node: node.ID()})
			panic("write")
		})
	})
	assert.Equal(t, []string{"laptop"}, s.HeldNamesForTest())
}

// TestNameInOtherCaseIsTheSame: a node that changes only the case of its name frees
// nothing and holds nothing.
func TestNameInOtherCaseIsTheSame(t *testing.T) {
	s, alice, _ := loginState(t)
	device := namedDevices(t, s, alice)
	node, err := device().login("laptop")
	require.NoError(t, err)

	_, err = s.world.SetGivenName(node.ID(), "LapTop")
	require.NoError(t, err)
	assert.Empty(t, s.HeldNamesForTest())

	other, err := device().login("laptop")
	require.NoError(t, err)
	assert.Equal(t, "laptop-1", other.GivenName())

	_, err = s.world.SetGivenName(node.ID(), "next")
	require.NoError(t, err)
	assert.Equal(t, []string{"laptop"}, s.HeldNamesForTest())

	_, err = s.RenameNode(other.ID(), "laptop")
	require.ErrorIs(t, err, ErrNodeNameNotUnique, "the row of the first has it")
}
