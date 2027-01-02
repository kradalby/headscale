package db

import (
	"slices"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/types/key"
)

// approvalOf reads the approved column of each node, in the order given.
func approvalOf(tb testing.TB, db *HSDatabase, nodes ...*types.Node) []bool {
	tb.Helper()

	got := make([]bool, 0, len(nodes))

	for _, n := range nodes {
		row, err := db.GetNodeByID(n.ID)
		require.NoError(tb, err)

		got = append(got, row.Approved)
	}

	return got
}

func TestSetDeviceApproved(t *testing.T) {
	eachApprovalDB(t, func(t *testing.T, db *HSDatabase) {
		t.Helper()

		set := func(machine key.MachinePublic, id types.NodeID, approved bool) []types.NodeID {
			t.Helper()

			changed, err := Write(db.DB, func(tx *gorm.DB) ([]types.NodeID, error) {
				return SetDeviceApproved(tx, machine, id, approved)
			})
			require.NoError(t, err)

			return changed
		}

		owner := db.CreateUserForTest("owner")
		a := db.CreateRegisteredNodeForTest(owner, "a")
		// A second profile of the same machine, owned by another user.
		b := db.CreateRegisteredNodeForTest(db.CreateUserForTest("other"), "b")
		other := db.CreateRegisteredNodeForTest(owner, "other")
		legacy1 := db.CreateRegisteredNodeForTest(owner, "legacy1")
		legacy2 := db.CreateRegisteredNodeForTest(owner, "legacy2")

		var empty key.MachinePublic

		for n, machine := range map[*types.Node]key.MachinePublic{
			b: a.MachineKey, legacy1: empty, legacy2: empty,
		} {
			require.NoError(t, db.DB.Exec(
				"UPDATE nodes SET machine_key = ? WHERE id = ?",
				machine.String(),
				n.ID,
			).Error)
		}

		all := []*types.Node{a, b, other, legacy1, legacy2}

		require.ElementsMatch(
			t,
			[]types.NodeID{a.ID, b.ID},
			set(a.MachineKey, a.ID, true),
			"the same value",
		)

		// The id is not what selects the rows of a keyed device.
		require.ElementsMatch(
			t,
			[]types.NodeID{a.ID, b.ID},
			set(a.MachineKey, b.ID, false),
		)
		require.Empty(
			t,
			cmp.Diff([]bool{false, false, true, true, true}, approvalOf(t, db, all...)),
		)

		// A profile that has the decision already is returned as well.
		require.NoError(
			t,
			db.DB.Exec("UPDATE nodes SET approved = true WHERE id = ?", a.ID).Error,
		)
		require.ElementsMatch(
			t,
			[]types.NodeID{a.ID, b.ID},
			set(a.MachineKey, a.ID, true),
		)

		require.Equal(
			t,
			[]types.NodeID{legacy1.ID},
			set(empty, legacy1.ID, false),
			"an empty key falls back to the node id",
		)
		require.Empty(
			t,
			cmp.Diff([]bool{true, true, true, false, true}, approvalOf(t, db, all...)),
		)
	})
}

// eachApprovalDB runs test on a fresh database of each dialect.
func eachApprovalDB(t *testing.T, test func(t *testing.T, db *HSDatabase)) {
	t.Helper()

	t.Run("sqlite", func(t *testing.T) {
		db, err := newSQLiteTestDB(t)
		require.NoError(t, err)

		test(t, db)
	})
	t.Run("postgres", func(t *testing.T) {
		test(t, newPostgresTestDB(t))
	})
}

// TestWritesOfNodesLockInIDOrder: a write of several nodes holds none while it waits
// for one with a lower ID, else two of them can wait for each other.
func TestWritesOfNodesLockInIDOrder(t *testing.T) {
	for name, write := range map[string]func(db *HSDatabase, first *types.Node) error{
		"approval": func(db *HSDatabase, first *types.Node) error {
			return db.Write(func(tx *gorm.DB) error {
				_, err := SetDeviceApproved(tx, first.MachineKey, first.ID, false)

				return err
			})
		},
		"backfill": func(db *HSDatabase, _ *types.Node) error {
			alloc, err := NewIPAllocator(
				nil,
				mpp("100.64.0.0/24"),
				nil,
				types.IPAllocationStrategySequential,
			)
			if err != nil {
				return err
			}

			_, _, err = db.BackfillNodeIPs(alloc)

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			db := newPostgresTestDB(t)
			user := db.CreateUserForTest("user")
			first := db.CreateRegisteredNodeForTest(user, "first")
			second := db.CreateRegisteredNodeForTest(user, "second")

			// Written last, the first is found last without an order.
			for _, n := range []*types.Node{second, first} {
				require.NoError(t, db.DB.Exec(
					"UPDATE nodes SET machine_key = ?, approved = true, ipv4 = NULL WHERE id = ?",
					first.MachineKey.String(),
					n.ID,
				).Error)
			}

			// An index can give the order that a write does not ask for.
			for _, scan := range []string{"indexscan", "indexonlyscan", "bitmapscan"} {
				require.NoError(t, db.DB.Exec(
					"DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET enable_"+
						scan+" = off', current_database()); END $$",
				).Error)
			}

			// Only a new connection has the settings.
			pool, err := db.DB.DB()
			require.NoError(t, err)
			pool.SetMaxIdleConns(0)

			hold := db.DB.Begin()
			defer hold.Rollback()

			require.NoError(t, hold.Exec(
				"SELECT id FROM nodes WHERE id = ? FOR UPDATE",
				first.ID,
			).Error)

			done := make(chan error, 1)

			go func() { done <- write(db, first) }()

			require.Eventually(t, func() bool {
				var waits int

				err := db.DB.Raw("SELECT count(*) FROM pg_locks WHERE NOT granted").
					Scan(&waits).
					Error

				return err == nil && waits > 0
			}, 10*time.Second, 10*time.Millisecond)

			err = db.Write(func(tx *gorm.DB) error {
				return tx.Exec(
					"SELECT id FROM nodes WHERE id = ? FOR UPDATE NOWAIT",
					second.ID,
				).Error
			})
			require.NoError(t, err, "it holds the second and waits for the first")

			require.NoError(t, hold.Rollback().Error)
			require.NoError(t, <-done)
		})
	}
}

// TestNodesAtStart: a start sees what a write still on its way stores, and forgets a
// maker who is gone.
func TestNodesAtStart(t *testing.T) {
	eachApprovalDB(t, func(t *testing.T, db *HSDatabase) {
		t.Helper()

		user := db.CreateUserForTest("user")
		node := db.CreateRegisteredNodeForTest(user, "node")
		kept := db.CreateRegisteredNodeForTest(user, "kept")

		require.NoError(t, db.DB.Exec(
			"UPDATE nodes SET created_by_user_id = ? WHERE id = ?",
			user.ID+1000,
			node.ID,
		).Error)
		require.NoError(t, db.DB.Exec(
			"UPDATE nodes SET created_by_user_id = ? WHERE id = ?",
			user.ID,
			kept.ID,
		).Error)

		// SQLite has one writer, and no COMMIT that outlives its server.
		if db.DB.Name() == "postgres" {
			// Of a node that the start itself does not write, so waits for no other way.
			late := db.DB.Begin()
			require.NoError(t, late.Exec(
				"UPDATE nodes SET ipv4 = '100.64.0.99' WHERE id = ?",
				kept.ID,
			).Error)
			time.AfterFunc(200*time.Millisecond, func() { late.Commit() })
		}

		nodes, err := db.NodesAtStart(t.Context())
		require.NoError(t, err)
		require.Len(t, nodes, 2)

		of := func(id types.NodeID) *types.Node {
			return nodes[slices.IndexFunc(
				nodes,
				func(n *types.Node) bool { return n.ID == id },
			)]
		}

		require.Nil(t, of(node.ID).CreatedByUserID)
		require.Equal(t, user.ID, *of(kept.ID).CreatedByUserID)

		if db.DB.Name() == "postgres" {
			require.Equal(t, "100.64.0.99", of(kept.ID).IPv4.String())
		}
	})
}
