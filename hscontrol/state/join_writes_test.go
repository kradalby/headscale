package state

import (
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/types/key"
)

// TestJoinWritesNoUser: a node that joins names its user, and does not store
// it again.
func TestJoinWritesNoUser(t *testing.T) {
	eachDatabase(t, func(t *testing.T, s *State) {
		t.Helper()

		user := s.CreateUserForTest("alice")
		pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
		require.NoError(t, err)

		var inserts []string

		require.NoError(t, s.db.DB.Callback().Create().After("gorm:create").
			Register("test:inserts", func(tx *gorm.DB) {
				inserts = append(inserts, tx.Statement.Table)
			}))

		node, err := registerWithKey(s, pak.Key)
		require.NoError(t, err)
		require.Equal(t, []string{"nodes"}, inserts)

		row, err := s.db.GetNodeByID(node.ID())
		require.NoError(t, err)
		require.Equal(t, user.ID, *row.UserID)
		require.Equal(t, user.Name, row.User.Name)
	})
}

// BenchmarkJoinsAtOnce is a join of a new device while others join. Give it a fixed
// number of joins, as each adds a node.
func BenchmarkJoinsAtOnce(b *testing.B) {
	for _, count := range []int{1000, 10000} {
		for _, atOnce := range []int{1, 32} {
			b.Run(fmt.Sprintf("nodes=%d/perCPU=%d", count, atOnce), func(b *testing.B) {
				cfg := persistTestConfig(b.TempDir() + "/headscale.db")
				database, err := db.NewHeadscaleDatabase(b.Context(), cfg)
				require.NoError(b, err)

				user := database.CreateUserForTest("bench")
				nodes := make([]types.Node, count)
				ip := netip.MustParseAddr("100.64.0.1")

				for i := range nodes {
					ip = ip.Next()
					name := fmt.Sprintf("seed%d", i)
					nodes[i] = types.Node{
						MachineKey:     key.NewMachine().Public(),
						NodeKey:        key.NewNode().Public(),
						DiscoKey:       key.NewDisco().Public(),
						Hostname:       name,
						GivenName:      name,
						UserID:         &user.ID,
						IPv4:           new(ip),
						Approved:       true,
						RegisterMethod: util.RegisterMethodAuthKey,
					}
				}

				require.NoError(b, database.DB.CreateInBatches(&nodes, 100).Error)
				require.NoError(b, database.Close())

				s, err := NewState(b.Context(), cfg)
				require.NoError(b, err)
				b.Cleanup(func() { _ = s.Close() })

				pak, err := s.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
				require.NoError(b, err)

				var joined atomic.Int64

				b.SetParallelism(atOnce)
				b.ReportAllocs()
				b.ResetTimer()
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						d := namedDevice{
							s:       s,
							secret:  pak.Key,
							machine: key.NewMachine().Public(),
						}

						_, err := d.login(fmt.Sprintf("join%d", joined.Add(1)))
						if err != nil {
							b.Error(err)
						}
					}
				})
			})
		}
	}
}
