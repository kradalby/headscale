package state

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"tailscale.com/types/key"
)

// No two nodes have one node key: the client with it would speak for either, and
// one that has both as peers could use either one's addresses. A client keeps its
// node key when another user logs in on its device, so there the key goes from the
// device's node of one user to that of the other. The node that lost it gets a key
// that no client has. It stays, offline, until its own next login, as the other
// profile of a device does on Tailscale; that the node which took the key is
// deleted gives it back to nobody.

// takeNodeKey has the other nodes on the node key of n, which a login gave it, lose
// that key.
func (e *nodeEdit) takeNodeKey(n *types.Node) {
	if n.NodeKey.IsZero() {
		return
	}

	ids, _ := e.nodeKeys.Groups.Get(n.NodeKey)
	for _, id := range ids {
		if other, ok := e.Get(id); ok && id != n.ID && other.NodeKey == n.NodeKey {
			loser := *other
			// The write of a login says which one it stored.
			loseNodeKey(&loser, key.NewNode().Public())
			e.Set(id, &loser)
		}
	}
}

// loseNodeKey gives n nodeKey for the node key that a login took.
func loseNodeKey(n *types.Node, nodeKey key.NodePublic) {
	if n.NodeKey != nodeKey {
		n.NodeKey = nodeKey
		n.KeyLosses++
	}
}

// loginStored is what the write of a login stored beside the login's own node.
type loginStored struct {
	// approves says that the login approved the device.
	approves bool
	// parted are the nodes that the login took its node key from, with their new
	// one.
	parted map[types.NodeID]key.NodePublic
}

// loginUpdates are the edits that give memory what a login to node stored of other nodes.
func (s *State) loginUpdates(
	node *types.Node,
	stored loginStored,
) map[types.NodeID]UpdateNodeFunc {
	updates := make(map[types.NodeID]UpdateNodeFunc)
	if stored.approves {
		updates = s.approvalUpdates(node.MachineKey, node.ID, true)
	}

	for id, nodeKey := range stored.parted {
		approve := updates[id]
		updates[id] = func(n *types.Node) {
			if approve != nil {
				approve(n)
			}

			loseNodeKey(n, nodeKey)
		}
	}

	return updates
}

// partNodeKey stores, in the transaction of the login that gives node its node key,
// a new one for the other node of the device that has it. The row and not only memory
// has to know: the node that takes the key can be deleted at any time, and a start
// would then give the client the profile of another user. The caller holds the
// registration lock of the device, under which alone its nodes change their keys.
func (s *State) partNodeKey(
	tx *gorm.DB,
	node *types.Node,
) (map[types.NodeID]key.NodePublic, error) {
	loser, ok := s.Snapshot().GetNodeByNodeKey(node.NodeKey)
	if !ok || node.NodeKey.IsZero() || loser.ID() == node.ID {
		return nil, nil //nolint:nilnil // nobody loses a key
	}

	// Every write of several nodes locks them in ID order. SQLite locks no rows: it has
	// one writer.
	if !s.cfg.Database.IsSQLite() {
		var ids []types.NodeID

		err := tx.Model(&types.Node{}).
			Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
			Where("machine_key = ?", node.MachineKey.String()).
			Order("id").
			Pluck("id", &ids).
			Error
		if err != nil {
			return nil, fmt.Errorf("locking the nodes of a device: %w", err)
		}
	}

	nodeKey := key.NewNode().Public()

	// Without the time, which says when a node logged in last.
	err := tx.Model(&types.Node{}).
		Where("id = ?", loser.ID()).
		UpdateColumn("node_key", nodeKey.String()).
		Error
	if err != nil {
		return nil, fmt.Errorf(
			"storing node %d, whose key a login takes: %w",
			loser.ID(),
			err,
		)
	}

	return map[types.NodeID]key.NodePublic{loser.ID(): nodeKey}, nil
}

// partSharedNodeKeys gives each of nodes, as a start read them, a node key of its
// own and stores it: older versions let several have one. The machine that had the
// key first, by its lowest node ID, keeps it, as peers know every node key and only
// an older version let a second machine take one. Of that machine's nodes, the one
// that logged in last does.
func partSharedNodeKeys(tx *gorm.DB, nodes types.Nodes) error {
	byKey := make(map[key.NodePublic][]*types.Node, len(nodes))

	for _, n := range nodes {
		if !n.NodeKey.IsZero() {
			byKey[n.NodeKey] = append(byKey[n.NodeKey], n)
		}
	}

	for nodeKey, group := range byKey {
		if len(group) == 1 {
			continue
		}

		first := slices.MinFunc(group, func(a, b *types.Node) int {
			return cmp.Compare(a.ID, b.ID)
		}).MachineKey

		holder := slices.MaxFunc(group, func(a, b *types.Node) int {
			switch {
			case (a.MachineKey == first) != (b.MachineKey == first):
				if a.MachineKey == first {
					return 1
				}

				return -1
			default:
				return cmp.Or(a.UpdatedAt.Compare(b.UpdatedAt), cmp.Compare(a.ID, b.ID))
			}
		})

		for _, n := range group {
			if n == holder {
				continue
			}

			log.Warn().
				Uint64(zf.NodeID, n.ID.Uint64()).
				Str(zf.NodeName, n.GivenName).
				Uint64(zf.ExistingNodeID, holder.ID.Uint64()).
				Str("existing.node.name", holder.GivenName).
				Str(zf.NodeKey, nodeKey.ShortString()).
				Bool("same.machine", n.MachineKey == holder.MachineKey).
				Msg("node had the node key of another node; it has to log in again, or can be deleted")

			n.NodeKey = key.NewNode().Public()

			err := tx.Model(n).Select("NodeKey").Updates(n).Error
			if err != nil {
				return fmt.Errorf("storing node %d: %w", n.ID, err)
			}
		}
	}

	return nil
}

// partSharedNames gives each of nodes, as a start read them, a name of its own and
// stores it: a name that people know must not depend on which other node there is at the
// next start.
func partSharedNames(tx *gorm.DB, nodes types.Nodes) error {
	named := uniqueGivenNames(nodes)

	for _, n := range nodes {
		name := named[n.ID].GivenName
		if name == n.GivenName {
			continue
		}

		n.GivenName = name

		err := tx.Model(&types.Node{}).
			Where("id = ?", n.ID).
			UpdateColumn("given_name", name).
			Error
		if err != nil {
			return fmt.Errorf("storing node %d: %w", n.ID, err)
		}
	}

	return nil
}
