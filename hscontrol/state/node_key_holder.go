package state

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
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
			loser.NodeKey = key.NewNode().Public()
			loser.KeyLosses++
			e.Set(id, &loser)
		}
	}
}

// storeTakenNodeKeys stores the nodes of machine whose node key a login has taken
// since before. The caller holds the registration lock of machine, under which alone
// its nodes change their keys, and no lock of a row. Until the row is stored, a start
// decides the same again ([partSharedNodeKeys]).
func (s *State) storeTakenNodeKeys(before *Snapshot, machine key.MachinePublic) {
	now := s.Snapshot()

	for _, id := range before.profiles(machine) {
		was, _ := before.GetNode(id)

		holder, taken := now.GetNodeByNodeKey(was.NodeKey())
		if !taken || holder.ID() == id {
			continue
		}

		node, ok := now.GetNode(id)
		if !ok {
			continue
		}

		err := s.persistNode(node)
		if err != nil {
			log.Warn().Err(err).EmbedObject(node).
				Msg("storing a node whose key a login has taken; it is tried again")
		}
	}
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
