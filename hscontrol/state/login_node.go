package state

import (
	"errors"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog"
	"tailscale.com/types/key"
)

// This file is the one place that decides which node a login takes over, as
// Tailscale SaaS does. Package hscontrol/loginmodel states the rules, R1 to B8,
// and holds the server to them.
//
// A login takes, of all nodes on its machine key, the one with the lowest ID
// that whoever it acts for may take ([mayTake]); with none it makes a
// new node. The node key it replaces (OldNodeKey) is public and chooses nothing here:
// [State.expiryOff] finds a login by it, and the machine key is the proof.
// A client that sends an auth key under a node's current node key is
// that node restarting, not a login ([restartingNode]).

// ErrLoginNodeChanged refuses a login whose node, by the time of the write, is
// no longer one it may take: an administrator retagged it meanwhile.
var ErrLoginNodeChanged = errors.New(
	"the node this login takes over has changed, log in again",
)

// loginAttempts bounds how often a login chooses again because its node was
// retagged under it, so that it ends as if it came after that.
const loginAttempts = 5

// takeOver runs login until its node holds. login chooses a node from the
// newest snapshot, writes to it, and returns the ID it chose, 0 for a new
// node; the write asks [mayTake] again on the node as the graph then has it.
//
// The row goes first in a delete, so a login can choose a node that is gone but
// for the graph. It then takes the node out of the graph itself, which is what
// the delete does next and does again to no effect, and chooses again: no
// login waits for a delete, and each such turn has one node less to choose. A node
// that can be gone with its user stays, as [State.lockRow] refuses the login.
func (s *State) takeOver(login func() (types.NodeID, error)) error {
	var err error

	for attempts := 0; attempts < loginAttempts; {
		var chosen types.NodeID

		chosen, err = login()

		switch {
		case chosen != 0 && errors.Is(err, ErrNodeNotInNodeStore):
			s.removeNode(chosen)
		case errors.Is(err, ErrLoginNodeChanged):
			attempts++
		default:
			return err
		}
	}

	return err
}

// tagOwners says who the policy lets give a tag.
type tagOwners interface {
	UserCanHaveTag(user types.UserView, tag string) bool
}

// loginActor is who a login acts for: a user, the server's operator, or, as
// the zero value, nobody.
type loginActor struct {
	user     types.UserView
	operator bool
}

func userActor(user types.UserView) loginActor {
	return loginActor{user: user}
}

// keyActor is who a login with pak acts for: the user the key speaks for.
//
// A key an OAuth client made acts for nobody, so it takes no node, not even
// one the same client made. A tagged key that records no maker, as one made
// over the socket, acts for the operator. Tailscale has no such key: its
// every key is some user's, who can log in again with another. One whose maker
// was deleted acts for nobody.
func keyActor(pak *types.PreAuthKey) loginActor {
	uid := keyUser(pak)

	switch {
	case pak.CreatedByToken:
		return loginActor{}
	case uid != nil:
		// The policy knows a user by ID.
		return userActor((&types.User{ID: *uid}).View())
	default:
		return loginActor{operator: pak.IsTagged() && pak.CreatedByUserID == nil}
	}
}

// mayTake reports whether a login by who may take node over: the user is the
// one who last logged it in, or owns every tag now on it. Owning a tag that
// owns one of them is not enough.
//
// It is a pure function of the node and the policy, so the choice asks it of a
// snapshot and the commit again of the node it replaces.
func mayTake(owners tagOwners, who loginActor, node types.NodeView) bool {
	if who.operator {
		return operatorMade(node)
	}

	if !who.user.Valid() {
		return false
	}

	if uid, ok := node.LoginUser(); ok && uid == types.UserID(who.user.ID()) {
		return true
	}

	if !node.IsTagged() {
		return false
	}

	for _, tag := range node.Tags().All() {
		if !owners.UserCanHaveTag(who.user, tag) {
			return false
		}
	}

	return true
}

// operatorMade reports whether node joined with a key that acts for the
// operator, and no user has logged it in since. Such a key records no user, so
// for want of an owner it keeps the nodes such keys made: a device that logs
// out and joins again, one that changes its tags with another key (#3370), an
// expired one (#3371) and the server's embedded node stay one node. Two
// operators look the same: the key of one takes over the node of the other.
func operatorMade(node types.NodeView) bool {
	if _, ok := node.LoginUser(); ok || !node.IsTagged() ||
		node.RegisterMethod() != util.RegisterMethodAuthKey {
		return false
	}

	k := node.AuthKey()

	return k.Valid() && k.Tags().Len() > 0 && !k.CreatedByToken() &&
		!k.CreatedByUserID().Valid()
}

// nodeForLogin is the node a login by who on machine takes over in snap; false
// means the login makes a new one.
func nodeForLogin(
	snap *Snapshot,
	owners tagOwners,
	machine key.MachinePublic,
	who loginActor,
) (types.NodeView, bool) {
	for _, node := range snap.GetNodesByMachineKey(machine) {
		if mayTake(owners, who, node) {
			return node, true
		}
	}

	return types.NodeView{}, false
}

// restartingNode is the node of machine that nodeKey is the current key of.
// The two keys prove which node the client is, whoever owns the auth key it
// sends: containers, tsnet programs and a --config auth key send theirs on
// every start.
func restartingNode(
	snap *Snapshot,
	machine key.MachinePublic,
	nodeKey key.NodePublic,
) (types.NodeView, bool) {
	node, ok := snap.GetNodeByNodeKey(nodeKey)
	if !ok || node.MachineKey() != machine {
		return types.NodeView{}, false
	}

	return node, true
}

// nodeForKey is the node a registration with pak is for: the one restarting
// under nodeKey, else the one the login takes over.
func (s *State) nodeForKey(
	machine key.MachinePublic,
	pak *types.PreAuthKey,
	nodeKey key.NodePublic,
) (types.NodeView, bool) {
	snap := s.Snapshot()

	if node, ok := restartingNode(snap, machine, nodeKey); ok {
		return node, true
	}

	return nodeForLogin(snap, s.policyIn(snap), machine, keyActor(pak))
}

// siblingNode is a node already on machine, for the network facts a new node
// on the same device shares; invalid without one. It logs that the login adds
// a node, as an operator may have expected it to take that one.
func (s *State) siblingNode(
	machine key.MachinePublic,
	logger zerolog.Logger,
) types.NodeView {
	nodes := s.Snapshot().GetNodesByMachineKey(machine)
	if len(nodes) == 0 {
		return types.NodeView{}
	}

	logger.Info().
		EmbedObject(nodes[0]).
		Int(zf.NodeProfiles, len(nodes)).
		Msg("Creating new node: the login may take over no node of this device")

	return nodes[0]
}

// LoginNode returns the node that a browser login by user on machine takes
// over. False means the login adds a new device.
func (s *State) LoginNode(
	machine key.MachinePublic,
	user types.UserView,
) (types.NodeView, bool) {
	snap := s.Snapshot()

	return nodeForLogin(snap, s.policyIn(snap), machine, userActor(user))
}

// stillTakes reports whether a login by who on machine would now choose node id
// again, or, for 0, still none. The chosen node alone does not tell: an older
// one can have become theirs to take since.
//
// A write asks it as late as it can, but the row is stored before the graph has
// the login. A retag by an administrator in between names the node by its ID, and is
// as good as one after the login. A client's request for other tags names it by the
// node key, which the login may take: it waits for the login.
func (s *State) stillTakes(
	machine key.MachinePublic,
	who loginActor,
	id types.NodeID,
) bool {
	snap := s.Snapshot()
	node, ok := nodeForLogin(snap, s.policyIn(snap), machine, who)

	return ok == (id != 0) && (!ok || node.ID() == id)
}
