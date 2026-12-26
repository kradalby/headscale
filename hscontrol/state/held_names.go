package state

import (
	"maps"
	"slices"
	"strings"

	"github.com/juanfont/headscale/hscontrol/types"
)

// No two nodes have one name, in memory and in the rows: with two rows of one name the
// next start would rename a node. So a name is free only if memory does not have it and
// no row has it or may get it. What only the rows know, the writer of the graph holds: the
// name a login is storing, and the name a node had until its row has the new one.

// nameHolder is who a name is held for.
type nameHolder struct {
	// node is the node whose row has the name or may get it, 0 for a new one.
	node types.NodeID
	// login is what the login that is storing the name makes of the node, nil for a
	// name that the node had.
	login *types.Node
}

// heldNames are the held names, folded. They are never changed, only replaced.
func (w *world) heldNames() map[string]nameHolder {
	if held := w.held.Load(); held != nil {
		return *held
	}

	return nil
}

// holdsNameOf reports whether a name is held for node id.
func (w *world) holdsNameOf(id types.NodeID) bool {
	for _, by := range w.heldNames() {
		if by.node == id {
			return true
		}
	}

	return false
}

// rowStored gives back the names that the row of node does not have, now that node is
// stored. The caller holds the row.
func (w *world) rowStored(node types.NodeView) {
	if w.holdsNameOf(node.ID()) {
		w.update(func(nodes *nodeEdit) { nodes.rowHas(node.ID(), node.GivenName()) })
	}
}

// loginOver gives back the name of a login that ended without storing it. After a
// stored one it is given back already.
func (w *world) loginOver(login *types.Node) {
	if w.heldNames()[strings.ToLower(login.GivenName)].login == login {
		w.update(func(nodes *nodeEdit) { nodes.releaseLogin(login) })
	}
}

// changeHeld returns the held names for a change, which counts if the edit is committed.
func (e *nodeEdit) changeHeld() map[string]nameHolder {
	if !e.heldChanged {
		e.heldChanged = true

		e.held = maps.Clone(e.held)
		if e.held == nil {
			e.held = map[string]nameHolder{}
		}
	}

	return e.held
}

func (e *nodeEdit) holdName(name string, by nameHolder) {
	folded := strings.ToLower(name)

	// The row can have it without the login too.
	if has, ok := e.held[folded]; ok && has.login == nil && by.login != nil {
		return
	}

	e.changeHeld()[folded] = by
}

// holdLoginName holds the name that a login is to give prior, if it is a new one.
func (e *nodeEdit) holdLoginName(prior, candidate *types.Node) {
	if candidate.GivenName != prior.GivenName {
		e.holdName(
			candidate.GivenName,
			nameHolder{node: candidate.ID, login: candidate},
		)
	}
}

func (e *nodeEdit) releaseLogin(login *types.Node) {
	folded := strings.ToLower(login.GivenName)
	if e.held[folded].login == login {
		delete(e.changeHeld(), folded)
	}
}

// rowHas gives back the names held for node id, whose row has name, but for that one if
// the node has another by now: that is the node's then, and no more a login's.
func (e *nodeEdit) rowHas(id types.NodeID, name string) {
	n, ok := e.Get(id)
	for folded, by := range e.held {
		switch {
		case by.node != id:
		case !ok || !strings.EqualFold(folded, name) ||
			strings.EqualFold(n.GivenName, name):
			delete(e.changeHeld(), folded)
		case by.login != nil:
			e.changeHeld()[folded] = nameHolder{node: id}
		}
	}
}

// loginSettled has the names held for logins of node id outlive them: its row can have
// one until it is written again.
func (e *nodeEdit) loginSettled(id types.NodeID) {
	for folded, by := range e.held {
		if by.node == id && by.login != nil {
			e.changeHeld()[folded] = nameHolder{node: id}
		}
	}
}

// Delete takes out node id, whose row is gone.
func (e *nodeEdit) Delete(id types.NodeID) {
	e.MapEdit.Delete(id)
	e.rowHas(id, "")
}

// HeldNamesForTest are the held names. Once every write has ended there are none.
func (s *State) HeldNamesForTest() []string {
	return slices.Sorted(maps.Keys(s.world.heldNames()))
}
