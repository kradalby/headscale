package state

import (
	"errors"
	"slices"
	"time"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog"
	"gorm.io/gorm"
	"tailscale.com/types/key"
)

// errWaitingLoginMoved is the end of a try to finish a login of a node that changed
// meanwhile. No caller sees it.
var errWaitingLoginMoved = errors.New("the node or its waiting login changed")

// endsItsLogin reports whether turning the key expiry of node off finishes the browser
// login that its client waits on. On Tailscale SaaS that login takes the tags of a tagged
// node away, as one that a person finished: here such a node only has its expiry off.
func endsItsLogin(node types.NodeView) bool {
	return node.IsExpired() && !node.IsTagged()
}

// waitingLogin is the newest browser login without an answer that the machine of node
// opened to replace the node key that node has, or nil. A login that names no key, or
// another, can be of another person at the machine. Some node can have its node key by
// now: only under the claim is it known whether a person is just giving the answer.
func (s *State) waitingLogin(
	node types.NodeView,
) (types.AuthID, *types.AuthRequest, *types.RegistrationData) {
	for _, id := range slices.Backward(s.authCache.Keys()) {
		req, ok := s.AuthRequest(id)
		if !ok || !req.IsRegistration() {
			continue
		}

		data := req.RegistrationData()
		if data.OldNodeKey.IsZero() || data.OldNodeKey != node.NodeKey() ||
			data.MachineKey != node.MachineKey() {
			continue
		}

		return id, req, data
	}

	return "", nil, nil
}

// nodeKeyInUse is [State.nodeKeyTaken] that counts the nodes of machine too.
func (s *State) nodeKeyInUse(nodeKey key.NodePublic, machine key.MachinePublic) bool {
	if s.nodeKeyTaken(nodeKey, machine) {
		return true
	}

	_, ok := s.GetNodeByNodeKey(nodeKey)

	return ok
}

// expiryOff is [State.editNodeIf] with edit, which turns the key expiry of node id off,
// for a caller that holds no lock. As on Tailscale SaaS, an expired node also gets the
// node key of the browser login that its client waits on, and the login is accepted: all
// of it is one change, stored before anyone sees it. It returns false if no such login
// waits, and changes nothing then.
//
// The login gives the tags it asks for if the user of the node may, as if that user
// finished it. If not, writeLocked, by which the caller does and stores the edit alone
// under the row lock, is all that is done, and the client is told why. An older login is
// not finished instead.
func (s *State) expiryOff(
	id types.NodeID,
	revision string,
	edit func(*nodeEdit, *types.Node) error,
	writeLocked func() (types.NodeView, error),
) (types.NodeView, bool, error) {
	// Each further try follows a change by someone else. A login that is not finished is
	// better than a write that never ends.
	for range 3 {
		node, ok := s.GetNodeByID(id)
		if !ok || !endsItsLogin(node) {
			return types.NodeView{}, false, nil
		}

		authID, req, data := s.waitingLogin(node)
		if req == nil {
			return types.NodeView{}, false, nil
		}

		// A person who answers it at the same time does so before or not at all.
		_, err := s.claimAuthRequest(s.closing, authID, req)
		if errors.Is(err, hsdb.ErrNodeNotFoundRegistrationCache) {
			continue
		}

		if err != nil {
			return types.NodeView{}, false, err
		}

		node, finished, err := s.finishWaitingLogin(
			id,
			revision,
			edit,
			writeLocked,
			req,
			data,
		)
		if finished {
			req.Deliver(types.AuthVerdict{Node: node})

			return node, true, nil
		}

		s.releaseAuthRequest(authID, req)

		if err != nil {
			if errors.Is(err, hsdb.ErrCommitUnknown) {
				s.startLearner(func() { s.learnWaitingLogin(id, authID, req, data) })
			}

			if errors.Is(err, errWaitingLoginMoved) {
				continue
			}

			return types.NodeView{}, false, err
		}

		return node, true, nil
	}

	return types.NodeView{}, false, nil
}

// learnWaitingLogin answers req, whose login with data [State.expiryOff] gave node id by
// a write without an answer, once the database says that it was stored. Nobody else will,
// and a client that starts again has forgotten the node key it asked for.
func (s *State) learnWaitingLogin(
	id types.NodeID,
	authID types.AuthID,
	req *types.AuthRequest,
	data *types.RegistrationData,
) {
	dev := device{machine: data.MachineKey}

	s.untilAnswered(
		func() error { return s.tryLearn(dev) },
		func(e *zerolog.Event) { e.EmbedObject(dev) },
	)

	node, ok := s.GetNodeByID(id)
	if !ok || node.NodeKey() != data.NodeKey {
		return
	}

	_, err := s.claimAuthRequest(s.closing, authID, req)
	if err == nil {
		req.Deliver(types.AuthVerdict{Node: node})
	}
}

// finishWaitingLogin is [State.expiryOff] under the claim of req, the login with data. It
// returns false without an error if the login is refused and writeLocked did the edit.
func (s *State) finishWaitingLogin(
	id types.NodeID,
	revision string,
	edit func(*nodeEdit, *types.Node) error,
	writeLocked func() (types.NodeView, error),
	req *types.AuthRequest,
	data *types.RegistrationData,
) (_ types.NodeView, _ bool, err error) {
	dev := device{machine: data.MachineKey}

	err = s.askFirst(dev)
	if err != nil {
		return types.NodeView{}, false, err
	}

	defer s.lockRegistration(data.MachineKey)()

	s.policyMu.RLock()
	defer s.policyMu.RUnlock()

	s.ownersMu.RLock()
	defer s.ownersMu.RUnlock()

	err = s.settleDevice(dev)
	if err != nil {
		return types.NodeView{}, false, err
	}

	unlock, err := s.lockRow(id)
	if err != nil {
		return types.NodeView{}, false, err
	}
	defer unlock()

	defer s.lockNodeKey(data.NodeKey)()

	// The client of the login can run as the node that has the key.
	if s.nodeKeyInUse(data.NodeKey, data.MachineKey) {
		return types.NodeView{}, false, errWaitingLoginMoved
	}

	var (
		prior, candidate *types.Node
		refused          error
		// loginRefused is why the login may not be finished, as its client is told.
		loginRefused error
	)

	var asked []string
	if data.Hostinfo != nil {
		asked = data.Hostinfo.RequestTags
	}

	// Staged as in [State.applyAuthNodeUpdate].
	s.world.update(func(nodes *nodeEdit) {
		// A retried batch runs this again.
		candidate, refused, loginRefused = nil, nil, nil

		var ok bool

		prior, ok = nodes.Get(id)

		switch {
		case !ok:
			refused = nodeWriteRefused(id, ErrNodeNotFound)

			return
		case revision != "" && prior.View().Revision() != revision:
			refused = ErrNodeRevisionChanged

			return
		case !endsItsLogin(prior.View()) || prior.NodeKey != data.OldNodeKey:
			refused = errWaitingLoginMoved

			return
		}

		node := prior.Clone()

		loginRefused = takeAskedTags(s.policyManager(), node, prior.User, asked)
		if loginRefused != nil {
			return
		}

		refused = edit(nodes, node)
		if refused != nil {
			return
		}

		node.NodeKey = data.NodeKey
		node.Expiry = nil
		node.LastSeen = new(time.Now())

		s.judgeRoutes(prior.View(), node)

		candidate = node
		nodes.holdLoginName(prior, candidate)
	})

	if refused != nil {
		return types.NodeView{}, false, refused
	}

	if loginRefused != nil {
		// Under the same locks, so for the same policy and owner.
		node, err := writeLocked()

		// An edit that is only not stored is in force too.
		held, ok := s.GetNodeByID(id)
		if ok && held.KeyExpiryDisabled() {
			req.Refuse(loginRefused.Error())
		}

		return node, false, err
	}

	defer func() {
		if !errors.Is(err, hsdb.ErrCommitUnknown) {
			s.world.loginOver(candidate)
		}
	}()

	columns := append(slices.Clone(nodeUpdateColumns), "CreatedByUserID")

	stored, err := s.writeLogin(nil, candidate, func(tx *gorm.DB) (bool, error) {
		return false, writeLoginRow(tx, columns, prior, candidate)
	})
	if err != nil {
		s.deviceWriteEnded(
			prior.MachineKey,
			id,
			&lostLogin{prior: prior, candidate: candidate},
			err,
		)

		// As in [State.rowGone]; ownersMu is held since before the row was read.
		if errors.Is(err, ErrNodeNotInNodeStore) {
			s.removeNode(id)
		}

		return types.NodeView{}, false, err
	}

	node, err := s.publishRegistration(prior, candidate, stored)

	return node, err == nil, err
}
