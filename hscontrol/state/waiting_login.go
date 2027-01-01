package state

import (
	"errors"
	"slices"
	"sync"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"tailscale.com/types/key"
)

// errWaitingLoginMoved is why a login is not finished for a node that changed meanwhile, or
// that another node of the machine has the node key of. No caller sees it.
var errWaitingLoginMoved = errors.New("the node or its waiting login changed")

// endsItsLogin reports whether turning the key expiry of node off finishes the browser
// login that its client waits on. On Tailscale SaaS that login takes the tags of a tagged
// node away, as one that a person finished: here such a node only has its expiry off.
func endsItsLogin(node types.NodeView) bool {
	return node.IsExpired() && !node.IsTagged() && node.UserID().Valid()
}

// waitingLogin is the newest browser login without an answer that the machine of node
// opened to replace the node key that node has, or nil. A login that names no key, or
// another, can be of another person at the machine. Some node can have its node key by
// now: only under the claim is it known whether a person is just giving the answer.
func (s *State) waitingLogin(
	node types.NodeView,
) (types.AuthID, *types.AuthRequest) {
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

		return id, req
	}

	return "", nil
}

// nodeKeyInUse is [State.nodeKeyTaken] that counts the nodes of machine too.
func (s *State) nodeKeyInUse(nodeKey key.NodePublic, machine key.MachinePublic) bool {
	if s.nodeKeyTaken(nodeKey, machine) {
		return true
	}

	_, ok := s.GetNodeByNodeKey(nodeKey)

	return ok
}

// claimWaitingLogin claims the login that turning the key expiry of node id off can
// finish, or returns nil. Whether it does is for who holds the row lock: the node can
// expire until then, and a claim under that lock could wait for a person who waits for it.
func (s *State) claimWaitingLogin(
	id types.NodeID,
) (types.AuthID, *types.AuthRequest, error) {
	// Each further try follows a person who answered one first. A login that is not
	// finished is better than a write that never ends.
	for range 3 {
		node, ok := s.GetNodeByID(id)
		if !ok {
			break
		}

		authID, req := s.waitingLogin(node)
		if req == nil {
			break
		}

		_, err := s.claimAuthRequest(s.closing, authID, req)
		if !errors.Is(err, hsdb.ErrNodeNotFoundRegistrationCache) {
			return authID, req, err
		}
	}

	return "", nil, nil
}

// expiryOff turns the key expiry of node id off by writeLocked, the write of the caller
// for who holds the row lock. As on Tailscale SaaS, the browser login that the client of
// an expired node waits on is then finished as if the user of the node did it. So it takes
// the node that a login of that user takes, which can be another one of the machine.
//
// The answer is that of the switch: a login that fails after it waits on for a person, and
// the client is told if its user may not give the tags. An older login is not finished
// instead.
func (s *State) expiryOff(
	id types.NodeID,
	writeLocked func() (types.NodeView, error),
) (types.NodeView, error) {
	// Held over both writes: a person who answers it at the same time does so before or
	// not at all.
	authID, req, err := s.claimWaitingLogin(id)
	if err != nil {
		return types.NodeView{}, err
	}

	claimed := req != nil

	defer func() {
		if claimed {
			s.releaseAuthRequest(authID, req)
		}
	}()

	unlock, err := s.lockRow(id)
	if err != nil {
		return types.NodeView{}, err
	}

	unlock = sync.OnceFunc(unlock)
	defer unlock()

	before, _ := s.GetNodeByID(id)

	node, err := writeLocked()
	if err != nil || !claimed || !endsItsLogin(before) ||
		before.NodeKey() != req.RegistrationData().OldNodeKey {
		return node, err
	}

	unlock()

	claimed = false

	s.finishWaitingLogin(node, authID, req)

	if held, ok := s.GetNodeByID(id); ok {
		node = held
	}

	return node, nil
}

// finishWaitingLogin is the login of [State.expiryOff], which turned the key expiry of node
// off and claimed req. It ends the claim.
func (s *State) finishWaitingLogin(
	node types.NodeView,
	authID types.AuthID,
	req *types.AuthRequest,
) {
	data := req.RegistrationData()

	// The user did not look at this login. So it does not undo what someone else did with
	// the node since, and takes no node key from another node of the machine: the client
	// of the login can run as that one.
	mayFinish := func() error {
		now, ok := s.GetNodeByID(node.ID())
		if !ok || now.IsTagged() || now.UserID().Get() != node.UserID().Get() ||
			now.NodeKey() != node.NodeKey() || !now.KeyExpiryDisabled() ||
			s.nodeKeyInUse(data.NodeKey, data.MachineKey) {
			return errWaitingLoginMoved
		}

		return nil
	}

	var by *types.User

	// Not as [util.RegisterMethodCLI], which approves the device.
	_, err := s.registerAuthRequest(
		authID,
		req,
		types.UserID(node.UserID().Get()),
		nil,
		util.RegisterMethodOIDC,
		&by,
		mayFinish,
	)
	if err == nil {
		return
	}

	var tags *TagsNotPermittedError

	switch {
	case errors.As(err, &tags):
		req.Refuse(tags.Error())
	case errors.Is(err, types.ErrHostinfoTooLarge):
		req.Refuse(err.Error())
	case errors.Is(err, hsdb.ErrCommitUnknown):
		s.startLearner(func() { s.learnWaitingLogin(authID, req, data) })
	}

	log.Warn().Err(err).EmbedObject(node).
		Msg("key expiry is off, but the login that the client waits on was not finished")
}

// learnWaitingLogin answers req, a login with data that [State.expiryOff] finished by a
// write without an answer, once the database says that it was stored. Nobody else will,
// and a client that starts again has forgotten the node key it asked for.
func (s *State) learnWaitingLogin(
	authID types.AuthID,
	req *types.AuthRequest,
	data *types.RegistrationData,
) {
	dev := device{machine: data.MachineKey}

	s.untilAnswered(
		func() error { return s.tryLearn(dev) },
		func(e *zerolog.Event) { e.EmbedObject(dev) },
	)

	node, ok := s.GetNodeByNodeKey(data.NodeKey)
	if !ok || node.MachineKey() != data.MachineKey {
		return
	}

	_, err := s.claimAuthRequest(s.closing, authID, req)
	if err == nil {
		req.Deliver(types.AuthVerdict{Node: node})
	}
}
