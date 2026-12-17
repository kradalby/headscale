package state

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/juanfont/headscale/hscontrol/util/zlog/zf"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

// ErrImportRefused is an import that collides with what the server holds,
// as an [*ImportRefusedError]. Nothing was written.
var ErrImportRefused = errors.New("import refused")

// ErrPolicyReadOnly is a policy write while the policy is read from a file.
var ErrPolicyReadOnly = errors.New("the policy is read from a file")

// importBatch bounds the rows of one insert: every column is a bound
// parameter, and SQLite and PostgreSQL cap how many one statement takes.
const importBatch = 100

// MaxImportNodeID is the highest ID a node can keep. The database hands out
// IDs past the highest it holds, in 63 bits; a node kept at their end would
// leave none for the nodes registered after it.
const MaxImportNodeID types.NodeID = 1 << 62

// Import is a tailnet to create as it was on another control server: its
// users, its policy and its nodes, which come back as the same nodes when
// their clients log in again.
type Import struct {
	Users []ImportUser
	// Policy replaces the policy in force; nil keeps it.
	Policy *string
	Nodes  []ImportNode
}

// ImportUser is a user to create. A user of the same name that exists is
// reused as it is, so an import that was refused can be sent again.
type ImportUser struct {
	Name          string
	DisplayName   string
	Email         string
	ProfilePicURL string
	// ProviderIdentifier binds the user to an identity of the identity
	// provider, as [State.SetUserProviderIdentifier] does; "" makes a
	// local user.
	ProviderIdentifier string
}

// ImportNode is a node to create with the keys, addresses and owner it has
// elsewhere. Its machine key is what a returning client is matched by.
type ImportNode struct {
	// ID is the node's ID elsewhere; 0 lets the server pick one. A client
	// that moves without restarting refuses a peer whose key it knows under
	// another ID, so a peer must keep its ID until it moves too.
	ID types.NodeID
	// StableID is the node's stable ID elsewhere, which a client's exit
	// node choice and API users hold; "" for its ID in decimal.
	StableID   string
	MachineKey key.MachinePublic
	NodeKey    key.NodePublic
	// Name is the given name; Hostname what the client reports, so a name
	// the client derived follows its hostname as before.
	Name     string
	Hostname string
	// IPv4 and IPv6 are not valid when the node has no address of a family.
	IPv4 netip.Addr
	IPv6 netip.Addr
	// User names the owner among [Import.Users]; "" for a tagged node.
	User              string
	Tags              []string
	ApprovedRoutes    []netip.Prefix
	Expiry            time.Time
	KeyExpiryDisabled bool
	Created           time.Time
	Approved          bool
}

// ImportReason is why an import refuses a field.
type ImportReason string

const (
	ImportIDInUse                ImportReason = "idInUse"
	ImportStableIDInUse          ImportReason = "stableIdInUse"
	ImportMachineKeyInUse        ImportReason = "machineKeyInUse"
	ImportNodeKeyInUse           ImportReason = "nodeKeyInUse"
	ImportAddressInUse           ImportReason = "addressInUse"
	ImportAddressOutsidePrefixes ImportReason = "addressOutsidePrefixes"
	ImportAddressReserved        ImportReason = "addressReserved"
	ImportNameTaken              ImportReason = "nameTaken"
	ImportNameInvalid            ImportReason = "nameInvalid"
	ImportTagNotInPolicy         ImportReason = "tagNotInPolicy"
	ImportUserNameTaken          ImportReason = "userNameTaken"
	ImportUserEmailTaken         ImportReason = "userEmailTaken"
	ImportUserProviderIDTaken    ImportReason = "userProviderIdTaken"
)

// ImportRefusal is one field an import refuses.
type ImportRefusal struct {
	// Path is the field, such as nodes[2].ipv4 or users[0].email.
	Path   string
	Reason ImportReason
	// Node or User holds what the field asks for; neither is valid when
	// nothing does, as for an address outside the prefixes.
	Node types.NodeView
	User types.UserView
}

// ImportRefusedError is every field an import refuses.
type ImportRefusedError struct {
	Refusals []ImportRefusal
}

func (e *ImportRefusedError) Error() string {
	return fmt.Sprintf("import refused: %d fields", len(e.Refusals))
}

func (e *ImportRefusedError) Unwrap() error { return ErrImportRefused }

// ImportResult is what an import made, or in a dry run would make.
type ImportResult struct {
	// Users is each user of the import, in its order.
	Users []ImportedUser
	// PolicySet is whether the import replaced the policy.
	PolicySet bool
	// Nodes is each node of the import, in its order; none in a dry run.
	Nodes []types.NodeView
}

// ImportedUser is a user of an import.
type ImportedUser struct {
	// ID is 0 for a user a dry run would create.
	ID types.UserID
	// Created is false for a user that existed and was reused.
	Created bool
}

// ImportTailnet creates in's users, then its policy, then its nodes, since
// a node's tags must be in the policy and the policy may name the users.
// Every part is checked before anything is written; a field that collides
// with the server is refused, never merged or renamed. A dry run checks and
// writes nothing.
//
// The three writes commit one after the other. A write that races the
// import between its check and its nodes refuses the nodes, after the users
// and the policy committed; sent again, the import reuses those users.
func (s *State) ImportTailnet(
	ctx context.Context,
	in Import,
	dryRun bool,
) (*ImportResult, []change.Change, error) {
	if in.Policy != nil && s.cfg.Policy.Mode != types.PolicyModeDB {
		return nil, nil, ErrPolicyReadOnly
	}

	existing, err := s.ListAllUsers()
	if err != nil {
		return nil, nil, fmt.Errorf("listing users: %w", err)
	}

	reused, refusals := importUsers(existing, in.Users)

	tagExists := s.polMan.TagExists

	var prep *PreparedPolicy

	if in.Policy != nil {
		prep, err = s.prepareAgainst(
			ctx,
			[]byte(*in.Policy),
			true,
			false,
			func() ([]types.User, views.Slice[types.NodeView], error) {
				users, nodes := s.importedTailnet(existing, reused, in)

				return users, nodes, nil
			},
		)
		if err != nil {
			return nil, nil, err
		}

		tagExists = prep.p.TagExists
	}

	refusals = append(refusals, s.importNodeRefusals(in.Nodes, tagExists)...)
	if len(refusals) > 0 {
		return nil, nil, &ImportRefusedError{Refusals: refusals}
	}

	if dryRun {
		result := &ImportResult{PolicySet: prep != nil}
		for _, u := range reused {
			result.Users = append(result.Users, importedUser(u))
		}

		return result, nil, nil
	}

	return s.applyImport(ctx, in, prep)
}

func (s *State) applyImport(
	ctx context.Context,
	in Import,
	prep *PreparedPolicy,
) (*ImportResult, []change.Change, error) {
	result := &ImportResult{}

	users, created, c, err := s.createImportUsers(in.Users)
	changes := []change.Change{c}

	if err != nil {
		return nil, changes, err
	}

	for i, u := range users {
		result.Users = append(
			result.Users,
			ImportedUser{ID: types.UserID(u.ID), Created: created[i]},
		)
	}

	if prep != nil {
		_, pc, err := s.writePolicyIf(ctx, prep, nil, nil)
		changes = append(changes, pc...)

		if err != nil {
			return nil, changes, err
		}

		result.PolicySet = true
	}

	owners := make(map[string]*types.User, len(users))
	for i := range users {
		owners[users[i].Name] = &users[i]
	}

	result.Nodes, c, err = s.insertImportNodes(in.Nodes, owners)
	changes = append(changes, c)

	if err != nil {
		return nil, changes, err
	}

	log.Info().
		Int(zf.UserCount, len(users)).
		Int(zf.NodeCount, len(result.Nodes)).
		Bool(zf.PolicyChanged, result.PolicySet).
		Msg("tailnet imported")

	return result, changes, nil
}

// importUsers resolves each user of in against existing: the user of the
// same name, or nil for one to create. A name, an email or a provider
// identifier another user holds is refused, as [hsdb.CheckLocalUserTexts]
// and [hsdb.CheckProviderIdentifier] refuse it.
func importUsers(
	existing []types.User,
	in []ImportUser,
) ([]*types.User, []ImportRefusal) {
	// The users before them in the import count as existing for the next.
	known := slices.Clone(existing)
	reused := make([]*types.User, len(in))

	var refusals []ImportRefusal

	for i, u := range in {
		err := hsdb.CheckUserTexts(known, 0, u.Name, u.Email)

		taken, ok := errors.AsType[*hsdb.UserTakenError](err)

		// A user that is reused keeps the identity it has.
		if err == nil && u.ProviderIdentifier != "" {
			err = hsdb.CheckUserProviderIdentifier(known, 0, u.ProviderIdentifier)
			taken, ok = errors.AsType[*hsdb.UserTakenError](err)
		}

		switch {
		case err == nil:
			known = append(known, u.user())
		case ok && errors.Is(taken, hsdb.ErrUserProviderTaken):
			refusals = append(refusals, ImportRefusal{
				Path:   "users[" + strconv.Itoa(i) + "].providerId",
				Reason: ImportUserProviderIDTaken,
				User:   taken.Holder.View(),
			})
		case ok && errors.Is(taken, hsdb.ErrUserNameTaken) &&
			taken.Holder.Name == u.Name && taken.Holder.ID != 0 &&
			reusable(known, taken.Holder, u):
			reused[i] = &taken.Holder
		case ok && errors.Is(taken, hsdb.ErrUserNameTaken):
			refusals = append(refusals, ImportRefusal{
				Path:   "users[" + strconv.Itoa(i) + "].name",
				Reason: ImportUserNameTaken,
				User:   taken.Holder.View(),
			})
		case ok:
			refusals = append(refusals, ImportRefusal{
				Path:   "users[" + strconv.Itoa(i) + "].email",
				Reason: ImportUserEmailTaken,
				User:   taken.Holder.View(),
			})
		}
	}

	return reused, refusals
}

// reusable reports whether holder, the user of u's name, is the user u
// means: no other user has the name, and holder's email and provider
// identifier are u's where both are set. Else the import could put u's
// nodes under another person; it is refused as a taken name.
func reusable(known []types.User, holder types.User, u ImportUser) bool {
	same := 0

	for _, k := range known {
		if strings.EqualFold(k.Name, u.Name) {
			same++
		}
	}

	differ := func(have, want string) bool {
		return have != "" && want != "" && !strings.EqualFold(have, want)
	}

	return same == 1 &&
		!differ(holder.Email, u.Email) &&
		!differ(holder.ProviderIdentifier.String, u.ProviderIdentifier)
}

func importedUser(u *types.User) ImportedUser {
	if u == nil {
		return ImportedUser{Created: true}
	}

	return ImportedUser{ID: types.UserID(u.ID)}
}

// importedTailnet is the users and nodes the server would hold after in,
// for a check of its policy. Users and nodes yet to be made take IDs past
// the highest of now, which no other one holds.
func (s *State) importedTailnet(
	existing []types.User,
	reused []*types.User,
	in Import,
) ([]types.User, views.Slice[types.NodeView]) {
	users := slices.Clone(existing)

	var nextUser uint
	for _, u := range existing {
		nextUser = max(nextUser, u.ID)
	}

	owners := make(map[string]*types.User, len(in.Users))

	for i, u := range in.Users {
		if reused[i] != nil {
			owners[u.Name] = reused[i]

			continue
		}

		nextUser++

		standIn := u.user()
		standIn.ID = nextUser
		users = append(users, standIn)
		owners[u.Name] = &users[len(users)-1]
	}

	current := s.ListNodes()
	nodes := make([]types.NodeView, 0, current.Len()+len(in.Nodes))

	var nextNode types.NodeID

	for _, n := range current.All() {
		nodes = append(nodes, n)
		nextNode = max(nextNode, n.ID())
	}

	for _, n := range in.Nodes {
		nextNode = max(nextNode, n.ID)
	}

	for _, n := range in.Nodes {
		standIn := s.importedNode(n, owners[n.User])
		if standIn.ID == 0 {
			nextNode++
			standIn.ID = nextNode
		}

		nodes = append(nodes, standIn.View())
	}

	return users, views.SliceOf(nodes)
}

func (u ImportUser) user() types.User {
	user := types.User{
		Name:          u.Name,
		DisplayName:   u.DisplayName,
		Email:         u.Email,
		ProfilePicURL: u.ProfilePicURL,
	}

	if u.ProviderIdentifier != "" {
		user.ProviderIdentifier = sql.NullString{
			String: u.ProviderIdentifier,
			Valid:  true,
		}
		user.Provider = util.RegisterMethodOIDC
	}

	return user
}

// importedNode is the node n makes, owned by owner, or by its tags when
// owner is nil.
func (s *State) importedNode(n ImportNode, owner *types.User) types.Node {
	node := types.Node{
		ID:                n.ID,
		MachineKey:        n.MachineKey,
		NodeKey:           n.NodeKey,
		Hostname:          n.Hostname,
		GivenName:         n.Name,
		Hostinfo:          &tailcfg.Hostinfo{Hostname: n.Hostname},
		ApprovedRoutes:    n.ApprovedRoutes,
		KeyExpiryDisabled: n.KeyExpiryDisabled,
		Approved:          n.Approved,
		IsOnline:          new(false),
	}
	node.CreatedAt = n.Created

	if n.StableID != "" {
		node.StoredStableID = new(n.StableID)
	}

	if n.IPv4.IsValid() {
		node.IPv4 = new(n.IPv4)
	}

	if n.IPv6.IsValid() {
		node.IPv6 = new(n.IPv6)
	}

	if !n.Expiry.IsZero() {
		node.Expiry = new(n.Expiry)
	}

	if s.needsDefaultNodeExpiry(&node) {
		node.Expiry = new(time.Now().Add(s.cfg.Node.Expiry))
	}

	if owner != nil {
		node.UserID = new(owner.ID)
		node.User = owner
		node.CreatedByUserID = new(owner.ID)
	} else {
		node.Tags = slices.Compact(slices.Sorted(slices.Values(n.Tags)))
	}

	return node
}

// importNodeRefusals is every field of nodes that collides with the server,
// or names a tag tagExists does not know.
func (s *State) importNodeRefusals(
	nodes []ImportNode,
	tagExists func(string) bool,
) []ImportRefusal {
	byAddr := map[netip.Addr]types.NodeView{}
	byName := map[string]types.NodeView{}

	for _, nv := range s.nodeStore.ListNodes().All() {
		for _, ip := range nv.IPs() {
			byAddr[ip] = nv
		}

		byName[strings.ToLower(nv.GivenName())] = nv
	}

	byStableID := s.nodeStore.Index().byStableID

	var refusals []ImportRefusal

	for i, n := range nodes {
		refuse := func(field string, reason ImportReason, holder types.NodeView) {
			refusals = append(refusals, ImportRefusal{
				Path:   "nodes[" + strconv.Itoa(i) + "]." + field,
				Reason: reason,
				Node:   holder,
			})
		}

		if holder, ok := s.nodeStore.GetNode(n.ID); n.ID != 0 && ok {
			refuse("id", ImportIDInUse, holder)
		}

		if holder, ok := byStableID[tailcfg.StableNodeID(n.StableID)]; n.StableID != "" &&
			ok {
			refuse("stableId", ImportStableIDInUse, holder)
		}

		if holder, ok := firstNode(
			s.nodeStore.GetNodesByMachineKeyAllUsers(n.MachineKey),
		); ok {
			refuse("machineKey", ImportMachineKeyInUse, holder)
		}

		if holder, ok := s.nodeStore.GetNodeByNodeKey(n.NodeKey); ok {
			refuse("nodeKey", ImportNodeKeyInUse, holder)
		}

		for _, a := range []struct {
			field string
			ip    netip.Addr
		}{{"ipv4", n.IPv4}, {"ipv6", n.IPv6}} {
			field, ip := a.field, a.ip
			if !ip.IsValid() {
				continue
			}

			if holder, ok := byAddr[ip]; ok {
				refuse(field, ImportAddressInUse, holder)

				continue
			}

			err := s.ipAlloc.Check(ip)

			switch {
			case errors.Is(err, hsdb.ErrIPOutsidePrefixes):
				refuse(field, ImportAddressOutsidePrefixes, types.NodeView{})
			case errors.Is(err, hsdb.ErrIPReserved):
				refuse(field, ImportAddressReserved, types.NodeView{})
			case err != nil:
				refuse(field, ImportAddressInUse, types.NodeView{})
			}
		}

		switch holder, ok := byName[strings.ToLower(n.Name)]; {
		case types.ValidateGivenName(n.Name, s.cfg.DNSConfig.BaseDomain) != nil:
			refuse("name", ImportNameInvalid, types.NodeView{})
		case ok:
			refuse("name", ImportNameTaken, holder)
		case s.nodeStore.reservedLabel != nil && s.nodeStore.reservedLabel(n.Name):
			// An extra DNS record holds it.
			refuse("name", ImportNameTaken, types.NodeView{})
		}

		for j, tag := range n.Tags {
			if !tagExists(tag) {
				refuse(
					"tags["+strconv.Itoa(j)+"]",
					ImportTagNotInPolicy,
					types.NodeView{},
				)
			}
		}
	}

	return refusals
}

// storedRefusals is every ID and stable ID of nodes that a row of the
// database holds. The holder is not valid while the NodeStore has yet to
// learn of it.
func (s *State) storedRefusals(nodes []ImportNode) ([]ImportRefusal, error) {
	var refusals []ImportRefusal

	for chunk := range slices.Chunk(nodes, importBatch) {
		var (
			ids     []types.NodeID
			stables []string
		)

		for _, n := range chunk {
			if n.ID != 0 {
				ids = append(ids, n.ID)
			}

			if n.StableID != "" {
				stables = append(stables, n.StableID)
			}
		}

		var held []types.Node

		err := s.db.DB.Select("id", "stable_id").
			Where("id IN ? OR stable_id IN ?", ids, stables).
			Find(&held).Error
		if err != nil {
			return nil, err
		}

		for _, h := range held {
			holder, _ := s.nodeStore.GetNode(h.ID)

			for i, n := range nodes {
				if n.ID == h.ID {
					refusals = append(refusals, ImportRefusal{
						Path:   "nodes[" + strconv.Itoa(i) + "].id",
						Reason: ImportIDInUse,
						Node:   holder,
					})
				}

				if h.StoredStableID != nil && n.StableID == *h.StoredStableID {
					refusals = append(refusals, ImportRefusal{
						Path:   "nodes[" + strconv.Itoa(i) + "].stableId",
						Reason: ImportStableIDInUse,
						Node:   holder,
					})
				}
			}
		}
	}

	return refusals, nil
}

// firstNode is the node of lowest ID in nodes.
func firstNode(nodes map[types.UserID]types.NodeView) (types.NodeView, bool) {
	var first types.NodeView

	for _, n := range nodes {
		if !first.Valid() || n.ID() < first.ID() {
			first = n
		}
	}

	return first, first.Valid()
}

// createImportUsers creates the users of in that do not exist, in one
// transaction, and returns every user of in, in its order, with whether it
// was created.
func (s *State) createImportUsers(
	in []ImportUser,
) ([]types.User, []bool, change.Change, error) {
	created := make([]bool, len(in))

	s.userUpdateMu.Lock()
	users, err := hsdb.Write(s.db.DB, func(tx *gorm.DB) ([]types.User, error) {
		var existing []types.User

		err := tx.Find(&existing).Error
		if err != nil {
			return nil, err
		}

		reused, refusals := importUsers(existing, in)
		if len(refusals) > 0 {
			return nil, &ImportRefusedError{Refusals: refusals}
		}

		users := make([]types.User, len(in))

		for i, u := range in {
			if reused[i] != nil {
				users[i] = *reused[i]

				continue
			}

			made, err := hsdb.CreateUser(tx, u.user())
			if err != nil {
				return nil, err
			}

			users[i], created[i] = *made, true
		}

		return users, nil
	})
	s.userUpdateMu.Unlock()

	if err != nil || !slices.Contains(created, true) {
		return users, created, change.Change{}, err
	}

	c, err := s.updatePolicyManagerUsers()
	if err != nil {
		return users, created, change.PolicyChange(), fmt.Errorf(
			"updating policy manager users: %w",
			err,
		)
	}

	return users, created, c, nil
}

// insertImportNodes creates in's nodes in one transaction, owned by the
// user owners names, after checking them again under the locks a
// registration takes.
func (s *State) insertImportNodes(
	in []ImportNode,
	owners map[string]*types.User,
) ([]types.NodeView, change.Change, error) {
	if len(in) == 0 {
		return nil, change.Change{}, nil
	}

	// Read before any NodeStore write below; see updatePolicyManagerNodes.
	genBefore := s.polMan.NodesGeneration()

	// One order for every import, so two cannot wait on each other.
	machines := make([]key.MachinePublic, len(in))
	for i, n := range in {
		machines[i] = n.MachineKey
	}

	slices.SortFunc(machines, func(a, b key.MachinePublic) int {
		return cmp.Compare(a.String(), b.String())
	})

	unlocks := make([]func(), 0, len(machines))
	for _, mk := range slices.Compact(machines) {
		unlocks = append(unlocks, s.lockRegistration(mk))
	}

	defer func() {
		for _, unlock := range slices.Backward(unlocks) {
			unlock()
		}
	}()

	// As a registration: tags are checked against the policy under its
	// lock, and no user is deleted while it gains a node.
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()

	s.ownersMu.RLock()
	defer s.ownersMu.RUnlock()

	refusals := s.importNodeRefusals(in, s.polMan.TagExists)
	if len(refusals) > 0 {
		return nil, change.Change{}, &ImportRefusedError{Refusals: refusals}
	}

	nodes := make([]types.Node, len(in))

	var ips []netip.Addr

	for i, n := range in {
		nodes[i] = s.importedNode(n, owners[n.User])

		err := validateNodeOwnership(&nodes[i])
		if err != nil {
			return nil, change.Change{}, err
		}

		ips = append(ips, nodes[i].IPs()...)
	}

	err := s.ipAlloc.Reserve(ips)
	if err != nil {
		return nil, change.Change{}, err
	}

	// Nodes that keep their ID go first, so the server's own IDs start
	// past theirs.
	kept, picked := []*types.Node{}, []*types.Node{}

	for i := range nodes {
		if nodes[i].ID != 0 {
			kept = append(kept, &nodes[i])
		} else {
			picked = append(picked, &nodes[i])
		}
	}

	_, err = hsdb.Write(s.db.DB, func(tx *gorm.DB) (struct{}, error) {
		// The users are stored already; only the nodes are written.
		insert := func(batch []*types.Node) error {
			if len(batch) == 0 {
				return nil
			}

			return tx.Omit(clause.Associations).CreateInBatches(&batch, importBatch).Error
		}

		err := insert(kept)
		if err == nil && len(kept) > 0 {
			err = hsdb.ContinueNodeIDs(tx)
		}

		if err == nil {
			err = insert(picked)
		}

		return struct{}{}, err
	})
	if err != nil {
		s.ipAlloc.FreeIPs(ips)

		// A registration writes its row before the NodeStore, and so the
		// check above, learns of the node.
		if errors.Is(err, gorm.ErrDuplicatedKey) {
			refusals, rerr := s.storedRefusals(in)
			if rerr == nil && len(refusals) > 0 {
				return nil, change.Change{}, &ImportRefusedError{Refusals: refusals}
			}
		}

		return nil, change.Change{}, fmt.Errorf("saving imported nodes: %w", err)
	}

	// Puts that wait together share a batch of the writer, and so one
	// snapshot rebuild, rather than one each.
	put := make([]types.NodeView, len(nodes))

	var wg sync.WaitGroup
	for i := range nodes {
		wg.Go(func() { put[i] = s.nodeStore.PutNode(nodes[i]) })
	}

	wg.Wait()

	ids := make([]types.NodeID, len(put))

	for i, nv := range put {
		ids[i] = nv.ID()

		// A registration between the check and the put took the name, and
		// the NodeStore bumped it; the row follows.
		if nv.Valid() && nv.GivenName() != nodes[i].GivenName {
			put[i], err = s.persistNode(nv)
			if err != nil {
				return put, change.PeersChanged("nodes imported", ids...), err
			}
		}
	}

	nodesChange, err := s.updatePolicyManagerNodes(genBefore)

	return put, change.PeersChanged("nodes imported", ids...).Merge(nodesChange), err
}
