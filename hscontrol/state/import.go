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

// ErrImportUnsettled is an import that was committed, or may have been,
// but is not all in force. A restart loads what the database holds.
// Until then no other import runs: what it would be checked against is
// not known.
var ErrImportUnsettled = errors.New("import written but not all in force")

// ErrImportMalformed is an import a caller should have refused before: the
// API checks its body for all of it.
var ErrImportMalformed = errors.New("import malformed")

// ErrPolicyReadOnly is a policy write while the policy is read from a file.
var ErrPolicyReadOnly = errors.New("the policy is read from a file")

// importBatch bounds the rows of one insert: every column is a bound
// parameter, and SQLite and PostgreSQL cap how many one statement takes.
const importBatch = 100

// importTxTimeout bounds the checks and the transaction of an import, which
// hold every registration back while they run.
const importTxTimeout = 5 * time.Minute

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
// reused as it is, so an import that was refused can be sent again; an
// email or a provider identifier given must then be that user's.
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
	User           string
	Tags           []string
	ApprovedRoutes []netip.Prefix
	// AnnouncedRoutes is what the node announced elsewhere, held until it
	// announces here; nil for the same as ApprovedRoutes.
	AnnouncedRoutes   []netip.Prefix
	Expiry            time.Time
	KeyExpiryDisabled bool
	Created           time.Time
	Approved          bool
}

// ImportReason is why an import refuses a field.
type ImportReason string

const (
	ImportIDInUse                ImportReason = "idInUse"
	ImportIDRetired              ImportReason = "idRetired"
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

// ImportTailnet creates in's users, its policy and its nodes in one
// transaction, and puts them in force only once it committed: an import
// that is refused or fails wrote nothing, unless the error is
// [ErrImportUnsettled]. Every part is checked first; a field that collides
// with the server is refused, never merged or renamed.
// A dry run checks and writes nothing.
//
// The check and the write run under the locks a registration takes, the
// policy lock exclusive, so no registration, policy write or other import
// comes between them. Imports are rare; registrations wait for one.
func (s *State) ImportTailnet(
	ctx context.Context,
	in Import,
	dryRun bool,
) (*ImportResult, []change.Change, error) {
	err := in.malformed()
	if err != nil {
		return nil, nil, err
	}

	if in.Policy != nil && s.cfg.Policy.Mode != types.PolicyModeDB {
		return nil, nil, ErrPolicyReadOnly
	}

	if dryRun {
		ctx, cancel := context.WithTimeout(ctx, importTxTimeout)
		defer cancel()

		// No import may commit or end unsettled between the reads.
		s.policyMu.RLock()
		defer s.policyMu.RUnlock()

		if s.importUnsettled.Load() {
			return nil, nil, ErrImportUnsettled
		}

		reused, prep, err := s.checkImport(ctx, in)
		if err != nil {
			return nil, nil, err
		}

		result := &ImportResult{PolicySet: prep != nil}
		for _, u := range reused {
			result.Users = append(result.Users, importedUser(u))
		}

		return result, nil, nil
	}

	var (
		result        *ImportResult
		changes       []change.Change
		policyChanged bool
	)

	err = func() error {
		defer s.lockImport(in.Nodes)()

		// Every read and write under the locks ends by then, but the
		// commit and what follows it.
		ctx, cancel := context.WithTimeout(ctx, importTxTimeout)
		defer cancel()

		// The locks may have taken long; a caller that left gets nothing
		// read or written.
		err := ctx.Err()
		if err != nil {
			return err
		}

		if s.importUnsettled.Load() {
			return ErrImportUnsettled
		}

		_, prep, err := s.checkImport(ctx, in)
		if err != nil {
			return err
		}

		result, changes, policyChanged, err = s.applyImport(ctx, in, prep)
		if errors.Is(err, ErrImportUnsettled) {
			s.importUnsettled.Store(true)
		}

		return err
	}()

	// Once policyMu is released; see policyInstalled.
	if policyChanged {
		s.policyInstalled()
	}

	if errors.Is(err, ErrImportUnsettled) {
		log.Error().Err(err).Msg("tailnet import written but not all in force")
	}

	return result, changes, err
}

// SetImportCommittedHookForTesting runs fn once an import committed; its
// error stands for a commit whose reply was lost.
func (s *State) SetImportCommittedHookForTesting(fn func() error) {
	s.importCommitted = fn
}

// malformed is the first node of in that is neither a user's of in nor
// tagged, has no address or one of the wrong family, a zero key or an ID
// past [MaxImportNodeID], as [ErrImportMalformed].
func (in Import) malformed() error {
	users := make(map[string]bool, len(in.Users))
	for _, u := range in.Users {
		users[u.Name] = true
	}

	for i, n := range in.Nodes {
		var why string

		switch {
		case (n.User == "") == (len(n.Tags) == 0):
			why = "needs a user or tags, not both"
		case n.User != "" && !users[n.User]:
			why = "names a user the import does not have"
		case n.IPv4.IsValid() && !n.IPv4.Is4(), n.IPv6.IsValid() && !n.IPv6.Is6():
			why = "has an address of the other family"
		case !n.IPv4.IsValid() && !n.IPv6.IsValid():
			// The server refuses to start with such a node.
			why = "has no address"
		case n.MachineKey.IsZero(), n.NodeKey.IsZero():
			why = "has a zero key"
		case n.ID > MaxImportNodeID:
			why = "has an ID past " + strconv.FormatUint(MaxImportNodeID.Uint64(), 10)
		default:
			continue
		}

		return fmt.Errorf("%w: nodes[%d] %s", ErrImportMalformed, i, why)
	}

	return nil
}

// lockImport takes the locks of a registration for every machine of nodes,
// in one order so two imports cannot wait on each other, with policyMu
// exclusive and userUpdateMu, and returns their release.
func (s *State) lockImport(nodes []ImportNode) func() {
	machines := make([]key.MachinePublic, len(nodes))
	for i, n := range nodes {
		machines[i] = n.MachineKey
	}

	slices.SortFunc(machines, func(a, b key.MachinePublic) int {
		return cmp.Compare(a.String(), b.String())
	})

	unlocks := make([]func(), 0, len(machines)+3)
	for _, mk := range slices.Compact(machines) {
		unlocks = append(unlocks, s.lockRegistration(mk))
	}

	s.policyMu.Lock()
	s.ownersMu.RLock()
	s.userUpdateMu.Lock()

	unlocks = append(
		unlocks,
		s.policyMu.Unlock,
		s.ownersMu.RUnlock,
		s.userUpdateMu.Unlock,
	)

	return func() {
		for _, unlock := range slices.Backward(unlocks) {
			unlock()
		}
	}
}

// checkImport is every refusal of in, or the users it reuses, nil for one
// to create, and its policy prepared, nil when it has none.
func (s *State) checkImport(
	ctx context.Context,
	in Import,
) ([]*types.User, *PreparedPolicy, error) {
	existing, err := hsdb.ListUsers(s.db.DB.WithContext(ctx), nil)
	if err != nil {
		return nil, nil, fmt.Errorf("listing users: %w", err)
	}

	reused, refusals := importUsers(existing, in.Users)
	refusals = append(refusals, s.importNodeRefusals(in.Nodes)...)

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

		switch {
		case err != nil && len(refusals) > 0:
			// The policy was judged with stand-ins beside the users and
			// nodes they collide with; the refusals are the answer.
			return nil, nil, &ImportRefusedError{Refusals: refusals}
		case err != nil:
			return nil, nil, err
		}

		tagExists = prep.p.TagExists
	}

	refusals = append(refusals, importTagRefusals(in.Nodes, tagExists)...)
	if len(refusals) > 0 {
		return nil, nil, &ImportRefusedError{Refusals: refusals}
	}

	return reused, prep, nil
}

// importWrite is what the transaction of an import stored.
type importWrite struct {
	users   []types.User
	created []bool
	// all is every user of the server, those of the import among them.
	all    []types.User
	policy *types.Policy
	nodes  []types.Node
}

// applyImport writes in, checked, with prep its policy, and then puts it in
// force; the caller holds the locks of [State.lockImport]. It reports
// whether the policy in force changed.
func (s *State) applyImport(
	ctx context.Context,
	in Import,
	prep *PreparedPolicy,
) (*ImportResult, []change.Change, bool, error) {
	// Read before any NodeStore write below; see updatePolicyManagerNodes.
	genBefore := s.polMan.NodesGeneration()

	names := make([]string, len(in.Nodes))

	var ips []netip.Addr

	for i, n := range in.Nodes {
		names[i] = n.Name

		for _, ip := range []netip.Addr{n.IPv4, n.IPv6} {
			if ip.IsValid() {
				ips = append(ips, ip)
			}
		}
	}

	// A rename that the locks let through is refused from here on, and so
	// no name of the import is bumped when its node is put.
	taken := s.nodeStore.ReserveNames(names)
	if len(taken) > 0 {
		return nil, nil, false, &ImportRefusedError{
			Refusals: s.nameRefusals(names, taken),
		}
	}

	err := s.ipAlloc.Reserve(ips)
	if err != nil {
		s.nodeStore.ReleaseNames(names)

		return nil, nil, false, err
	}

	// Until the rows may be stored, every way out, a panic too, gives the
	// names and addresses back.
	held := true

	defer func() {
		if held {
			s.ipAlloc.FreeIPs(ips)
			s.nodeStore.ReleaseNames(names)
		}
	}()

	// wrote tells a failed commit, which may have committed all the same,
	// from a write that failed and was rolled back.
	var wrote bool

	// The wait for a connection and the statements end with the caller,
	// the commit only with its own bound: a caller that leaves never makes
	// the outcome unknown. SQLite's own wait for another writer, its busy
	// timeout, does not end with the caller.
	txCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), importTxTimeout)
	defer cancel()

	detach := context.AfterFunc(ctx, cancel)
	defer detach()

	stored, err := hsdb.Write(
		s.db.DB.WithContext(txCtx),
		func(tx *gorm.DB) (importWrite, error) {
			if !detach() {
				return importWrite{}, ctx.Err()
			}

			w, err := s.writeImport(tx.WithContext(ctx), in, prep)
			if err == nil {
				err = ctx.Err()
			}

			wrote = err == nil

			return w, err
		},
	)
	if err == nil && s.importCommitted != nil {
		err = s.importCommitted()
	}

	switch {
	case err != nil && wrote:
		// The rows may be stored, but the NodeStore has none: their
		// names and addresses stay held, their machines may not register,
		// or each would get a second row, and no other machine may take
		// their node keys, until a restart reads what is.
		held = false

		for _, n := range in.Nodes {
			s.unsettledMachines.Store(n.MachineKey, struct{}{})
			s.unsettledNodeKeys.Store(n.NodeKey, struct{}{})
		}

		// The users may be stored; the next catch-up reads them.
		s.policyUsersStale.Store(true)

		// The policy may be stored too, and then a restart installs it.
		if prep != nil {
			s.policyFacts.keptKnown = false
			s.settleWarnings()
		}

		return nil, nil, false, fmt.Errorf("%w: committing: %w", ErrImportUnsettled, err)
	case err != nil:
		return nil, nil, false, err
	}

	held = false

	// Committed: what follows puts it in force whatever fails.
	return s.publishImport(ctx, stored, prep, genBefore)
}

// writeImport stores in tx: its users, checked again, its policy and its
// nodes, with IDs.
func (s *State) writeImport(
	tx *gorm.DB,
	in Import,
	prep *PreparedPolicy,
) (importWrite, error) {
	w := importWrite{
		users:   make([]types.User, len(in.Users)),
		created: make([]bool, len(in.Users)),
		nodes:   make([]types.Node, len(in.Nodes)),
	}

	var existing []types.User

	err := tx.Find(&existing).Error
	if err != nil {
		return w, err
	}

	reused, refusals := importUsers(existing, in.Users)
	if len(refusals) > 0 {
		return w, &ImportRefusedError{Refusals: refusals}
	}

	owners := make(map[string]*types.User, len(in.Users))

	for i, u := range in.Users {
		if reused[i] != nil {
			w.users[i] = *reused[i]
		} else {
			made, err := hsdb.CreateUser(tx, u.user())
			if err != nil {
				return w, err
			}

			w.users[i], w.created[i] = *made, true
		}

		owners[u.Name] = &w.users[i]
	}

	w.all = existing

	for i, u := range w.users {
		if w.created[i] {
			w.all = append(w.all, u)
		}
	}

	if prep != nil {
		w.policy, err = hsdb.StorePolicy(tx, string(prep.data))
		if err != nil {
			return w, fmt.Errorf("storing policy: %w", err)
		}
	}

	// Nodes that keep their ID go first, so the server's own IDs start
	// past theirs.
	kept, picked := []*types.Node{}, []*types.Node{}

	for i, n := range in.Nodes {
		w.nodes[i] = s.importedNode(n, owners[n.User])

		err := validateNodeOwnership(&w.nodes[i])
		if err != nil {
			return w, err
		}

		if n.ID != 0 {
			kept = append(kept, &w.nodes[i])
		} else {
			picked = append(picked, &w.nodes[i])
		}
	}

	insert := func(batch []*types.Node) error {
		if len(batch) == 0 {
			return nil
		}

		// The users are rows already; only the nodes are written.
		return tx.Omit(clause.Associations).CreateInBatches(&batch, importBatch).Error
	}

	err = insert(kept)
	if err == nil && len(kept) > 0 {
		err = hsdb.ContinueNodeIDs(tx)
	}

	if err == nil {
		err = insert(picked)
	}

	if err != nil {
		return w, fmt.Errorf("saving imported nodes: %w", err)
	}

	return w, nil
}

// publishImport puts what an import stored in force: its users in the
// policy manager, then its policy, then its nodes in the NodeStore under the
// names reserved for them. A failure is returned after the rest is done.
func (s *State) publishImport(
	ctx context.Context,
	w importWrite,
	prep *PreparedPolicy,
	genBefore uint64,
) (*ImportResult, []change.Change, bool, error) {
	var (
		changes       []change.Change
		errs          []error
		policyChanged bool
	)

	// Not read again: every user write waits for this import. Also when it
	// made none, as an earlier refresh may have failed.
	c, err := s.setPolicyManagerUsers(w.all)
	changes = append(changes, c)

	if err != nil {
		errs = append(errs, err)
	}

	if prep != nil {
		changed, derpChanged, err := s.installLocked(
			context.WithoutCancel(ctx),
			prep,
			func() (*PolicyDocument, error) {
				return s.documentOf(prep.data, w.policy.UpdatedAt), nil
			},
		)
		if err != nil {
			// Checked against these users under the same locks; only a
			// failed refresh of the users above gets here.
			_ = s.keptRead(prep.data, err)

			errs = append(errs, fmt.Errorf("installing the imported policy: %w", err))
		}

		policyChanged = changed
		if changed {
			changes = append(changes, change.PolicyChange())
		}

		if derpChanged {
			changes = append(changes, change.DERPMap())
		}
	}

	// Puts that wait together share a batch of the writer, and so one
	// snapshot rebuild, rather than one each.
	put := make([]types.NodeView, len(w.nodes))
	ids := make([]types.NodeID, len(w.nodes))

	var wg sync.WaitGroup

	for i := range w.nodes {
		ids[i] = w.nodes[i].ID

		wg.Go(func() { put[i] = s.nodeStore.PutReserved(w.nodes[i]) })
	}

	wg.Wait()

	nodesChange, err := s.updatePolicyManagerNodes(genBefore)
	if err != nil {
		errs = append(errs, err)
	}

	if len(ids) > 0 {
		changes = append(
			changes,
			change.PeersChanged("nodes imported", ids...).Merge(nodesChange),
		)
	}

	result := &ImportResult{PolicySet: prep != nil, Nodes: put}
	for i, u := range w.users {
		result.Users = append(
			result.Users,
			ImportedUser{ID: types.UserID(u.ID), Created: w.created[i]},
		)
	}

	log.Info().
		Int(zf.UserCount, len(w.users)).
		Int(zf.NodeCount, len(put)).
		Bool(zf.PolicyChanged, result.PolicySet).
		Msg("tailnet imported")

	if len(errs) > 0 {
		return result, changes, policyChanged, fmt.Errorf(
			"%w: %w",
			ErrImportUnsettled,
			errors.Join(errs...),
		)
	}

	return result, changes, policyChanged, nil
}

// nameRefusals refuses each of names that is in taken, with the node that
// holds it, if one does.
func (s *State) nameRefusals(names, taken []string) []ImportRefusal {
	byName := map[string]types.NodeView{}
	for _, nv := range s.nodeStore.ListNodes().All() {
		byName[strings.ToLower(nv.GivenName())] = nv
	}

	var refusals []ImportRefusal

	for i, name := range names {
		if slices.ContainsFunc(taken, func(t string) bool {
			return strings.EqualFold(t, name)
		}) {
			refusals = append(refusals, ImportRefusal{
				Path:   "nodes[" + strconv.Itoa(i) + "].name",
				Reason: ImportNameTaken,
				Node:   byName[strings.ToLower(name)],
			})
		}
	}

	return refusals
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
		refuse := func(field string, reason ImportReason, holder types.User) {
			r := ImportRefusal{
				Path:   "users[" + strconv.Itoa(i) + "]." + field,
				Reason: reason,
			}
			// A user earlier in the import has no ID to point at yet.
			if holder.ID != 0 {
				r.User = holder.View()
			}

			refusals = append(refusals, r)
		}

		// The user of the name is not "another user" to the texts of u.
		var holder *types.User

		var except types.UserID

		if j := slices.IndexFunc(known, func(k types.User) bool {
			return k.ID != 0 && k.Name == u.Name
		}); j >= 0 {
			holder = &known[j]
			except = types.UserID(holder.ID)
		}

		err := hsdb.CheckUserTexts(known, except, u.Name, u.Email)
		if err == nil && u.ProviderIdentifier != "" {
			err = hsdb.CheckUserProviderIdentifier(known, except, u.ProviderIdentifier)
		}

		taken, _ := errors.AsType[*hsdb.UserTakenError](err)

		switch {
		case taken == nil && holder != nil && sameUser(*holder, u):
			reused[i] = new(*holder)
		case taken == nil && holder != nil:
			refuse("name", ImportUserNameTaken, *holder)
		case taken == nil:
			known = append(known, u.user())
		case errors.Is(taken, hsdb.ErrUserProviderTaken):
			refuse("providerId", ImportUserProviderIDTaken, taken.Holder)
		case errors.Is(taken, hsdb.ErrUserNameTaken):
			refuse("name", ImportUserNameTaken, taken.Holder)
		default:
			refuse("email", ImportUserEmailTaken, taken.Holder)
		}
	}

	return reused, refusals
}

// sameUser reports whether holder, the user of u's name, is the user u
// means: every identity u gives is holder's exactly, as the policy and a
// login compare it. Else the import could put u's nodes under another
// person, or leave a policy token of u matching no one; it is refused as a
// taken name.
func sameUser(holder types.User, u ImportUser) bool {
	return (u.Email == "" || holder.Email == u.Email) &&
		(u.ProviderIdentifier == "" ||
			holder.ProviderIdentifier.Valid &&
				holder.ProviderIdentifier.String == u.ProviderIdentifier)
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

	// What it announced, as an offline router keeps it: the policy's tests
	// judge a route by it, now and at each later policy write.
	node.Hostinfo.RoutableIPs = slices.Clone(n.ApprovedRoutes)
	if n.AnnouncedRoutes != nil {
		node.Hostinfo.RoutableIPs = slices.Clone(n.AnnouncedRoutes)
	}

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

	// Not when expiry is off: turned on later, a date nobody gave would log
	// the node out.
	if !n.KeyExpiryDisabled && s.needsDefaultNodeExpiry(&node) {
		node.Expiry = new(time.Now().Add(s.cfg.Node.Expiry))
	}

	if owner != nil {
		node.UserID = new(owner.ID)
		node.User = owner
		node.CreatedByUserID = new(owner.ID)
	} else {
		node.Tags = slices.Compact(slices.Sorted(slices.Values(n.Tags)))
		// As one that joined with an auth key: anyone's login could take a
		// tagged node that joined by login, and its addresses and routes.
		node.RegisterMethod = util.RegisterMethodAuthKey
	}

	return node
}

// importNodeRefusals is every field of nodes that collides with the server.
func (s *State) importNodeRefusals(nodes []ImportNode) []ImportRefusal {
	byAddr := map[netip.Addr]types.NodeView{}
	byName := map[string]types.NodeView{}

	for _, nv := range s.nodeStore.ListNodes().All() {
		for _, ip := range nv.IPs() {
			byAddr[ip] = nv
		}

		byName[strings.ToLower(nv.GivenName())] = nv
	}

	byStableID := s.nodeStore.Index().byStableID

	// What an earlier node of the import asks for is taken too: the API
	// checks this, a caller of State may not.
	earlier := map[[2]any]bool{}
	again := func(field string, v any) bool {
		k := [2]any{field, v}
		seen := earlier[k]
		earlier[k] = true

		return seen
	}

	var refusals []ImportRefusal

	for i, n := range nodes {
		refuse := func(field string, reason ImportReason, holder types.NodeView) {
			refusals = append(refusals, ImportRefusal{
				Path:   "nodes[" + strconv.Itoa(i) + "]." + field,
				Reason: reason,
				Node:   holder,
			})
		}

		taken := func(
			field string,
			v any,
			reason ImportReason,
			holder types.NodeView,
			held bool,
		) {
			if again(field, v) || held {
				refuse(field, reason, holder)
			}
		}

		if n.ID != 0 {
			holder, ok := s.nodeStore.GetNode(n.ID)
			if !ok && s.nodeStore.Retired(n.ID) {
				again("id", n.ID)
				refuse("id", ImportIDRetired, types.NodeView{})
			} else {
				taken("id", n.ID, ImportIDInUse, holder, ok)
			}
		}

		if n.StableID != "" {
			sid := tailcfg.StableNodeID(n.StableID)

			holder, ok := byStableID[sid]
			if !ok && s.nodeStore.RetiredStableID(sid) {
				again("stableId", n.StableID)
				refuse("stableId", ImportIDRetired, types.NodeView{})
			} else {
				taken("stableId", n.StableID, ImportStableIDInUse, holder, ok)
			}
		}

		holder, ok := firstNode(s.nodeStore.GetNodesByMachineKeyAllUsers(n.MachineKey))
		taken("machineKey", n.MachineKey, ImportMachineKeyInUse, holder, ok)

		holder, ok = s.nodeStore.GetNodeByNodeKey(n.NodeKey)
		taken("nodeKey", n.NodeKey, ImportNodeKeyInUse, holder, ok)

		for _, a := range []struct {
			field string
			ip    netip.Addr
		}{{"ipv4", n.IPv4}, {"ipv6", n.IPv6}} {
			field, ip := a.field, a.ip
			if !ip.IsValid() {
				continue
			}

			if holder, ok := byAddr[ip]; ok || again("ip", ip) {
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

		lower := strings.ToLower(n.Name)
		holder, ok = byName[lower]

		switch {
		case types.ValidateGivenName(n.Name, s.cfg.DNSConfig.BaseDomain) != nil:
			refuse("name", ImportNameInvalid, types.NodeView{})
		case ok || again("name", lower):
			refuse("name", ImportNameTaken, holder)
		case s.nodeStore.reservedLabel != nil && s.nodeStore.reservedLabel(n.Name):
			// An extra DNS record holds it.
			refuse("name", ImportNameTaken, types.NodeView{})
		}
	}

	return refusals
}

// importTagRefusals is every tag of nodes that tagExists does not know.
func importTagRefusals(nodes []ImportNode, tagExists func(string) bool) []ImportRefusal {
	var refusals []ImportRefusal

	for i, n := range nodes {
		for j, tag := range n.Tags {
			if !tagExists(tag) {
				refusals = append(refusals, ImportRefusal{
					Path: "nodes[" + strconv.Itoa(
						i,
					) + "].tags[" + strconv.Itoa(
						j,
					) + "]",
					Reason: ImportTagNotInPolicy,
				})
			}
		}
	}

	return refusals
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
