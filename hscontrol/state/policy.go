package state

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"time"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/policy"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/rs/zerolog/log"
	"github.com/tailscale/hujson"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
)

// ErrInvalidPolicy is returned by [State.UpdatePolicy],
// [State.ValidatePolicy] and [State.ReloadPolicy] for a policy they refuse,
// as an [*InvalidPolicyError].
var ErrInvalidPolicy = errors.New("invalid policy")

// ErrPolicyCheckBusy is a policy check that waited [policyCheckWait] for
// the one running to end: nothing was checked.
var ErrPolicyCheckBusy = errors.New("another policy check is running; try again")

// policyCheckWait bounds how long a check sent to the API waits for the one
// running. A var so tests need not wait it out.
var policyCheckWait = 3 * time.Second

// ErrPolicyPrecondition is returned by [State.UpdatePolicyIf] when the policy
// in force fails the caller's check.
var ErrPolicyPrecondition = errors.New("policy precondition failed")

// policyStoreTimeout bounds each read and write of the stored policy under
// the policy lock, which every login waits for.
var policyStoreTimeout = 10 * time.Second

// ErrPolicyFileUnreadable is a reload whose policy file cannot be read.
var ErrPolicyFileUnreadable = errors.New("the policy file cannot be read")

// ErrPolicySourceChanging is a reload whose last try saw the policy where it
// is kept change between two reads that both worked, and that has no tries
// left; the policy in force stays.
var ErrPolicySourceChanging = errors.New(
	"the policy changed while it was read, and the tries ran out; the policy in force stays, reload again",
)

var errPolicyStorePanic = errors.New("policy store panic")

// errPolicySourceMoved is a reload whose locked read differs from the text
// it checked before the lock, both reads having worked.
var errPolicySourceMoved = errors.New("the policy changed while it was checked")

// errPolicyNotChecked is a reload whose read before the lock failed, so
// nothing was checked.
var errPolicyNotChecked = errors.New("the policy could not be read to check it")

// policyReloadAttempts bounds how often a reload checks a policy that
// changed under it, so a file rewritten in a loop cannot hold it for ever.
const policyReloadAttempts = 3

// InvalidPolicyError is a refused policy with its text, so that an answer
// can place each problem in it ([policyv2.Explain]). It reads as the reason,
// which the older APIs answer as is.
type InvalidPolicyError struct {
	// Policy is the refused text; nil when the file could not be read.
	Policy []byte
	Err    error

	// retry is whether the users can change the answer: the text parses, and
	// was refused for what it names, a user or a test.
	retry bool
}

func (e *InvalidPolicyError) Error() string { return e.Err.Error() }

func (e *InvalidPolicyError) Unwrap() []error { return []error{ErrInvalidPolicy, e.Err} }

// PolicyDocument is the policy in force and where it is kept.
type PolicyDocument struct {
	// Data is the text as it was read, "" when there is none.
	Data string
	// Updated is when the database stored it; nil in file mode and when
	// nothing is stored.
	Updated *time.Time
	Mode    types.PolicyMode
	// Path is the policy file, "" in database mode.
	Path string
}

// loadPolicy reads the policy from where cfg keeps it, with the time the
// database stored it. nil means none is configured or stored.
func loadPolicy(tx *gorm.DB, cfg *types.Config) ([]byte, time.Time, error) {
	if cfg.Policy.Mode != types.PolicyModeDB {
		if cfg.Policy.Path == "" {
			return nil, time.Time{}, nil
		}

		b, err := os.ReadFile(cfg.AbsPath(cfg.Policy.Path))
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("%w: %w", ErrPolicyFileUnreadable, err)
		}

		return b, time.Time{}, nil
	}

	p, err := hsdb.GetPolicy(tx)
	if errors.Is(err, types.ErrPolicyNotFound) {
		return nil, time.Time{}, nil
	}

	if err != nil {
		return nil, time.Time{}, err
	}

	// An empty row is a policy source that is empty, as an empty file is.
	return append([]byte{}, p.Data...), p.UpdatedAt, nil
}

// policyAtStart is what a start puts in force of kept, the policy where it is kept,
// and why a reload refuses kept, if it does. It does what a start always did with
// such a text: one of zero bytes, or null, is in force as no policy, and said; one
// of only white space stops the server, which must not open the tailnet because a
// deploy left a few newlines; one with a NUL byte is parsed as it always was, and
// said.
func policyAtStart(kept []byte) ([]byte, error, error) {
	if kept == nil {
		return nil, nil, nil
	}

	textErr := policyv2.CheckPolicyText(kept)
	if textErr == nil {
		return kept, nil, nil
	}

	refused := &InvalidPolicyError{Policy: kept, Err: textErr}

	if errors.Is(textErr, policyv2.ErrPolicyEmpty) && len(kept) > 0 {
		return nil, nil, textErr
	}

	if errors.Is(textErr, policyv2.ErrPolicyNUL) {
		log.Warn().
			Err(textErr).
			Msg("the policy where it is kept is refused by a reload; it is in force as before")

		return kept, refused, nil
	}

	// The decoder start-up always used decides which of these failed
	// it: a list or a scalar other than null still does.
	_, err := policyv2.ParsePolicy(kept)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing policy: %w", err)
	}

	log.Warn().
		Err(textErr).
		Msg("the policy where it is kept is refused; no policy is in force")

	return nil, refused, nil
}

// warnOfStoredPolicy checks the user names and tests of the policy of snap, which was
// stored and is in force, and returns the [ambiguityID] it warned of. [State.SetPolicy]
// checks each changed document; a node or user change recompiles the policy without.
// A failure here only warns: a stale stored policy (a user deleted, or a second one
// with a listed name created since) must not stop the server.
func warnOfStoredPolicy(snap *Snapshot) string {
	t, ok := snap.Policy().(policyTester)
	if !ok {
		return ""
	}

	var warned string

	tokens, refErr := t.AmbiguousUserReferences()
	if refErr != nil {
		// Already warned: the first user change that keeps the same
		// names ambiguous must not repeat it.
		warned = ambiguityID(tokens)

		log.Warn().
			Err(refErr).
			Msg("stored policy names users ambiguously, who get nothing; it is in force anyway, fix the policy or users")
	}

	err := t.RunTestsAgainst(
		func() ([]tailcfg.FilterRule, error) { return snap.globalFilterFor(snap.Policy()) },
	)
	if err != nil {
		log.Warn().
			Err(err).
			Msg("tests of the stored policy failed; it is in force anyway, fix the policy and reload")
	}

	err = t.RunSSHTests()
	if err != nil {
		log.Warn().
			Err(err).
			Msg("sshTests of the stored policy failed; it is in force anyway, fix the policy and reload")
	}

	return warned
}

// adoptStoredPolicy puts the stored policy in force as a start would, also if its
// tests fail by now. The database fails it, never the policy: a start would stop at
// one that cannot be in force, so that one is only said.
func (s *State) adoptStoredPolicy() error {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	kept, updated, err := s.loadPolicyBounded(s.closing)
	if err != nil {
		return fmt.Errorf("loading policy: %w", err)
	}

	pol, refused, err := policyAtStart(kept)

	var changed bool

	if err == nil {
		changed, err = s.world.SetPolicy(pol, (*Snapshot).PolicyErr)
	}

	if err != nil {
		log.Error().Err(err).Msg("the stored policy is not put in force")

		_ = s.keptRead(kept, &InvalidPolicyError{Policy: kept, Err: err})

		return nil
	}

	if pol == nil {
		updated = time.Time{}
	}

	s.policyDoc.Store(s.documentOf(pol, updated))
	_ = s.keptRead(kept, refused)

	if changed {
		s.dropStaleSSHCheckAuth()

		s.usersMu.Lock()
		defer s.usersMu.Unlock()

		s.ambiguousWarned = warnOfStoredPolicy(s.Snapshot())
	}

	return nil
}

// documentOf is the document of data, read now from where the policy is kept.
func (s *State) documentOf(data []byte, updated time.Time) *PolicyDocument {
	d := &PolicyDocument{Data: string(data), Mode: s.cfg.Policy.Mode}

	switch {
	case s.cfg.Policy.Mode != types.PolicyModeDB:
		if s.cfg.Policy.Path != "" {
			d.Path = s.cfg.AbsPath(s.cfg.Policy.Path)
		}
	case !updated.IsZero():
		d.Updated = &updated
	}

	return d
}

// Policy is the policy in force. A policy the server refused where it is
// kept is not in force; [State.PolicySourceError] says why.
func (s *State) Policy() PolicyDocument {
	return *s.policyDoc.Load()
}

// PolicySourceError is why the policy kept now, the file or the stored
// row, cannot be used: it was refused, or the file cannot be read; nil when
// it can.
func (s *State) PolicySourceError() error {
	if err := s.policySourceErr.Load(); err != nil {
		return *err
	}

	return nil
}

// policyFacts is what the server knows of the policy where it is kept, the
// facts both warnings derive from in [State.settleWarnings] and nowhere
// else. Each read or write of the kept text updates them.
type policyFacts struct {
	// kept is the text last read where the policy is kept; nil for none.
	kept []byte
	// keptKnown is false after a write failed and the row could not be
	// read: the write may have landed, so what is kept is not known.
	keptKnown bool
	// refused is why kept cannot be used, nil when it can: the refusal of
	// that text, or a file that cannot be read.
	refused error
}

// settleWarnings derives both warnings of the policy from its facts and the
// policy in force: the source warning is that the kept policy cannot be
// used; policy_not_stored is that the policy in force may not be what a
// restart would install, for a reason the source warning does not give.
// The caller holds policyMu, or the State is not shared yet.
func (s *State) settleWarnings() {
	f := s.policyFacts

	// A refusal is of the text last read: while what is kept is not known,
	// it may be of a text that is gone, so it says nothing of what is kept.
	refused := f.refused
	if !f.keptKnown {
		refused = nil
	}

	if refused == nil {
		s.policySourceErr.Store(nil)
	} else {
		s.policySourceErr.Store(&refused)
	}

	invalid, ok := errors.AsType[*InvalidPolicyError](refused)
	s.policySourceRetry.Store(ok && invalid.retry)

	s.policyNotStored.Store(
		!f.keptKnown || f.refused == nil && !sameText(f.kept, s.inForceText()),
	)
}

// keptRead records text, read where the policy is kept, and why it cannot
// be used, nil when it can, and returns refused.
func (s *State) keptRead(text []byte, refused error) error {
	s.policyFacts.kept, s.policyFacts.keptKnown, s.policyFacts.refused = text, true, refused
	s.settleWarnings()

	return refused
}

// policyManager returns the graph's current authorization answers.
func (s *State) policyManager() policy.PolicyManager { return s.policyIn(s.Snapshot()) }

// policyIn returns the authorization answers for the nodes and users of snap. A
// decision takes both from one snapshot: a retag and a rename between two can
// together deny what each state allows.
func (s *State) policyIn(snap *Snapshot) policy.PolicyManager {
	if override := s.policyOverride.Load(); override != nil {
		return *override
	}

	return snap.Policy()
}

// WrapPolicyManagerForTest replaces authorization answers for a test.
func (s *State) WrapPolicyManagerForTest(
	wrap func(policy.PolicyManager) policy.PolicyManager,
) {
	if wrap == nil {
		s.policyOverride.Store(nil)
		return
	}

	pm := wrap(s.policyManager())
	s.policyOverride.Store(&pm)
}

// AmbiguousPolicyUsers is every user token of the policy in force that more
// than one user matches, so that it matches nobody.
func (s *State) AmbiguousPolicyUsers() []string {
	return s.Snapshot().Policy().AmbiguousUsers()
}

// PolicyNotStored reports that the policy in force may not be the one a
// restart would install: a write lost its response and the row cannot be
// read, or the text last read differs from the accepted document.
func (s *State) PolicyNotStored() bool {
	return s.policyNotStored.Load()
}

// PolicyFileRetry signals, at most once per wait, that the set of users
// changed while the policy file is refused for something the users can
// change.
func (s *State) PolicyFileRetry() <-chan struct{} {
	return s.policyFileRetry
}

// PreparedPolicy is a policy that passed every check of a write, tests
// included, ready for [State.WritePolicyIf].
type PreparedPolicy struct {
	data []byte
	p    *policyv2.PreparedPolicy
	// textErr is what [policyv2.CheckPolicyText] says of data, which
	// /api/v1 and /api/v2 store all the same.
	textErr error
	// meaning is parsed here, with no lock held: the write compares it
	// with the policy in force under the graph's lock.
	meaning func() policyMeaning
}

// PreparePolicy runs every check of a write of pol against the users and
// nodes of now, tests included, holding no lock: tests run as long as the
// author of a policy makes them. It keeps a copy of pol, which the caller
// may reuse.
func (s *State) PreparePolicy(ctx context.Context, pol []byte) (*PreparedPolicy, error) {
	return s.prepare(ctx, pol, false, false)
}

// preparePolicyText is [State.PreparePolicy] that first refuses a text that
// is not an object, as start-up and a reload do ([policyv2.CheckPolicyText]).
func (s *State) preparePolicyText(
	ctx context.Context,
	pol []byte,
) (*PreparedPolicy, error) {
	return s.prepare(ctx, pol, true, false)
}

// prepare is [State.PreparePolicy], refusing a text that is not an object
// when text is set. Whatever an install needs to know of pol is worked out
// here, so nothing of it is parsed again under the lock.
//
// One check runs at a time: each compiles pol against every node, and
// checks side by side would hold as many compiles. A reload, which sets
// wait, waits its turn; any other gives up after [policyCheckWait] with
// [ErrPolicyCheckBusy].
func (s *State) prepare(
	ctx context.Context,
	pol []byte,
	text, wait bool,
) (*PreparedPolicy, error) {
	release, err := s.takePolicyCheck(ctx, wait)
	if err != nil {
		return nil, err
	}
	defer release()

	// Cancellation and a free slot can arrive together.
	err = ctx.Err()
	if err != nil {
		return nil, err
	}

	if s.preparePolicyHook != nil {
		s.preparePolicyHook()
	}

	// Never nil: a text to store is never "none kept" ([sameText]).
	pol = append([]byte{}, pol...)

	textErr := policyv2.CheckPolicyText(pol)
	if text && textErr != nil {
		return nil, &InvalidPolicyError{Policy: pol, Err: textErr}
	}

	snap := s.Snapshot()

	p, err := policy.PreparePolicy(pol, snap.Users(), snap.ListNodes())
	if err != nil {
		_, perr := policyv2.ParsePolicy(pol)

		return nil, &InvalidPolicyError{Policy: pol, Err: err, retry: perr == nil}
	}

	in := newPolicyInput(pol, p)
	in.meaning()

	return &PreparedPolicy{data: pol, p: p, textErr: textErr, meaning: in.meaning}, nil
}

// takePolicyCheck takes the slot of [State.prepare], and returns its release.
func (s *State) takePolicyCheck(ctx context.Context, wait bool) (func(), error) {
	release := func() { <-s.policyCheck }

	if wait {
		s.policyCheck <- struct{}{}

		return release, nil
	}

	timer := time.NewTimer(policyCheckWait)
	defer timer.Stop()

	select {
	case s.policyCheck <- struct{}{}:
		return release, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, ErrPolicyCheckBusy
	}
}

// ValidatePolicy reports whether [State.UpdatePolicy] would accept pol; the
// policy in force is not touched.
func (s *State) ValidatePolicy(ctx context.Context, pol []byte) error {
	_, err := s.PreparePolicy(ctx, pol)

	return err
}

// ReloadPolicy reads the policy again from where it is kept and installs it.
// A policy it refuses leaves the one in force, and in file mode is kept for
// [State.PolicyFileError] until a file is installed.
//
// It approves no routes: auto-approval waits for a node's next change to
// its announced routes or its next node key rotation, as on Tailscale SaaS,
// so a reload cannot undo an admin's revoke.
func (s *State) ReloadPolicy() ([]change.Change, error) {
	var (
		derpChanged  bool
		err, readErr error
	)

	// Read and checked before the lock, as a write is; read again under it,
	// and checked again, before the lock, when it moved meanwhile.
	for range policyReloadAttempts {
		data, _, lerr := loadPolicy(s.db.DB, s.cfg)
		if lerr != nil {
			lerr = fmt.Errorf("loading policy: %w", lerr)
		}

		readErr = lerr

		var (
			prep    *PreparedPolicy
			invalid error
		)

		if lerr == nil && data != nil {
			prep, invalid = s.prepare(context.Background(), data, true, true)
		}

		_, derpChanged, err = s.reloadPolicy(data, lerr, prep, invalid)
		if !errors.Is(err, errPolicySourceMoved) && !errors.Is(err, errPolicyNotChecked) {
			break
		}
	}

	// The last try answers: a change seen between two reads that both
	// worked is [ErrPolicySourceChanging], even after tries whose reads
	// failed; a read that failed is the storage's error, whatever the reads
	// under the lock found.
	switch {
	case errors.Is(err, errPolicySourceMoved):
		err = fmt.Errorf(
			"%w: it changed between the two reads of the last of %d tries",
			ErrPolicySourceChanging,
			policyReloadAttempts,
		)
	case errors.Is(err, errPolicyNotChecked):
		err = readErr
	}

	if err != nil {
		return nil, err
	}

	// Subscribers see policy and DERP in the same graph revision.
	changes := []change.Change{change.PolicyChange()}
	if derpChanged {
		changes = append(changes, change.DERPMap())
	}

	return changes, nil
}

// reloadPolicy is the locked part of [State.ReloadPolicy]: data is what was
// read before the lock, or readErr why it could not be, and prep and invalid
// what its check gave. A read before the lock that failed is
// [errPolicyNotChecked]; a source that is not data now is
// [errPolicySourceMoved]; either changes nothing.
func (s *State) reloadPolicy(
	data []byte,
	readErr error,
	prep *PreparedPolicy,
	invalid error,
) (bool, bool, error) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	pol, updated, err := s.loadPolicyBounded(context.Background())
	if errors.Is(err, ErrPolicyFileUnreadable) {
		s.policyFacts.refused = &InvalidPolicyError{Err: err}
		s.settleWarnings()

		return false, false, s.policyFacts.refused
	}

	if err != nil {
		return false, false, fmt.Errorf("loading policy: %w", err)
	}

	switch {
	case readErr != nil:
		return false, false, errPolicyNotChecked
	case !sameText(pol, data):
		return false, false, errPolicySourceMoved
	case pol == nil:
		// None is kept: nothing to install.
		return false, false, s.keptRead(nil, nil)
	case invalid != nil:
		return false, false, s.keptRead(pol, invalid)
	}

	// Nothing to store: it was read from where it is kept.
	changed, derpChanged, err := s.installLocked(prep, s.documentOf(pol, updated))
	if _, refusal := errors.AsType[*InvalidPolicyError](err); refusal {
		return changed, false, s.keptRead(pol, err)
	}

	if err != nil {
		return changed, false, err
	}

	return changed, derpChanged, nil
}

// installLocked publishes p, kept as doc, once it compiles against the users
// and nodes of the commit.
func (s *State) installLocked(
	p *PreparedPolicy,
	doc *PolicyDocument,
) (bool, bool, error) {
	changed, derpChanged, err := s.commitPolicyLocked(p, true)
	if err != nil {
		return false, false, err
	}

	s.policyInForce(doc, p, changed)

	return changed, derpChanged, nil
}

// commitPolicyLocked publishes p, refusing it when check is set and it does
// not compile against the users and nodes of the commit. Its check does no
// I/O: it runs under the graph's lock, which every node write takes.
func (s *State) commitPolicyLocked(p *PreparedPolicy, check bool) (bool, bool, error) {
	var derpChanged bool

	changed, err := s.world.setPolicy(
		policyInput{source: p.data, prepared: p.p, meaning: p.meaning},
		func(next *Snapshot) error {
			derpChanged = !sameDERPMap(s.Snapshot().DERPMap(), next.DERPMap())

			if !check {
				return nil
			}

			err := next.PolicyErr()
			if err != nil {
				return &InvalidPolicyError{Policy: p.data, Err: err, retry: true}
			}

			err = p.p.ValidateUsers(next.Users())
			if err != nil {
				return &InvalidPolicyError{Policy: p.data, Err: err, retry: true}
			}

			return nil
		},
	)
	if err != nil {
		return false, false, err
	}

	return changed, derpChanged, nil
}

// policyInForce records p, kept as doc, as the policy in force.
func (s *State) policyInForce(doc *PolicyDocument, p *PreparedPolicy, changed bool) {
	s.policyKept(doc, p)

	if changed {
		s.dropStaleSSHCheckAuth()
	}
}

// policyKept records doc, of p, as in force and as what is kept, in the
// policy manager too.
func (s *State) policyKept(doc *PolicyDocument, p *PreparedPolicy) {
	s.policyDoc.Store(doc)

	// A write of /api/v1 or /api/v2 may store a text that is not an object,
	// which start-up and a reload refuse: say so as they would.
	var refused error
	if p.textErr != nil {
		refused = &InvalidPolicyError{Policy: p.data, Err: p.textErr}
	}

	_ = s.keptRead(p.data, refused)
}

// sameText reports whether a and b are the same policy text, nil being
// none kept. The text decides, byte for byte, not what it means: the text is
// what GET answers, what an ETag covers and what a restart reads, so two
// texts that differ in a comment are two policies here.
func sameText(a, b []byte) bool {
	return (a == nil) == (b == nil) && bytes.Equal(a, b)
}

// policyMeaning is a text as [policyInput.sameMeaning] compares it.
type policyMeaning struct {
	std []byte
	pol *policyv2.Policy
	err error
}

func meaningOf(b []byte) policyMeaning {
	std := standardText(b)
	pol, err := policyv2.ParsePolicy(std)

	return policyMeaning{std: std, pol: pol, err: err}
}

func sameMeanings(a, b policyMeaning) bool {
	if a.err != nil || b.err != nil {
		return bytes.Equal(a.std, b.std)
	}

	return reflect.DeepEqual(a.pol, b.pol)
}

// standardText is b without comments and whitespace, or b itself when it is
// not HuJSON.
func standardText(b []byte) []byte {
	v, err := hujson.Parse(bytes.Clone(b))
	if err != nil {
		return b
	}

	v.Standardize()
	v.Minimize()

	return v.Pack()
}

// inForceText is the text of the policy in force as it is kept, nil when
// none is.
func (s *State) inForceText() []byte {
	doc := s.policyDoc.Load()
	if doc.Data == "" && doc.Updated == nil {
		return nil
	}

	return []byte(doc.Data)
}

// keptUnchecked records text, read where the policy is kept and not checked:
// it cannot be used if it is the text refused before, and it is not known
// to be refused otherwise.
func (s *State) keptUnchecked(text []byte) {
	refused := s.policyFacts.refused

	invalid, ok := errors.AsType[*InvalidPolicyError](refused)
	if !ok || invalid.Policy == nil || !sameText(text, invalid.Policy) {
		refused = nil
	}

	_ = s.keptRead(text, refused)
}

// storedAfterError checks a lost write response against the durable row.
func (s *State) storedAfterError(
	ctx context.Context,
	data []byte,
	cause error,
) (*types.Policy, error) {
	row, err := hsdb.GetPolicy(s.db.DB.WithContext(ctx))
	switch {
	case errors.Is(err, types.ErrPolicyNotFound):
		s.keptUnchecked(nil)
	case err != nil:
		s.policyFacts.keptKnown = false
		s.settleWarnings()
		log.Error().Err(err).Msg("could not read the stored policy after a write failed")
	case row.Data == string(data):
		old := s.Policy()
		if old.Data != row.Data || old.Updated == nil ||
			!old.Updated.Equal(row.UpdatedAt) {
			log.Warn().
				Err(cause).
				Msg("the policy write reported an error, but its row is stored")

			return row, nil
		}

		s.keptUnchecked([]byte(row.Data))
	default:
		s.keptUnchecked([]byte(row.Data))
	}

	return nil, cause
}

// loadPolicyBounded is [loadPolicy] with a deadline, so a database that
// stalls does not hold the policy lock, and every login, for ever.
func (s *State) loadPolicyBounded(ctx context.Context) ([]byte, time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, policyStoreTimeout)
	defer cancel()

	return loadPolicy(s.db.DB.WithContext(ctx), s.cfg)
}

// StoredPolicy is [State.GetPolicy] with the deadline of every read of the
// stored policy under the policy lock, for a match of [State.WritePolicyIf]
// that reads the row.
func (s *State) StoredPolicy() (*types.Policy, error) {
	ctx, cancel := context.WithTimeout(context.Background(), policyStoreTimeout)
	defer cancel()

	return hsdb.GetPolicy(s.db.DB.WithContext(ctx))
}

// UpdatePolicy validates and stores pol.
func (s *State) UpdatePolicy(pol []byte) (*types.Policy, []change.Change, error) {
	return s.UpdatePolicyContext(context.Background(), pol)
}

func (s *State) UpdatePolicyContext(
	ctx context.Context,
	pol []byte,
) (*types.Policy, []change.Change, error) {
	return s.UpdatePolicyIf(ctx, pol, nil)
}

// UpdatePolicyTextIf also requires an object, as start-up and reload do.
func (s *State) UpdatePolicyTextIf(
	ctx context.Context,
	pol []byte,
	match func(PolicyDocument) bool,
) (*types.Policy, []change.Change, error) {
	err := ctx.Err()
	if err != nil {
		return nil, nil, err
	}

	prep, invalid := s.preparePolicyText(ctx, pol)

	return s.writePolicyIf(ctx, prep, invalid, match)
}

func (s *State) UpdatePolicyIf(
	ctx context.Context,
	pol []byte,
	match func(PolicyDocument) bool,
) (*types.Policy, []change.Change, error) {
	err := ctx.Err()
	if err != nil {
		return nil, nil, err
	}

	prep, invalid := s.PreparePolicy(ctx, pol)

	return s.writePolicyIf(ctx, prep, invalid, match)
}

// WritePolicyIf checks match against the document in force under the policy
// write lock and publishes only after the prepared policy has been stored.
func (s *State) WritePolicyIf(
	p *PreparedPolicy,
	match func(PolicyDocument) bool,
) (*types.Policy, []change.Change, error) {
	return s.WritePolicyIfContext(context.Background(), p, match)
}

func (s *State) WritePolicyIfContext(
	ctx context.Context,
	p *PreparedPolicy,
	match func(PolicyDocument) bool,
) (*types.Policy, []change.Change, error) {
	return s.writePolicyIf(ctx, p, nil, match)
}

func (s *State) writePolicyIf(
	ctx context.Context,
	p *PreparedPolicy,
	invalid error,
	match func(PolicyDocument) bool,
) (*types.Policy, []change.Change, error) {
	// Only a policy verdict needs to yield to a stale precondition.
	if invalid != nil && !errors.Is(invalid, ErrInvalidPolicy) {
		return nil, nil, invalid
	}

	err := ctx.Err()
	if err != nil {
		return nil, nil, err
	}

	stored, changed, derpChanged, err := s.writePolicyLocked(ctx, p, invalid, match)

	var changes []change.Change

	// As on SaaS, a write that changes nothing sends clients nothing.
	if changed {
		changes = append(changes, change.PolicyChange())
	}

	if derpChanged {
		changes = append(changes, change.DERPMap())
	}

	if err != nil {
		return nil, changes, err
	}

	return stored, changes, nil
}

// SetPreparePolicyHookForTesting runs hook as every policy is checked,
// before it is read; set it before the State is used concurrently.
func (s *State) SetPreparePolicyHookForTesting(hook func()) {
	s.preparePolicyHook = hook
}

// SetUpdatePolicyHookForTesting runs hook inside every policy write, under
// its lock, after its precondition passed and before it installs anything.
func (s *State) SetUpdatePolicyHookForTesting(hook func()) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	s.updatePolicyHook = hook
}

func (s *State) writePolicyLocked(
	ctx context.Context,
	p *PreparedPolicy,
	invalid error,
	match func(PolicyDocument) bool,
) (*types.Policy, bool, bool, error) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	err := ctx.Err()
	if err != nil {
		return nil, false, false, err
	}

	if match != nil && !match(*s.policyDoc.Load()) {
		return nil, false, false, ErrPolicyPrecondition
	}

	if invalid != nil {
		return nil, false, false, invalid
	}

	if s.updatePolicyHook != nil {
		s.updatePolicyHook()
	}

	// Checked against the users of now. Once stored the policy is
	// published unchecked, as if users changed just after: a stored row is
	// never refused, so readers of the row and a restart only ever see a
	// policy the write puts in force. Stored outside the graph's lock, so no node
	// write waits on the database; a failed store publishes nothing.
	err = p.p.ValidateUsers(s.Snapshot().Users())
	if err != nil {
		return nil, false, false, &InvalidPolicyError{
			Policy: p.data,
			Err:    err,
			retry:  true,
		}
	}

	stored, storePanic, err := s.storeLocked(ctx, p)
	if err != nil {
		if storePanic != nil {
			panic(storePanic)
		}

		return nil, false, false, err
	}

	// A publish that fails or panics puts the policy before back in the
	// row, so the row stays a policy that was in force. Graph.mu is free
	// here.
	published := false
	before := s.inForceText()

	defer func() {
		if !published {
			s.unstoreLocked(ctx, stored, before)
		}
	}()

	changed, derpChanged, err := s.commitPolicyLocked(p, false)
	if err == nil {
		published = true

		s.policyInForce(s.documentOf(p.data, stored.UpdatedAt), p, changed)
	}

	if storePanic != nil {
		panic(storePanic)
	}

	if err != nil {
		return nil, false, false, err
	}

	return stored, changed, derpChanged, nil
}

// storeLocked stores p, and on an error or a panic reads the row back to
// learn whether it landed all the same. A panic is returned, for the caller
// to raise once it is done.
func (s *State) storeLocked(
	ctx context.Context,
	p *PreparedPolicy,
) (*types.Policy, any, error) {
	deadline := time.Now().Add(policyPersistTimeout)

	persistCtx, cancel := context.WithDeadline(
		ctx,
		time.Now().Add(min(time.Until(deadline), policyStoreTimeout)),
	)
	defer cancel()

	var (
		stored     *types.Policy
		storePanic any
		err        error
	)

	func() {
		defer func() { storePanic = recover() }()

		stored, err = s.storePolicy(persistCtx, string(p.data))
	}()

	if storePanic == nil && err == nil {
		return stored, nil, nil
	}

	// A caller can cancel after the database commits. Read back through the
	// original deadline, independently of cancellation, before deciding.
	readCtx, stop := context.WithTimeout(
		context.WithoutCancel(ctx),
		min(time.Until(deadline), policyStoreTimeout),
	)
	defer stop()

	cause := err
	if storePanic != nil {
		cause = fmt.Errorf("%w: %v", errPolicyStorePanic, storePanic)
	}

	lost := stored

	stored, err = s.storedAfterError(readCtx, p.data, cause)
	if err != nil {
		if lost != nil && errors.Is(cause, hsdb.ErrCommitUnknown) {
			//nolint:contextcheck // it outlives the caller
			s.startLearner(func() { s.learnPolicy(lost.ID) })
		}

		return nil, storePanic, fmt.Errorf("storing policy: %w", err)
	}

	return stored, storePanic, nil
}

// unstoreLocked puts before, the policy in force, back where stored put
// another, or removes stored when none was kept. When that fails, what is
// kept is not known.
func (s *State) unstoreLocked(ctx context.Context, stored *types.Policy, before []byte) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), policyStoreTimeout)
	defer cancel()

	var err error
	if before == nil {
		err = s.db.DB.WithContext(ctx).Unscoped().Delete(&types.Policy{}, stored.ID).Error
	} else {
		_, err = s.storePolicy(ctx, string(before))
	}

	if err != nil {
		log.Error().
			Err(err).
			Msg("could not put back the stored policy after its publish failed")

		s.policyFacts.keptKnown = false
		s.settleWarnings()

		return
	}

	s.keptUnchecked(before)
}

// CheckPolicyIf answers what [State.UpdatePolicyTextIf] would answer for pol, and
// changes nothing. It takes no lock: match reads the policy in force as one
// value, and the write checks pol outside the lock too. Another write may
// change the answer of the real call a moment later.
func (s *State) CheckPolicyIf(
	ctx context.Context,
	pol []byte,
	match func(PolicyDocument) bool,
) error {
	if match != nil && !match(s.Policy()) {
		return ErrPolicyPrecondition
	}

	_, err := s.preparePolicyText(ctx, pol)

	return err
}
