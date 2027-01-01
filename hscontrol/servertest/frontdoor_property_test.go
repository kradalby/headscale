package servertest

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/dns/dnstest"
	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/testcapture"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
	"tailscale.com/control/controlclient"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
)

// The front-door property plays generated scenarios against a server
// through what its clients and its admin use: registration over Noise with
// a pre-auth key or an interactive login, the long poll, a client's map
// requests and logout, the v1 API, and a restart from the database. At
// every step's end, once nothing is pending, what each polling client
// assembled must be what a fresh session of its node is given, that must
// be what the reference grants the model's world, and what the server
// stored must be the model's, its rows its memory.
//
// The model takes the IDs and addresses registration hands out: a node it
// draws is renumbered and readdressed to what the server registered. A
// write the front door cannot make is left out of the model and counted:
// addresses moved after registration, a login of a user who cannot claim
// the node, a client that logged out reporting routes; and, outside the
// cases drawn patient, a client going away for good, which the server
// waits out for fifteen seconds. Users an identity provider makes, their
// renames and e-mails, and their logins' callbacks go through the State,
// as the OIDC handler makes them.

// fdQuietLimit bounds the wait for a quiet server: a session's end waits
// up to fifteen seconds for its node to come back before it disconnects.
const fdQuietLimit = time.Minute

// fdHang bounds a wait that only a hang outlasts, far past what a soak on
// a loaded host takes to answer.
const fdHang = 2 * time.Minute

// fdTooLate is how long an operation may take while the database has no fault: the server
// then has nothing to wait for. It is time of the bubble's clock, which stands still while
// anything runs or waits for I/O, so a crowded host adds none.
const fdTooLate = 5 * time.Second

// fdAsksOn is how long the server tries a logout again at least, of a device in doubt.
const fdAsksOn = 14 * time.Second

// How a node joins.
const (
	// joinKey: a pre-auth key of its user, or of its tags alone.
	joinKey = iota
	// joinEphemeral: an ephemeral pre-auth key.
	joinEphemeral
	// joinUserTaggedKey: a tagged pre-auth key a user made.
	joinUserTaggedKey
	// joinLogin: an interactive login, approved as `headscale auth
	// register` does, or at the identity provider.
	joinLogin
	// joinLoginTagged: an interactive login, then an admin tags the node.
	joinLoginTagged
	numJoins
)

var joinNames = [numJoins]string{
	"pre-auth key",
	"ephemeral key",
	"tagged key a user made",
	"login",
	"login, then tags",
}

// The steps the property draws besides the model's own.
const (
	stepWorld = iota
	stepBurst
	stepFlap
	stepRestartPoll
	stepClientRestart
	stepEndpoints
	stepRename
	stepLogout
	stepRelogin
	stepServerRestart
	stepOwnership
	stepIdentity
	stepRace
	stepClock
	stepRecords
	stepSecond
	stepSSHCheck
	stepOIDC
	stepEnd
	stepPass
	stepProfile
	stepNoise
	stepPolicyTests
	stepCredentials
	numSteps
)

// fdJudges are the parts of the property a slice names: what the server
// stored, what clients hold against a fresh session (and that they poll
// as the model says), against the reference, and across a restart.
var fdJudges = []string{"stored", "client", "reference", "restart", "api"}

var stepNames = [numSteps]string{
	"world",
	"burst",
	"flap",
	"poll restart",
	"client restart",
	"endpoints",
	"rename",
	"logout",
	"relogin",
	"server restart",
	"ownership",
	"identity",
	"race",
	"clock",
	"records",
	"second session",
	"ssh check",
	"oidc login",
	"end",
	"time passes",
	"another profile",
	"noise requests",
	"policy with tests",
	"credentials",
}

// fdNode is a model node's client and how it joined, which a login, a
// relogin and the stored judge need; its Key is "" after a login.
type fdNode struct {
	statemodel.Joined

	// unknownKey: a login took the node in a race and was told nothing, so
	// nobody knows the node key it has.
	unknownKey bool
	// madeKey: a login of this race took its node key, and the server made it one. A
	// read may show that one though a later login gave the node the key that the server
	// has now.
	madeKey bool
	// settles is the name that a login of this race without an answer gave it: the
	// server gives it one only when it has read that login ([frontDoor.settlesName]).
	settles string
	// bare is what the login in a browser that made it said of its host, until
	// its client sends a map request: a name and a system.
	bare *tailcfg.Hostinfo
	// called: a map request of its client arrived, and broke off before the
	// server took what it says.
	called bool
	// unheard: the address its client first came from was refused, as its device
	// was in doubt. That is only logged, and its next request brings it.
	unheard bool

	tc *TestClient
	// reusable: a single-use key is spent by the registration, and a login
	// with it under a new node key is refused. keyID is the key's ID.
	reusable bool
	keyID    string
	// keyMinted is when the case made its key: no node joined with it
	// before.
	keyMinted time.Time
	// keyEphemeral: its key makes ephemeral nodes, whatever the node is
	// now (a claim makes it permanent).
	keyEphemeral bool
	// keyTags are the tags its key carries.
	keyTags []int
	// asked are the tags its client asks for in every request (`tailscale set
	// --advertise-tags`), and so those of its last one.
	asked []int
	// loggedOut is set once its client logged out: it holds no node key.
	loggedOut bool
	// extras are further map sessions of the node this step opened: the
	// same device's keys, polling beside tc until the step or the case
	// ends them.
	extras []*TestClient
	// host is the hostname its client reports, fixed at its join: a
	// hostname changed outside a login is an open decision (PBT.md).
	// name is its MagicDNS label: the hostname's, numbered past the names
	// other nodes hold (CHANGELOG #3202), or the one an admin gave it.
	host, name string
	// life is what else the model holds of the node
	// ([frontDoor.Life]).
	life statemodel.Life
	// maps is how many maps counted, its client then, had been sent at the last
	// settle.
	maps    int
	counted *TestClient
	// mapped is whether its client ever sent a map request.
	mapped bool
	// contact is when the server was next at rest after its client was
	// last heard ([frontDoor.contacts]).
	contact time.Time
}

// fdArm is what last re-armed a node's collector timer, as far as the
// front door can tell: a session ending, a stream opening, or a register
// exchange (`hscontrol/poll.go`, `hscontrol/auth.go`), each seen at the
// first look after it. A login of another client under the node's own key
// counts at the login's own time ([loginOp.wakes]).
type fdArm struct {
	at      time.Time
	tc      *TestClient
	streams int
	regs    int
	live    bool
	key     key.NodePublic
}

// fdKey is an auth key the case made: by an OAuth token, its user (none
// for a tagged key), whether a node joined with it, and whether it was
// deleted, with its user or by an admin.
type fdKey struct {
	// makerGone: the user who made it was deleted, so it acts for nobody.
	makerGone bool

	token, reusable, used, gone bool
	preapproved                 bool
	user                        uint
	// maker is the user a login with it acts for, a tagged key's maker
	// too, 0 for none. secret and ephemeral are the key's, tags its tags.
	// expiry is what it was made to expire at, zero for never, anyExpiry
	// one the server chose; made and revoked when it was.
	maker         uint
	secret        string
	ephemeral     bool
	anyExpiry     bool
	tags          []int
	about         string
	expiry        time.Time
	made, revoked statemodel.Window
	// over is when an administrator had it expire, zero for never.
	over statemodel.Window
	// firstUse is when a race first used it; [frontDoor.firstUsed] has the rest.
	firstUse statemodel.Window
	// by owns the API key that made it, 0 for nobody.
	by uint
}

// valid reports whether k still lets a node join (v0 AuthKeyState
// valid): not deleted or revoked, and not a single-use key spent.
func (k *fdKey) valid() bool {
	return !k.gone && (k.reusable || !k.used) && !k.expired()
}

// erased reports whether no record of the key is left, as once its user is
// deleted: nothing tells whether it was used, and nothing goes by it.
func (k *fdKey) erased() bool { return k.gone && k.revoked.From.IsZero() }

// worksAt reports whether k, which an administrator had expire, let a login in that was
// sent at at and ended with err: a key works at the instant it expires, where a bubble's
// clock may stand, and then either answer is right.
func (k *fdKey) worksAt(at time.Time, err error) bool {
	return !k.over.From.IsZero() && !k.over.To.Before(at) &&
		(err == nil || !strings.Contains(err.Error(), "authkey expired"))
}

// expired reports whether k's own time is over.
func (k *fdKey) expired() bool {
	return !k.over.From.IsZero() || !k.expiry.IsZero() && k.expiry.Before(time.Now())
}

// fdKeys is a node's tunnel keys as its client last registered with.
type fdKeys struct {
	node  key.NodePublic
	disco key.DiscoPublic
}

// fdRun is what the cases of one run share.
type fdRun struct {
	steps int
	tally *fdTally
	// loopLine is where serveLongPoll waits between updates.
	loopLine int
	held     policymodel.HeldJudge
	// slice is the part of the property the run holds (fdJudges), and
	// outside counts the cases it dropped.
	slice   policymodel.Slice
	outside int
	// cells are the states and operations the run met.
	cells *fdCells
	// seen are the judges asked whether they look at every field.
	seen map[string]bool
}

// frontDoor is one case: a server, its clients, and the model of what
// they did.
type frontDoor struct {
	t   *rapid.T
	tb  *caseTB
	run *fdRun
	srv *TestServer

	apiKey string
	http   *http.Client

	capSources, chunks bool
	// patient cases disconnect clients for good, which the server waits
	// out for its reconnect grace; the others leave such edits out.
	patient bool
	// approval is whether the running server has each new device wait for
	// an administrator (node.device_approval); a restart may turn it.
	approval bool
	// byHand is set once an administrator registered a login by hand
	// (`headscale auth register`), which approves its device; the login's
	// caller takes it ([frontDoor.registeredByHand]).
	byHand bool
	// magicDNS names nodes in the tailnet's domain, so their names and the
	// DNS config reach every map.
	magicDNS bool
	// clock is whether the ephemeral inactivity timeout is drawn short
	// ([WithEphemeralTimeout]): an ephemeral node whose poll ends is
	// deleted that long after, unless its own connect cancels the timer.
	// The collector may then delete any ephemeral node sessionless that
	// long; [frontDoor.collect] takes what it deleted from the model.
	clock bool
	// idle is, for each node, the earliest its sessions can have ended:
	// when it was last seen in one, or the settle before it was first
	// seen without one; or when a client was told since that it is the
	// node ([loginOp.expected]).
	idle map[types.NodeID]time.Time
	// armed is, for each node, the latest its collector timer can have
	// been armed by what the front door saw of it; restarted is when the
	// server last came up, which arms every ephemeral node's timer.
	armed     map[types.NodeID]fdArm
	restarted time.Time
	// failedAt is when a write last failed.
	failedAt time.Time
	// keptAt is when a deletion by the collector last failed.
	keptAt time.Time
	// gone is when each node the model holds was first seen deleted.
	gone map[types.NodeID]time.Time
	// at is the step running, for what the clock's moves judge.
	at string

	w     policymodel.World
	nodes map[types.NodeID]*fdNode
	// new are the IDs of the nodes the server made that this model has not
	// ([frontDoor.orders]).
	new []types.NodeID
	// births are the nodes that the server stores, and firstRows those of the race.
	births    *fdBirths
	firstRows []types.Node
	// joined are those a login of an order made, on [frontDoor.explain]'s fork.
	joined []types.NodeID
	// untoldJoins are how many of them no client was told of.
	untoldJoins int
	// undecided is what another order that explains the race leaves otherwise.
	undecided string
	// did is what the logins of an order did, for the text of a failure.
	did []string
	// moved are the logins of an order that took a node key from another node.
	moved []*loginOp
	// steps are those of an order that count once it is the one that happened.
	steps []string
	// order says that this is a fork, on which an order is played, and crowded that
	// more than one operation is in it.
	order, crowded bool
	// asOf is when the operation at hand of an order was done: the server may take
	// long after a race to find out what is stored, and a key end meanwhile.
	asOf time.Time
	// raceKeys are the auth keys made for the logins of a race.
	raceKeys []*fdNode
	// goodKey has the key that is drawn next be good for every login.
	goodKey bool
	// inBrowser is who logs in next in a browser, nil for whoever is drawn, however.
	inBrowser *policymodel.User
	// restarts has the client that is drawn next to log in start again.
	restarts bool
	// raceUsers are the users its logins are of.
	raceUsers []policymodel.User
	// numbered are the IDs the server gave users the step at hand makes, by
	// the ID the step drew.
	numbered map[uint]uint
	// racers are the clients that may have spoken in the race an order is of,
	// each with how often it had registered before.
	racers map[*TestClient]int
	// goesOn: the server lost the answer to a COMMIT and did not start again since, so
	// that memory alone can be wrong.
	goesOn bool
	// passed counts the points of the server that its goroutines went on from.
	passed atomic.Int64
	// linkRefused has the next login left open ask for a tag that its user may not give.
	linkRefused bool
	// linksOver says of each login left open whether it was over after the race, as its
	// administrator reads it.
	linksOver map[*loginOp]bool
	// linksRefused is what the clients of those that were not are told as they ask, "" if
	// they wait.
	linksRefused map[*loginOp]string
	// linksHeard is what the clients were told that waited through the race for a login that
	// it finished.
	linksHeard map[*loginOp]loginAnswer
	// aim is the kind that the race drawn now aims at, "" for a free one, and deck what the
	// next can aim at ([frontDoor.card]).
	aim  string
	deck []int
	// opens is that the next race aims at something, whatever is drawn.
	opens bool
	// sureEphemeral is that the next join is an ephemeral one.
	sureEphemeral bool
	// endLost is a user whose end the race before this one lost at its COMMIT, or 0.
	endLost uint
	// userEndsLost are such ends of users with nodes since the server started.
	userEndsLost []*fdUserEnd
	// doubts is until when the server may not know yet what is stored of a device, and
	// untold when the nodes were last seen whose session ended with a server that did
	// not ([frontDoor.stopsUnsure]).
	doubts map[types.NodeID]time.Time
	untold map[types.NodeID]fdUntold
	// unsure are the operations without an answer since the server started.
	unsure []fdUnsure
	// keyless are the clients whose node lost its node key to a login of the race.
	keyless []*TestClient
	// outdated are the logins of the pairs whose SSH check was approved in the race
	// under another policy than it was asked under: the next connection asks again.
	outdated map[fdSSHPair]string
	// streamed are the clients that streamed before the race and did nothing in it, by
	// the node key of their stream.
	streamed map[*TestClient]key.NodePublic
	// onward are those of them whose node a login of its own gave to another client: the
	// stream goes on as that node, whoever has its key later (node-two-clients capture).
	onward map[*TestClient]types.NodeID
	// sure is when the server has read every device again whose COMMIT failed last.
	sure time.Time
	// lag is, of a model an order is played on, what memory may not show yet; beside are
	// the operations of the order, gave the names that nodes had before them, and chose
	// those that its logins gave them.
	lag    *fdLag
	beside []*op
	// reported are the reports of new clients in the order so far.
	reported []fdReported
	gave     []fdNamed
	chose    []fdNamed
	// stopped is, of the models of a race, that the server stopped at once after it, had
	// what it called its nodes until then, and meanwhile
	// that a login leaves what a report said while it was stored, and decides before its
	// user is renamed or a node of its device gets tags: renamed and retagged are those.
	stopped, meanwhile bool
	// heardFirst is a login that read its node after what came meanwhile.
	heardFirst *op
	renamed    []fdRenamed
	retagged   []fdRetagged
	had        map[types.NodeID]string
	// usersDid are the writes of users in races, and how each ended.
	usersDid []string
	// sat are the nodes that had a session open since the last settle, noted
	// when the server started again before the next.
	sat map[types.NodeID]bool
	// unsent is of an order: a node that has a node key no client sent, or "".
	unsent string
	// usersFrom is the lowest ID a user made in a race may have, in the models
	// of its orders; 0 outside one.
	usersFrom uint
	// waits are what clients asked for in a step before and a person has not
	// answered.
	waits []*fdWait
	// asksMade are the requests for a new node key, in turn ([frontDoor.asksForKeys]).
	asksMade *fdAsks
	// asksBefore is how many of them were made before the race at hand.
	asksBefore int
	// restedAt is the revision of the server at the last [frontDoor.quiet].
	restedAt uint64
	// gotKeys are the node keys that expiry off gave ([frontDoor.notesKey]).
	gotKeys *fdGotKeys
	// writer and reader are who can write and only read devices.
	writer, reader fdToken
	// finished are the logins that key expiry which was turned off finished, until their
	// clients are let in, and over those of an order that a person had answered.
	finished []fdLetIn
	over     []*loginOp
	// turnedOff are the writes of an order that turned a key expiry off which a login waits
	// for, and toldNo the logins that could not be finished so, until their clients hear it.
	turnedOff map[*op]fdTurnedOff
	toldNo    []fdToldNo
	// usedUp names the links that it finished, until the clients hear it.
	usedUp []string
	// breaks: the connections break in the race that is drawn.
	breaks bool
	// onlyIPv4: prefixes.v6 is not set.
	onlyIPv4 bool
	// forgetful: the case's database cannot tell how a transaction ended, as a
	// PostgreSQL that is away cannot.
	forgetful bool
	// faults are those of the race at hand, nil for none, and injected the same
	// while it runs, for the goroutines of the server.
	faults   *fdFaults
	injected atomic.Pointer[fdFaults]
	// killed: the server is stopping and the database takes no write any more. loses: what
	// memory alone had was lost at the last stop, or could be ([frontDoor.stops]).
	// losesDoubted is that it was of no more than heldAtStop, the nodes whose rows a write
	// without an answer held as it stopped. stopHow is the kind of that stop.
	killed       atomic.Bool
	loses        bool
	losesDoubted bool
	// outlastsStop is that a COMMIT on its way comes later than any wait for it with a
	// limit ends, and stopWaits is set once the last store of such a stop waited for a row
	// without one.
	outlastsStop, stopWaits atomic.Bool
	heldAtStop              map[types.NodeID]bool
	stopHow                 string
	// cut is that the search for an order of a race on this model came to its bound.
	cut bool
	// watch looks at a fork after each operation done to it.
	watch []func(*op)
	// spoke are the nodes whose clients were heard since the server was last
	// at rest, by a login or a map request.
	spokeMu sync.Mutex
	spoke   map[types.NodeID]bool
	// approvals are the SSH checks approved that may still stand, and
	// policyDoc the policy document the server last took.
	approvals map[fdSSHPair]fdApproval
	policyDoc string
	// policyWrites counts the changes of it.
	policyWrites int
	// policyStores counts every write of a policy that the server took, and policyTag is
	// the last policy read to write another on its condition.
	policyStores int
	policyTag    *fdPolicyTag
	// policyFile is where the policy is kept, "" for the database. Who edits it, or
	// starts a server that reads it, has policyTurn.
	policyFile string
	policyTurn chan struct{}
	// policyRace is when a policy write that changed the document ran in
	// the order being played; zero outside one.
	policyRace statemodel.Window
	elections  *policymodel.Elections
	// ended is when each node's last session ended, as far as the front
	// door can tell: between the settle before the step that took it
	// offline and the settle after; live is who the model had online
	// since the last settle, settled when: a session a step opens and
	// ends ends inside it. held is who it had online at that settle.
	ended      map[types.NodeID]statemodel.Window
	live, held map[types.NodeID]bool
	settled    time.Time
	// settling is set while a settled step is judged: the ledger is whole.
	settling bool
	// policyRelays is the derpMap of the policy the server holds, which the
	// model's document has not ([frontDoor.recordsStep] added it): the next
	// policy write, which PUTs the model's document, drops it again.
	policyRelays *tailcfg.DERPMap
	// given is what the server was last given beside its nodes.
	given serves
	// v2 is whether this case's admin writes go through the v2 API: an
	// OAuth client minted in process ([frontDoor.v2Token]), its writes
	// the property's v1 paths translated to ([frontDoor.translate2]).
	v2 bool
	// v2token is the case's v2 bearer, minted at the first translated
	// write.
	v2token fdToken
	// stores is where the server keeps its rows, whatever start it is at.
	stores types.DatabaseConfig
	// certs is the DNS provider node certificates publish challenges
	// through, served with MagicDNS; published is, for each node, the
	// names it published a challenge at.
	certs     *dnstest.Provider
	published map[types.NodeID]map[string]bool
	// idp is the case's identity provider, when it drew one: interactive
	// registrations go through its real callback.
	idp *MockIDP
	// oidcUsers are the users the callback created, by the subject claim
	// that made them.
	oidcUsers map[string]uint
	// oidcSubjects counts the subjects that logged in so, and provided is the
	// first such login of the race at hand.
	oidcSubjects int
	provided     *loginOp
	// verifiedOnly is oidc.require_verified_email, and tokenExpiry
	// oidc.use_expiry_from_token.
	verifiedOnly, tokenExpiry bool
	// admission is whom the server lets in of those the provider knows.
	admission fdAdmission
	// expires is node.expiry, zero for none; no case runs until one is due.
	expires time.Duration
	// unheld are the subnet routes a burst or a race left with no router
	// available: who held them last is history the election history
	// missed, so the routes go unjudged until a router can take them again.
	unheld map[netip.Prefix]bool

	// sent is when the last API request was sent, and keyExpiry the
	// expiry asked of the key it made; racing while a race runs, whose
	// order says what became of the nodes' lives.
	sent, keyExpiry time.Time
	// keyAbout is the description of the key being made.
	keyAbout string
	racing   bool
	// raced is set from there until an order explains the race, also while the
	// server recovers from a fault.
	raced bool
	// keyBy is who owns the API key that made it, 0 for nobody.
	keyBy uint
	// creds are the case's API keys and OAuth clients, nil before the first.
	creds *credCase
	// revisions are the nodes' v0 revisions as last read, and userMade
	// each user's creation time as first read.
	revisions map[types.NodeID]fdRevision
	userMade  map[uint]time.Time
	// reads are the nodes as a program read them, for a write that holds only if
	// they did not change.
	reads map[types.NodeID]fdSeen
	// profiles are what the identity provider says of each subject that
	// logged in, beside its name and e-mail.
	profiles map[string]fdProfile
	// configured is the DERP map the server starts with.
	configured *tailcfg.DERPMap
	// keys are the tunnel keys each node's client registered with, as
	// its entry must carry them on the wire ([policymodel.WireKeys]):
	// the level's own inputs, recorded at each registration and never
	// read back from the server.
	keys map[types.NodeID]fdKeys
	// whose has the node that the last answered login gave each node key to, also one that
	// is gone since ([frontDoor.sameNodes]).
	whose map[key.NodePublic]types.NodeID
	// firstUsed is each key's first use as first read, by its secret.
	firstUsed map[string]time.Time
	// authKeys is every auth key the case made, by its ID; tagTokens are the
	// bearers of the OAuth clients that give tags, by those they hold, each
	// minted as it first does.
	authKeys  map[string]*fdKey
	tagTokens map[string]*fdToken

	// stacks is reused by every quiet wait.
	stacks []byte

	// sched orders the case's concurrent steps.
	sched *policymodel.Schedule
	// between are the moments at which one operation of the race waits for another.
	between atomic.Pointer[[]*fdMoment]
	// looks is what the reads of the race come after, nil for nothing, and looked whether
	// they are over.
	looks  *op
	looked atomic.Bool
	// lastSweep is when the bubble's expiry sweep last ran ([frontDoor.sweep]).
	lastSweep time.Time
}

// TestRapidFrontDoorClientsFollowTheModel holds real control clients, driven
// with the server through its front doors by generated scenarios, to a
// fresh session, the reference and the model: see the top of this file.
func TestRapidFrontDoorClientsFollowTheModel(t *testing.T) {
	if testing.Short() {
		t.Skip("a server and real clients per case")
	}

	// Each case pins the options it draws on; the switches pin the rest off.
	t.Setenv(state.TestCapabilitySourcesEnv, "false")
	t.Setenv(state.TestFilterChunksEnv, "false")

	line, err := pollLoopLine()
	if err != nil {
		t.Fatalf("test sanity: %v", err)
	}

	slice, err := policymodel.SliceOf(fdJudges...)
	if err != nil {
		t.Fatal(err)
	}

	run := &fdRun{
		steps:    fdSteps(),
		tally:    newFDTally(),
		loopLine: line,
		slice:    slice,
		cells:    newFDCells(),
		seen:     map[string]bool{},
	}

	// A run that fails met states too.
	defer run.cells.end(t)

	fdDefaultChecks(t)

	rapid.Check(t, func(rt *rapid.T) {
		oidc := rapid.Bool().Draw(rt, "oidc")

		policymodel.ClockCase(t, func() { playFrontDoor(t, rt, run, oidc) })
	})

	// Rapid says OK too of a run that it ends early, near the time limit.
	t.Logf(
		"cases ran: %d of %s asked",
		run.tally.cases+run.outside,
		flag.Lookup("rapid.checks").Value,
	)
	t.Log(run.tally)
	t.Log(&run.held)

	if !run.slice.Whole() {
		t.Logf("slice: %v; %d cases outside it", run.slice, run.outside)

		return
	}

	// The cases that ran, not those asked for: rapid stops early near the time
	// limit. The race detector may halve the steps, so the floors are left to
	// runs without it.
	if run.tally.cases >= 1000 && !util.RaceEnabled {
		run.tally.require(t, &run.held)
	}
}

// fdChecks is how many cases a run makes that does not say: fewer than Rapid's default, as
// each is a server and real clients.
const fdChecks = 70

// fdDefaultChecks has the property of t make that many, unless the run says how many.
func fdDefaultChecks(t *testing.T) {
	t.Helper()

	// Rapid takes it as the default of its flag.
	_, asked := os.LookupEnv("RAPID_CHECKS")

	flag.Visit(func(f *flag.Flag) { asked = asked || f.Name == "rapid.checks" })

	if asked {
		return
	}

	// Set through its value, the flag does not count as given.
	checks := flag.Lookup("rapid.checks").Value
	before := checks.String()

	err := checks.Set(strconv.Itoa(fdChecks))
	if err != nil {
		t.Fatal(err)
	}

	// The properties after it keep theirs.
	t.Cleanup(func() { _ = checks.Set(before) })
}

// fdSteps is how many steps a case draws at most: a few at rapid's
// default, more with -rapid.steps. The race detector halves them, but not what is asked
// for: a seed is another case with other steps, and has to replay in either build.
func fdSteps() int {
	n, asked := 8, false

	if f := flag.Lookup("rapid.steps"); f != nil {
		v, err := strconv.Atoi(f.Value.String())
		if err == nil {
			n = max(1, v/4)
		}
	}

	flag.Visit(func(f *flag.Flag) { asked = asked || f.Name == "rapid.steps" })

	if util.RaceEnabled && !asked {
		n = max(1, n/2)
	}

	return n
}

// fdMaxNodes bounds the start world: every node is a real client.
const fdMaxNodes = 10

// fdSmallSteps is how many times the steps of another case a small one has: they
// cost less.
const fdSmallSteps = 4

//nolint:gocyclo // one case of every step, read top to bottom
func playFrontDoor(t *testing.T, rt *rapid.T, run *fdRun, oidc bool) {
	t.Helper()

	// A bubble starts at a whole second. The clock of a server does not, and the time that
	// a logout or a login by default gives must be cut like one that is asked for.
	<-time.After(789 * time.Nanosecond)

	tb := &caseTB{T: t, rt: rt}
	defer tb.end()

	ctx, cancel := context.WithCancel(context.Background())
	tb.ctx = ctx
	tb.Cleanup(cancel)

	opts := policymodel.DrawOptions(rt)
	fd := newFrontDoor(rt, tb, run, opts)

	start := policymodel.Worlds().Draw(rt, "start")

	// Races of a large world seldom meet on one device twice. A small case has a
	// device or two, and races alone.
	small := uniform(rt, 4, "a small world") == 0
	if small {
		fd.patient = true

		for _, n := range slices.Clone(start.Topology.Nodes[min(2, len(start.Topology.Nodes)):]) {
			start = start.Apply(policymodel.Leave{ID: n.ID})
		}
	}

	if !run.slice.Holds(policymodel.Scenario{Start: start}) {
		run.outside++

		return
	}

	fd.boot(opts, oidc)

	run.tally.cases++

	fd.begin(start)
	fd.settle("the start")

	weights := drawStepSwarm(rt)

	// A short clock's case is where the collector acts: it leans on the
	// steps that change a node's lifetime (claims, logins with a key) and
	// that end its sessions.
	if fd.clock {
		weights[stepOwnership] *= 3
		weights[stepEnd] *= 3
	}

	// The oidc step logs in through the identity provider, which only an
	// OIDC case has; elsewhere it does nothing.
	if oidc {
		weights[stepOIDC] *= 4
	} else {
		weights[stepOIDC] = 0
	}

	steps := uniform(rt, run.steps+1, "steps")

	if small {
		race := weights[stepRace]
		clear(weights[:])
		weights[stepRace] = max(race, 1)
		steps *= fdSmallSteps
	}

	// Some cases have hardly a race, and else a short run may miss what few cases aim at.
	opens := 0
	if rapid.Bool().Draw(rt, "it begins with what it aims at") {
		opens = 3
	}

	for i := range steps {
		at := fmt.Sprintf("step %d", i+1)
		fd.at = at

		kind := stepRace

		if fd.opens = i < opens; !fd.opens {
			kind = drawStep(rt, weights)
		}

		switch kind {
		case stepWorld:
			fd.model()
			fd.world(at, policymodel.Steps(fd.w).Draw(rt, "edits"))
		case stepBurst:
			fd.burst(at, rapid.IntRange(2, 4).Draw(rt, "burst"))
		case stepFlap:
			fd.weather(at, stepFlap)
		case stepRestartPoll:
			fd.weather(at, stepRestartPoll)
		case stepClientRestart:
			fd.weather(at, stepClientRestart)
		case stepEndpoints:
			fd.weather(at, stepEndpoints)
		case stepRename:
			fd.rename(at)
		case stepLogout:
			fd.logout(at)
		case stepRelogin:
			fd.relogin(at)
		case stepServerRestart:
			fd.restart(at, uniform(rt, 3, "turn device approval") == 0)

			if fd.creds != nil {
				fd.creds.judge()
			}
		case stepOwnership:
			fd.ownership(at)
		case stepIdentity:
			fd.identity(at)
		case stepRace:
			fd.race(at)
		case stepClock:
			fd.clockStep(at)
		case stepRecords:
			fd.recordsStep(at)
		case stepSecond:
			fd.sessionsStep(at)
		case stepSSHCheck:
			fd.sshCheckStep(at)
		case stepOIDC:
			fd.oidcStep(at)
		case stepEnd:
			fd.endStep(at)
		case stepPass:
			fd.passStep()
		case stepProfile:
			fd.profileStep(at)
		case stepNoise:
			fd.noiseStep(at)
		case stepPolicyTests:
			fd.policyTestsStep(at)
		case stepCredentials:
			fd.credentialsStep()
		}

		fd.settle(at)
		fd.triesTags()
		fd.triesPolicyTag(at)
		fd.givesTagsAgain(at)
	}

	// A short clock's case ends past its timeout and the reconnect grace
	// before it, so every ephemeral node whose sessions ended meets the
	// collector, and must be gone, whatever else the case drew.
	if fd.clock {
		fd.at = "the last start"
		fd.lastStart("the last start")
		fd.settle("the last start")

		fd.at = "the timeout"

		for range int((fdClock+fdGrace)/time.Second) + 4 {
			time.Sleep(time.Second) //nolint:forbidigo // the bubble's clock
			fd.model()
		}

		fd.settle("the timeout")
	}

	// The v2 key-renewal write, once per case of the v2 form, so its
	// reach never rests on a case drawing a renewal besides.
	if fd.v2 {
		fd.at = "the v2 renewal"
		fd.v2Renew("the v2 renewal")
		fd.settle("the v2 renewal")
	}
}

// newFrontDoor draws the setup of a case.
func newFrontDoor(
	rt *rapid.T,
	tb *caseTB,
	run *fdRun,
	opts policymodel.Options,
) *frontDoor {
	fd := &frontDoor{
		t: rt, tb: tb, run: run,
		capSources: opts.CapabilitySources,
		chunks:     opts.FilterChunks,
		v2:         rapid.Bool().Draw(rt, "v2-api"),
		patient:    rapid.IntRange(0, 2).Draw(rt, "patient") > 0,
		magicDNS:   opts.MagicDNS,
		approval:   rapid.Bool().Draw(rt, "device-approval"),
		// The ephemeral inactivity clock, drawn short in a third of the
		// cases in a bubble, whose clock waits it out for free, is what
		// the clock step runs ([WithEphemeralTimeout]); the rest pin it
		// where no timer can fire inside a case.
		clock:     rapid.IntRange(0, 2).Draw(rt, "ephemeral-clock") == 0,
		at:        "the start",
		gone:      map[types.NodeID]time.Time{},
		idle:      map[types.NodeID]time.Time{},
		armed:     map[types.NodeID]fdArm{},
		settled:   time.Now(),
		nodes:     map[types.NodeID]*fdNode{},
		elections: policymodel.NewElections(),
		births:    &fdBirths{},
		ended:     map[types.NodeID]statemodel.Window{},
		doubts:    map[types.NodeID]time.Time{},
		untold:    map[types.NodeID]fdUntold{},
		live:      map[types.NodeID]bool{},
		held:      map[types.NodeID]bool{},
		unheld:    map[netip.Prefix]bool{},
		keys:      map[types.NodeID]fdKeys{},
		firstUsed: map[string]time.Time{},
		authKeys:  map[string]*fdKey{},
		spoke:     map[types.NodeID]bool{},
		revisions: map[types.NodeID]fdRevision{},
		reads:     map[types.NodeID]fdSeen{},
		userMade:  map[uint]time.Time{},
		numbered:  map[uint]uint{},
		tagTokens: map[string]*fdToken{},
		profiles:  map[string]fdProfile{},
		stacks:    make([]byte, 1<<20),
		// The goroutines of the server read them from its start on.
		asksMade: &fdAsks{},
		gotKeys:  &fdGotKeys{},
	}

	// A short clock's case waits the grace out for free, and a session
	// that ends for good is how a live ephemeral node reaches its collector.
	fd.patient = fd.patient || fd.clock

	return fd
}

// boot starts the server of the case and makes its first API key.
func (fd *frontDoor) boot(opts policymodel.Options, oidc bool, more ...ServerOption) {
	fd.srv = NewServer(fd.tb, append(fd.serverOptions(opts, oidc), more...)...)
	fd.stores = fd.srv.cfg.Database
	fd.listen()
	fd.asksForKeys()
	fd.http = &http.Client{
		Transport: &http.Transport{
			DialContext:       fd.srv.MemNet().Dial,
			DisableKeepAlives: true,
		},
	}

	key, _, err := fd.srv.State().CreateAPIKey(nil)
	if err != nil {
		fd.t.Fatalf("API key: %v", err)
	}

	fd.apiKey = key
	fd.configured = fd.srv.State().DERPMap().AsStruct()
	fd.given = serves{relays: fd.configured}
}

// fdStepWeights is how often a case draws each step as usual. A step
// that needs a node in some state (logged out, raced, sessionless) or a
// rule the policy rarely holds (an SSH check) weighs more than its share
// of the alphabet, so a case meets that state at all.
var fdStepWeights = [numSteps]int{
	stepWorld:         8,
	stepBurst:         3,
	stepFlap:          2,
	stepRestartPoll:   1,
	stepClientRestart: 1,
	stepEndpoints:     1,
	stepRename:        1,
	stepLogout:        3,
	stepRelogin:       2,
	stepServerRestart: 3,
	stepOwnership:     4,
	stepIdentity:      3,
	stepRace:          20,
	stepClock:         1,
	stepRecords:       5,
	stepSecond:        1,
	stepSSHCheck:      4,
	stepOIDC:          1,
	stepEnd:           2,
	stepPass:          1,
	stepProfile:       4,
	stepNoise:         6,
	stepPolicyTests:   2,
	stepCredentials:   5,
}

// drawStepSwarm weighs one case's steps (swarm testing): each as usual,
// often or rarely. A flat draw meets two rare steps on one node once in
// thousands of cases; a case leaning on both meets them in a few dozen,
// and the cases leaning elsewhere leave room for the rest. Usual when
// shrunk.
func drawStepSwarm(t *rapid.T) [numSteps]int {
	var w [numSteps]int

	for k, base := range fdStepWeights {
		switch rapid.IntRange(0, 2).Draw(t, "step-swarm") {
		case 0:
			w[k] = 3 * base
		case 1:
			w[k] = 12 * base
		default:
			w[k] = base
		}
	}

	return w
}

// drawStep draws a step kind by the case's weights.
func drawStep(t *rapid.T, w [numSteps]int) int {
	total := 0
	for _, x := range w {
		total += x
	}

	v := uniform(t, total, "kind")

	for k, x := range w {
		if v < x {
			return k
		}

		v -= x
	}

	panic("unreachable")
}

// uniform draws from [0, n) evenly, 0 when shrunk. Rapid's integers lean
// to short bit lengths, so a plain range draw weighs a choice by its place
// in a list, the first ones several times the rest.
func uniform(t *rapid.T, n int, label string) int {
	v := 0

	for range 16 {
		v <<= 1
		if rapid.Bool().Draw(t, label) {
			v |= 1
		}
	}

	return v % n
}

// fdLate is a COMMIT that is on its way when its connection breaks, and arrives
// after so many points of the race, or once it is over.
type fdLate struct {
	points          atomic.Int64
	arrives, landed chan struct{}
	arrive          func()
	arrived         atomic.Bool
	// afterStart has it still be on its way when the server stops, and arrive only
	// once another has started, or waits for it ([frontDoor.startsAgain]).
	afterStart bool
	// ofLogin has only the statements of logins count as points.
	ofLogin bool
	// over is the turn by which it was done, 0 before.
	over atomic.Int64
	// outlasts is how many reads that wait for what it holds give up before it arrives.
	outlasts atomic.Int64
}

// limit is what becomes of a wait for what it holds, which the server bounds by the real
// clock ([statemodel.Points]): the wait gives up at once, or the COMMIT comes first.
func (l *fdLate) limit() error {
	if !l.arrived.Load() && l.outlasts.Load() > 0 && l.outlasts.Add(-1) >= 0 {
		return statemodel.ErrLimitEnds
	}

	return statemodel.ErrNoLimit
}

func newFDLate(points int) *fdLate {
	l := &fdLate{arrives: make(chan struct{}), landed: make(chan struct{})}
	l.points.Store(int64(points))
	l.arrive = sync.OnceFunc(func() {
		l.arrived.Store(true)
		close(l.arrives)
	})

	return l
}

// waitsForOpen reports whether a statement waits in cfg's database for a lock of a
// transaction that does nothing: PostgreSQL says so, SQLite does not.
func waitsForOpen(tb testing.TB, cfg types.DatabaseConfig) bool {
	tb.Helper()

	return cfg.Type == types.DatabasePostgres && asksDatabase[bool](tb, cfg, `
		SELECT EXISTS (SELECT 1 FROM pg_stat_activity w
		JOIN pg_stat_activity h ON h.pid = ANY (pg_blocking_pids(w.pid))
		WHERE w.datname = current_database() AND h.state = 'idle in transaction')`)
}

// lastStoreWaits reports whether a server that stops, and stores what is behind, waits in
// cfg's database for the row of a node that another has. A session that ends before that
// waits for its row as long as any write does.
func lastStoreWaits(tb testing.TB, cfg types.DatabaseConfig) bool {
	tb.Helper()

	return storesLast() && asksDatabase[bool](tb, cfg, `
		SELECT EXISTS (SELECT 1 FROM pg_stat_activity
		WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0
		AND query LIKE 'UPDATE "nodes" SET "machine_key"%')`)
}

// storesLast reports whether a server that stops stores what is behind.
func storesLast() bool {
	stacks := make([]byte, 1<<23)

	return bytes.Contains(
		stacks[:runtime.Stack(stacks, true)],
		[]byte("(*State).storeLast("),
	)
}

// asksDatabase is the one value that query gives on a connection of its own to cfg's
// PostgreSQL.
func asksDatabase[T any](tb testing.TB, cfg types.DatabaseConfig, query string) T {
	tb.Helper()

	pg := cfg.Postgres
	at := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(pg.User, string(pg.Pass)),
		Host:     net.JoinHostPort(pg.Host, strconv.Itoa(pg.Port)),
		Path:     pg.Name,
		RawQuery: "sslmode=disable",
	}

	db, err := sql.Open("pgx", at.String())
	if err != nil {
		tb.Fatalf("asking who waits: %v", err)
	}
	defer db.Close()

	var got T

	err = db.QueryRowContext(context.Background(), query).Scan(&got)
	if err != nil {
		tb.Fatalf("asking who waits: %v", err)
	}

	return got
}

// fdStoresRow is the point at which the server turns to a row that lacks what memory has:
// to several in an order of its own, which no seed keeps ([replayed]).
const fdStoresRow = "state: snapshot, for a row to store"

// storesRow reports whether the server is there. Snapshots are many, so it reads only the
// next callers.
func storesRow() bool {
	var callers [6]uintptr

	frames := runtime.CallersFrames(callers[:runtime.Callers(1, callers[:])])

	for {
		f, more := frames.Next()
		if strings.HasSuffix(f.Function, ").tryStoreRows") {
			return true
		}

		if !more {
			return false
		}
	}
}

// yield is the schedule's, but for what a race has come at that moment.
func (fd *frontDoor) yield(point string) {
	held := point
	if point == "state: snapshot" && storesRow() {
		held = fdStoresRow
	}

	fd.sched.Yield(held)
	fd.passed.Add(1)
	fd.notesKey(point)

	between := fd.between.Load()
	if between == nil {
		return
	}

	for _, m := range *between {
		if m.here(point) {
			m.reached.Store(m.comes())
		}
	}
}

// drawLateInLogin is [frontDoor.drawLate], mostly of one that arrives once a login has read
// its key, and before it writes.
func (fd *frontDoor) drawLateInLogin() *fdLate {
	if uniform(fd.t, 4, "it arrives at any time") == 0 {
		return fd.drawLate()
	}

	l := newFDLate(2 + uniform(fd.t, 2, "after points"))
	l.ofLogin = true
	fd.tb.Cleanup(l.arrive)

	return l
}

// drawLate has the COMMIT without an answer arrive late, or not.
func (fd *frontDoor) drawLate() *fdLate {
	if !rapid.Bool().Draw(fd.t, "it arrives late") {
		return nil
	}

	ofLogin := rapid.Bool().Draw(fd.t, "points of logins")

	among := 12
	if ofLogin {
		among = 4
	}

	l := newFDLate(1 + uniform(fd.t, among, "after points"))
	// What waits for it would keep a case that fails from saying why.
	fd.tb.Cleanup(l.arrive)

	l.ofLogin = ofLogin

	if rapid.Bool().Draw(fd.t, "it arrives after the next start") {
		l.waitForStart()
	}

	fd.drawOutlasts(l)

	return l
}

// drawLateForStart is [frontDoor.drawLate], mostly of one that arrives after the next
// start: what every start reads and no device waits for.
func (fd *frontDoor) drawLateForStart() *fdLate {
	if uniform(fd.t, 4, "it arrives at any time") == 0 {
		return fd.drawLate()
	}

	l := newFDLate(0)
	l.waitForStart()
	fd.drawOutlasts(l)
	fd.tb.Cleanup(l.arrive)

	return l
}

// drawOutlasts has few or all of those that wait for what l holds give up first.
func (fd *frontDoor) drawOutlasts(l *fdLate) {
	tries := []int64{0, 0, 1, 3, math.MaxInt64}
	l.outlasts.Store(tries[uniform(fd.t, len(tries), "waits that it outlasts")])
}

// outlastsAll reports whether every wait with a limit gives up before l arrives.
func (l *fdLate) outlastsAll() bool { return l.outlasts.Load() > math.MaxInt64/2 }

func (l *fdLate) waitForStart() {
	l.afterStart = true
	l.points.Store(math.MaxInt64)
}

// fdFaults are the faults drawn for a race, and what became of them. The server
// writes at any time, so what is drawn never changes, and the rest is atomic.
//
// fails has the writes-th write or COMMIT of the race fail, which the database says
// and any may do; failsNodes counts only the updates of nodes, and servedFirst those of
// them that memory serves already ([fdServedFirst]). loses has the race lose the answer
// to the answers-th COMMIT, after the write that failed if both are drawn, and late, not
// nil, has that COMMIT arrive after its connection broke.
//
// reads has the reads-th read of the race fail alone, one of a request or of the server's
// own: what was stored before it stands, whatever the request answers. With readBack it is
// counted from the first write that was stored, wrote, on: one that asks what became of it.
// With readOfLogin it is counted among those of logins, and with readAfter from another
// fault on.
//
// doubt has it be a login's, and the server's own question what is stored get no
// answer until the race is over: then its device stays in doubt while meets, what
// the login depended on, change.
type fdFaults struct {
	fails, loses, failsNodes bool
	servedFirst, doubt       bool
	// stops: the server stops at once after the race.
	stops bool
	// in is the call in which the COMMIT is that gets no answer, or that the database
	// refuses, "" for any. Where it does both, it is the call of the one unanswered.
	in    string
	meets []string
	// stores, if set, is told that the row of a node is about to be written.
	stores func()
	late   *fdLate

	// more is how many more of the same fail after it.
	writes, answers, more, reads atomic.Int64
	readBack, readOfLogin        bool
	readAfter                    bool
	// readIn is the call in which the read is, "" for any.
	readIn string
	wrote  atomic.Bool
	// met is set once either happened, and noAnswer once the answer was lost.
	met, noAnswer atomic.Bool
	// unread is set once a read failed: a GET may fail then too.
	unread, unreadOfLogin atomic.Bool

	// unsaid is set once a COMMIT failed, refused or unanswered: the server cannot
	// tell the two apart, and holds the device in doubt after either.
	unsaid atomic.Bool
	// failed is when the write failed, 0 for none. onlyLogged: it is one the server
	// only logs, and the next write of the node stores it (DECISIONS.md, "What is
	// durable is served").
	failed     atomic.Int64
	onlyLogged atomic.Bool
	// kept is when a deletion by the collector failed, 0 for none.
	kept atomic.Int64
	// joined: the COMMIT unanswered was of a new node.
	joined atomic.Bool

	// known is the turn at which the server had learned what became of the COMMIT that got
	// no answer, 0 before or if nobody can tell ([fdFaults.learns]).
	known atomic.Int64
	// underWay are the requests that have no answer yet, and may those of them, as the
	// COMMIT got none, that can be the one which wrote it; own says that none is.
	underWay, may map[*op]bool
	own           bool

	// turn counts the race's requests and answers; struck are the writes that failed
	// and the COMMITs unanswered.
	turn   *atomic.Int64
	mu     sync.Mutex
	struck []fdStrike
}

// fdStrike is a statement that a fault met: when, by [fdFaults].turn, and whose. api
// says that it was of a request to the API, and request that it was of any. refused
// says that the database refused it, not that its COMMIT got no answer, and served that
// it was the row of a change that memory serves already, by design ([fdServedFirst]).
type fdStrike struct {
	turn         int64
	api, request bool

	refused, served bool
	// read says that it was a read: what was written before it may be stored.
	read bool
	// commit says that it was a COMMIT that was refused, which the server cannot know.
	commit bool
	// finishes says that it was of the login that expiry off finishes ([op.next]).
	finishes bool
	// under are the operations under way then, one of which met it.
	under map[*op]bool
}

// fdServedFirst are the writes of a node that memory has first: the one kind that may
// leave something of itself once it is refused (DECISIONS.md, "What is durable is
// served"). A login that makes a node stores the name it settled on so, once it is
// made. Everything else is stored first, and refused it leaves nothing.
var fdServedFirst = []string{
	"(*State).writeRowLocked(", "(*HSDatabase).NodeSetKeyExpiry(",
}

// strikes notes that the statement under way on this goroutine meets a fault.
func (f *fdFaults) strikes(s fdStrike) {
	stack := string(debug.Stack())
	api := strings.Contains(stack, "/hscontrol/api/")

	f.mu.Lock()
	defer f.mu.Unlock()

	s.turn = f.turn.Add(1)
	s.api, s.request = api, api || strings.Contains(stack, ".ServeHTTP(")
	s.finishes = strings.Contains(stack, "(*State).finishWaitingLogin(")
	s.served = slices.ContainsFunc(
		fdServedFirst,
		func(call string) bool { return strings.Contains(stack, call) },
	)
	s.under = maps.Clone(f.underWay)
	f.struck = append(f.struck, s)

	if !s.read && !s.refused {
		f.may, f.own = maps.Clone(f.underWay), !s.request
	}
}

// fdWrites reports whether point is of a write.
func fdWrites(point string) bool {
	kind, _, _ := strings.Cut(point, " ")

	return slices.Contains([]string{"create", "update", "delete", "commit"}, kind)
}

// readPoint reports whether point is of a read.
func readPoint(point string) bool {
	kind, _, _ := strings.Cut(point, " ")

	return kind == "query" || kind == "row"
}

// spares reports whether the write point is not the one to fail, the first that fails or
// one more.
func (f *fdFaults) spares(point string, first bool) bool {
	return !fdWrites(point) || f.failsNodes && point != "update nodes" ||
		f.in != "" && !f.loses && (point != "commit" || !inCall(f.in)) ||
		f.servedFirst && !inCall(fdServedFirst[0]) ||
		first && f.writes.Add(-1) != 0 || !first && f.more.Add(-1) < 0
}

// failsRead reports whether point is of the read of the race that is drawn to fail. The
// question what became of a COMMIT is asked again on the bubble's clock, which stands still
// while another request waits for the lock of the login that asks.
func (f *fdFaults) failsRead(point string) bool {
	if f.readBack && point == "committed" && !bestEffort() {
		f.wrote.Store(true)
	}

	if !readPoint(point) || f.readBack && !f.wrote.Load() ||
		f.readIn != "" && !inCall(f.readIn) ||
		f.readOfLogin && !loginCall() ||
		f.readAfter && (!f.met.Load() || inCall("hscontrol/db.committed(")) ||
		f.reads.Add(-1) != 0 {
		return false
	}

	f.unreadOfLogin.Store(loginCall())

	f.fell()
	f.strikes(fdStrike{read: true})
	f.unread.Store(true)
	f.met.Store(true)

	return true
}

// lateArrives has the COMMIT that is on its way arrive at the point drawn for it. The
// statement there waits until it is done: beside it, the clock of the database would
// decide whether the statement sees it, and no seed could repeat that.
func (f *fdFaults) lateArrives() {
	if f.late == nil || !f.noAnswer.Load() || f.late.ofLogin && !loginCall() ||
		f.late.points.Add(-1) != 0 {
		return
	}

	f.late.arrive()
	<-f.late.landed
}

// staysUnknown reports whether the server asks now what became of a COMMIT, and is to hear
// nothing until the race is over.
func (f *fdFaults) staysUnknown() bool {
	return f.doubt && (f.noAnswer.Load() || f.unsaid.Load()) && inCall(").untilAnswered(")
}

// fault fails the write of the race that is drawn to fail, or the COMMIT whose
// answer is lost. The server's own writes come here too, also once the race is over:
// it reads nothing else of the test.
func (fd *frontDoor) fault(point string) error {
	if fd.killed.Load() && fdWrites(point) {
		return fmt.Errorf("%w: %s", errWriteFails, point)
	}

	if point == "limit" && fd.outlastsStop.Load() && storesLast() {
		// Else who asks for the row again and who stores the others of the device meet at
		// each try, as neither takes time.
		if !inCall("(*State).storeBehind(") {
			time.Sleep(fdRowWait) //nolint:forbidigo // the bubble's clock
		}

		return statemodel.ErrLimitEnds
	}

	f := fd.injected.Load()
	if f == nil {
		return nil
	}

	if f.staysUnknown() {
		return errNoAnswerYet
	}

	if point == "limit" {
		if f.late == nil || !fd.sched.On() {
			return nil
		}

		return f.late.limit()
	}

	if f.failsRead(point) {
		return fmt.Errorf("%w: %s", errReadFails, point)
	}

	if f.stores != nil && point == "update nodes" {
		f.stores()
	}

	at := "committed"
	if f.late != nil {
		at = "commit"
	}

	first := !f.met.Load()
	refuses := f.fails && (first || f.more.Load() > 0) && !f.spares(point, first)

	if refuses {
		if bestEffort() {
			f.onlyLogged.Store(true)
		}

		f.fell()
		f.strikes(fdStrike{refused: true, commit: point == "commit"})
		f.unsaid.Store(point == "commit")
		f.met.Store(true)

		return fmt.Errorf("%w: %s", errWriteFails, point)
	}

	// The answer that is lost is one after the write that failed.
	if f.fails && (first || !f.loses) {
		return nil
	}

	f.lateArrives()

	if point != at || !inCall(f.in) ||
		f.answers.Add(-1) != 0 {
		return nil
	}

	f.joined.Store(inCall("(*State).createAndSaveNewNode"))
	f.strikes(fdStrike{})
	f.noAnswer.Store(true)
	f.unsaid.Store(true)
	f.met.Store(true)

	if f.late != nil {
		go func() {
			<-f.late.landed
			f.late.over.Store(f.turn.Load())
		}()

		return &statemodel.LateCommitError{
			Err: errCommitAnswer, Arrives: f.late.arrives, Landed: f.late.landed,
		}
	}

	return errCommitAnswer
}

// fell notes when what is under way failed.
func (f *fdFaults) fell() {
	now := time.Now().UnixNano()
	f.failed.Store(now)

	if inCall("(*Headscale).collectEphemeral(") {
		f.kept.Store(now)
	}
}

// lastKept is when a deletion by the collector last failed, zero for never: its timer then
// runs for the whole timeout again.
func (fd *frontDoor) lastKept() time.Time {
	if f := fd.faults; f != nil && f.kept.Load() != 0 {
		return time.Unix(0, f.kept.Load())
	}

	return fd.keptAt
}

// lastFailure is when a write of a race last failed, zero for never.
func (fd *frontDoor) lastFailure() time.Time {
	if f := fd.faults; f != nil && f.failed.Load() != 0 {
		return time.Unix(0, f.failed.Load())
	}

	return fd.failedAt
}

// bestEffort reports whether the write under way is one that the server only logs
// if it fails, and nobody waits for: when a session ended, and from where a client
// comes.
func bestEffort() bool {
	return inCall("(*State).Disconnect(") || inCall("recordLastControlAddress(")
}

// loginCall reports whether a login is under way on this goroutine: a client's
// request for one, or the answer of who approves it.
func loginCall() bool {
	return inCall("(*Headscale).handleRegister(") ||
		inCall("(*State).HandleNodeFromAuthPathBy(")
}

// inCall reports whether call is under way on this goroutine: a whole name with the bracket
// of its arguments, or a part of one.
func inCall(call string) bool {
	// A printed stack costs many times as much, and the judge reads the state often.
	pcs := make([]uintptr, 64)

	n := runtime.Callers(2, pcs)
	for n == len(pcs) {
		pcs = make([]uintptr, 2*len(pcs))
		n = runtime.Callers(2, pcs)
	}

	name, whole := strings.CutSuffix(call, "(")
	frames := runtime.CallersFrames(pcs[:n])

	for {
		f, more := frames.Next()
		if whole && strings.HasSuffix(f.Function, name) ||
			!whole && strings.Contains(f.Function, name) {
			return true
		}

		if !more {
			return false
		}
	}
}

func TestInCallNamesWhatIsUnderWay(t *testing.T) {
	var deep func(calls int) []bool

	deep = func(calls int) []bool {
		if calls > 0 {
			return deep(calls - 1)
		}

		return []bool{
			inCall("servertest.TestInCallNamesWhatIsUnderWay("),
			inCall("TestInCallNames"),
			inCall("TestInCallNames("),
			inCall("servertest.TestAnother("),
		}
	}

	// More calls than it reads at first.
	assert.Equal(t, []bool{true, true, false, false}, deep(200))
}

// serverOptions builds the server a case runs: the options drawn, and
// either the mock IdP or the schedule every database statement yields to.
func (fd *frontDoor) serverOptions(opts policymodel.Options, oidc bool) []ServerOption {
	fd.sched = policymodel.NewSchedule(fd.t)
	// A statement can wait for a row of a COMMIT that is still on its way.
	fd.sched.Stuck = func() {
		if f := fd.faults; f != nil && f.late != nil && f.met.Load() {
			if fd.outlastsStop.Load() && lastStoreWaits(fd.tb, fd.stores) {
				fd.stopWaits.Store(true)
			}

			f.late.arrive()
		}
	}
	// A start waits for it no longer than its limit.
	fd.sched.Blocked = func() bool {
		f := fd.faults

		return f != nil && f.late != nil && f.met.Load() && !f.late.arrived.Load() &&
			waitsForOpen(fd.tb, fd.stores)
	}
	if testDatabase != nil {
		fd.sched.Waiting = func() int {
			return asksDatabase[int](fd.tb, fd.stores, `SELECT count(*)
				FROM pg_stat_activity WHERE datname = current_database()
				AND cardinality(pg_blocking_pids(pid)) > 0`)
		}
	}

	fd.tb.Cleanup(util.SetYield(fd.yield))

	fd.forgetful = testDatabase != nil && uniform(fd.t, 3, "a reliable database") > 0

	srvOpts := []ServerOption{
		WithEphemeralTimeout(time.Hour),
		WithBatchDelay(opts.BatchDelay),
		ForSynctest(),
		// Every database statement is a point of the schedule, as every
		// read of the world is.
		OnBoot(func(tb testing.TB, s *state.State) {
			tb.Helper()

			fd.killed.Store(false)

			if fd.forgetful {
				delete(s.DB().DB.Plugins, "headscale:commit-status")
			}

			err := statemodel.Points(s, func(point string) error {
				util.Yield("db: " + point)

				return fd.fault(point)
			}, fd.sched.Freed)
			if err != nil {
				tb.Fatalf("points: %v", err)
			}

			err = statemodel.Births(s, fd.births.add)
			if err != nil {
				tb.Fatalf("births: %v", err)
			}
		}),
	}

	fd.expires = rapid.SampledFrom([]time.Duration{0, 180 * 24 * time.Hour}).
		Draw(fd.t, "node.expiry")
	srvOpts = append(srvOpts, WithNodeExpiry(fd.expires))

	fd.idp, fd.oidcUsers = nil, map[string]uint{}

	if oidc {
		fd.idp = NewMockIDP()
		fd.tb.Cleanup(fd.idp.Close)

		fd.verifiedOnly = rapid.Bool().Draw(fd.t, "oidc-require-verified-email")
		fd.tokenExpiry = rapid.Bool().Draw(fd.t, "oidc-use-expiry-from-token")
		fd.admission = drawAdmission(fd.t)

		srvOpts = append(srvOpts, WithOIDC(fd.idp, func(c *types.OIDCConfig) {
			c.RequireVerifiedEmail, c.UseExpiryFromToken = fd.verifiedOnly, fd.tokenExpiry
			fd.admission.configure(c)
		}))
	}

	if fd.clock {
		srvOpts[0] = WithEphemeralTimeout(fdClock)
	}

	if fd.capSources {
		srvOpts = append(srvOpts, WithCapabilitySources())
	}

	if fd.chunks {
		srvOpts = append(srvOpts, WithFilterChunks())
	}

	if fd.magicDNS {
		fd.certs, fd.published = &dnstest.Provider{}, map[types.NodeID]map[string]bool{}
		srvOpts = append(srvOpts, WithMagicDNS(fdBaseDomain), WithCertificates(fd.certs))
	}

	if fd.approval {
		srvOpts = append(srvOpts, WithDeviceApproval())
	}

	fd.policyTurn = make(chan struct{}, 1)
	if uniform(fd.t, 4, "a policy file") == 0 {
		fd.policyFile = filepath.Join(fd.tb.TempDir(), "policy.hujson")
		srvOpts = append(srvOpts, WithPolicyFile(fd.policyFile))

		fd.writePolicyFile("{}")
		fd.run.tally.step("a policy file")
	}

	fd.onlyIPv4 = uniform(fd.t, 4, "no prefixes.v6") == 0
	if fd.onlyIPv4 {
		srvOpts = append(srvOpts, WithoutIPv6())
	}

	return srvOpts
}

// begin brings the start world in as an admin and clients would: users,
// the policy, then each node in ID order.
func (fd *frontDoor) begin(start policymodel.World) {
	for _, u := range start.Topology.Users {
		fd.addUser(u)
	}

	// Holders of a tag may give what it owns: few policies drawn have such a tag.
	for range rapid.IntRange(0, 2).Draw(fd.t, "tags that own one") {
		next := start.Apply(policymodel.NewView(start).DrawGiver(fd.t, []int{0, 1, 2}))

		// The tag of a node may have been one of the policy as the owner of another alone.
		if !slices.ContainsFunc(next.Topology.Nodes, func(n policymodel.Node) bool {
			return slices.ContainsFunc(n.Tags, func(t int) bool {
				return !next.Policy.DefinesTag(t)
			})
		}) {
			start = next
		}
	}

	fd.setPolicy(start.Policy)

	if fd.policyFile == "" {
		fd.policyTag = fd.readsPolicy()
	} else {
		fd.refusesPastFile()
	}

	for _, n := range start.Topology.Nodes[:min(len(start.Topology.Nodes), fdMaxNodes)] {
		fd.join("the start", n)
	}
}

// world writes a step the model drew, an edit at a time, each through the
// front door that makes it, and waits for quiet after each: the election
// history is read at every edit, as the documented election follows every
// commit.
func (fd *frontDoor) world(at string, st policymodel.Step) {
	fd.run.tally.steps[stepNames[stepWorld]]++

	// A join takes the ID registration hands out; later edits of the step
	// name the node by the ID drawn.
	ids := map[types.NodeID]types.NodeID{}
	fd.numbered = map[uint]uint{}

	for _, e := range st.Edits {
		fd.edit(at, remap(e, ids, fd.numbered), ids)
		fd.quiet(at)
		fd.elect()
		fd.requireStored(at + ": " + e.String())
	}
}

// burst writes steps the model draws one after another, n of them, with
// no wait between the edits: their commits race the hub's routing and
// the map sessions' coalescing, as an admin's script and busy clients
// make them race. Only the step's end is judged, but the election
// history reads each edit's commit, which may move a primary and back.
func (fd *frontDoor) burst(at string, n int) {
	fd.run.tally.steps[stepNames[stepBurst]]++

	for range n {
		ids := map[types.NodeID]types.NodeID{}
		fd.numbered = map[uint]uint{}

		fd.model()

		for _, e := range policymodel.Steps(fd.w).Draw(fd.t, "edits").Edits {
			fd.edit(at, remap(e, ids, fd.numbered), ids)
			fd.elect()
			fd.run.tally.edits["(in a burst)"]++
		}
	}

	fd.quiet(at)
	fd.elect()
	fd.strand()
}

// strand leaves unjudged the subnet routes no router can take, after a
// step whose commits the election history did not read one by one: such
// a route stays with whoever held it last, which only the commits in
// between could say.
func (fd *frontDoor) strand() {
	for _, n := range fd.w.Topology.Nodes {
		for _, r := range n.Approved {
			if q := policymodel.Prefixes[r]; q.Bits() > 0 &&
				slices.Contains(n.Announced, r) &&
				!fd.served(q) {
				fd.unheld[q] = true
			}
		}
	}
}

// served reports whether some router can take subnet route q. A device
// waiting for approval serves no route.
func (fd *frontDoor) served(q netip.Prefix) bool {
	for _, n := range fd.w.Topology.Nodes {
		r := slices.Index(policymodel.Prefixes, q)
		if slices.Contains(n.Announced, r) && slices.Contains(n.Approved, r) &&
			!n.Offline &&
			!n.Expired &&
			!n.Pending {
			return true
		}
	}

	return false
}

// remap renames the nodes e names by ids, and the users by users.
func remap(
	e policymodel.Edit,
	ids map[types.NodeID]types.NodeID,
	users map[uint]uint,
) policymodel.Edit {
	user := func(id *uint) {
		if u, ok := users[*id]; ok {
			*id = u
		}
	}

	switch x := e.(type) {
	case policymodel.Join:
		user(&x.Node.User)

		return x
	case policymodel.Retag:
		user(&x.User)
		e = x
	case policymodel.DeleteUser:
		user(&x.ID)

		return x
	case policymodel.RenameUser:
		user(&x.ID)

		return x
	case policymodel.SetEmail:
		user(&x.ID)

		return x
	case policymodel.SetDisplayName:
		user(&x.ID)

		return x
	}

	return renode(e, func(x types.NodeID) types.NodeID {
		if y, ok := ids[x]; ok {
			return y
		}

		return x
	})
}

// named is the node e writes, if it writes one that exists already.
func named(e policymodel.Edit) (types.NodeID, bool) {
	var (
		id types.NodeID
		ok bool
	)

	renode(e, func(x types.NodeID) types.NodeID {
		id, ok = x, true

		return x
	})

	return id, ok
}

// renode renames the node e names by id.
func renode(e policymodel.Edit, id func(types.NodeID) types.NodeID) policymodel.Edit {
	switch e := e.(type) {
	case policymodel.Leave:
		e.ID = id(e.ID)

		return e
	case policymodel.Retag:
		e.ID = id(e.ID)

		return e
	case policymodel.Announce:
		e.ID = id(e.ID)

		return e
	case policymodel.Withdraw:
		e.ID = id(e.ID)

		return e
	case policymodel.Approve:
		e.ID = id(e.ID)

		return e
	case policymodel.Unapprove:
		e.ID = id(e.ID)

		return e
	case policymodel.SetClient:
		e.ID = id(e.ID)

		return e
	case policymodel.SetExpired:
		e.ID = id(e.ID)

		return e
	case policymodel.SetDeadline:
		e.ID = id(e.ID)

		return e
	case policymodel.SetOnline:
		e.ID = id(e.ID)

		return e
	case policymodel.SetPending:
		e.ID = id(e.ID)

		return e
	}

	return e
}

// edit makes e through its front door and applies to the model what it
// made.
func (fd *frontDoor) edit(
	at string,
	e policymodel.Edit,
	ids map[types.NodeID]types.NodeID,
) {
	kind := strings.TrimPrefix(fmt.Sprintf("%T", e), "policymodel.")

	// A step drawn whole names nodes the collector may take before the
	// edit lands; a write racing that deletion has no one answer.
	if id, ok := named(e); ok && fd.collectible(id) {
		fd.made(kind, "left out (its node is the collector's)")

		return
	}

	switch e := e.(type) {
	case policymodel.Join:
		n := fd.join(at, e.Node)
		ids[e.Node.ID] = n.ID
	case policymodel.Leave:
		fd.leave(at, e.ID)
	case policymodel.Retag:
		if len(e.Tags) == 0 {
			fd.untag(at, e)

			return
		}

		fd.mustAPI(
			at,
			http.MethodPost,
			fmt.Sprintf("/api/v1/node/%d/tags", e.ID),
			map[string]any{"tags": tagNames(e.Tags)},
			nil,
		)
		fd.made(kind, "API")
		fd.apply(e)
	case policymodel.Announce, policymodel.Withdraw, policymodel.SetClient:
		id := nodeOf(e)

		if fd.nodes[id].loggedOut {
			fd.made(kind, "left out (its client logged out)")

			return
		}

		next := fd.w.Apply(e)
		n, _ := next.Topology.Node(id)
		fd.report(at, id, n)
		fd.made(kind, "map request")
		fd.apply(e)
	case policymodel.Approve:
		fd.approve(at, e.ID, e.Routes, nil)
	case policymodel.Unapprove:
		fd.approve(at, e.ID, nil, e.Routes)
	case policymodel.SetExpired:
		body := map[string]any{}
		if !e.Expired {
			body["disableExpiry"] = true
		}

		fd.mustAPI(
			at,
			http.MethodPost,
			fmt.Sprintf("/api/v1/node/%d/expire", e.ID),
			body,
			nil,
		)
		fd.made(kind, "API")
		fd.apply(e)
		fd.comesInAlone(at)
	case policymodel.SetDeadline:
		body := map[string]any{"expiry": e.At}
		if e.At.IsZero() {
			body = map[string]any{"disableExpiry": true}
		}

		fd.mustAPI(
			at,
			http.MethodPost,
			fmt.Sprintf("/api/v1/node/%d/expire", e.ID),
			body,
			nil,
		)
		fd.made(kind, "API")
		fd.apply(e)
		fd.comesInAlone(at)
	case policymodel.Tick:
		time.Sleep(e.D) //nolint:forbidigo // the bubble's clock
		fd.made(kind, "the clock")
		fd.model()
	case policymodel.Sweep:
		fd.sweep()
		fd.made(kind, "the sweep")
	case policymodel.SetOnline:
		fd.setOnline(at, kind, e)
	case policymodel.SetPending:
		fd.setPending(at, e.ID, e.Pending)
	case policymodel.SetAddr:
		fd.made(kind, "left out (database only)")
	case policymodel.AddUser:
		fd.addUser(e.User)
	case policymodel.DeleteUser:
		fd.deleteUser(at, kind, e)
	case policymodel.RenameUser:
		fd.renameUser(at, e)
	case policymodel.SetEmail:
		fd.updateUser(at, e.ID, func(u *types.User) { u.Email = e.Email })
		fd.made(kind, "identity provider")
		fd.apply(e)
	case policymodel.SetDisplayName:
		fd.setDisplayName(at, e)
	default:
		// A policy edit: the whole document, as an admin writes it.
		fd.model()

		next := fd.w.Apply(e)

		switch {
		case bytes.Equal(next.Policy.HuJSON(), fd.w.Policy.HuJSON()):
		case fd.writable(e):
			fd.setPolicy(next.Policy)
		default:
			fd.refusesPolicy(at, next.Policy)

			return
		}

		fd.made("policy", "API")
		fd.setWorld(next)
	}
}

// refusesPolicy has an admin write p, which holds a token of several users: what was
// drawn with it, or came since, gave them one name.
func (fd *frontDoor) refusesPolicy(at string, p policymodel.Policy) {
	err := fd.api(
		http.MethodPut,
		"/api/v1/policy",
		map[string]any{"policy": string(p.HuJSON())},
		nil,
	)

	r, refused := errors.AsType[*fdRefusalError](err)
	if !refused || r.status != http.StatusBadRequest ||
		!strings.Contains(string(r.msg), "multiple users found") {
		fd.t.Fatalf("%s: a policy with a token of several users: %v", at, err)
	}

	fd.made("policy", "refused, a token names several users")
}

// deleteUser deletes e's user through the API, and holds the nodes that
// registered with its keys to what the deletion leaves of them.
func (fd *frontDoor) deleteUser(at, kind string, e policymodel.DeleteUser) {
	fd.mustAPI(at, http.MethodDelete, fmt.Sprintf("/api/v1/user/%d", e.ID), nil, nil)
	fd.made(kind, "API")
	fd.apply(e)

	maps.DeleteFunc(fd.oidcUsers, func(_ string, id uint) bool { return id == e.ID })
	fd.userRemoved(e.ID)

	for _, k := range fd.authKeys {
		if k.user == e.ID {
			k.gone = true
		}
	}

	// The user's own pre-auth keys went with it: a node it tagged away
	// can no longer present one. Tagged keys it made stay, their tags'.
	var keys struct {
		PreAuthKeys []struct {
			ID string `json:"id"`
		} `json:"preAuthKeys"`
	}

	fd.mustAPI(at, http.MethodGet, "/api/v1/preauthkey", nil, &keys)

	for _, id := range slices.Sorted(maps.Keys(fd.nodes)) {
		nd := fd.nodes[id]
		if nd.KeyUser != e.ID || nd.keyID == "" {
			continue
		}

		listed := slices.ContainsFunc(keys.PreAuthKeys, func(k struct {
			ID string `json:"id"`
		},
		) bool {
			return k.ID == nd.keyID
		})

		switch {
		case nd.Tagged && !listed:
			fd.t.Fatalf(
				"%s: u%d is deleted, and the tagged key n%d registered with is gone with it",
				at,
				e.ID,
				id,
			)
		case !nd.Tagged && listed:
			fd.t.Fatalf(
				"%s: u%d is deleted, and its own key n%d registered with is still listed",
				at,
				e.ID,
				id,
			)
		case !nd.Tagged:
			nd.Key = ""
		}

		fd.made("DeleteUser", "its keys checked")
	}
}

// setOnline brings e's client on or off its map session as the edit says:
// a connect through its client, or a disconnect. Only a patient case
// disconnects a node whose key is live; an expired key's session ends
// without the grace.
func (fd *frontDoor) setOnline(at string, kind string, e policymodel.SetOnline) {
	nd := fd.nodes[e.ID]
	n, _ := fd.w.Topology.Node(e.ID)

	switch {
	case nd.loggedOut && e.Online:
		fd.made(kind, "left out (its client logged out)")

		return
	case e.Online:
		fd.connect(at, e.ID)
		fd.made(kind, "connect")
	case !fd.patient && !fd.expired(n):
		fd.made(kind, "left out (a case that does not wait out the reconnect grace)")

		return
	default:
		nd.tc.Disconnect(fd.tb)
		fd.made(kind, "disconnect")

		// An expired node has no reconnect grace: offline before the
		// bubble's clock moves.
		if fd.expired(n) {
			synctest.Wait()

			if nv, ok := fd.srv.State().GetNodeByID(e.ID); ok && nv.IsOnline().Get() {
				fd.t.Fatalf(
					"%s: expired n%d still online once its session ended",
					at,
					e.ID,
				)
			}
		}
	}

	fd.apply(e)
}

// nodeOf is the node a client report names.
func nodeOf(e policymodel.Edit) types.NodeID {
	switch e := e.(type) {
	case policymodel.Announce:
		return e.ID
	case policymodel.Withdraw:
		return e.ID
	case policymodel.SetClient:
		return e.ID
	}

	panic(fmt.Sprintf("no node in %T", e))
}

// apply applies e to the model.
func (fd *frontDoor) apply(e policymodel.Edit) {
	if e, ok := e.(policymodel.Retag); ok && len(e.Tags) > 0 {
		fd.refusal(e.ID, false, refusedTagged)
	}

	fd.metOp(e)
	fd.model()
	fd.setWorld(fd.w.Apply(e))
	fd.sshExpiring(e)
}

// setWorld moves the model to w, noting who it has online for the ledger. Each write
// may move a primary, also one that the next write of the same step takes back, so the
// election history reads the server here.
func (fd *frontDoor) setWorld(w policymodel.World) {
	fd.w = w
	fd.elect()

	for _, n := range w.Topology.Nodes {
		if !n.Offline {
			fd.live[n.ID] = true
		}
	}
}

// model moves the model's clock to the bubble's, which a write applies a
// due key by, and takes from it what the collector deleted meanwhile:
// every move of the clock passes here before the model is read or
// written.
func (fd *frontDoor) model() {
	fd.sshWatch()

	now := time.Now()
	moved := now.After(fd.w.Now)
	fd.w.Now = now

	if moved {
		fd.collect(fd.at, false)
	}
}

// expired reports whether n's key is past its deadline, applied or not:
// the next write to the node applies it, as the sweep does (DECISIONS.md,
// "Maps follow the expiry sweep").
func (fd *frontDoor) expired(n policymodel.Node) bool {
	return n.Expired || n.Due(fd.now())
}

// now is the time that the model stands at.
func (fd *frontDoor) now() time.Time {
	if !fd.asOf.IsZero() {
		return fd.asOf
	}

	return time.Now()
}

// made counts an edit of kind by the path it took.
func (fd *frontDoor) made(kind, path string) { fd.run.tally.edits[kind+": "+path]++ }

// addUser creates u: through the API for an API user, or as the identity
// provider's first login does for an OIDC one.
func (fd *frontDoor) addUser(u policymodel.User) {
	users, _ := policymodel.Topology{Users: []policymodel.User{u}}.Build()
	want := users[0]

	var (
		got  uint
		path string
	)

	switch {
	case u.OIDC():
		path = "identity provider"

		created, err := fd.srv.State().
			CreateUser(types.User{Name: want.Name, Email: want.Email, DisplayName: want.DisplayName, Provider: want.Provider, ProviderIdentifier: want.ProviderIdentifier})
		if err != nil {
			fd.t.Fatalf("create user %s: %v", u, err)
		}

		got = created.ID
	default:
		path = "API"

		var out struct {
			User struct {
				ID string `json:"id"`
			} `json:"user"`
		}

		fd.mustAPI(
			"a user",
			http.MethodPost,
			"/api/v1/user",
			map[string]any{
				"name":        u.Name,
				"email":       u.Email,
				"displayName": u.DisplayName,
			},
			&out,
		)

		id, err := strconv.ParseUint(out.User.ID, 10, 64)
		if err != nil {
			fd.t.Fatalf("create user %s: id %q: %v", u, out.User.ID, err)
		}

		got = uint(id)
	}

	if !fd.newUserID(got) {
		fd.t.Fatalf("user %s was created as u%d", u, got)
	}

	if got != u.ID {
		fd.numbered[u.ID], u.ID = got, got
	}

	fd.made("AddUser", path)
	fd.apply(policymodel.AddUser{User: u})
}

// renameUser renames an API user through the API, an OIDC user as its
// next login with new claims does.
func (fd *frontDoor) renameUser(at string, e policymodel.RenameUser) {
	u, _ := fd.w.Topology.User(e.ID)

	switch {
	case u.OIDC():
		fd.updateUser(at, e.ID, func(u *types.User) { u.Name = e.Name })
		fd.made("RenameUser", "identity provider")
	default:
		fd.mustAPI(
			at,
			http.MethodPost,
			fmt.Sprintf("/api/v1/user/%d/rename/%s", e.ID, e.Name),
			nil,
			nil,
		)
		fd.made("RenameUser", "API")
	}

	fd.apply(e)
}

// setDisplayName sets an API user's display name through the API, an
// OIDC user's as its next login with a new name claim does.
func (fd *frontDoor) setDisplayName(at string, e policymodel.SetDisplayName) {
	u, _ := fd.w.Topology.User(e.ID)

	switch {
	case fd.atProvider(e):
		// The provider's own profile: the server learns it at the user's
		// next login.
		fd.made("SetDisplayName", "at the provider, for the next login")

		return
	case u.OIDC():
		// A provider no case runs: a user of the start world.
		fd.updateUser(at, e.ID, func(u *types.User) { u.DisplayName = e.Name })
		fd.made("SetDisplayName", "identity provider")
	default:
		fd.mustAPI(
			at,
			http.MethodPatch,
			fmt.Sprintf("/api/headscale/v0/users/%d", e.ID),
			map[string]any{"displayName": e.Name},
			nil,
		)
		fd.made("SetDisplayName", "API")
	}

	fd.apply(e)
}

// updateUser changes a user as an OIDC login with new claims does.
func (fd *frontDoor) updateUser(at string, id uint, set func(*types.User)) {
	_, err := fd.srv.State().UpdateUser(types.UserID(id), func(u *types.User) error {
		set(u)

		return nil
	})
	if err != nil {
		fd.t.Fatalf("%s: update user u%d: %v", at, id, err)
	}
}

// setPolicy writes p through the API.
func (fd *frontDoor) setPolicy(p policymodel.Policy) {
	err := fd.api(
		http.MethodPut,
		"/api/v1/policy",
		map[string]any{"policy": string(p.HuJSON())},
		nil,
	)
	if err != nil {
		fd.t.Fatalf("the policy: %v; %s", err, fd.usersNow())
	}

	fd.w.Policy = p
	fd.policyRelays = nil
}

// usersNow is who the policy reads as the users, who is stored, and who the model has,
// with what the races did to users: a refused policy says two of these differ.
func (fd *frontDoor) usersNow() string {
	model, _ := fd.w.Topology.Build()

	stored, err := fd.srv.State().ListAllUsers()

	return fmt.Sprintf(
		"served %q, stored %q (%v), the model %q; in races: %s",
		usersNamed(fd.srv.State().Snapshot().Users()),
		usersNamed(stored),
		err,
		usersNamed(model),
		strings.Join(fd.usersDid, "; "),
	)
}

// tagNames are the policy tags of indices.
func tagNames(tags []int) []string {
	out := make([]string, len(tags))
	for i, t := range tags {
		out[i] = policymodel.Tags[t]
	}

	return out
}

// hostinfo is what n's client reports: n as headscale holds it, its routes
// only when routes is set.
func (fd *frontDoor) hostinfo(n policymodel.Node, routes bool) *tailcfg.Hostinfo {
	hi := fd.w.Topology.BuildNode(n).Hostinfo.Clone()
	hi.BackendLogID = fmt.Sprintf("frontdoor-%d", n.ID)
	fillHostinfo(hi)

	if nd := fd.nodes[n.ID]; nd != nil && nd.host != "" {
		hi.Hostname = nd.host
	}

	if nd := fd.nodes[n.ID]; nd != nil {
		hi.RequestTags = tagNames(nd.asked)
	}

	if !routes {
		hi.RoutableIPs = nil
	}

	return hi
}

// loginHostinfo is [frontDoor.hostinfo] of a login that asks for tags, or for none.
func (fd *frontDoor) loginHostinfo(n policymodel.Node, tags []int) *tailcfg.Hostinfo {
	hi := fd.hostinfo(n, true)
	hi.RequestTags = tagNames(tags)

	return hi
}

// fillHostinfo gives every text of hi that says nothing a value: one that is
// always empty can be lost with nobody the wiser. The versions and the app say
// what the client is, which the model draws.
func fillHostinfo(hi *tailcfg.Hostinfo) {
	v := reflect.ValueOf(hi).Elem()

	for i := range v.NumField() {
		f := v.Type().Field(i)
		if f.Type == reflect.TypeFor[string]() && v.Field(i).String() == "" &&
			!slices.Contains([]string{"GoVersion", "IPNVersion", "App"}, f.Name) {
			v.Field(i).SetString("frontdoor " + f.Name)
		}
	}
}

// loginUser is who a login is approved as: u if the API can name it, else
// false.
func (fd *frontDoor) loginUser(u policymodel.User) bool {
	if u.OIDC() {
		return true
	}

	same := 0

	for _, o := range fd.w.Topology.Users {
		if o.Name == u.Name {
			same++
		}
	}

	return same == 1
}

// approver completes an interactive login as u: through the API, as
// `headscale auth register` does, or as the identity provider's callback
// does for an OIDC user.
func (fd *frontDoor) approver(u policymodel.User) func(authID string) error {
	return func(authID string) error {
		fd.awaitFollowup(authID)

		return fd.approveNow(u)(authID)
	}
}

// approverAt is approver at a drawn moment: mostly once the client's
// follow-up waits, as a person approves; one login in four at once,
// racing the follow-up on its way.
func (fd *frontDoor) approverAt(u policymodel.User) func(authID string) error {
	if rapid.IntRange(0, 3).Draw(fd.t, "approve-at") < 3 {
		return fd.approver(u)
	}

	fd.run.tally.edits["login approved as its follow-up arrives"]++

	return fd.approveNow(u)
}

// approveNow completes an interactive login as u at once.
func (fd *frontDoor) approveNow(u policymodel.User) func(authID string) error {
	return func(authID string) error {
		if u.OIDC() {
			id, err := types.AuthIDFromString(authID)
			if err != nil {
				return err
			}

			_, err = fd.srv.State().
				HandleNodeFromAuthPath(id, types.UserID(u.ID), nil, util.RegisterMethodOIDC)
			fd.asksMade.answers(authID, err)

			return err
		}

		err := fd.api(
			http.MethodPost,
			"/api/v1/auth/register",
			map[string]any{"authId": authID, "user": u.Name},
			nil,
		)
		fd.byHand = fd.byHand || err == nil
		fd.asksMade.answers(authID, err)

		return err
	}
}

// registeredByHand approves id's device in the model when the login just
// made was registered by an administrator, as the documented
// `headscale auth register` does; an OIDC login leaves the decision.
func (fd *frontDoor) registeredByHand(id types.NodeID) {
	byHand := fd.byHand
	fd.byHand = false

	if n, ok := fd.w.Topology.Node(id); ok && byHand && n.Pending {
		fd.made("SetPending", "a login registered by hand")
		fd.apply(policymodel.SetPending{ID: id, Pending: false})
	}
}

// setPending approves or denies id's device through the API, which
// decides for every profile of the device.
func (fd *frontDoor) setPending(at string, id types.NodeID, pending bool) {
	err := fd.writePending(id, pending)
	if err != nil {
		fd.t.Fatalf("%s: n%d's device approved=%v: %v", at, id, !pending, err)
	}

	fd.made("SetPending", "API")
	fd.apply(policymodel.SetPending{ID: id, Pending: pending})

	if fd.v2 {
		fd.v2Devices(at)
	}
}

// writePending is the write of [frontDoor.setPending].
func (fd *frontDoor) writePending(id types.NodeID, pending bool) error {
	if !fd.v2 {
		return fd.api(
			http.MethodPut,
			fmt.Sprintf("/api/headscale/v0/nodes/%d/approval", id),
			map[string]any{"approved": !pending},
			nil,
		)
	}

	fd.run.tally.step("v2 write: authorized")

	return fd.api2(
		"authorized",
		http.MethodPost,
		fmt.Sprintf("/api/v2/device/%d/authorized", id),
		map[string]any{"authorized": !pending},
		"",
		false,
		nil,
	)
}

// v2Devices lists the devices through v2, by approval or all of them, and
// holds the list to the model: a device's `authorized` is its approval, and
// `?authorized=` keeps the devices of that approval alone (the SaaS capture
// device-approval-api).
func (fd *frontDoor) v2Devices(at string) {
	filter := []string{"", "true", "false"}[uniform(fd.t, 3, "v2 devices filter")]

	path := "/api/v2/tailnet/-/devices"
	if filter != "" {
		path += "?authorized=" + filter
	}

	var out struct {
		Devices []struct {
			ID         string `json:"id"`
			Authorized bool   `json:"authorized"`
		} `json:"devices"`
	}

	err := fd.api2("devices read", http.MethodGet, path, nil, "", false, &out)
	if err != nil {
		fd.t.Fatalf("%s: GET %s: %v", at, path, err)
	}

	got, want := map[string]bool{}, map[string]bool{}

	for _, d := range out.Devices {
		got[d.ID] = d.Authorized
	}

	for _, n := range fd.w.Topology.Nodes {
		if filter == "" || filter == strconv.FormatBool(!n.Pending) {
			want[strconv.FormatUint(uint64(n.ID), 10)] = !n.Pending
		}
	}

	if !maps.Equal(got, want) {
		fd.t.Fatalf(
			"%s: GET %s: devices (id: authorized) %v, want %v",
			at,
			path,
			got,
			want,
		)
	}
}

// oidcStep has a person log in through the identity provider on some device:
// one the server never saw, or one it knows, whose claims may have changed.
func (fd *frontDoor) oidcStep(at string) {
	fd.run.tally.steps[stepNames[stepOIDC]]++
	fd.model()

	n, ok := fd.pick("oidc-device", func(policymodel.Node, *fdNode) bool { return true })
	if !ok {
		return
	}

	fd.raceKeys, fd.raceUsers = nil, nil
	fd.provided = nil

	nd := fd.nodes[n.ID]
	l := &loginOp{fd: fd, near: n, host: nd.host, client: nd.tc}

	if rapid.Bool().Draw(fd.t, "login of another profile") {
		l.client, l.fresh = fd.sibling(nd.tc, persist.Persist{}), true
	}

	subjects := slices.Sorted(maps.Keys(fd.oidcUsers))
	if len(subjects) > 0 && uniform(fd.t, 3, "oidc-known") > 0 {
		sub := subjects[uniform(fd.t, len(subjects), "oidc-subject")]
		l.user, _ = fd.w.Topology.User(fd.oidcUsers[sub])
	}

	ops := []*op{l.throughProvider()}
	ops[0].machine, ops[0].node = n.Machine(), n.ID
	fd.orders(at, ops, nil, n.ID)
	fd.afterRace(at, ops, nil)
}

// oidcLogin is the ID token a callback login carries for sub, who logs in as
// name with e-mail, its userinfo set at the provider, and the profile the user
// must then hold: every login updates all of it (docs/ref/oidc.md, "Supported OIDC
// claims"). The display name and the picture are the provider's for sub,
// now and then changed there, and come from either source
// ([frontDoor.profileClaims]). The address comes from the ID token or the provider's userinfo
// answer, which a login reads besides (docs/ref/oidc.md, "Supported OIDC
// claims"), verified or not; userinfo answering for another subject must
// not be used (OIDC Core 5.3.2). Which source wins when both carry an
// address is open (PBT.md), so one carries it. With require_verified_email
// an address unverified is not kept (docs/ref/oidc.md, "Control email
// verification"). The token's expiry is drawn, the node's with
// use_expiry_from_token.
// It is a login that the server lets in; for others see [frontDoor.stranger].
func (fd *frontDoor) oidcLogin(
	sub, name, email string,
) (map[string]any, map[string]any, fdProfile) {
	verified := fd.verifiedOnly && fd.admission.byEmail() ||
		rapid.Bool().Draw(fd.t, "oidc-email-verified")
	token := map[string]any{
		"sub":                sub,
		"preferred_username": name,
		"email":              email,
		"email_verified":     verified,
		"exp": time.Now().
			Add(time.Duration(rapid.IntRange(1, 48).Draw(fd.t, "oidc-token-hours")) * time.Hour).
			Unix(),
	}

	var info map[string]any

	switch uniform(fd.t, 4, "oidc-userinfo") {
	case 1:
		// The address from userinfo alone.
		info = map[string]any{
			"sub":                sub,
			"preferred_username": name,
			"email":              email,
			"email_verified":     verified,
		}

		delete(token, "email")
		delete(token, "email_verified")

		fd.run.tally.steps[stepNames[stepOIDC]+": the address from userinfo"]++
	case 2:
		info = map[string]any{
			"sub": sub + "x", "preferred_username": fd.drawName("oidc-other-name"),
			"email": fd.drawEmail("oidc-other-email"), "email_verified": true,
		}
		fd.run.tally.steps[stepNames[stepOIDC]+": userinfo of another subject"]++
	case 3:
		// Userinfo with no address: the token's.
		info = map[string]any{"sub": sub}
	}

	profile := fd.profileClaims(sub, token, info)

	// "UserInfo first, the ID token as fallback."
	if len(fd.admission.groups) > 0 {
		token["groups"] = []string{"guests", fdGroup}

		if info != nil && info["sub"] == sub &&
			rapid.Bool().Draw(fd.t, "groups from userinfo") {
			token["groups"], info["groups"] = []string{"guests"}, token["groups"]
		}
	}

	profile.email = email
	if fd.verifiedOnly && !verified {
		profile.email = ""
	}

	return token, info, profile
}

// awaitFollowup waits until the client's follow-up request for authID is
// waiting for its verdict, as it is by the time a person approves the URL
// the client shows.
func (fd *frontDoor) awaitFollowup(authID string) {
	deadline := time.Now().Add(fdHang)

	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()

	for {
		// Or how often it asks goes by the machine, and the clock with it.
		synctest.Wait()

		waiting, inFlight := fd.followupState()

		switch {
		case waiting:
			fd.run.tally.edits["login approved once its follow-up waits"]++

			return
		case !inFlight:
			// The follow-up was answered without waiting: approving now
			// lets the login report how.
			fd.run.tally.edits["login approved after its follow-up was answered"]++

			return
		case time.Now().After(deadline):
			fd.t.Fatalf("the follow-up of login %s never waited at the server", authID)
		}

		<-tick.C
	}
}

// followupState reports whether a registration's follow-up request waits
// at the server for its login's verdict, and whether a client's follow-up
// is still in flight.
func (fd *frontDoor) followupState() (bool, bool) {
	var waiting, inFlight bool

	for _, g := range goroutines(fd.dump()) {
		waiting = waiting || g.state == "select" && g.top == followupFunc
		inFlight = inFlight ||
			strings.Contains(g.stack, "servertest.(*TestClient).waitLogin.func")
	}

	return waiting, inFlight
}

// joinKind draws how n joins: with a pre-auth key, an ephemeral one, a
// tagged key a user made, or a login.
func (fd *frontDoor) joinKind(
	n policymodel.Node,
	owner policymodel.User,
	users []policymodel.User,
	logins []policymodel.User,
) int {
	if fd.sureEphemeral {
		return joinEphemeral
	}

	var kinds []int

	if n.Tagged() {
		kinds = []int{joinKey, joinEphemeral}
		if len(users) > 0 {
			kinds = append(kinds, joinUserTaggedKey)
		}

		if len(logins) > 0 {
			kinds = append(kinds, joinLoginTagged)
		}
	} else {
		kinds = []int{joinKey, joinEphemeral}
		if fd.loginUser(owner) {
			kinds = append(kinds, joinLogin)
		}
	}

	// A short clock's case is where the collector acts: ephemeral nodes
	// weigh as much as all other joins together.
	if fd.clock {
		for range len(kinds) - 1 {
			kinds = append(kinds, joinEphemeral)
		}
	}

	return kinds[rapid.IntRange(0, len(kinds)-1).Draw(fd.t, "join")]
}

// join registers n as its client and an admin bring it in, and applies to
// the model what that made, in the order it happened: the registration,
// at the ID and addresses the server handed out; an admin's tags, for a
// node a login brought in; the admin's approvals, before the client
// announces, so that auto-approval then adds what the model counts as its
// own; an admin's expiry; the first map session. It returns n as
// registered.
//
//nolint:gocyclo // one branch per step of a join the model allows
func (fd *frontDoor) join(at string, n policymodel.Node) policymodel.Node {
	users := fd.w.Topology.Users
	logins := slices.DeleteFunc(
		slices.Clone(users),
		func(u policymodel.User) bool { return !fd.loginUser(u) },
	)
	owner, _ := fd.w.Topology.User(n.User)

	kind := fd.joinKind(n, owner, users, logins)
	fd.run.tally.joins[joinNames[kind]]++

	admitted := policymodel.Without(n.Approved, n.AutoApproved)
	full := kind != joinLoginTagged && len(admitted) == 0

	hi := fd.hostinfo(n, full)
	nd := &fdNode{Ephemeral: kind == joinEphemeral, host: hi.Hostname}

	opts := []ClientOption{
		WithHostinfo(
			hi,
		),
		WithUnknownClient(),
		WithUser(&types.User{}),
		WithoutNetmapHistory(),
		WithoutPoll(),
	}

	// as is who a login takes the node in as.
	as := owner

	switch kind {
	case joinLogin, joinLoginTagged:
		if kind == joinLoginTagged {
			as = logins[0]
		}

		nd.Method = util.RegisterMethodCLI
		if as.OIDC() {
			nd.Method = util.RegisterMethodOIDC
		}

		opts = append(opts, WithInteractiveLogin(fd.approverAt(as)))
	default:
		nd.Method = util.RegisterMethodAuthKey

		// A single-use key is spent by the registration; a relogin with it
		// must still find the node it made.
		nd.reusable = rapid.Bool().Draw(fd.t, "reusable")
		body := map[string]any{"reusable": nd.reusable, "ephemeral": nd.Ephemeral}

		switch {
		case !n.Tagged():
			nd.KeyUser = n.User
		case kind == joinUserTaggedKey:
			nd.KeyUser = users[0].ID
		}

		nd.Tagged = n.Tagged()
		nd.keyTags = slices.Clone(n.Tags)

		if nd.KeyUser != 0 {
			body["user"] = strconv.FormatUint(uint64(nd.KeyUser), 10)
		}

		if n.Tagged() {
			body["aclTags"] = tagNames(n.Tags)
		}

		var out struct {
			PreAuthKey struct {
				ID  string `json:"id"`
				Key string `json:"key"`
			} `json:"preAuthKey"`
		}

		if _, tagged := body["aclTags"]; tagged || !rapid.Bool().Draw(fd.t, "key-v0") {
			fd.mustAPI(at, http.MethodPost, "/api/v1/preauthkey", body, &out)
		} else {
			out.PreAuthKey.ID, out.PreAuthKey.Key = fd.makeKeyV0(at, body)
		}

		nd.Key, nd.keyID, nd.keyEphemeral, nd.keyMinted = out.PreAuthKey.Key, out.PreAuthKey.ID, nd.Ephemeral, time.Now()
		fd.minted(nd)
		opts = append(opts, WithAuthKey(fd.pasted(nd.Key)))
	}

	// A browser's login keeps the name and the OS alone, by design; what a
	// key's login keeps is all the client said.
	early := nd.Key != "" && rapid.Bool().Draw(fd.t, "judged before its first report")
	if early {
		opts = append(opts, withoutReport())
	}

	fd.byHand = false
	fd.metLogin(joinHow(kind, n), 0, 0, 0)

	from := time.Now()

	tc, err := TryNewClient(fd.tb, fd.srv, fmt.Sprintf("n%d", n.ID), opts...)
	if err != nil {
		fd.t.Fatalf(
			"%s: n%d does not register (%s): %v; its exchanges %s",
			at,
			n.ID,
			joinNames[kind],
			err,
			policymodel.JSON(tc.RegisterAttempts()),
		)
	}

	// A new device waits when the setting is on, unless an administrator
	// registered it by hand, and its registration answers so (the SaaS
	// capture device-approval: machineAuthorized false while it waits).
	waits := fd.approval && !fd.byHand
	fd.byHand = false

	if got := machineAuthorized(tc.RegisterAttempts()); got == nil || *got == waits {
		fd.t.Fatalf(
			"%s: n%d's registration (%s) answers machine authorized %v; its device waits: %t",
			at,
			n.ID,
			joinNames[kind],
			policymodel.JSON(got),
			waits,
		)
	}

	nd.tc = tc

	nv, ok := fd.srv.State().GetNodeByNodeKey(tc.Persist().PrivateNodeKey.Public())
	if !ok {
		fd.t.Fatalf(
			"%s: n%d registered (%s), and the server holds no node of its key",
			at,
			n.ID,
			joinNames[kind],
		)
	}

	fd.answered(at, n.ID, tc)

	fd.newNodeIDs(at, nv.ID())

	if nv.ID() != n.ID {
		fd.run.tally.edits["Join: renumbered"]++
	}

	var v4, v6 netip.Addr
	if a := nv.IPv4(); a.Valid() {
		v4 = a.Get()
	}

	if a := nv.IPv6(); a.Valid() {
		v6 = a.Get()
	}

	if v4 != n.V4 || v6 != n.V6 {
		fd.run.tally.edits["Join: readdressed"]++
	}

	want := n
	want.ID, want.V4, want.V6 = nv.ID(), v4, v6
	fd.nodes[want.ID] = nd
	fd.born(nd, from, as.ID)
	nd.name = fd.uniqueName(want.ID, nd.host)
	fd.keyFirstUsed(at, want.ID)

	reg := want
	reg.Approved, reg.AutoApproved, reg.Expired, reg.Offline = nil, nil, false, true
	reg.Pending, reg.Device = waits, 0

	if !full {
		reg.Announced = nil
	}

	if kind == joinLoginTagged {
		reg.Tags, reg.User = nil, as.ID
	}

	fd.apply(policymodel.Join{Node: reg})
	fd.made("Join", joinNames[kind])

	if early {
		fd.firstReport(at, want.ID)
	}

	id := want.ID

	if want.Pending != waits {
		fd.setPending(at, id, want.Pending)
	}

	if kind == joinLoginTagged {
		fd.mustAPI(
			at,
			http.MethodPost,
			fmt.Sprintf("/api/v1/node/%d/tags", id),
			map[string]any{"tags": tagNames(want.Tags)},
			nil,
		)
		fd.apply(policymodel.Retag{ID: id, Tags: want.Tags})
	}

	if len(admitted) > 0 {
		fd.approve(at, id, admitted, nil)
	}

	if !full && len(want.Announced) > 0 {
		cur, _ := fd.w.Topology.Node(id)
		cur.Announced = want.Announced
		fd.report(at, id, cur)
		fd.apply(policymodel.Announce{ID: id, Routes: want.Announced})
	}

	switch {
	case want.Expired && want.Offline && !nd.Ephemeral && rapid.Bool().Draw(fd.t, "logged-out"):
		// Its own client's logout expired it, which leaves the client
		// holding no node key: what a client report or connect of it
		// then meets.
		ctx, cancel := context.WithTimeout(context.Background(), fdHang)
		defer cancel()

		out := time.Now()

		err := tc.LogoutAndDisconnect(ctx)
		if err != nil {
			fd.t.Fatalf("%s: n%d logs out: %v", at, id, err)
		}

		nd.loggedOut = true
		nd.loggedOutAt(out)

		fd.made("Join", "then its client logged out")
		fd.apply(policymodel.SetExpired{ID: id, Expired: true})
	case want.Expired:
		fd.mustAPI(
			at,
			http.MethodPost,
			fmt.Sprintf("/api/v1/node/%d/expire", id),
			map[string]any{},
			nil,
		)
		fd.apply(policymodel.SetExpired{ID: id, Expired: true})
	}

	if !want.Offline {
		fd.connect(at, id)
		fd.apply(policymodel.SetOnline{ID: id, Online: true})
	}

	got, _ := fd.w.Topology.Node(id)

	return got
}

// firstReport holds what the login of new node id alone wrote, which its
// client's first report repairs unseen, and then has the client report.
func (fd *frontDoor) firstReport(at string, id types.NodeID) {
	fd.quiet(at)
	fd.requireStored(at + ": before its first report")

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	nd := fd.nodes[id]

	err := nd.tc.report(ctx)
	if err != nil {
		fd.t.Fatalf("%s: n%d's first report: %v", at, id, err)
	}

	keys := fd.keys[id]
	keys.disco = nd.tc.discoKey
	fd.keys[id] = keys

	fd.heard(id)
}

// makeKeyV0 makes a user's key of body (the v1 create's) through v0, which
// takes an expiry in the future (v0 `CreateAuthKeyBody.expiry`: "in the
// future", refused as expiry_in_past). An expiry at now or just before it
// is sent first, and must be refused; the key made never expires inside a
// case. It reports the key's ID and secret.
func (fd *frontDoor) makeKeyV0(at string, body map[string]any) (string, string) {
	v0 := map[string]any{
		"userId":    body["user"],
		"reusable":  body["reusable"],
		"ephemeral": body["ephemeral"],
	}

	if rapid.Bool().Draw(fd.t, "key-v0-past") {
		ago := []time.Duration{0, time.Second, time.Minute, 59 * time.Minute, 2 * time.Hour}[uniform(fd.t, 5, "key-v0-ago")]
		v0["expiry"] = time.Now().Add(-ago)

		err := fd.api(http.MethodPost, "/api/headscale/v0/auth-keys", v0, nil)
		if !isProblem(err, http.StatusUnprocessableEntity, "expiry_in_past") {
			fd.t.Fatalf(
				"%s: a v0 key expiring %s ago is not refused 422 expiry_in_past: %v",
				at,
				ago,
				err,
			)
		}

		fd.run.tally.edits["Key: v0, an expiry not in the future refused"]++
	}

	fd.keyExpiry = time.Now().Add(10 * 365 * 24 * time.Hour)
	v0["expiry"] = fd.keyExpiry
	fd.describes(v0)

	var out struct {
		ID    string `json:"id"`
		Key   string `json:"key"`
		State string `json:"state"`
	}

	// Who makes a key is not who owns it.
	var by *cred

	if fd.creds != nil {
		fd.creds.widowed()

		by = fd.creds.any("key made by", func(x *cred) bool {
			return x.kind == credAPIKey && x.state(time.Now()) == "valid"
		})
	}

	if by == nil {
		fd.mustAPI(at, http.MethodPost, "/api/headscale/v0/auth-keys", v0, &out)
	} else {
		fd.sent = time.Now()

		status, msg := fd.creds.call(
			by.secret,
			http.MethodPost,
			"/api/headscale/v0/auth-keys",
			v0,
			&out,
		)
		if status/100 != 2 {
			fd.t.Fatalf("%s: a v0 key made by %s: %d: %s", at, by, status, msg)
		}

		by.sees(fd.sent)
		fd.keyBy = by.user
		fd.run.tally.edits["Key: v0, made with an API key of the case"]++
	}

	if out.State != "valid" {
		fd.t.Fatalf("%s: a new v0 key reports state %q", at, out.State)
	}

	fd.run.tally.edits["Key: v0"]++

	return out.ID, out.Key
}

// describes gives the key that body makes a description, or none. 50 characters are
// the most (v0 `CreateAuthKeyBody.description`).
func (fd *frontDoor) describes(body map[string]any) {
	texts := []string{"", "CI runners", "\"a\" \\ <b> 'c';", strings.Repeat("\u00e9", 50)}
	fd.keyAbout = texts[uniform(fd.t, len(texts), "key description")]

	if fd.keyAbout != "" {
		body["description"] = fd.keyAbout
	}
}

// pasted is key as a person pastes it, whitespace around it included,
// which the server ignores (CHANGELOG: "A pre-auth key is accepted with
// whitespace around it").
func (fd *frontDoor) pasted(key string) string {
	ws := []string{"", " ", "\t", "\n", "\r\n"}

	return ws[uniform(fd.t, len(ws), "key-lead")] + key + ws[uniform(fd.t, len(ws), "key-trail")]
}

// machineAuthorized is what the last answered registration exchange
// told the client of its device's approval.
func machineAuthorized(regs []testcapture.RegisterAttempt) *bool {
	for _, r := range slices.Backward(regs) {
		if r.MachineAuthorized != nil {
			return r.MachineAuthorized
		}
	}

	return nil
}

// answered holds what a registration answered tc to what the server
// stored: the node of its new key, owned by the user it was told it logs
// in as, the tagged devices' for a tagged node. The client takes its user
// from its first map once one arrives, which shows a tagged node itself
// as a user of its own (taggedSelfUserID in mapper), so for a tagged node
// that ID is its owner too.
func (fd *frontDoor) answered(at string, id types.NodeID, tc *TestClient) {
	p := tc.Persist()

	nv, ok := fd.srv.State().GetNodeByNodeKey(p.PrivateNodeKey.Public())
	if !ok {
		fd.t.Fatalf(
			"%s: n%d's client was registered under a key the server holds no node of",
			at,
			id,
		)
	}

	owner := types.TaggedDevices.ID
	if !nv.IsTagged() && nv.UserID().Valid() {
		owner = nv.UserID().Get()
	}

	// A map since may have replaced what the login's own answer said.
	//nolint:gosec // small
	if got := uint(tc.told.UserProfile.ID); got != owner {
		fd.t.Fatalf(
			"%s: n%d's client was answered it logs in as user %d; the server stored its node as user %d's",
			at,
			nv.ID(),
			got,
			owner,
		)
	}

	// The keys its entry must carry on the wire ([policymodel.WireKeys]).
	// A login says no disco key: the client's reports do.
	keys := fdKeys{node: p.PrivateNodeKey.Public(), disco: tc.discoKey}
	if !tc.reported {
		keys.disco = fd.keys[nv.ID()].disco
	}

	fd.keys[nv.ID()] = keys

	//nolint:gosec // small
	if got := uint(
		p.UserProfile.ID,
	); got != owner &&
		(!nv.IsTagged() || got != types.TaggedDevicesUserID+1+uint(nv.ID())) {
		fd.t.Fatalf(
			"%s: n%d's client was told it logs in as user %d; the server stored its node as user %d's",
			at,
			nv.ID(),
			got,
			owner,
		)
	}

	// The profile its client shows is that user's, whether the login's
	// answer or a map since said it.
	if u, ok := fd.w.Topology.User(owner); ok && !nv.IsTagged() {
		if d := sameJSON("profile", p.UserProfile, wantProfile(u)); d != "" {
			fd.t.Fatalf(
				"%s: n%d's client was told whom it logs in as: %s",
				at,
				nv.ID(),
				d,
			)
		}
	}

	// The login committed while the node is still online, by its old
	// session or the reconnect grace: a route it gained then, it holds
	// once it leaves with no router to take over. The history reads that
	// commit, which the step's settle, past the grace, no longer sees.
	fd.elect()
}

// without is from less rs.
// approve sets id's approved routes through the API, the whole list as
// an admin does, adding add and dropping drop. The API takes one exit
// route in the list for both: an edit of one family is written, and
// modelled, as both, and a list still holding one family, as
// auto-approval of a node announcing one leaves it, gains the other.
func (fd *frontDoor) approve(at string, id types.NodeID, add, drop []int) {
	n, _ := fd.w.Topology.Node(id)
	exits := []int{exitRoute(4), exitRoute(6)}

	widen := func(rs []int) []int {
		if slices.ContainsFunc(
			rs,
			func(r int) bool { return slices.Contains(exits, r) },
		) {
			for _, x := range exits {
				if !slices.Contains(rs, x) {
					rs = append(rs, x)
					fd.run.tally.edits["approval of one exit family: both"]++
				}
			}
		}

		return rs
	}

	add, drop = widen(slices.Clone(add)), widen(slices.Clone(drop))

	want := policymodel.Without(n.Approved, drop)
	for _, r := range add {
		if !slices.Contains(want, r) {
			want = append(want, r)
		}
	}

	if slices.ContainsFunc(want, func(r int) bool { return slices.Contains(exits, r) }) {
		for _, x := range exits {
			if !slices.Contains(want, x) {
				want, add = append(want, x), append(add, x)
				fd.run.tally.edits["approval list holding one exit family: both"]++
			}
		}
	}

	routes := make([]string, 0, len(want))
	for _, r := range want {
		routes = append(routes, policymodel.Prefixes[r].String())
	}

	fd.mustAPI(
		at,
		http.MethodPost,
		fmt.Sprintf("/api/v1/node/%d/approve_routes", id),
		map[string]any{"routes": routes},
		nil,
	)

	if len(add) > 0 {
		fd.apply(policymodel.Approve{ID: id, Routes: add})
		fd.made("Approve", "API")
	}

	if len(drop) > 0 {
		fd.apply(policymodel.Unapprove{ID: id, Routes: drop})
		fd.made("Unapprove", "API")
	}
}

// exitRoute is the index of the exit route of family f.
func exitRoute(f int) int {
	want := tsaddr.AllIPv4()
	if f == 6 {
		want = tsaddr.AllIPv6()
	}

	return slices.Index(policymodel.Prefixes, want)
}

// report has id's client report n's routes and client in a map request of
// its own, as tailscaled does when they change.
func (fd *frontDoor) report(at string, id types.NodeID, n policymodel.Node) {
	nd := fd.nodes[id]
	nd.tc.says(fd.hostinfo(n, true))

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	err := nd.tc.Direct().SendUpdate(ctx)
	if err != nil {
		fd.t.Fatalf("%s: n%d's map request: %v", at, id, err)
	}

	fd.says(id)
}

// connect opens id's map session. A login that was refused left its client asking for
// other tags.
func (fd *frontDoor) connect(at string, id types.NodeID) {
	n, _ := fd.w.Topology.Node(id)
	nd := fd.nodes[id]

	if nd.loggedOut {
		fd.staysOut(context.Background(), at, id)

		return
	}

	// The server takes nothing of the client from a stream. One whose last report was
	// cut off sends it once more, as tailscaled does.
	if !nd.mapped || fd.keys[id].disco != nd.tc.discoKey {
		fd.report(at, id, n)
	}

	nd.tc.says(fd.hostinfo(n, true))

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	// The server heard the client only once the request is there, which the next step can
	// end before. A connection of before a start may turn out closed: tailscaled asks again.
	for range 3 {
		err := cmp.Or(nd.tc.RestartPoll(ctx), nd.tc.AwaitStream(ctx))
		if err != nil {
			fd.t.Fatalf("%s: n%d connects: %v", at, id, err)
		}

		if nd.tc.Polling() || !lostAnswer(nd.tc.PollErr()) {
			break
		}
	}

	fd.says(id)
}

// fdStaysOut counts the clients that ask for a stream under a node key that their node
// has no more.
const fdStaysOut = "a client polls under a key that its node lost"

// staysOut has the client of node id, which has another key since expiry off finished a
// link that nobody waits on, ask for a stream: a stream that it has goes on, but the
// server knows no node of the old key, so the node is offline until a login.
func (fd *frontDoor) staysOut(ctx context.Context, at string, id types.NodeID) {
	tc := fd.nodes[id].tc

	// A login of a new profile can have brought its old key to another node of the device:
	// under it the client is that node.
	if n, held := fd.holder(tc.Persist().PrivateNodeKey.Public()); held && n.ID != id {
		fd.counts(fdStaysOut + ": another node has it")
		fd.apply(policymodel.SetOnline{ID: id, Online: false})

		return
	}

	ctx, cancel := context.WithTimeout(ctx, fdHang)
	defer cancel()

	for range 3 {
		err := cmp.Or(tc.RestartPoll(ctx), tc.AwaitStream(ctx))
		if err != nil {
			fd.t.Fatalf("%s: n%d asks for a stream: %v", at, id, err)
		}

		if tc.Polling() || !lostAnswer(tc.PollErr()) {
			break
		}
	}

	err := tc.PollErr()
	if tc.Polling() || err == nil || !strings.Contains(err.Error(), "node not found") {
		fd.t.Fatalf(
			"%s: n%d has another key than its client, whose stream under the old one ends with %v",
			at,
			id,
			err,
		)
	}

	fd.counts(fdStaysOut)
	fd.apply(policymodel.SetOnline{ID: id, Online: false})
}

// says notes a map request of node id's own client, which brings its disco key: a
// client whose login got no answer may have sent none before.
func (fd *frontDoor) says(id types.NodeID) {
	fd.keys[id] = fdKeys{node: fd.keys[id].node, disco: fd.nodes[id].tc.discoKey}
	fd.heard(id)
}

// staysBehind holds what the logout of ephemeral node id's client under a key that its
// node lost ([fdStaysOut]) was told: that key expired, and the node stays until its
// idle timer takes it, which every look at the model judges ([frontDoor.mustCollect]).
func (fd *frontDoor) staysBehind(at string, id types.NodeID, said registerAnswer) {
	if said != (registerAnswer{expired: true}) {
		fd.t.Fatalf(
			"%s: n%d has another key than its client, whose logout is answered %v",
			at,
			id,
			said,
		)
	}

	fd.made("Leave", "logout under a key that its node lost: it stays")
	fd.apply(policymodel.SetOnline{ID: id, Online: false})
}

// leave deletes id: through the API, or, for an ephemeral node in session,
// sometimes as its client's logout does, its key expired or not.
func (fd *frontDoor) leave(at string, id types.NodeID) {
	nd := fd.nodes[id]

	if nd.Ephemeral && nd.tc.Polling() && rapid.Bool().Draw(fd.t, "ephemeral-logout") {
		ctx, cancel := context.WithTimeout(context.Background(), fdHang)
		defer cancel()

		before := len(nd.tc.RegisterAttempts())

		err := nd.tc.LogoutAndDisconnect(ctx)
		if err != nil {
			fd.t.Fatalf("%s: n%d logs out: %v", at, id, err)
		}

		if nd.loggedOut {
			said := firstAnswer(nd.tc.RegisterAttempts()[before:])
			fd.staysBehind(at, id, said)

			return
		}

		fd.made("Leave", "logout (ephemeral)")
	} else {
		fd.mustAPI(at, http.MethodDelete, fmt.Sprintf("/api/v1/node/%d", id), nil, nil)
		fd.made("Leave", "API")

		// The server ends a deleted node's session.
		if nd.tc.Polling() {
			select {
			case <-nd.tc.pollDone:
			case <-time.After(fdHang):
				fd.t.Fatalf("%s: n%d was deleted, and its map session goes on", at, id)
			}
		}
	}

	fd.drop(id)
	fd.apply(policymodel.Leave{ID: id})
}

// drop ends id's client, its node gone. Until a race is explained that client may
// have logged in to another node: [frontDoor.adopt] ends those left without one.
func (fd *frontDoor) drop(id types.NodeID) {
	if nd := fd.nodes[id]; nd != nil && !fd.racing && !fd.raced {
		nd.tc.cleanupOnce()
	}

	delete(fd.nodes, id)
	delete(fd.keys, id)
	delete(fd.idle, id)
	delete(fd.gone, id)
}

// registrationKeys is the tunnel keys id's client registered with, for
// [policymodel.WireKeys].
func (fd *frontDoor) registrationKeys(id types.NodeID) (key.NodePublic, key.DiscoPublic) {
	k := fd.keys[id]
	return k.node, k.disco
}

// untag makes tagged node e.ID user e.User's, as that user's interactive
// login on it does: when the user can claim the node (it joined through a
// login, or with that user's key). Otherwise the login would add a
// device beside it, which the model cannot follow: left out.
func (fd *frontDoor) untag(at string, e policymodel.Retag) {
	u, _ := fd.w.Topology.User(e.User)

	if n, _ := fd.w.Topology.Node(e.ID); !fd.claims(n, u) {
		fd.made("Login", "left out (a login it cannot claim)")

		return
	}

	n, _ := fd.w.Topology.Node(e.ID)
	polls := fd.login(at, e.ID, u, n)
	fd.made("Login", "interactive login")
	fd.apply(e)
	fd.apply(policymodel.SetOnline{ID: e.ID, Online: polls})
}

// autoApprove has the model run auto-approval on id, as the server does
// after every login, interactive or with a key, under a new node key
// (approveRoutesAfterRegistration): a route an admin unapproved comes back
// if the policy approves it. The model runs it only for a Retag to a
// user, a login taking a node back; for the other logins the driver
// announces what id announces already.
func (fd *frontDoor) autoApprove(id types.NodeID) {
	fd.apply(policymodel.Rekey{ID: id})
}

// login logs id's client in interactively as u, with a new node key, as
// `tailscale up --force-reauth` does; its map session restarts. A login
// that renews a user's node keeps how it registered. One that takes a
// tagged node back registers it as the login does and drops its key, and
// the device the user claimed is no longer ephemeral (processReauthTags),
// so the collector cannot delete it, not even by a timer its last
// disconnect armed. It reports whether the client polls ([frontDoor.away]).
func (fd *frontDoor) login(
	at string,
	id types.NodeID,
	u policymodel.User,
	n policymodel.Node,
) bool {
	nd := fd.nodes[id]
	polls := !fd.away(n)
	out := fd.loginOutcome(n.Machine(), u, nil, nil)
	fd.metLogin("browser", n.Machine(), n.ID, u.ID)

	defer fd.silently(nd.tc, !polls)()

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	fd.byHand = false

	// The machine may have another name since its last login, which the login
	// alone tells when the client is gone before its report.
	hi := fd.loginHostinfo(n, nil)
	if uniform(fd.t, 3, "renamed machine") == 0 {
		hi.Hostname = fmt.Sprintf("renamed%d", uniform(fd.t, 3, "machine name"))
		fd.run.tally.edits["(a login of a renamed machine)"]++
	}

	err := nd.tc.login(
		ctx,
		nd.tc.Persist(),
		"",
		controlclient.LoginInteractive,
		hi,
		fd.approverAt(u),
		polls,
	)
	if err != nil {
		fd.t.Fatalf("%s: n%d logs in as u%d: %v", at, id, u.ID, err)
	}

	fd.rehosted(nil, id, hi.Hostname)
	fd.registeredByHand(id)

	fd.answered(at, id, nd.tc)
	fd.tallyShared(n, "an interactive login")

	nd.loggedOut, nd.asked = false, nil

	fd.loggedIn(id, fd.browserLogin(n, u.ID, false))

	nd.Method, nd.Ephemeral = out.method, out.ephemeral
	if n.Tagged() {
		nd.Key, nd.KeyUser, nd.reusable, nd.Tagged = "", 0, false, false
	}

	return polls
}

// away draws whether a node's client, once logged in, is gone before its
// first poll, as a daemon stopped right after `tailscale up`: no session
// cancels a deletion timer its node's last disconnect or registration
// armed. An online node goes offline by it only where the case waits out
// the reconnect grace, as [frontDoor.setOnline] has it.
func (fd *frontDoor) away(n policymodel.Node) bool {
	if !n.Offline && !fd.patient && !fd.expired(n) {
		return false
	}

	return rapid.IntRange(0, 2).Draw(fd.t, "gone-before-poll") == 2
}

// silently draws whether a client that is away reported nothing of itself
// either: what the login alone wrote then stands.
func (fd *frontDoor) silently(tc *TestClient, away bool) func() {
	tc.silent = away && rapid.Bool().Draw(fd.t, "gone-before-report")
	if tc.silent {
		fd.run.tally.edits["(a login whose client never reported)"]++
	}

	return func() { tc.silent = false }
}

// keyLoginAway logs n in again with its key as [frontDoor.keyLogin] does,
// or, gone before its first poll ([frontDoor.away]), without its session:
// edits, from [frontDoor.keyLoginEdits], then take n offline.
func (fd *frontDoor) keyLoginAway(
	n policymodel.Node,
	edits []policymodel.Edit,
) ([]policymodel.Edit, error) {
	if !fd.away(n) {
		return edits, fd.keyLogin(n, fd.nodes[n.ID].Key)
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	fd.metLogin(keyHow(fd.nodes[n.ID]), n.Machine(), n.ID, fd.nodes[n.ID].KeyUser)

	tc := fd.nodes[n.ID].tc
	defer fd.silently(tc, true)()

	err := tc.login(
		ctx,
		tc.Persist(),
		fd.nodes[n.ID].Key,
		controlclient.LoginInteractive,
		fd.loginHostinfo(n, nil),
		nil,
		false,
	)

	edits = slices.DeleteFunc(edits, func(e policymodel.Edit) bool {
		_, online := e.(policymodel.SetOnline)
		return online
	})

	return append(edits, policymodel.SetOnline{ID: n.ID, Online: false}), err
}

// pick draws one of the nodes ok accepts, in ID order; false when none.
func (fd *frontDoor) pick(
	label string,
	ok func(policymodel.Node, *fdNode) bool,
) (policymodel.Node, bool) {
	var can []policymodel.Node

	for _, n := range fd.w.Topology.Nodes {
		if ok(n, fd.nodes[n.ID]) {
			can = append(can, n)
		}
	}

	if len(can) == 0 {
		return policymodel.Node{}, false
	}

	return can[rapid.IntRange(0, len(can)-1).Draw(fd.t, label)], true
}

// endStep ends a polling node's session for good: an expired key's, which
// ends without the reconnect grace, or in a patient case any.
func (fd *frontDoor) endStep(at string) {
	n, ok := fd.pick("ended", func(n policymodel.Node, nd *fdNode) bool {
		return !n.Offline && nd.tc.Polling() && len(nd.extras) == 0 &&
			(fd.expired(n) || fd.patient)
	})
	if !ok {
		fd.run.tally.steps[stepNames[stepEnd]+" (no node)"]++

		return
	}

	fd.run.tally.steps[stepNames[stepEnd]]++
	fd.flapBeforeEnd(at, n)
	fd.setOnline(at, "end", policymodel.SetOnline{ID: n.ID, Online: false})

	if fd.clock && rapid.Bool().Draw(fd.t, "starts once more") {
		fd.startsAndLeaves(at, n.ID)
	}
}

// lastStart ends the session of an ephemeral node, one that it opens for it where the
// node has none, and has its client start once more. A step seldom ends one of these.
func (fd *frontDoor) lastStart(at string) {
	n, ok := fd.pick("the last start", func(n policymodel.Node, nd *fdNode) bool {
		nv, there := fd.srv.State().GetNodeByID(n.ID)

		return there && nv.IsEphemeral() && !fd.expired(n) && !dueSoon(n) &&
			!nd.loggedOut && len(nd.extras) == 0
	})
	if !ok {
		fd.run.tally.steps[stepNames[stepEnd]+": starts once more (no node)"]++

		return
	}

	if !fd.nodes[n.ID].tc.Polling() {
		fd.setOnline(at, "end", policymodel.SetOnline{ID: n.ID, Online: true})
		fd.settle(at)
	}

	fd.setOnline(at, "end", policymodel.SetOnline{ID: n.ID, Online: false})
	fd.startsAndLeaves(at, n.ID)
}

// startsAndLeaves has the client of node id, away for a drawn while, start again and be
// gone before it says or asks anything: told that it is the node, it has a whole
// timeout from then on, though the timer of its last session runs.
func (fd *frontDoor) startsAndLeaves(at string, id types.NodeID) {
	name := stepNames[stepEnd] + ": starts once more"

	for range rapid.IntRange(1, int(fdClock/time.Second)-1).Draw(fd.t, "away") {
		time.Sleep(time.Second) //nolint:forbidigo // the bubble's clock
		fd.model()
	}

	n, there := fd.w.Topology.Node(id)
	if !there || fd.expired(n) || dueSoon(n) || fd.nodes[id].loggedOut {
		fd.run.tally.steps[name+" (not its node)"]++

		return
	}

	fd.run.tally.steps[name]++

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	// The server goes on with what it reported before.
	tc := fd.nodes[id].tc
	reported := tc.reported
	tc.silent = true

	defer func() { tc.silent, tc.reported = false, reported }()

	err := tc.login(
		ctx,
		tc.Persist(),
		"",
		controlclient.LoginDefault,
		fd.hostinfo(n, true),
		nil,
		false,
	)
	if err != nil {
		fd.t.Fatalf("%s: n%d starts once more: %v", at, id, err)
	}
}

// flapBeforeEnd drops n's session once or twice before it ends for good,
// as a failing network does: each time the client is back inside the
// reconnect grace, so n never goes offline, and its session lives on a
// drawn while. The old session's end arms the collector's timer under the
// new one; the end for good must re-arm it. On the bubble's clock, for a
// live key with no deadline that could fall while the client is away.
func (fd *frontDoor) flapBeforeEnd(at string, n policymodel.Node) {
	if n.Expired || dueSoon(n) || fd.nodes[n.ID].loggedOut {
		return
	}

	nd := fd.nodes[n.ID]

	for range rapid.IntRange(0, 2).Draw(fd.t, "flaps-before-end") {
		fd.run.tally.steps[stepNames[stepEnd]+": a flap first"]++

		// Off the grace's one-second ticks, as weather has it.
		away := rapid.IntRange(1, int(fdGrace/time.Second)-1).Draw(fd.t, "flap-away")

		nd.tc.Disconnect(fd.tb)
		//nolint:forbidigo // the bubble's clock
		time.Sleep(time.Duration(away)*time.Second - time.Second/2)
		fd.connect(at, n.ID)

		for range rapid.IntRange(0, int(fdClock/time.Second)/2).Draw(fd.t, "flap-stay") {
			time.Sleep(time.Second) //nolint:forbidigo // the bubble's clock
			fd.model()
		}
	}
}

// weather moves a polling client's session as networks and tailscaled
// do; the model does not change.
func (fd *frontDoor) weather(at string, kind int) {
	n, ok := fd.pick("weathered", weathers)
	if !ok {
		fd.run.tally.steps[stepNames[kind]+" (no node)"]++

		return
	}

	if fd.nodes[n.ID].loggedOut {
		fd.staysOut(context.Background(), at, n.ID)

		return
	}

	fd.weatherOn(at, kind, n)
}

// weathers reports whether weather may meet n: a key armed to expire may do
// so while the client is away, which asks it to log in again, so weather is
// for live keys.
func weathers(n policymodel.Node, nd *fdNode) bool {
	return !n.Offline && !n.Expired && !dueSoon(n) && nd.tc.Polling()
}

// weatherOn is weather of kind on n.
func (fd *frontDoor) weatherOn(at string, kind int, n policymodel.Node) {
	fd.run.tally.steps[stepNames[kind]]++

	nd := fd.nodes[n.ID]

	if n.Tagged() && nd.Key != "" &&
		slices.ContainsFunc(fd.w.Topology.Nodes, func(m policymodel.Node) bool {
			return m.Machine() == n.Machine() && !m.Tagged() && m.User == nd.KeyUser
		}) {
		fd.run.tally.steps[stepNames[kind]+": a tagged node beside its key user's"]++
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	var (
		eps []tailcfg.Endpoint
		err error
	)

	if kind == stepEndpoints {
		eps = fdEndpoints[rapid.IntRange(0, len(fdEndpoints)-1).Draw(fd.t, "endpoints")]
	}

	// A flapping client stays away a drawn while, on the bubble's clock:
	// up to and past the reconnect grace. Off the grace's one-second ticks,
	// since events of one instant run in no order a schedule replays.
	var away time.Duration

	if kind == stepFlap {
		if k := rapid.IntRange(0, 2*int(fdGrace/time.Second)).Draw(fd.t, "away"); k > 0 {
			away = time.Duration(k)*time.Second - time.Second/2
		}
	}

	// The step runs under the case's schedule: the old stream's end and
	// the new one's admission interleave as the draws say. A node back
	// inside the reconnect grace never went offline.
	start := time.Now()

	fd.concurrently(at+": "+stepNames[kind], func() {
		nv, ok := fd.srv.State().GetNodeByID(n.ID)
		if ok && !nv.IsOnline().Get() && time.Since(start) < fdGrace {
			fd.t.Fatalf(
				"%s: n%d went offline %v into a reconnect, inside the grace",
				at,
				n.ID,
				time.Since(start),
			)
		}
	}, func() {
		switch kind {
		case stepFlap:
			// The session drops and the client registers again, with the
			// key it still has, if any.
			nd.tc.Disconnect(fd.tb)

			if away > 0 {
				time.Sleep(away) //nolint:forbidigo // synctest fake clock

				nv, ok := fd.srv.State().GetNodeByID(n.ID)
				if online := ok && nv.IsOnline().Get(); online != (away < fdGrace) {
					fd.t.Fatalf(
						"%s: n%d online=%v after %v away; the grace is %v",
						at,
						n.ID,
						online,
						away,
						fdGrace,
					)
				}
			}

			err = nd.tc.Login(
				ctx,
				nd.tc.Persist(),
				nd.Key,
				controlclient.LoginDefault,
				fd.hostinfo(n, true),
				nil,
			)
		case stepRestartPoll:
			err = nd.tc.RestartPoll(ctx)
		case stepClientRestart:
			err = nd.tc.Restart(ctx, fd.hostinfo(n, true))
		case stepEndpoints:
			// A login that was refused left its client asking for other tags.
			nd.tc.says(fd.hostinfo(n, true))
			nd.tc.Direct().SetEndpoints(eps)
			err = nd.tc.Direct().SendUpdate(ctx)
		}
	})

	if eps != nil {
		nd.life.Endpoints = addrPorts(eps)
	}

	if kind == stepClientRestart {
		// The restart gave its client a new disco key, which its entry
		// must carry once its registration lands.
		keys := fd.keys[n.ID]
		keys.disco = nd.tc.discoKey
		fd.keys[n.ID] = keys
	}

	if err != nil {
		fd.t.Fatalf("%s: n%d %s: %v", at, n.ID, stepNames[kind], err)
	}

	// A flap wakes its node under its unchanged node key: no join, so a
	// key no node joined with yet stays unused (docs/ref/registration.md).
	if _, joined := fd.firstUsed[nd.Key]; kind == stepFlap && joined {
		fd.keyFirstUsed(at, n.ID)
	}
}

// fdRowWait is how long the server waits for a row whose lost write may still have it.
const fdRowWait = 500 * time.Millisecond

// fdGrace is how long a map session's end waits for its node to come
// back before it takes the node offline: SaaS tells peers a node left
// after about that long.
const fdGrace = 15 * time.Second

// fdClock is the ephemeral inactivity timeout a case drawing the short
// clock runs the garbage collector on: the least the documentation
// allows, which the bubble's clock waits out for free.
const fdClock = 66 * time.Second

// clockStep exercises the inactivity clock the ephemeral garbage collector
// runs on: an ephemeral node's poll ends, which arms its deletion timer,
// and it polls again well inside the timeout, as a client on flapping
// network weather does, without registering — the key it joined with may
// be spent, revoked with its user, or refused; the map session its own
// connect opens is what cancels the timer ([WithEphemeralTimeout]). The
// step waits the timeout out: a timer its own connect leaves armed
// deletes the node under its live session. Only a case that drew the
// short clock runs it.
func (fd *frontDoor) clockStep(at string) {
	if !fd.clock {
		fd.run.tally.steps[stepNames[stepClock]+" (no clock)"]++

		return
	}

	n, ok := fd.pick("clocked", func(n policymodel.Node, nd *fdNode) bool {
		if !nd.Ephemeral || n.Offline || n.Expired || dueSoon(n) ||
			nd.loggedOut || !nd.tc.Polling() {
			return false
		}

		// What the step breaks is the connect cancelling the timer, so the
		// node must still be ephemeral in the server's eyes: a login may
		// have taken it back as a user's device since.
		nv, has := fd.srv.State().GetNodeByID(n.ID)

		return has && nv.IsEphemeral()
	})
	if !ok {
		fd.run.tally.steps[stepNames[stepClock]+" (no node)"]++

		return
	}

	fd.run.tally.steps[stepNames[stepClock]]++

	nd := fd.nodes[n.ID]

	// The clock is wall time; nothing in the state tells the timer's
	// position, so the step waits it out by sleeping.
	nd.tc.Disconnect(fd.tb)
	time.Sleep(fdClock / 8) //nolint:forbidigo // arming the timer mid-window
	fd.connect(at, n.ID)
	time.Sleep(fdClock + 4*time.Second) //nolint:forbidigo // the timer's own wait

	if !nd.tc.Polling() {
		fd.t.Fatalf("%s: n%d does not poll again after its reconnect", at, n.ID)
	}
}

// passStep lets the clock pass with no write, as on a quiet tailnet: on
// the bubble's clock, up to twice the short ephemeral inactivity timeout,
// so what runs on timers (the collector, the reconnect grace, keepalives)
// fires as it would. The collector is looked at each second, so a
// deletion inside the pass is judged by when it happened, not by when
// the pass ended.
func (fd *frontDoor) passStep() {
	fd.run.tally.steps[stepNames[stepPass]]++

	n := rapid.IntRange(1, int(2*fdClock/time.Second)).Draw(fd.t, "passes")
	for range n {
		time.Sleep(time.Second) //nolint:forbidigo // the bubble's clock
		fd.model()
	}
}

// sessionsStep drives one node holding more than one live map session:
// streams opened beside its first on the same device's identity, any of
// them ended, and commits they must all see, run concurrently under the
// case's schedule ([frontDoor.streams]); or past the hub's limit, where
// the oldest stream is closed for the newcomer. The model changes nothing
// — a node is online while any of its sessions polls, and every client
// holds what a fresh session is given, whatever the hub does with the
// streams it admits.
func (fd *frontDoor) sessionsStep(at string) {
	fd.run.tally.steps[stepNames[stepSecond]]++

	n, ok := fd.pick("two-sessions", func(n policymodel.Node, nd *fdNode) bool {
		return !n.Offline && !n.Expired && !nd.loggedOut && nd.tc.Polling()
	})
	if !ok {
		fd.run.tally.steps[stepNames[stepSecond]+" (no node)"]++

		return
	}

	nd := fd.nodes[n.ID]

	switch rapid.IntRange(0, 1).Draw(fd.t, "sessions") {
	case 0:
		fd.streams(at, n)

	default:
		// Past the limit: the fifth stream closes the oldest, the node
		// stays online through the rest, and the evicted client does not
		// thrash reconnecting.
		fd.run.tally.steps[stepNames[stepSecond]+": past the limit, the oldest evicted"]++

		for range 4 {
			nd.extras = append(nd.extras, fd.secondClient(n))
		}

		fd.quiet(at)

		if nd.tc.Polling() {
			fd.t.Fatalf(
				"%s: n%d holds %d live sessions, and its oldest stream is not closed for the newcomer",
				at,
				n.ID,
				len(nd.extras)+1,
			)
		}

		fd.quiet(at)

		if nd.tc.Polling() {
			fd.t.Fatalf("%s: n%d's evicted stream came back on its own", at, n.ID)
		}

		// The last of them leaves before the first comes back or after it: a draw says,
		// for the server then waits for a client a second longer or not at all.
		extras := nd.extras
		nd.extras = nil

		leave := func() {
			for _, extra := range extras {
				extra.Disconnect(fd.tb)
			}
		}
		comesBack := func() {
			ctx, cancel := context.WithTimeout(context.Background(), fdHang)
			defer cancel()

			err := nd.tc.RestartPoll(ctx)
			if err != nil {
				fd.t.Fatalf("%s: n%d's evicted one is not back: %v", at, n.ID, err)
			}
		}

		fd.concurrently(at+": the evicted one comes back", nil, leave, comesBack)

		fd.quiet(at)
	}
}

// sshPair is a source node and the destination login a check rule lets
// a connection claim.
type sshPair struct {
	src   policymodel.Node
	login string
}

// checkPairs is the source nodes and destination logins the served check
// rules cover, and the sources no check rule covers at all.
func (fd *frontDoor) checkPairs(
	rules []*tailcfg.SSHRule,
) ([]sshPair, map[types.NodeID]bool) {
	var covered []sshPair

	uncovered := make(map[types.NodeID]bool, len(fd.w.Topology.Nodes))

	for _, m := range fd.w.Topology.Nodes {
		uncovered[m.ID] = true
	}

	for _, r := range rules {
		if r == nil || r.Action == nil || r.Action.HoldAndDelegate == "" {
			continue
		}

		for _, p := range r.Principals {
			if p == nil {
				continue
			}

			// The rule names its sources by address, as the wire
			// serves them; a principal naming none stands for any
			// source.
			var srcs []policymodel.Node

			switch p.NodeIP {
			case "":
				// A principal naming no address stands for any
				// source: every node is one.
				srcs = fd.w.Topology.Nodes

				clear(uncovered)
			default:
				addr, err := netip.ParseAddr(p.NodeIP)
				if err != nil {
					continue
				}

				for _, m := range fd.w.Topology.Nodes {
					if m.V4 == addr || m.V6 == addr {
						srcs = []policymodel.Node{m}

						break
					}
				}
			}

			for _, src := range srcs {
				if p.NodeIP != "" {
					delete(uncovered, src.ID)
				}

				// The logins the rule's served map lets the connection
				// claim: root when granted, any non-root login when the
				// wildcard grants it (the source user's own name), and
				// any literal user the rule names.
				if r.SSHUsers["root"] == "root" {
					covered = append(covered, sshPair{src, "root"})
				}

				if r.SSHUsers["*"] == "=" && !src.Tagged() {
					if u, _ := fd.w.Topology.User(src.User); u.Name != "" {
						covered = append(covered, sshPair{src, u.Name})
					}
				}

				for login, local := range r.SSHUsers {
					if login != "root" && login != "*" && local != "" {
						covered = append(covered, sshPair{src, login})
					}
				}
			}
		}
	}

	return covered, uncovered
}

// makeCheckPair leaves the world holding a check rule covering a root
// login to dst, as an admin writes one, reporting whether it did: it
// needs a policy the tokens of which are unambiguous, and for a user's
// destination a reference naming the user alone. A literal login is
// only allowed within one user, so a user's rule stays on that user's
// both sides; a tagged destination takes every member's source, so a
// source's move to another user stays checked, or one user's. The
// rule's check period is drawn as written.
func (fd *frontDoor) makeCheckPair(dst policymodel.Node) bool {
	v := policymodel.NewView(fd.w)

	if len(v.AmbiguousRefs()) > 0 {
		return false
	}

	var src, to policymodel.Sel

	if dst.Tagged() {
		to = policymodel.Sel{Kind: policymodel.SelTag, I: dst.Tags[0]}
		src = policymodel.Sel{Kind: policymodel.SelMember}

		if users := fd.w.Topology.Users; len(users) > 0 &&
			uniform(fd.t, 8, "check-src-member") == 0 {
			u := users[uniform(fd.t, len(users), "check-src-user")]
			if ref := soloRef(v, u); ref >= 0 {
				src = policymodel.Sel{Kind: policymodel.SelUser, I: ref}
			}
		}
	} else {
		dstUser, _ := fd.w.Topology.User(dst.User)

		ref := soloRef(v, dstUser)
		if dstUser.ID == 0 || ref < 0 {
			return false
		}

		src = policymodel.Sel{Kind: policymodel.SelUser, I: ref}
		to = src
	}

	p := fd.w.Policy
	p.SSH = append(slices.Clone(p.SSH), policymodel.SSHRule{
		Check:  true,
		Src:    []policymodel.Sel{src},
		Dst:    []policymodel.Sel{to},
		Users:  []int{0}, // root
		Period: fd.checkPeriod(),
	})

	fd.setPolicy(p)
	fd.made("policy", "a check rule for the ssh step")

	return true
}

// checkPeriod draws a check rule's period, on the bubble's clock mostly
// one a recheck can wait out.
func (fd *frontDoor) checkPeriod() int {
	var short []int

	for i, p := range policymodel.CheckPeriods {
		d, err := time.ParseDuration(p)
		if err == nil && d > 0 && d <= fdSSHWait {
			short = append(short, i)
		}
	}

	if uniform(fd.t, 4, "short-period") != 0 {
		return short[uniform(fd.t, len(short), "check-period")]
	}

	return uniform(fd.t, len(policymodel.CheckPeriods), "check-period")
}

// soloRef is a user reference naming u alone, or -1.
func soloRef(v *policymodel.View, u policymodel.User) int {
	if u.ID == 0 {
		return -1
	}

	for r := range policymodel.UserRefs {
		if us := v.RefUsers(r); len(us) == 1 && us[0] == u.ID && !v.Ambiguous(r) {
			return r
		}
	}

	return -1
}

// sshCheckStep drives the SSH check action end to end, as tailscaled
// runs it: the destination node polls its served policy's check rule
// over its Noise connection, the answer holds and delegates, the check
// is approved or rejected through the auth endpoints the hardening made
// SSH-check-only, and the follow-up is given the verdict the approval
// left. A follow-up for a verdict a check has already spent is decided
// again, never replayed, and a poll for a connection no check rule
// covers is refused at once, never held.
func (fd *frontDoor) sshCheckStep(at string) {
	fd.run.tally.steps[stepNames[stepSSHCheck]]++

	n, ok := fd.sshDst()
	if !ok {
		fd.run.tally.steps[stepNames[stepSSHCheck]+" (no node)"]++

		return
	}

	nd := fd.nodes[n.ID]

	var rules []*tailcfg.SSHRule
	if p := nd.tc.Netmap().SSHPolicy; p != nil {
		rules = p.Rules
	}

	covered, uncovered := fd.checkPairs(rules)

	kind := uniform(fd.t, 4, "ssh-check")

	if kind == 3 {
		// An approval an earlier step made, polled again after whatever
		// ran since.
		if !fd.repollApproved(at) {
			fd.run.tally.steps[stepNames[stepSSHCheck]+" (no approval to poll again)"]++
		}

		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	if kind < 2 && (len(covered) == 0 || uniform(fd.t, 4, "own-check-rule") != 0) {
		// The drawn policy drew no check rule a concrete pair and login
		// answer to, or the step writes its own, whose period and
		// sources it draws; so the approve and reject shapes run
		// wherever the step is drawn. The re-read rules then name the
		// pair; the uncovered set the refusal shape reads is stale, and
		// that shape was not drawn.
		if fd.makeCheckPair(n) {
			fd.settle(at)

			rules = nil
			if p := nd.tc.Netmap().SSHPolicy; p != nil {
				rules = p.Rules
			}

			covered, _ = fd.checkPairs(rules)
		}
	}

	if kind == 2 {
		// A poll no check rule covers: refused at once, never held.
		sources := slices.Sorted(maps.Keys(uncovered))
		if len(sources) == 0 {
			fd.run.tally.steps[stepNames[stepSSHCheck]+": every source checked (no refusal to drive)"]++

			return
		}

		src := sources[rapid.IntRange(0, len(sources)-1).Draw(fd.t, "uncovered")]
		login := fdSSHLogins[rapid.IntRange(0, len(fdSSHLogins)-1).Draw(fd.t, "login")]

		// The poll comes from the destination's own client, as tailssh
		// polls over the machine the connection lands on.
		action, err := nd.tc.SSHAction(ctx, src, n.ID, login, "")
		if err != nil {
			fd.t.Fatalf("%s: n%d's check of n%d as %s: %v", at, src, n.ID, login, err)
		}

		if action.HoldAndDelegate != "" || action.Accept {
			fd.t.Fatalf(
				"%s: n%d's connection to n%d as %s, which no check rule covers, is held or accepted: %+v",
				at,
				src,
				n.ID,
				login,
				action,
			)
		}

		fd.run.tally.steps[stepNames[stepSSHCheck]+": no rule, refused"]++

		return
	}

	if kind < 2 {
		if len(covered) == 0 {
			fd.run.tally.steps[stepNames[stepSSHCheck]+" (no check rule with a concrete login)"]++

			return
		}

		p := fd.checkedPair(covered)
		g := fd.checkParams(at, p.src.ID, n.ID, p.login)

		action := fd.sshPoll(at, p.src.ID, n.ID, p.login, "check")
		if action.Accept {
			return
		}

		approving := time.Now()

		spent, err := authIDOfHoldURL(action.HoldAndDelegate)
		if err != nil {
			fd.t.Fatalf(
				"%s: n%d's check of n%d as %s holds a URL with no auth id: %v",
				at,
				p.src.ID,
				n.ID,
				p.login,
				err,
			)
		}

		// The first round approves; a check vouches for one connection,
		// so a second follow-up for the spent verdict is decided again,
		// never replayed, and the fresh check it is given rejects.
		path, body := fd.verdict("approve", spent)
		fd.mustAPI(at, http.MethodPost, path, body, nil)
		fd.run.tally.steps[stepNames[stepSSHCheck]+": approved"]++

		follow, err := nd.tc.SSHAction(ctx, p.src.ID, n.ID, p.login, spent.Raw())
		if err != nil {
			fd.t.Fatalf(
				"%s: n%d's follow-up of n%d as %s: %v",
				at,
				p.src.ID,
				n.ID,
				p.login,
				err,
			)
		}

		if !follow.Accept {
			fd.t.Fatalf(
				"%s: n%d's approved check of n%d as %s is not accepted: %+v",
				at,
				p.src.ID,
				n.ID,
				p.login,
				follow,
			)
		}

		fd.sshApproved(p.src.ID, n.ID, p.login, approving)

		again, err := nd.tc.SSHAction(ctx, p.src.ID, n.ID, p.login, spent.Raw())
		if err != nil {
			fd.t.Fatalf(
				"%s: n%d's replayed follow-up of n%d as %s: %v",
				at,
				p.src.ID,
				n.ID,
				p.login,
				err,
			)
		}

		if again.Accept || again.Reject {
			fd.t.Fatalf(
				"%s: n%d's spent check of n%d as %s is replayed to a second follow-up: %+v",
				at,
				p.src.ID,
				n.ID,
				p.login,
				again,
			)
		}

		fresh, err := authIDOfHoldURL(again.HoldAndDelegate)
		if err != nil {
			fd.t.Fatalf(
				"%s: n%d's re-decided check of n%d as %s holds no new auth id: %v",
				at,
				p.src.ID,
				n.ID,
				p.login,
				err,
			)
		}

		if fresh == spent {
			fd.t.Fatalf(
				"%s: n%d's re-decided check of n%d as %s reuses the spent auth id",
				at,
				p.src.ID,
				n.ID,
				p.login,
			)
		}

		fd.run.tally.steps[stepNames[stepSSHCheck]+": re-decided"]++

		// The second round rejects through the fresh check.
		path, body = fd.verdict("reject", fresh)
		fd.mustAPI(at, http.MethodPost, path, body, nil)
		fd.run.tally.steps[stepNames[stepSSHCheck]+": rejected"]++

		last, err := nd.tc.SSHAction(ctx, p.src.ID, n.ID, p.login, fresh.Raw())
		if err != nil {
			fd.t.Fatalf(
				"%s: n%d's rejected follow-up of n%d as %s: %v",
				at,
				p.src.ID,
				n.ID,
				p.login,
				err,
			)
		}

		if !last.Reject {
			fd.t.Fatalf(
				"%s: n%d's rejected check of n%d as %s is not rejected: %+v",
				at,
				p.src.ID,
				n.ID,
				p.login,
				last,
			)
		}

		fd.recheck(at, p, n.ID, g)
	}
}

// sshDst draws an SSH check's destination: a live node whose client
// polls, its served rules what the client itself has. Mostly a tagged
// one, which any user's source may reach.
func (fd *frontDoor) sshDst() (policymodel.Node, bool) {
	live := func(n policymodel.Node, nd *fdNode) bool {
		return !n.Offline && !nd.loggedOut && nd.tc.Polling() && nd.tc.Netmap() != nil
	}

	n, ok := fd.pick("ssh-dst", func(n policymodel.Node, nd *fdNode) bool {
		return live(n, nd) && n.Tagged()
	})
	if !ok || uniform(fd.t, 4, "ssh-dst-any") == 0 {
		n, ok = fd.pick("ssh-dst", live)
	}

	return n, ok
}

// checkedPair draws the pair a check drives from covered: mostly a
// source another user's login can claim, whose owner the recheck may
// move to that user.
func (fd *frontDoor) checkedPair(covered []sshPair) sshPair {
	if claimable := slices.DeleteFunc(slices.Clone(covered), func(p sshPair) bool {
		return fd.nodes[p.src.ID].Method == util.RegisterMethodAuthKey
	}); len(claimable) > 0 && uniform(fd.t, 4, "claimable-src") != 0 {
		covered = claimable
	}

	return covered[rapid.IntRange(0, len(covered)-1).Draw(fd.t, "checked")]
}

// checkParams holds the check period the server resolves for src logging
// in to dst as login to the reference's, and returns the reference's.
func (fd *frontDoor) checkParams(
	at string,
	src, dst types.NodeID,
	login string,
) policymodel.SSHGrant {
	g, _ := policymodel.RefOf(fd.w).SSH(src, dst, login)

	period, found := fd.srv.State().SSHCheckParams(src, dst, login)
	if found != g.Check || period != g.Period {
		fd.t.Fatalf(
			"%s: n%d's check of n%d as %s resolves to (%v, %t), the policy grants (%v, %t)",
			at,
			src,
			dst,
			login,
			period,
			found,
			g.Period,
			g.Check,
		)
	}

	return g
}

// fdSSHLogins are the concrete destination logins a check rule may map.
var fdSSHLogins = []string{"root", "alice"}

// authIDOfHoldURL is the auth id a HoldAndDelegate URL carries.
func authIDOfHoldURL(holdURL string) (types.AuthID, error) {
	u, err := url.Parse(holdURL)
	if err != nil {
		return types.AuthID(""), fmt.Errorf("parsing the hold URL: %w", err)
	}

	return types.AuthIDFromString(u.Query().Get("auth_id"))
}

// fdStreams bounds the streams a streams step keeps a node at, below the
// hub's limit, past which admission evicts (the other sessions case).
const fdStreams = 4

// fdStream is one map stream of a streams step: ready once its client
// polls.
type fdStream struct {
	tc    *TestClient
	ready chan struct{}
}

// streams draws a handful of ops on n's map streams and runs them
// concurrently under the case's schedule: a stream opened beside the
// others, any stream ended, whichever epoch it holds, and the node's
// report of new endpoints, a commit every live stream must see. A stream
// is live from its op's start until its end's, and the node may go
// offline only while none is: at every moment the schedule stops at, a
// node whose live streams never ran out is online, its key unexpired.
// Once quiet, the State counts one session per stream still polling, and
// the node is online while any does, its key unexpired.
func (fd *frontDoor) streams(at string, n policymodel.Node) {
	nd := fd.nodes[n.ID]

	ready := make(chan struct{})
	close(ready)

	var (
		mu sync.Mutex
		// live counts the streams the ops started and did not end; ran
		// out is whether it ever reached zero.
		live   = 1
		ranOut bool
		// reported are the endpoints the client reported last, nil for none.
		reported []netip.AddrPort
		// reporting holds the client's one report in flight: tailscaled
		// sends the next once the last was answered.
		reporting = make(chan struct{}, 1)
	)

	streams := []*fdStream{{tc: nd.tc, ready: ready}}
	ending := map[int]bool{}

	var ops []func()

	started := func(d int) {
		mu.Lock()
		defer mu.Unlock()

		live += d
		ranOut = ranOut || live == 0
	}

	for range rapid.IntRange(1, 4).Draw(fd.t, "stream ops") {
		switch rapid.IntRange(0, 2).Draw(fd.t, "stream op") {
		case 0:
			if len(streams) >= fdStreams {
				continue
			}

			fd.run.tally.steps[stepNames[stepSecond]+": a stream opened"]++

			s := &fdStream{ready: make(chan struct{})}
			name := fmt.Sprintf("n%d-again-%d", n.ID, len(streams))
			streams = append(streams, s)

			ops = append(ops, func() {
				started(1)

				s.tc = SecondSessionClient(
					fd.tb,
					fd.srv,
					name,
					nd.tc,
					fd.hostinfo(n, true),
				)
				close(s.ready)
			})
		case 1:
			var can []int

			for i := range streams {
				if !ending[i] {
					can = append(can, i)
				}
			}

			if len(can) == 0 {
				continue
			}

			i := can[rapid.IntRange(0, len(can)-1).Draw(fd.t, "stream ended")]

			// The node's last stream ending waits out the reconnect
			// grace: on the bubble's clock, or in a patient case.
			fd.run.tally.steps[stepNames[stepSecond]+": a stream ended"]++

			ending[i] = true
			s := streams[i]

			ops = append(ops, func() {
				started(-1)
				<-s.ready
				s.tc.Disconnect(fd.tb)
			})
		default:
			fd.run.tally.steps[stepNames[stepSecond]+": a commit every stream must see"]++

			eps := fdEndpoints[rapid.IntRange(0, len(fdEndpoints)-1).Draw(fd.t, "endpoints")]
			hi := fd.hostinfo(n, true)

			ops = append(ops, func() {
				ctx, cancel := context.WithTimeout(context.Background(), fdHang)
				defer cancel()

				reporting <- struct{}{}

				defer func() { <-reporting }()

				reported = addrPorts(eps)

				nd.tc.Direct().SetHostinfo(hi)
				nd.tc.Direct().SetEndpoints(eps)

				err := nd.tc.Direct().SendUpdate(ctx)
				if err != nil {
					fd.t.Fatalf("%s: n%d reports endpoints: %v", at, n.ID, err)
				}
			})
		}
	}

	fd.concurrently(at+": streams", func() {
		mu.Lock()
		lived, streams := !ranOut, live
		mu.Unlock()

		nv, ok := fd.srv.State().GetNodeByID(n.ID)
		if lived && ok && !nv.IsOnline().Get() && !fd.expired(n) {
			fd.t.Fatalf(
				"%s: n%d went offline with %d of its streams live throughout",
				at,
				n.ID,
				streams,
			)
		}
	}, ops...)

	fd.quiet(at)

	var extras []*TestClient

	polling := 0

	for i, s := range streams {
		if !s.tc.Polling() {
			continue
		}

		polling++

		if i > 0 {
			extras = append(extras, s.tc)
		}
	}

	// The streams wrote the node: a key past its deadline is applied, and
	// an expired node is offline whatever polls.
	nv, _ := fd.srv.State().GetNodeByID(n.ID)

	if reported != nil {
		nd.life.Endpoints = reported
	}

	if nv.ActiveSessions() != polling ||
		nv.IsOnline().Get() != (polling > 0 && !fd.expired(n)) {
		fd.t.Fatalf(
			"%s: n%d has %d streams polling, the State %d sessions, online %t",
			at,
			n.ID,
			polling,
			nv.ActiveSessions(),
			nv.IsOnline().Get(),
		)
	}

	// The model has the node polling through its first client.
	if !nd.tc.Polling() {
		ctx, cancel := context.WithTimeout(context.Background(), fdHang)
		defer cancel()

		err := nd.tc.RestartPoll(ctx)
		if err != nil {
			fd.t.Fatalf("%s: n%d's first session does not come back: %v", at, n.ID, err)
		}
	}

	nd.extras = extras

	fd.settle(at)

	for _, extra := range extras {
		extra.Disconnect(fd.tb)
	}

	nd.extras = nil

	fd.quiet(at)
}

// concurrently runs ops under the case's schedule, idle observing each
// moment it stops at.
func (fd *frontDoor) concurrently(label string, idle func(), ops ...func()) {
	fd.sched.Run(label, idle, fd.arrivesOnFailure(ops)...)
}

// arrivesOnFailure has the COMMIT on its way arrive once one of ops fails the case: the
// others may wait for a row that it holds, and the case says what failed only once all
// that runs has ended.
func (fd *frontDoor) arrivesOnFailure(ops []func()) []func() {
	if fd.faults == nil || fd.faults.late == nil {
		return ops
	}

	arrive := fd.faults.late.arrive
	out := make([]func(), len(ops))

	for i, o := range ops {
		out[i] = func() {
			over := false

			defer func() {
				if !over {
					arrive()
				}
			}()

			o()

			over = true
		}
	}

	return out
}

// secondClient opens a further map session of node n on the same device
// identity as its client, which stays open beside it.
func (fd *frontDoor) secondClient(n policymodel.Node) *TestClient {
	fd.t.Helper()

	name := fmt.Sprintf("n%d-again-%d", n.ID, len(fd.nodes[n.ID].extras)+1)
	tc := SecondSessionClient(
		fd.tb,
		fd.srv,
		name,
		fd.nodes[n.ID].tc,
		fd.hostinfo(n, true),
	)

	fd.run.tally.steps[stepNames[stepSecond]+": a second stream"]++

	return tc
}

// rename has an admin rename a node, as `headscale nodes set <node> --name <name>` does.
func (fd *frontDoor) rename(at string) {
	n, ok := fd.pick("renamed", func(policymodel.Node, *fdNode) bool { return true })
	if !ok {
		fd.run.tally.steps[stepNames[stepRename]+" (no node)"]++

		return
	}

	fd.run.tally.steps[stepNames[stepRename]]++

	name := fd.nodeName("name")
	holder := fd.nameHolder(name)

	err := fd.api(
		http.MethodPost,
		fmt.Sprintf("/api/v1/node/%d/rename/%s", n.ID, name),
		nil,
		nil,
	)

	switch {
	case holder == 0 && err != nil:
		fd.t.Fatalf(
			"%s: n%d is not renamed %q, which no node holds: %v",
			at,
			n.ID,
			name,
			err,
		)
	case holder != 0 && holder != n.ID && err == nil:
		fd.t.Fatalf("%s: n%d is renamed %q, which n%d holds", at, n.ID, name, holder)
	case err == nil:
		fd.nodes[n.ID].name = name
	}
}

// nodeName draws a name an admin gives a node: often one that a client's
// hostname gives, now or beside another node of that hostname.
func (fd *frontDoor) nodeName(label string) string {
	names := slices.Clone(fdNames)

	for _, id := range slices.Sorted(maps.Keys(fd.nodes)) {
		if host := fd.nodes[id].host; host != "" {
			names = append(names, host, host+"-1")
		}
	}

	return names[uniform(fd.t, len(names), label)]
}

// nameHolder is the node whose MagicDNS label is name, or zero.
func (fd *frontDoor) nameHolder(name string) types.NodeID {
	for _, o := range fd.w.Topology.Nodes {
		if nd := fd.nodes[o.ID]; nd != nil && nd.name == name {
			return o.ID
		}
	}

	return 0
}

// uniqueName is the label id gets from hostname: the hostname, else the
// first of hostname-1, hostname-2, … no other node holds (CHANGELOG
// #3202, as Tailscale SaaS). The front door's hostnames are labels
// already.
func (fd *frontDoor) uniqueName(id types.NodeID, hostname string) string {
	name := hostname

	for i := 1; ; i++ {
		if h := fd.nameHolder(name); h == 0 || h == id {
			return name
		}

		name = fmt.Sprintf("%s-%d", hostname, i)
	}
}

// fdBaseDomain is the domain MagicDNS names live under.
const fdBaseDomain = "frontdoor.example"

// fdNames are names an admin gives nodes; two nodes may be given one.
var fdNames = []string{"web", "db", "n1"}

// fdEndpoints are what a client may report it is reachable at.
var fdEndpoints = [][]tailcfg.Endpoint{
	{
		{Addr: netip.MustParseAddrPort("192.0.2.1:41641"), Type: tailcfg.EndpointLocal},
	},
	{
		{Addr: netip.MustParseAddrPort("198.51.100.7:3478"), Type: tailcfg.EndpointSTUN},
		{Addr: netip.MustParseAddrPort("192.0.2.1:41641"), Type: tailcfg.EndpointLocal},
	},
	{
		{
			Addr: netip.MustParseAddrPort("[2001:db8::1]:41641"),
			Type: tailcfg.EndpointLocal,
		},
	},
}

// logout logs a client out, as `tailscale logout` does: its node expires,
// an ephemeral one is deleted, and its session ends.
func (fd *frontDoor) logout(at string) {
	n, ok := fd.pick(
		"logs-out",
		func(_ policymodel.Node, nd *fdNode) bool { return !nd.loggedOut },
	)
	if !ok {
		fd.run.tally.steps[stepNames[stepLogout]+" (no node)"]++

		return
	}

	fd.run.tally.steps[stepNames[stepLogout]]++

	nd := fd.nodes[n.ID]
	due := fd.expired(n)

	var before *time.Time
	if due {
		before = fd.expiryOf(at, n.ID)
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	start := time.Now()

	err := nd.tc.LogoutAndDisconnect(ctx)
	if err != nil {
		fd.t.Fatalf("%s: n%d logs out: %v", at, n.ID, err)
	}

	if nd.Ephemeral {
		fd.drop(n.ID)
		fd.apply(policymodel.Leave{ID: n.ID})

		return
	}

	nd.loggedOut = true
	if !due {
		nd.loggedOutAt(start)
	}

	// The client sends the sentinel 1970 as its logout's expiry; headscale
	// stores the logout's time instead (hscontrol/auth.go), which peers
	// then show. SaaS backdates a tagged node's by about a day (capture
	// expiry, D5-logout-tagged), an open decision (PBT.md). A key already
	// expired or due keeps its expiry (capture expiry, D3, D4). v0
	// answers times to the microsecond, truncated.
	got := fd.expiryOf(at, n.ID)
	lo, hi := start.UTC().
		Truncate(time.Microsecond),
		time.Now().
			UTC().
			Truncate(time.Microsecond)

	switch {
	case due && (got == nil || before == nil || !got.Equal(*before)):
		fd.t.Fatalf(
			"%s: n%d, its key expired at %v, logged out, and its expiry is %v",
			at,
			n.ID,
			before,
			got,
		)
	case due:
		fd.made("Logout", "an expired key's expiry kept")
	case got == nil || got.Before(lo) || got.After(hi):
		fd.t.Fatalf(
			"%s: n%d logged out between %v and %v, and its expiry is %v",
			at,
			n.ID,
			lo,
			hi,
			got,
		)
	}

	fd.apply(policymodel.SetExpired{ID: n.ID, Expired: true})
	fd.apply(policymodel.SetOnline{ID: n.ID, Online: false})
}

// expiryOf is id's key expiry as v0 reads it.
func (fd *frontDoor) expiryOf(at string, id types.NodeID) *time.Time {
	var v struct {
		Expiry *time.Time `json:"expiry"`
	}

	fd.mustAPI(at, http.MethodGet, fmt.Sprintf("/api/headscale/v0/nodes/%d", id), nil, &v)

	return v.Expiry
}

// approversLeave draws that the policy stops approving a route that it approved for
// n: that alone takes no approval away, and the next login does.
func (fd *frontDoor) approversLeave(at string, n policymodel.Node) {
	if len(n.AutoApproved) == 0 || len(policymodel.NewView(fd.w).AmbiguousRefs()) > 0 ||
		rapid.Bool().Draw(fd.t, "its approvers stay") {
		return
	}

	r := n.AutoApproved[uniform(fd.t, len(n.AutoApproved), "no longer approved")]
	fd.edit(
		at,
		policymodel.SetAutoApprovers{
			AutoApprovers: policymodel.NotApproving(fd.w.Policy.AutoApprovers, r),
		},
		nil,
	)
	fd.made("Login", "its approvers left")
}

// relogin renews a node whose client logged out or whose key expired: it
// logs in again with a new node key, with its reusable pre-auth key or
// interactively as its user, and connects. One whose user's login takes
// another node of the device, a tagged one say, is left to the races. A tagged
// node with no such key has no way back but a login that untags it. A user's own key presented
// for a node an admin tagged since takes it back as that user's device,
// untagged and no longer ephemeral (preAuthKeyClaimsTaggedNode).
func (fd *frontDoor) relogin(at string) {
	n, ok := fd.pick("logs-in", func(n policymodel.Node, nd *fdNode) bool {
		owner, _ := fd.w.Topology.User(n.User)

		return (n.Expired || nd.loggedOut) &&
			(nd.Key != "" && fd.keySpeaksFor(n) || !n.Tagged() && fd.claims(n, owner))
	})
	if !ok {
		fd.run.tally.steps[stepNames[stepRelogin]+" (no node)"]++

		return
	}

	fd.run.tally.steps[stepNames[stepRelogin]]++

	fd.approversLeave(at, n)

	n, ok = fd.w.Topology.Node(n.ID)
	if !ok {
		fd.run.tally.steps[stepNames[stepRelogin]+" (no node)"]++

		return
	}

	nd := fd.nodes[n.ID]

	// A single-use key is spent by the registration: presented again, it
	// is refused and the node stays as it was. Its user may then log in
	// interactively, when the node is theirs to log in.
	if nd.Key != "" && !nd.reusable && fd.keySpeaksFor(n) {
		owner, _ := fd.w.Topology.User(n.User)
		interactive := !n.Tagged() && fd.claims(n, owner)

		if !interactive || rapid.Bool().Draw(fd.t, "spent-key-first") {
			err := fd.keyLogin(n, nd.Key)
			if err == nil || !strings.Contains(err.Error(), "authkey already used") {
				fd.t.Fatalf(
					"%s: n%d logs in with its spent single-use key: want the refusal, got %v",
					at,
					n.ID,
					err,
				)
			}

			fd.made("Login with a spent single-use key", "refused")

			if !n.Offline {
				fd.connect(at, n.ID)
			}

			if !interactive {
				return
			}
		}
	}

	if nd.Key == "" || !nd.reusable {
		u, _ := fd.w.Topology.User(n.User)
		polls := fd.login(at, n.ID, u, n)
		fd.apply(policymodel.SetExpired{ID: n.ID, Expired: false})
		fd.apply(policymodel.SetOnline{ID: n.ID, Online: polls})

		fd.autoApprove(n.ID)

		return
	}

	// Refused, the node stays expired or logged out; the login dropped
	// its stream, which a node online by the model opens again.
	if fd.keyTagGone(nd) {
		fd.keyRefused(at, n, fd.keyLogin(n, nd.Key))

		if !n.Offline {
			fd.connect(at, n.ID)
		}

		return
	}

	edits, err := fd.keyLoginAway(n, fd.keyLoginEdits(n))
	if err != nil {
		fd.t.Fatalf("%s: n%d logs in again with its key: %v", at, n.ID, err)
	}

	fd.keyLoggedIn(at, n)
	fd.model()
	fd.setWorld(fd.w.Apply(edits...))
}

// v2Renew writes the v2 key-renewal form, which the drawn edits reach
// only when a case both draws an expiry renewal and takes the v2 API:
// an admin renews one unexpired node's key, which changes nothing, so
// every v2 case carries the write and a deep run always reaches it.
func (fd *frontDoor) v2Renew(at string) {
	n, ok := fd.pick("to-renew", func(n policymodel.Node, nd *fdNode) bool {
		return !n.Expired && !nd.loggedOut
	})
	if !ok {
		return
	}

	fd.edit(at, policymodel.SetExpired{ID: n.ID, Expired: false}, nil)
}

// keyLogin logs n's client in again with key under a new node key, as
// `tailscale up --force-reauth --auth-key` does; its map session restarts.
// Safe off the test's goroutine.
func (fd *frontDoor) keyLogin(n policymodel.Node, key string) error {
	fd.metLogin(keyHow(fd.nodes[n.ID]), n.Machine(), n.ID, fd.nodes[n.ID].KeyUser)

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	return fd.nodes[n.ID].tc.Login(
		ctx,
		fd.nodes[n.ID].tc.Persist(),
		key,
		controlclient.LoginInteractive,
		fd.loginHostinfo(n, nil),
		nil,
	)
}

// keyLoginEdits is what a login with n's key makes of n, which it takes over:
// the key's user's, or its tags' ([frontDoor.loginOutcome]). It connects, and
// the server runs auto-approval (see autoApprove).
func (fd *frontDoor) keyLoginEdits(n policymodel.Node) []policymodel.Edit {
	var out []policymodel.Edit

	k := fd.authKeys[fd.nodes[n.ID].keyID]
	is := fd.loginOutcome(n.Machine(), policymodel.User{}, k, nil)

	switch {
	case len(is.tags) > 0 && !slices.Equal(is.tags, n.Tags):
		out = append(out, policymodel.Retag{ID: n.ID, Tags: is.tags})
	case len(is.tags) == 0 && n.Tagged():
		out = append(out, policymodel.Retag{ID: n.ID, User: k.maker})
	}

	// A new login with a pre-approved key approves its device again.
	if k.preapproved && n.Pending {
		out = append(out, policymodel.SetPending{ID: n.ID, Pending: false})
	}

	out = append(out, policymodel.Rekey{ID: n.ID})

	if k.preapproved {
		out = append(out, policymodel.SetPending{ID: n.ID, Pending: false})
	}

	return append(
		out,
		policymodel.SetExpired{ID: n.ID, Expired: false},
		policymodel.SetOnline{ID: n.ID, Online: true},
	)
}

// keyLoggedIn records a login with n's key: under a new node key it
// registers the node with the key, whatever registered it last (an
// interactive login may have since).
func (fd *frontDoor) keyLoggedIn(at string, n policymodel.Node) {
	nd := fd.nodes[n.ID]

	fd.answered(at, n.ID, nd.tc)
	fd.tallyShared(n, "a login with a key")

	nd.loggedOut, nd.asked = false, nil

	fd.loggedIn(n.ID, fd.keyLoginOf(n))

	nd.Method = util.RegisterMethodAuthKey

	if n.Tagged() && !nd.Tagged {
		fd.run.tally.edits["a user's key takes a tagged node back"]++
	}

	fd.keyFirstUsed(at, n.ID)
}

// keyFirstUsed holds the server's first use of id's key (v0
// AuthKey.firstUsed: when a node first joined with the key), read after a
// node joined with it: set, inside a bubble between the key's making and
// now, and fixed by any later login.
func (fd *frontDoor) keyFirstUsed(at string, id types.NodeID) {
	nd := fd.nodes[id]
	if nd.Key == "" || nd.keyID == "" {
		return
	}

	fd.authKeys[nd.keyID].used = true

	var k struct {
		FirstUsed *time.Time `json:"firstUsed"`
		State     string     `json:"state"`
		Owner     struct {
			// User is raw: a tagged key's is present and null.
			User json.RawMessage `json:"user"`
			Tags []string        `json:"tags"`
		} `json:"owner"`
	}

	fd.mustAPI(at, http.MethodGet, "/api/headscale/v0/auth-keys/"+nd.keyID, nil, &k)

	if fd.v2 {
		fd.v2Keys(at)
	}

	// v0 AuthKeyState: "used is a single-use key that a node took"; a
	// reusable one a node joined with stays valid until it expires.
	want := "used"

	switch {
	case !nd.reusable:
	case fd.authKeys[nd.keyID].expired():
		want = "expired"
	default:
		want = "valid"
	}

	if k.State != want {
		fd.t.Fatalf(
			"%s: n%d joined with its key %s (reusable %t), which reports state %q, not %q",
			at,
			id,
			nd.keyID,
			nd.reusable,
			k.State,
			want,
		)
	}

	// v0 AuthKey.owner: "The user, or the tags, that a node joining with
	// the key gets; for a tagged key user is null."
	var user struct {
		ID string `json:"id"`
	}

	userErr := json.Unmarshal(k.Owner.User, &user)

	switch {
	case nd.Tagged && (string(k.Owner.User) != "null" || !slices.Equal(slices.Sorted(slices.Values(k.Owner.Tags)), slices.Sorted(slices.Values(tagNames(nd.keyTags))))):
		fd.t.Fatalf(
			"%s: n%d's tagged key %s (tags %v) reports owner user %q, tags %v",
			at,
			id,
			nd.keyID,
			tagNames(nd.keyTags),
			string(k.Owner.User),
			k.Owner.Tags,
		)
	case !nd.Tagged && (userErr != nil || user.ID != strconv.FormatUint(uint64(nd.KeyUser), 10) || len(k.Owner.Tags) > 0):
		fd.t.Fatalf(
			"%s: n%d's key %s of u%d reports owner user %q, tags %v",
			at,
			id,
			nd.keyID,
			nd.KeyUser,
			string(k.Owner.User),
			k.Owner.Tags,
		)
	}

	first, seen := fd.firstUsed[nd.Key]

	switch {
	case k.FirstUsed == nil:
		fd.t.Fatalf(
			"%s: n%d joined with its key %s, which reports no first use",
			at,
			id,
			nd.keyID,
		)
	case seen && !first.Equal(*k.FirstUsed):
		fd.t.Fatalf(
			"%s: n%d's key %s was first used at %v, and now reports %v",
			at,
			id,
			nd.keyID,
			first,
			*k.FirstUsed,
		)
	case seen:
		fd.made("Key first use", "held")
	default:
		// v0 answers times to the microsecond, truncated.
		lo, hi := nd.keyMinted.UTC().
			Truncate(time.Microsecond),
			time.Now().
				UTC().
				Truncate(time.Microsecond)
		if k.FirstUsed.Before(lo) || k.FirstUsed.After(hi) {
			fd.t.Fatalf(
				"%s: n%d's key %s was made at %v and joined by %v, and reports its first use at %v",
				at,
				id,
				nd.keyID,
				lo,
				hi,
				*k.FirstUsed,
			)
		}

		fd.firstUsed[nd.Key] = *k.FirstUsed
		fd.made("Key first use", "recorded")
	}
}

// minted records nd's key, just made with the case's API key.
func (fd *frontDoor) minted(nd *fdNode) {
	k := &fdKey{
		reusable:  nd.reusable,
		maker:     nd.KeyUser,
		secret:    nd.Key,
		ephemeral: nd.keyEphemeral,
		expiry:    fd.keyExpiry,
		made:      statemodel.Window{From: fd.sent, To: time.Now()},
		by:        fd.keyBy,
		about:     fd.keyAbout,
	}
	fd.keyExpiry, fd.keyBy, fd.keyAbout = time.Time{}, 0, ""

	if nd.Tagged {
		k.tags = slices.Clone(nd.keyTags)
	} else {
		k.user = nd.KeyUser
	}

	fd.authKeys[nd.keyID] = k
}

// v2Keys lists auth keys with the case's OAuth token, which sees the
// valid keys tokens made, and with all=true every valid key (SaaS capture
// key-list, L-untagged). The case makes its keys with its API key; a
// token of another client makes one now and then.
func (fd *frontDoor) v2Keys(at string) {
	if t, ok := fd.definedTag(); ok &&
		rapid.IntRange(0, 2).Draw(fd.t, "v2-key-by-token") == 0 {
		fd.tokenKey(
			at,
			fd.keyTagsDraw(t),
			rapid.Bool().Draw(fd.t, "token-key-reusable"),
			false,
		)
	}

	for _, all := range []bool{false, true} {
		path := "/api/v2/tailnet/-/keys"
		if all {
			path += "?all=true"
		}

		var raw json.RawMessage

		err := fd.api2("keys read", http.MethodGet, path, nil, "", false, &raw)
		if err != nil {
			fd.t.Fatalf("%s: the OAuth token lists keys: %v", at, err)
		}

		// The envelope holds keys alone; a token that reads no client
		// lists auth keys alone.
		var env map[string]json.RawMessage

		var keys []struct {
			ID      string `json:"id"`
			KeyType string `json:"keyType"`
		}

		err = json.Unmarshal(raw, &env)
		if err == nil {
			err = json.Unmarshal(env["keys"], &keys)
		}

		if err != nil || len(env) != 1 || keys == nil {
			fd.t.Fatalf("%s: GET %s answers %s: %v", at, path, raw, err)
		}

		got := make([]string, 0, len(keys))

		var want []string

		for _, k := range keys {
			if k.KeyType != "auth" {
				fd.t.Fatalf("%s: GET %s lists %s of type %q", at, path, k.ID, k.KeyType)
			}

			got = append(got, k.ID)
		}

		for id, k := range fd.authKeys {
			if k.valid() && (all || k.token) {
				want = append(want, id)
			}
		}

		slices.Sort(got)
		slices.Sort(want)

		if !slices.Equal(got, want) {
			fd.t.Fatalf(
				"%s: GET %s with the OAuth token lists %v, want %v",
				at,
				path,
				got,
				want,
			)
		}
	}
}

// definedTag draws a tag the policy defines.
func (fd *frontDoor) definedTag() (int, bool) {
	var defined []int

	for t := range policymodel.Tags {
		if fd.w.Policy.DefinesTag(t) {
			defined = append(defined, t)
		}
	}

	if len(defined) == 0 {
		return 0, false
	}

	return defined[uniform(fd.t, len(defined), "token-key-tag")], true
}

// tokenKey makes a key of tags with the token of an OAuth client that may
// make keys and holds those tags, or one that owns them; it returns its ID and secret.
func (fd *frontDoor) tokenKey(
	at string,
	tags []int,
	reusable, ephemeral bool,
) (string, string) {
	held, v := tags, policymodel.NewView(fd.w)

	if o := uniform(fd.t, len(policymodel.Tags), "a tag that gives them"); len(
		v.MayNotGive([]int{o}, tags),
	) == 0 {
		held = []int{o}
	}

	fd.run.tally.step(fmt.Sprintf(
		"a key made by a token: tags %d, its client's own %t",
		len(tags),
		slices.Equal(held, tags),
	))

	token := fd.tagToken(held)

	body := map[string]any{
		"capabilities": map[string]any{"devices": map[string]any{"create": map[string]any{
			"reusable":  reusable,
			"ephemeral": ephemeral,
			"tags":      tagNames(tags),
		}}},
	}

	fd.describes(body)

	about := fd.keyAbout
	fd.keyAbout = ""

	var out struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}

	from := time.Now()

	err := fd.apiBearer(
		token,
		"key made by a token",
		http.MethodPost,
		"/api/v2/tailnet/-/keys",
		body,
		"",
		false,
		&out,
	)
	if err != nil || out.ID == "" {
		fd.t.Fatalf(
			"%s: a token makes a key tagged %v: %v (id %q)",
			at,
			tagNames(tags),
			err,
			out.ID,
		)
	}

	fd.authKeys[out.ID] = &fdKey{
		token: true, reusable: reusable, ephemeral: ephemeral, secret: out.Key,
		tags: slices.Clone(tags), anyExpiry: true, about: about,
		made: statemodel.Window{From: from, To: time.Now()},
	}

	return out.ID, out.Key
}

// tallyShared counts a login of tagged n's client, the kind given, on a
// machine holding further tagged nodes.
func (fd *frontDoor) tallyShared(n policymodel.Node, kind string) {
	if n.Tagged() && fd.taggedOn(n.Machine()) > 1 {
		fd.run.tally.edits[fdSharedLogin+kind]++
	}
}

// fdSharedLogin prefixes the tally of logins [frontDoor.tallyShared] counts.
const fdSharedLogin = "a login on a device of several tagged nodes: "

// taggedOn counts machine's tagged nodes.
func (fd *frontDoor) taggedOn(machine types.NodeID) int {
	c := 0

	for _, m := range fd.w.Topology.Nodes {
		if m.Machine() == machine && m.Tagged() {
			c++
		}
	}

	return c
}

// keyTagGone reports whether nd's key carries a tag the policy no longer
// defines: production refuses a registration with it (CHANGELOG, the
// tag-gone capture) and leaves the node as it was.
func (fd *frontDoor) keyTagGone(nd *fdNode) bool {
	return slices.ContainsFunc(
		nd.keyTags,
		func(t int) bool { return !fd.w.Policy.DefinesTag(t) },
	)
}

// keyRefused fails the case unless err is the refusal of a key whose tag
// is gone.
func (fd *frontDoor) keyRefused(at string, n policymodel.Node, err error) {
	if err == nil || !strings.Contains(err.Error(), "non-existent tag") {
		fd.t.Fatalf(
			"%s: n%d logs in with a key whose tag the policy dropped: want the refusal, got %v",
			at,
			n.ID,
			err,
		)
	}

	fd.made("Login with a key whose tag is gone", "refused")
}

// The ownership scripts: where a node changes hands.
const (
	ownClaimLogin = iota
	ownKeyLogin
	ownReauthTags
	ownOwnerGone
	ownRetagApprover
	ownKeyDeleted
	numOwn
)

var ownNames = [numOwn]string{
	"claim back by login",
	"login with its key",
	"login requesting tags",
	"a key gone with its user",
	"retag onto an approver",
	"a key deleted",
}

// ownership changes who owns a node through the front door, the
// neighbourhood the soak's driver gaps sat in: a user's login takes a
// tagged node back; a node logs in again with its key, which takes a
// tagged node back for the key's user; a login requests tags, which tags a
// user's node or keeps a tagged node tagged, renewing an expired key; a
// user's own key dies with the user, and a login with it is refused.
func (fd *frontDoor) ownership(at string) {
	kind := uniform(fd.t, numOwn, "ownership")

	var done bool

	switch kind {
	case ownClaimLogin:
		done = fd.claimByLogin(at)
	case ownKeyLogin:
		done = fd.loginWithKey(at)
	case ownReauthTags:
		done = fd.reauthTags(at)
	case ownOwnerGone:
		done = fd.ownerGone(at)
	case ownRetagApprover:
		done = fd.retagApprover(at)
	case ownKeyDeleted:
		done = fd.keyDeleted(at)
	}

	name := stepNames[stepOwnership] + ": " + ownNames[kind]
	if !done {
		name += " (no node)"
	}

	fd.run.tally.steps[stepNames[stepOwnership]]++
	fd.run.tally.steps[name]++
}

func (fd *frontDoor) claimByLogin(at string) bool {
	type pair struct {
		n policymodel.Node
		u policymodel.User
	}

	var can []pair

	for _, n := range fd.w.Topology.Nodes {
		for _, u := range fd.w.Topology.Users {
			if n.Tagged() && fd.claims(n, u) {
				can = append(can, pair{n, u})
			}
		}
	}

	// With no tagged node a login can take, an admin tags a user's node
	// first, and its user takes it back.
	if len(can) == 0 {
		var defined []int

		for t := range policymodel.Tags {
			if fd.w.Policy.DefinesTag(t) {
				defined = append(defined, t)
			}
		}

		n, ok := fd.pick("tag-to-claim", func(n policymodel.Node, _ *fdNode) bool {
			u, _ := fd.w.Topology.User(n.User)

			return len(defined) > 0 && !n.Tagged() && fd.claims(n, u)
		})
		if !ok {
			return false
		}

		t := defined[rapid.IntRange(0, len(defined)-1).Draw(fd.t, "tag")]
		u, _ := fd.w.Topology.User(n.User)

		fd.mustAPI(
			at,
			http.MethodPost,
			fmt.Sprintf("/api/v1/node/%d/tags", n.ID),
			map[string]any{"tags": tagNames([]int{t})},
			nil,
		)
		fd.apply(policymodel.Retag{ID: n.ID, Tags: []int{t}})
		fd.made("Retag", "API, to be claimed back")

		can = append(can, pair{n, u})
	}

	c := can[rapid.IntRange(0, len(can)-1).Draw(fd.t, "claim")]
	fd.untag(at, policymodel.Retag{ID: c.n.ID, User: c.u.ID})

	return true
}

func (fd *frontDoor) loginWithKey(at string) bool {
	n, ok := fd.pick("key-login", func(n policymodel.Node, nd *fdNode) bool {
		return nd.Key != "" && nd.reusable && fd.keySpeaksFor(n)
	})
	if !ok {
		return false
	}

	// The claim — a user's key taking a tagged node back under a new
	// node key — is the rarest of these logins, and its rarest form is
	// the ephemeral one, whose claim clears the ephemeral bit. When the
	// pick is not that, make one: an admin tags a node its user's own
	// reusable ephemeral key registered, and the key login that follows
	// claims it.
	if m, made := fd.makeKeyClaim(
		at,
	); made &&
		(!fd.nodes[n.ID].Ephemeral || !n.Tagged() || fd.nodes[n.ID].Tagged) {
		n = m
	}

	fd.keyRelogin(at, n)

	return true
}

// keyRelogin logs n in again with its reusable key: refused when its key
// carries a tag the policy dropped, else renewing n as
// [frontDoor.keyLoginEdits] has it.
func (fd *frontDoor) keyRelogin(at string, n policymodel.Node) {
	if fd.keyTagGone(fd.nodes[n.ID]) {
		fd.keyRefused(at, n, fd.keyLogin(n, fd.nodes[n.ID].Key))

		if !n.Offline {
			fd.connect(at, n.ID)
		}

		return
	}

	edits, err := fd.keyLoginAway(n, fd.keyLoginEdits(n))
	if err != nil {
		fd.t.Fatalf("%s: n%d logs in again with its key: %v", at, n.ID, err)
	}

	fd.keyLoggedIn(at, n)
	fd.model()
	fd.setWorld(fd.w.Apply(edits...))
}

// makeKeyClaim makes the shape a login with a key claims: a user's node an
// ephemeral key of its user registered — tagged by the admin first, for
// only a tagged node can be claimed — and a fresh reusable key of its
// user, whose login takes the node back as that user's device, clearing
// the ephemeral bit. It reports the node it made claimable, when the
// world holds one to make.
func (fd *frontDoor) makeKeyClaim(at string) (policymodel.Node, bool) {
	var defined []int

	for t := range policymodel.Tags {
		if fd.w.Policy.DefinesTag(t) {
			defined = append(defined, t)
		}
	}

	m, ok := fd.pick("to-claim", func(n policymodel.Node, nd *fdNode) bool {
		u, there := fd.w.Topology.User(n.User)

		return there && fd.loginOutcome(n.Machine(), u, nil, nil).id == n.ID &&
			len(defined) > 0 &&
			!n.Tagged() &&
			nd.Ephemeral &&
			nd.KeyUser == n.User &&
			nd.Method == util.RegisterMethodAuthKey &&
			!nd.loggedOut
	})
	if !ok {
		return policymodel.Node{}, false
	}

	// The key that claims it may be fresh, of the user its registration
	// key speaks for ([types.NodeView.ClaimableBy]): the node's ephemeral
	// bit is its registration's, which only the claim clears.
	var out struct {
		PreAuthKey struct {
			ID  string `json:"id"`
			Key string `json:"key"`
		} `json:"preAuthKey"`
	}

	fd.mustAPI(
		at,
		http.MethodPost,
		"/api/v1/preauthkey",
		map[string]any{
			"reusable": true, "user": strconv.FormatUint(uint64(m.User), 10),
		},
		&out,
	)

	made := fd.sent

	t := defined[rapid.IntRange(0, len(defined)-1).Draw(fd.t, "claim-tag")]

	fd.mustAPI(
		at,
		http.MethodPost,
		fmt.Sprintf("/api/v1/node/%d/tags", m.ID),
		map[string]any{"tags": tagNames([]int{t})},
		nil,
	)
	fd.apply(policymodel.Retag{ID: m.ID, Tags: []int{t}})
	fd.made("Retag", "API, its key to claim it")

	nd := fd.nodes[m.ID]
	nd.Key, nd.keyID, nd.reusable, nd.KeyUser, nd.Tagged, nd.keyTags = out.PreAuthKey.Key, out.PreAuthKey.ID, true, m.User, false, nil
	nd.keyEphemeral, nd.keyMinted = false, time.Now()
	fd.sent = made
	fd.minted(nd)

	n, _ := fd.w.Topology.Node(m.ID)

	return n, true
}

// tagAsk is a login as u onto node n requesting tags.
type tagAsk struct {
	n    policymodel.Node
	u    policymodel.User
	tags []int
}

// tagLogins are the logins requesting tags that the server grants, every
// tag owned by the node or the user, and those it refuses.
func (fd *frontDoor) tagLogins() ([]tagAsk, []tagAsk) {
	var granted, refused []tagAsk

	for _, n := range fd.w.Topology.Nodes {
		for _, u := range fd.w.Topology.Users {
			if !fd.claims(n, u) {
				continue
			}

			var sets [][]int
			if n.Tagged() {
				sets = append(sets, n.Tags)
			}

			for t := range policymodel.Tags {
				if fd.w.Policy.DefinesTag(t) && !slices.Equal(n.Tags, []int{t}) {
					sets = append(sets, []int{t})
				}
			}

			for _, tags := range sets {
				out := fd.loginOutcome(n.Machine(), u, nil, tags)
				if out.refused {
					refused = append(refused, tagAsk{n, u, tags})
				} else {
					granted = append(granted, tagAsk{n, u, tags})
				}
			}
		}
	}

	return granted, refused
}

// makeTagOwner has an admin make a user who can log in onto a tagged node
// an owner of its tags, through a token naming that user alone, so that
// the user's login keeps the node tagged.
func (fd *frontDoor) makeTagOwner(at string) {
	v := policymodel.NewView(fd.w)
	if len(v.AmbiguousRefs()) > 0 {
		return
	}

	type owner struct {
		n   policymodel.Node
		ref int
	}

	var can []owner

	for _, n := range fd.w.Topology.Nodes {
		for ref := range policymodel.UserRefs {
			// tagOwners refuses a domain's users.
			if strings.HasPrefix(policymodel.UserRefs[ref], "user:*@") {
				continue
			}

			if us := v.RefUsers(ref); n.Tagged() && len(us) == 1 && !v.Ambiguous(ref) {
				if u, _ := fd.w.Topology.User(us[0]); fd.claims(n, u) {
					can = append(can, owner{n, ref})
				}
			}
		}
	}

	if len(can) == 0 {
		return
	}

	o := can[rapid.IntRange(0, len(can)-1).Draw(fd.t, "tag-owner")]
	by := policymodel.Sel{Kind: policymodel.SelUser, I: o.ref}

	// Owning another tag, the user's login moves the node to it rather
	// than keeping it where it is.
	tags, what := o.n.Tags, "a login's user made an owner of a tagged node's tags"

	if rapid.Bool().Draw(fd.t, "owner-of-another") {
		var other []int

		for t := range policymodel.Tags {
			if !slices.Contains(o.n.Tags, t) {
				other = append(other, t)
			}
		}

		if len(other) > 0 {
			tags, what = other[rapid.IntRange(0, len(other)-1).Draw(fd.t, "other-tag"):][:1], "a login's user made an owner of a tag its tagged node lacks"
		}
	}

	for _, t := range tags {
		if owners := fd.w.Policy.TagOwners[t]; !slices.Contains(owners, by) {
			fd.edit(
				at,
				policymodel.SetTagOwners{
					Tag:     t,
					Owners:  append(slices.Clone(owners), by),
					Defined: true,
				},
				nil,
			)
		}
	}

	fd.made("policy", what)
}

// makeRenewable leaves the world holding a node an interactive login can
// renew while it stays tagged: a user's node tagged by the admin with a
// tag its user owns — made an owner first when no owned tag exists — so
// the user's login requesting the tag is granted and keeps the node the
// tag's. It reports whether it did.
func (fd *frontDoor) makeRenewable(at string) bool {
	n, ok := fd.pick("to-renew", func(n policymodel.Node, nd *fdNode) bool {
		u, _ := fd.w.Topology.User(n.User)

		return !n.Tagged() && !nd.loggedOut && fd.claims(n, u)
	})
	if !ok {
		return false
	}

	u, _ := fd.w.Topology.User(n.User)

	t, ok := fd.renewableTag(at, u)
	if !ok {
		return false
	}

	fd.mustAPI(
		at,
		http.MethodPost,
		fmt.Sprintf("/api/v1/node/%d/tags", n.ID),
		map[string]any{"tags": tagNames([]int{t})},
		nil,
	)
	fd.apply(policymodel.Retag{ID: n.ID, Tags: []int{t}})
	fd.made("Retag", "API, its owner to renew it")

	return true
}

// renewRenewable manufactures a tagged node whose own tags its user owns
// when the world holds none, reporting whether it did; the caller then
// recomputes the granted asks.
func (fd *frontDoor) renewRenewable(at string, granted []tagAsk) bool {
	if slices.ContainsFunc(
		granted,
		func(a tagAsk) bool { return a.n.Tagged() && slices.Equal(a.n.Tags, a.tags) },
	) {
		return false
	}

	return fd.makeRenewable(at)
}

// tallyRenewal records that a case renewed a tagged node at a login:
// the floor require holds a deep run to.
func (fd *frontDoor) tallyRenewal(n policymodel.Node, tags []int) {
	if slices.Equal(n.Tags, tags) {
		fd.run.tally.steps[stepNames[stepOwnership]+": a login renews an expired tagged node"]++
	}
}

// renewableTag is a tag u owns, or a drawn one u is made an owner of
// through a reference naming it alone; it reports whether the policy can
// name u at all.
func (fd *frontDoor) renewableTag(at string, u policymodel.User) (int, bool) {
	v := policymodel.NewView(fd.w)

	var owned []int

	for t := range policymodel.Tags {
		if fd.w.Policy.DefinesTag(t) && v.UserOwnsTag(u.ID, t) {
			owned = append(owned, t)
		}
	}

	slices.Sort(owned)

	if len(owned) > 0 {
		return owned[rapid.IntRange(0, len(owned)-1).Draw(fd.t, "owned-tag")], true
	}

	if len(v.AmbiguousRefs()) > 0 {
		return 0, false
	}

	ref := -1

	for r := range policymodel.UserRefs {
		// tagOwners refuses a domain's users.
		if strings.HasPrefix(policymodel.UserRefs[r], "user:*@") {
			continue
		}

		if us := v.RefUsers(r); len(us) == 1 && us[0] == u.ID && !v.Ambiguous(r) {
			ref = r

			break
		}
	}

	if ref < 0 {
		return 0, false
	}

	t := rapid.IntRange(0, len(policymodel.Tags)-1).Draw(fd.t, "owner-tag")
	by := policymodel.Sel{Kind: policymodel.SelUser, I: ref}

	if !slices.Contains(fd.w.Policy.TagOwners[t], by) {
		fd.edit(
			at,
			policymodel.SetTagOwners{
				Tag:     t,
				Owners:  append(slices.Clone(fd.w.Policy.TagOwners[t]), by),
				Defined: true,
			},
			nil,
		)
	}

	return t, true
}

// reauthTags has a user log a node in interactively requesting tags, as
// `tailscale up --force-reauth --advertise-tags` does: a tag the node or
// the user owns is granted, and the node becomes, or stays, the tags',
// its key renewed; a request any tag of which neither owns is refused
// and changes nothing. A tagged node is expired first now and then.
//
//nolint:gocyclo // each refusal Tailscale answers, in its order
func (fd *frontDoor) reauthTags(at string) bool {
	if rapid.Bool().Draw(fd.t, "make-owner") {
		fd.makeTagOwner(at)
	}

	granted, refused := fd.tagLogins()

	// The renewal shape — a tagged node asking its own tags back at a
	// login, expired first (the survivor, C31) — needs a tagged node
	// whose tags its claimant owns. With none in the world, make one: a
	// user's node, tagged by the admin with a tag its user owns or is
	// made an owner of, so the user's login keeps the node tagged and
	// renews it.
	renewal := fd.renewRenewable(at, granted)
	if renewal {
		granted, refused = fd.tagLogins()
	}

	refuse := len(refused) > 0 &&
		(len(granted) == 0 || rapid.IntRange(0, 3).Draw(fd.t, "refused-tags") == 3)

	if len(granted) == 0 && !refuse {
		return false
	}

	pool := granted
	if refuse {
		pool = refused
	}

	// A tagged node asking for the tags it has comes first: the shape that
	// renews a tagged node's key while it stays tagged.
	if same := slices.DeleteFunc(
		slices.Clone(pool),
		func(a tagAsk) bool { return !a.n.Tagged() || !slices.Equal(a.n.Tags, a.tags) },
	); len(same) > 0 &&
		(renewal || rapid.Bool().Draw(fd.t, "keep-tags")) {
		pool = same
	} else if moved := slices.DeleteFunc(
		slices.Clone(pool),
		func(a tagAsk) bool { return !a.n.Tagged() || slices.Equal(a.n.Tags, a.tags) },
	); len(moved) > 0 &&
		rapid.Bool().Draw(fd.t, "move-tags") {
		// Then one asking for other tags: a tagged node moved at a login,
		// which the user's nodes asking for tags would otherwise crowd out.
		pool = moved
	}

	a := pool[uniform(fd.t, len(pool), "tags-login")]
	n, nd := a.n, fd.nodes[a.n.ID]

	if !refuse && n.Tagged() && !n.Expired &&
		(renewal || rapid.Bool().Draw(fd.t, "expire-first")) {
		fd.mustAPI(
			at,
			http.MethodPost,
			fmt.Sprintf("/api/v1/node/%d/expire", n.ID),
			map[string]any{},
			nil,
		)
		fd.apply(policymodel.SetExpired{ID: n.ID, Expired: true})
		n, _ = fd.w.Topology.Node(n.ID)
	}

	hi := fd.loginHostinfo(n, a.tags)

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	approve := fd.approverAt(a.u)
	if refuse {
		approve = fd.approver(a.u)
	}

	fd.byHand = false

	fd.metLogin("browser-tags", n.Machine(), n.ID, a.u.ID)

	err := nd.tc.Login(
		ctx,
		nd.tc.Persist(),
		"",
		controlclient.LoginInteractive,
		hi,
		approve,
	)

	if refuse {
		if err == nil {
			fd.t.Fatalf(
				"%s: n%d logs in as u%d requesting %v, which neither owns, and is let in",
				at,
				n.ID,
				a.u.ID,
				tagNames(a.tags),
			)
		}

		// The client keeps its node key; its session comes back.
		if !n.Offline {
			fd.connect(at, n.ID)
		}

		fd.made("Login requesting tags", "refused (tags neither node nor user owns)")

		return true
	}

	if err != nil {
		fd.t.Fatalf(
			"%s: n%d logs in as u%d requesting %v: %v",
			at,
			n.ID,
			a.u.ID,
			tagNames(a.tags),
			err,
		)
	}

	fd.answered(at, n.ID, nd.tc)
	fd.tallyShared(n, "a login requesting tags")

	nd.loggedOut, nd.asked = false, a.tags

	fd.loggedIn(n.ID, fd.browserLogin(n, a.u.ID, true))

	fd.registeredByHand(n.ID)

	what := "a user's node tagged"

	if n.Tagged() {
		// A login onto a tagged node registers it as the login does.
		nd.Method = util.RegisterMethodCLI
		if a.u.OIDC() {
			nd.Method = util.RegisterMethodOIDC
		}

		what = "a tagged node retagged"
		if slices.Equal(n.Tags, a.tags) {
			what = "a tagged node stays tagged"
		}

		if fd.expired(n) {
			what += ", its key renewed"

			fd.tallyRenewal(n, a.tags)
		}
	}

	if !slices.Equal(n.Tags, a.tags) {
		fd.apply(policymodel.Retag{ID: n.ID, Tags: a.tags})
	}

	fd.apply(policymodel.SetExpired{ID: n.ID, Expired: false})

	fd.apply(policymodel.SetOnline{ID: n.ID, Online: true})
	fd.autoApprove(n.ID)
	fd.made("Login requesting tags", what)

	return true
}

// ownerGone tags a user's node away from the user whose own key registered
// it, deletes that user, whose keys go with it, and has the node log in
// with the dead key: the login is refused and changes nothing.
func (fd *frontDoor) ownerGone(at string) bool {
	var defined []int

	for t := range policymodel.Tags {
		if fd.w.Policy.DefinesTag(t) {
			defined = append(defined, t)
		}
	}

	n, ok := fd.pick("owner-gone", func(n policymodel.Node, nd *fdNode) bool {
		alone := !slices.ContainsFunc(
			fd.w.Topology.Nodes,
			func(m policymodel.Node) bool { return m.ID != n.ID && m.User == n.User && !m.Tagged() },
		)

		return len(defined) > 0 && !n.Tagged() && nd.Key != "" && !nd.Tagged &&
			nd.KeyUser == n.User &&
			alone
	})
	if !ok {
		return false
	}

	nd := fd.nodes[n.ID]
	t := defined[rapid.IntRange(0, len(defined)-1).Draw(fd.t, "tag-away")]
	dead, owner := nd.Key, n.User

	fd.mustAPI(
		at,
		http.MethodPost,
		fmt.Sprintf("/api/v1/node/%d/tags", n.ID),
		map[string]any{"tags": tagNames([]int{t})},
		nil,
	)
	fd.apply(policymodel.Retag{ID: n.ID, Tags: []int{t}})
	fd.edit(at, policymodel.DeleteUser{ID: owner}, nil)

	n, _ = fd.w.Topology.Node(n.ID)

	err := fd.keyLogin(n, dead)
	if err == nil {
		fd.t.Fatalf(
			"%s: n%d logs in with the key of u%d, deleted with it",
			at,
			n.ID,
			owner,
		)
	}

	if !n.Offline {
		fd.connect(at, n.ID)
	}

	fd.made("Login with a key gone with its user", "refused")

	return true
}

// keyDeleted has an admin delete the key a node registered with: the node
// stays as it is, a login with the key is refused, and no user takes the
// node back by it ([types.NodeView.ClaimableBy]).
func (fd *frontDoor) keyDeleted(at string) bool {
	n, ok := fd.pick("key-deleted", func(_ policymodel.Node, nd *fdNode) bool {
		return nd.keyID != "" && nd.Key != ""
	})
	if !ok {
		return false
	}

	nd := fd.nodes[n.ID]
	dead, id := nd.Key, nd.keyID

	// CHANGELOG: deleting an ephemeral key a node refers to revokes it,
	// and the record stays; any other key is removed. A node refers to
	// the key it joined with (v0 Node.authKeyId): one made for it to join with later is
	// not that, though another may have joined with it.
	var ref struct {
		AuthKeyID *string `json:"authKeyId"`
	}

	fd.mustAPI(
		at,
		http.MethodGet,
		fmt.Sprintf("/api/headscale/v0/nodes/%d", n.ID),
		nil,
		&ref,
	)
	refers := ref.AuthKeyID != nil && *ref.AuthKeyID == id

	if joined := nd.life.AuthKey == keyID(id); refers != joined {
		fd.t.Fatalf(
			"%s: n%d joined with its key %s %t, and refers to key %q",
			at,
			n.ID,
			id,
			joined,
			deref(ref.AuthKeyID),
		)
	}

	what := "ephemeral"
	if nd.Method != util.RegisterMethodAuthKey {
		what += " after an interactive login"
	}

	fd.mustAPI(at, http.MethodDelete, "/api/v1/preauthkey?id="+id, nil, nil)

	fd.keyEnded(id)
	fd.authKeys[id].gone = true
	removed := statemodel.Window{From: fd.sent, To: time.Now()}

	var k struct {
		Revoked *time.Time `json:"revoked"`
		// Removal is raw: present and null differ from absent.
		Removal json.RawMessage `json:"removal"`
	}

	err := fd.api(http.MethodGet, "/api/headscale/v0/auth-keys/"+id, nil, &k)

	switch {
	case nd.keyEphemeral && refers:
		// v0 AuthKey.removal: null while a node still refers to the key.
		if err != nil || k.Revoked == nil || string(k.Removal) != "null" {
			fd.t.Fatalf(
				"%s: n%d's ephemeral key %s is deleted while n%d refers to it: want it revoked and kept, got %v (revoked %v, removal %q)",
				at,
				n.ID,
				id,
				n.ID,
				err,
				k.Revoked,
				string(k.Removal),
			)
		}

		// v2 shows the revocation too (SaaS capture reauth: an admin's
		// GET of a revoked key carries "revoked").
		var k2 struct {
			Revoked *time.Time `json:"revoked"`
		}

		err = fd.api(http.MethodGet, "/api/v2/tailnet/-/keys/"+id, nil, &k2)
		if err != nil || k2.Revoked == nil {
			fd.t.Fatalf(
				"%s: n%d's ephemeral key %s, revoked and kept, reads through v2 as %v (revoked %v)",
				at,
				n.ID,
				id,
				err,
				k2.Revoked,
			)
		}

		fd.authKeys[id].revoked = removed
		fd.made("Key deleted", what+", revoked")
	default:
		if !notFound(err) {
			fd.t.Fatalf(
				"%s: n%d's key %s is deleted, referred to by no node or not ephemeral: want 404 not_found, got %v (revoked %v)",
				at,
				n.ID,
				id,
				err,
				k.Revoked,
			)
		}

		fd.keyRemoved(id)

		// Only a record that is gone forgets whose key it was: its user's
		// login still takes the node of a revoked one back.
		nd.KeyUser = 0

		if nd.keyEphemeral {
			fd.made("Key deleted", what+", removed")
		} else {
			fd.made("Key deleted", "removed")
		}
	}

	err = fd.keyLogin(n, dead)
	if err == nil {
		fd.t.Fatalf("%s: n%d logs in with its key, deleted", at, n.ID)
	}

	if !n.Offline {
		fd.connect(at, n.ID)
	}

	fd.made("Login with a deleted key", "refused")

	return true
}

// retagApprover has an admin tag a node onto a tag that auto-approves a
// route it announces and is not approved for: the node announces one if
// it has none, the tag is defined and made an approver of the route if it
// is not, and the tag write must approve the route.
func (fd *frontDoor) retagApprover(at string) bool {
	if len(policymodel.NewView(fd.w).AmbiguousRefs()) > 0 {
		return false
	}

	n, ok := fd.pick(
		"retagged",
		func(n policymodel.Node, nd *fdNode) bool { return !nd.loggedOut },
	)
	if !ok {
		return false
	}

	pending := policymodel.Without(n.Announced, n.Approved)
	if len(pending) == 0 {
		var routes []int

		for r := range policymodel.Prefixes {
			if !slices.Contains(n.Announced, r) &&
				!policymodel.NewView(fd.w).Approvable(n, r) {
				routes = append(routes, r)
			}
		}

		if len(routes) == 0 {
			return false
		}

		r := routes[rapid.IntRange(0, len(routes)-1).Draw(fd.t, "announced")]
		fd.edit(at, policymodel.Announce{ID: n.ID, Routes: []int{r}}, nil)
		n, _ = fd.w.Topology.Node(n.ID)
		pending = policymodel.Without(n.Announced, n.Approved)
	}

	if len(pending) == 0 {
		return false
	}

	r := pending[rapid.IntRange(0, len(pending)-1).Draw(fd.t, "pending")]
	t := rapid.IntRange(0, len(policymodel.Tags)-1).Draw(fd.t, "approver-tag")

	if !fd.w.Policy.DefinesTag(t) {
		fd.edit(
			at,
			policymodel.SetTagOwners{
				Tag:     t,
				Owners:  fd.w.Policy.TagOwners[t],
				Defined: true,
			},
			nil,
		)
	}

	tagged := n
	tagged.Tags, tagged.User = []int{t}, 0

	if !policymodel.NewView(fd.w).Approvable(tagged, r) {
		aa := fd.w.Policy.AutoApprovers
		by := policymodel.Sel{Kind: policymodel.SelTag, I: t}

		// The document keys approvals by route: a route already listed
		// gains the tag.
		aa.Routes = slices.Clone(aa.Routes)

		switch i := slices.IndexFunc(aa.Routes, func(ra policymodel.RouteApproval) bool { return ra.Route == r }); {
		case policymodel.Prefixes[r].Bits() == 0:
			aa.Exit = append(slices.Clone(aa.Exit), by)
		case i >= 0:
			aa.Routes[i].By = append(slices.Clone(aa.Routes[i].By), by)
		default:
			aa.Routes = append(
				aa.Routes,
				policymodel.RouteApproval{Route: r, By: []policymodel.Sel{by}},
			)
		}

		fd.edit(at, policymodel.SetAutoApprovers{AutoApprovers: aa}, nil)
	}

	fd.mustAPI(
		at,
		http.MethodPost,
		fmt.Sprintf("/api/v1/node/%d/tags", n.ID),
		map[string]any{"tags": tagNames([]int{t})},
		nil,
	)
	fd.apply(policymodel.Retag{ID: n.ID, Tags: []int{t}})
	fd.made("Retag", "API, onto an approver of a route it announces")

	return true
}

// The identity collisions an admin and an identity provider can make.
const (
	idOIDC = iota
	idCreate
	idRename
	idClaims
	idRewrite
	numID
)

var idNames = [numID]string{
	"OIDC user sharing a name or e-mail",
	"API user created",
	"API user renamed",
	"OIDC claims changed",
	"policy written again",
}

// fdUserNames and fdUserEmails are the names and e-mails the policy's
// user tokens name.
var (
	fdUserNames  = []string{"erin", "alice", "bob", "carol", "dave"}
	fdUserEmails = []string{
		"",
		"erin@example.com",
		"bob@example.com",
		"carol@example.org",
		"dave@example.com",
		"alice@example.org",
		// Capitals are kept, as a provider writes them.
		"Frank@Example.com",
	}
)

// identity makes users collide, as an admin and an identity provider can:
// an OIDC user sharing another's name or e-mail, an API user created or
// renamed onto a name others hold, OIDC claims changing onto another's,
// and the policy written again once its tokens name two users. The
// reference reads a token two users answer to as naming nobody, as the
// server does once users change under an accepted policy; the API's
// answers are held to what its handlers promise.
func (fd *frontDoor) identity(at string) {
	kind := rapid.IntRange(0, numID-1).Draw(fd.t, "identity")
	label := stepNames[stepIdentity] + ": " + idNames[kind]

	switch kind {
	case idOIDC:
		label += fd.identityOIDC()
	case idCreate:
		label += fd.identityCreate(at)
	case idRename:
		label += fd.identityRename(at)
	case idClaims:
		label += fd.identityClaims(at)
	case idRewrite:
		label += fd.identityRewrite(at)
	}

	if len(policymodel.NewView(fd.w).AmbiguousRefs()) > 0 {
		fd.run.tally.edits["identity: the policy holds a token several users answer to"]++
	}

	fd.run.tally.steps[stepNames[stepIdentity]]++
	fd.run.tally.steps[label]++
}

// drawName draws a name the policy's tokens or a user holds.
func (fd *frontDoor) drawName(label string) string {
	pool := slices.Clone(fdUserNames)

	for _, u := range fd.w.Topology.Users {
		if u.Name != "" {
			pool = append(pool, u.Name)
		}
	}

	return pool[rapid.IntRange(0, len(pool)-1).Draw(fd.t, label)]
}

// drawEmail draws an e-mail the policy's tokens or a user holds.
func (fd *frontDoor) drawEmail(label string) string {
	pool := slices.Clone(fdUserEmails)

	for _, u := range fd.w.Topology.Users {
		pool = append(pool, u.Email)
	}

	return pool[rapid.IntRange(0, len(pool)-1).Draw(fd.t, label)]
}

// holders are the users holding name, but except.
func (fd *frontDoor) holders(name string, except uint) []policymodel.User {
	return slices.DeleteFunc(
		slices.Clone(fd.w.Topology.Users),
		func(u policymodel.User) bool { return u.Name != name || u.ID == except },
	)
}

func (fd *frontDoor) identityOIDC() string {
	id := fd.nextUserID()
	u := policymodel.User{
		ID:       id,
		Name:     fd.drawName("oidc-name"),
		Email:    fd.drawEmail("oidc-email"),
		Provider: "https://idp.example.com/" + strconv.FormatUint(uint64(id), 10),
	}
	collides := len(fd.holders(u.Name, id)) > 0 ||
		u.Email != "" &&
			slices.ContainsFunc(
				fd.w.Topology.Users,
				func(o policymodel.User) bool { return o.Email == u.Email },
			)

	fd.addUser(u)

	if collides {
		return " (collides)"
	}

	return ""
}

func (fd *frontDoor) identityCreate(at string) string {
	nm, em := fd.drawName("api-name"), fd.drawEmail("api-email")
	hold := fd.holders(nm, 0)

	var out struct {
		User struct {
			ID uint `json:"id,string"`
		} `json:"user"`
	}

	err := fd.api(
		http.MethodPost,
		"/api/v1/user",
		map[string]any{"name": nm, "email": em},
		&out,
	)

	// The v1 pre-check rejects a single match. With an ambiguous name,
	// the database enforces uniqueness among local users.
	if len(hold) == 1 ||
		slices.ContainsFunc(hold, func(u policymodel.User) bool { return !u.OIDC() }) {
		if err == nil || !strings.Contains(err.Error(), "409") {
			fd.t.Fatalf(
				"%s: creating API user %q, which u%d holds: %v",
				at,
				nm,
				hold[0].ID,
				err,
			)
		}

		return " (refused: the name is held)"
	}

	if err != nil {
		fd.t.Fatalf("%s: creating API user %q: %v", at, nm, err)
	}

	if !fd.newUserID(out.User.ID) {
		fd.t.Fatalf("%s: API user %q was created as u%d", at, nm, out.User.ID)
	}

	fd.apply(
		policymodel.AddUser{
			User: policymodel.User{ID: out.User.ID, Name: nm, Email: em},
		},
	)

	return ""
}

func (fd *frontDoor) identityRename(at string) string {
	var api []policymodel.User

	for _, u := range fd.w.Topology.Users {
		if !u.OIDC() {
			api = append(api, u)
		}
	}

	if len(api) == 0 {
		return " (no API user)"
	}

	a := api[rapid.IntRange(0, len(api)-1).Draw(fd.t, "renamed-user")]
	nm := fd.drawName("new-name")
	hold := fd.holders(nm, a.ID)

	switch {
	case nm == a.Name:
		return " (its own name)"
	case slices.ContainsFunc(hold, func(u policymodel.User) bool { return !u.OIDC() }):
		err := fd.api(
			http.MethodPost,
			fmt.Sprintf("/api/v1/user/%d/rename/%s", a.ID, nm),
			nil,
			nil,
		)
		if err == nil || !strings.Contains(err.Error(), "409") {
			fd.t.Fatalf(
				"%s: renaming u%d to %q, which u%d holds: %v",
				at,
				a.ID,
				nm,
				hold[0].ID,
				err,
			)
		}

		return " (refused: the name is held)"
	}

	fd.renameUser(at, policymodel.RenameUser{ID: a.ID, Name: nm})

	return ""
}

func (fd *frontDoor) identityClaims(at string) string {
	var oidc []policymodel.User

	for _, u := range fd.w.Topology.Users {
		if u.OIDC() {
			oidc = append(oidc, u)
		}
	}

	if len(oidc) == 0 {
		return " (no OIDC user)"
	}

	users := fd.w.Topology.Users
	o := oidc[rapid.IntRange(0, len(oidc)-1).Draw(fd.t, "claims-user")]
	src := users[rapid.IntRange(0, len(users)-1).Draw(fd.t, "claims-from")]

	if rapid.Bool().Draw(fd.t, "claims-email") {
		fd.updateUser(at, o.ID, func(u *types.User) { u.Email = src.Email })
		fd.apply(policymodel.SetEmail{ID: o.ID, Email: src.Email})

		return " (e-mail)"
	}

	fd.updateUser(at, o.ID, func(u *types.User) { u.Name = src.Name })
	fd.apply(policymodel.RenameUser{ID: o.ID, Name: src.Name})

	return " (name)"
}

func (fd *frontDoor) identityRewrite(at string) string {
	amb := policymodel.NewView(fd.w).AmbiguousRefs()
	err := fd.api(
		http.MethodPut,
		"/api/v1/policy",
		map[string]any{"policy": string(fd.w.Policy.HuJSON())},
		nil,
	)

	switch {
	case len(amb) > 0 && err == nil:
		fd.t.Fatalf(
			"%s: the policy is written again though its tokens %v name several users",
			at,
			amb,
		)
	case len(amb) == 0 && err != nil:
		fd.t.Fatalf(
			"%s: the policy, its tokens unambiguous, is not written again: %v",
			at,
			err,
		)
	case len(amb) > 0:
		return " (refused: a token names several users)"
	}

	// The write put the model's document: a DERP region the records step
	// added to the served one is gone with it.
	fd.policyRelays = nil

	return ""
}

// newUserID reports whether a user made now may have id. SQLite gives the next
// one. PostgreSQL uses one up for an insert that is rolled back too, so there it
// is any above all given before; users made in one race are numbered in the order
// they were sent to the database, not in that in which they were stored.
func (fd *frontDoor) newUserID(id uint) bool {
	if fd.srv.cfg.Database.Type != types.DatabasePostgres {
		return id == fd.nextUserID()
	}

	if fd.usersFrom == 0 {
		return id >= fd.nextUserID()
	}

	_, held := fd.w.Topology.User(id)

	return id >= fd.usersFrom && !held
}

// newNodeIDs holds ids, of nodes made since the model was at, to never having
// been given before: a login takes the node of the lowest ID for the oldest.
func (fd *frontDoor) newNodeIDs(at string, ids ...types.NodeID) {
	for _, id := range ids {
		if id < fd.w.Topology.NextID {
			fd.t.Fatalf(
				"%s: a new node is n%d, and n%d was made before it",
				at,
				id,
				fd.w.Topology.NextID-1,
			)
		}
	}
}

// nextUserID is the ID the next user created takes: users' IDs are never
// handed out twice.
func (fd *frontDoor) nextUserID() uint {
	next := max(fd.w.Topology.NextUserID, 1)
	if us := fd.w.Topology.Users; len(us) > 0 {
		next = max(next, us[len(us)-1].ID+1)
	}

	return next
}

// polledAnew has node id's client, whose stream ends with the old server, poll the new one.
func (fd *frontDoor) polledAnew(ctx context.Context, at string, id types.NodeID) {
	tc := fd.nodes[id].tc

	select {
	case <-tc.pollDone:
	case <-ctx.Done():
		fd.t.Fatalf("%s: n%d's map session outlived the server", at, id)
	}

	err := tc.RestartPoll(ctx)
	if err != nil {
		fd.t.Fatalf("%s: n%d reconnects after the restart: %v", at, id, err)
	}
}

// restart restarts the server from its database; every client that was
// polling reconnects, in ID order. What each held before must survive
// but for what a restart may change (see durable).
func (fd *frontDoor) restart(at string, turn bool) {
	fd.run.tally.steps[stepNames[stepServerRestart]]++
	fd.run.tally.restarts++

	held := map[types.NodeID]string{}
	// stale is each held session's pollDone: the old server's stream.
	stale := map[types.NodeID]chan struct{}{}

	for _, id := range slices.Sorted(maps.Keys(fd.nodes)) {
		if nd := fd.nodes[id]; nd.tc.Polling() {
			held[id] = durable(nd.tc.Netmap())
			stale[id] = nd.tc.pollDone
		}
	}

	// A restart takes clock time: a key that comes due meanwhile is swept,
	// and the client is judged by the model that sweep moved, not by
	// what it held before.
	model := fd.w.Topology.GoString()

	// An administrator may turn device approval at the restart, which
	// changes no device the server knows.
	if turn {
		fd.approval = !fd.approval
		fd.run.tally.steps[stepNames[stepServerRestart]+": device approval turned"]++
	}

	// An administrator may set or unset prefixes.v6 at the restart. The nodes keep
	// what they have until the backfill.
	if uniform(fd.t, 3, "turn prefixes.v6") == 0 {
		fd.onlyIPv4 = !fd.onlyIPv4
		fd.run.tally.step(fmt.Sprintf("prefixes.v6 turned: set %t", !fd.onlyIPv4))
	}

	fd.loses = false
	fd.stopsUnsure()

	keepsNames := fd.names()
	ends := fd.alonePolicy()

	var unread func(string)

	write, double := fd.doubledKey()
	if double == nil {
		write, unread = fd.unreadHost()
	}

	fd.srv.RestartWith(
		fd.tb,
		func(cfg *types.Config) {
			write()

			cfg.Node.DeviceApproval = fd.approval

			cfg.Prefixes.V6 = nil

			if !fd.onlyIPv4 {
				prefix := PrefixV6
				cfg.Prefixes.V6 = &prefix
			}
		},
	)
	ends()
	keepsNames(at)
	fd.startsAnew()
	fd.sameNodes(at + ": the start")

	for _, nd := range fd.nodes {
		nd.life.Restarted()
	}

	if double != nil {
		double(at)
	}

	if unread != nil {
		unread(at)
	}

	fd.requireLoaded(at, stale)

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	ids := slices.Sorted(maps.Keys(held))

	// A client may be away while the server restarts, as a device asleep
	// is: its session ends with the old server and none follows. Only a
	// patient case waits that out. One whose node has another key now cannot follow.
	var away []types.NodeID

	ids = slices.DeleteFunc(ids, func(id types.NodeID) bool {
		if !fd.nodes[id].loggedOut && (!fd.patient || len(fd.nodes[id].extras) > 0 ||
			uniform(fd.t, 2, "away at the restart") != 1) {
			return false
		}

		away = append(away, id)

		return true
	})

	// A case running the short clock reconnects its ephemeral nodes
	// first, with no quiet on the way: the restarted server schedules
	// every ephemeral node's deletion when it comes up, so their
	// reconnects must land inside the timeout, not behind other nodes'
	// quiet waits.
	if fd.clock {
		for _, id := range ids {
			nd := fd.nodes[id]
			if !nd.Ephemeral {
				continue
			}

			fd.polledAnew(ctx, at, id)
		}
	}

	for _, id := range ids {
		nd := fd.nodes[id]

		// The old server ended the session; the client sees the stream
		// close, then polls the new one. Polling is no test of that: a
		// loaded client may not have seen the close yet. A node the clock
		// pre-pass already reconnected holds a fresh session with this
		// server: its pollDone is a new channel.
		if nd.tc.pollDone == stale[id] {
			fd.polledAnew(ctx, at, id)
		}

		fd.quiet(at)
		fd.elect()
	}

	fd.quiet(at)

	for _, id := range ids {
		fd.heard(id)
	}

	// The peers of a node with another node key are told that, and those of one whose
	// client asks for tags when its key ends.
	judge := fd.run.slice.Judges("restart") && double == nil && unread == nil &&
		fd.w.Topology.GoString() == model
	if !judge {
		fd.run.tally.steps[stepNames[stepServerRestart]+" (model moved)"]++
	}

	for _, id := range ids {
		nd := fd.nodes[id]
		if !nd.tc.Polling() {
			fd.t.Fatalf(
				"%s: n%d does not poll the restarted server: %v",
				at,
				id,
				nd.tc.PollErr(),
			)
		}

		if now := durable(nd.tc.Netmap()); now != held[id] && judge {
			fd.t.Fatalf(
				"%s: n%d's client holds after the restart what it did not before:\nbefore %s\nafter  %s",
				at,
				id,
				held[id],
				now,
			)
		}
	}

	fd.leftAway(ctx, at, away, stale)
}

// leftAway has the clients away stay offline after a restart: their streams, stale by
// node, end with the old server.
func (fd *frontDoor) leftAway(
	ctx context.Context,
	at string,
	away []types.NodeID,
	stale map[types.NodeID]chan struct{},
) {
	for _, id := range away {
		select {
		case <-stale[id]:
		case <-ctx.Done():
			fd.t.Fatalf("%s: n%d's map session outlived the server", at, id)
		}

		if fd.nodes[id].loggedOut {
			fd.staysOut(ctx, at, id)

			continue
		}

		fd.run.tally.steps[stepNames[stepServerRestart]+": a client away"]++
		fd.apply(policymodel.SetOnline{ID: id, Online: false})
	}
}

// writesDown has the database of a server that is down take a write that says what.
func (fd *frontDoor) writesDown(what, query string, args ...any) {
	db := fd.secondHandle()
	defer db.Close()

	err := db.DB.Exec(query, args...).Error
	if err != nil {
		fd.t.Fatalf("%s: %v", what, err)
	}
}

func (fd *frontDoor) secondHandle() *hsdb.HSDatabase {
	db, err := hsdb.NewHeadscaleDatabaseShared(context.Background(), fd.srv.cfg)
	if err != nil {
		fd.t.Fatalf("a second handle on the database: %v", err)
	}

	return db
}

// doubledKey draws two nodes that are to have one node key in the database, as older
// versions let them; nil for none. The next start is to part them: the machine that had
// the key first keeps it, and of its nodes the one that logged in last. The other stays
// as it is but for a node key that no client has. It returns the write, for when the
// server is down, and what tells the model so, once it has started.
func (fd *frontDoor) doubledKey() (func(), func(at string)) {
	loser, some := fd.pick("whose node key is doubled", func(
		_ policymodel.Node, nd *fdNode,
	) bool {
		return !nd.tc.Polling() && len(nd.extras) == 0
	})
	if !some || uniform(fd.t, 3, "a node key is doubled") > 0 {
		return nil, nil
	}

	db := fd.secondHandle()
	defer db.Close()

	login := func(id types.NodeID) time.Time {
		var row types.Node

		err := db.DB.Select("updated_at").First(&row, id).Error
		if err != nil {
			fd.t.Fatalf("the row of n%d: %v", id, err)
		}

		return row.UpdatedAt
	}

	holder, some := fd.pick("whose node key it is", func(
		n policymodel.Node, nd *fdNode,
	) bool {
		if n.Machine() != loser.Machine() || n.ID == loser.ID {
			return n.ID < loser.ID && !nd.unknownKey
		}

		return !nd.unknownKey && cmp.Or(
			login(n.ID).Compare(login(loser.ID)),
			cmp.Compare(n.ID, loser.ID),
		) > 0
	})
	if !some {
		return nil, nil
	}

	held, was := fd.keys[holder.ID].node, fd.keys[loser.ID].node

	write := func() {
		fd.writesDown(
			fmt.Sprintf("n%d with the node key of n%d", loser.ID, holder.ID),
			"UPDATE nodes SET node_key = ? WHERE id = ?",
			held.String(),
			loser.ID,
		)
	}

	fd.run.tally.step(fmt.Sprintf(
		"a start with a node key doubled: one device %t",
		loser.Machine() == holder.Machine(),
	))

	return write, func(at string) {
		nv, ok := fd.srv.State().GetNodeByID(loser.ID)
		if !ok || nv.NodeKey() == held || nv.NodeKey() == was || nv.NodeKey().IsZero() {
			fd.t.Fatalf(
				"%s: n%d and n%d had one node key %s: after the start n%d has %s",
				at,
				holder.ID,
				loser.ID,
				held,
				loser.ID,
				nv.NodeKey(),
			)
		}

		nd := fd.nodes[loser.ID]
		old := nd.tc
		nd.tc, nd.loggedOut = fd.sibling(old, persist.Persist{}), true
		old.cleanupOnce()

		fd.keys[loser.ID] = fdKeys{node: nv.NodeKey(), disco: fd.keys[loser.ID].disco}
	}
}

// unreadHost draws a node of which the database is to hold no word of what its client
// says of its host, as where a start cannot use what is stored; or draws none. It returns
// the write, for when the server is down, and what has the client speak first after the
// start: nothing says what it asked for last, so all the tags it asks for now are news.
func (fd *frontDoor) unreadHost() (func(), func(at string)) {
	n, some := fd.pick("whose host is not read", func(
		_ policymodel.Node, nd *fdNode,
	) bool {
		return !nd.tc.Polling() && len(nd.extras) == 0 && nd.mapped &&
			!nd.loggedOut && !nd.unknownKey && !nd.Ephemeral
	})
	if !some || uniform(fd.t, 3, "a host is not read") > 0 {
		return func() {}, nil
	}

	write := func() {
		fd.writesDown(
			fmt.Sprintf("n%d without what it says of its host", n.ID),
			"UPDATE nodes SET host_info = NULL WHERE id = ?",
			n.ID,
		)
	}

	return write, func(at string) {
		// Other nodes take its routes until it speaks.
		fd.elect()

		nd := fd.nodes[n.ID]
		nd.asked = nil

		tags := fd.tagsToAsk(n)
		o := fd.asksOp(n.ID, nd.tc, fd.keys[n.ID].node, tags)

		fd.editModel(policymodel.Withdraw{ID: n.ID, Routes: n.Announced})

		o.at.From = time.Now()
		o.run()
		o.at.To = time.Now()

		was, _ := fd.w.Topology.Node(n.ID)

		d := o.apply(fd)(fd)
		if d != "" {
			fd.t.Fatalf("%s: n%d speaks first after the start: %s", at, n.ID, d)
		}

		fd.editModel(policymodel.Announce{ID: n.ID, Routes: n.Announced})
		fd.heard(n.ID)

		is, _ := fd.w.Topology.Node(n.ID)
		fd.run.tally.step(fmt.Sprintf(
			"a host is not read: asks %t, tags changed %t, refused %t",
			len(tags) > 0,
			!slices.Equal(was.Tags, is.Tags),
			is.Refused,
		))
	}
}

// startsAnew has the model forget what a server that starts again does: who held a
// route, the SSH approvals, all that waits for a person, and what it was given to serve.
func (fd *frontDoor) startsAnew() {
	fd.restarted, fd.goesOn = time.Now(), false
	fd.given = serves{relays: fd.configured}
	fd.elections = policymodel.NewElections()
	clear(fd.approvals)
	clear(fd.unheld)

	for _, w := range fd.waits {
		if !w.lost {
			w.lost, w.lostAt = true, time.Now()
		}
	}

	fd.listen()
}

// requireLoaded holds what a server just started serves to the model with every
// node offline: what it loaded, before a client's return writes over it. ended
// are the streams the old server held.
func (fd *frontDoor) requireLoaded(at string, ended map[types.NodeID]chan struct{}) {
	for id, done := range ended {
		select {
		case <-done:
		case <-time.After(fdHang):
			fd.t.Fatalf("%s: n%d's map session outlived the server", at, id)
		}
	}

	// What the collector took as the old server ended stays gone.
	synctest.Wait()
	fd.collect(at, false)

	was := fd.w

	defer func() { fd.w = was }()

	// A key that came due as the server was down is one it loads expired.
	fd.settleClock()

	for _, n := range was.Topology.Nodes {
		fd.w = fd.w.Apply(policymodel.SetOnline{ID: n.ID, Online: false})
	}

	fd.requireStored(at + ": as the restarted server loaded it")

	// What a start makes other than it is stored, such as two nodes with one name, it
	// stores: the next start has it so.
	if d := statemodel.Persisted(fd.srv.State()); d != "" {
		fd.t.Fatalf("%s: as the restarted server loaded it: %s", at, d)
	}
}

// profileStep logs another user in on a known node's machine: another
// profile of the device, which takes the device's approval, whatever the
// setting says now.
func (fd *frontDoor) profileStep(at string) {
	fd.run.tally.steps[stepNames[stepProfile]]++

	others := fd.strangers

	// A waiting device first, half the time: its decision is the one a
	// new profile could lose. Else, half the time, a device that several
	// share already: what a login finds there grows with each one.
	waiting := rapid.Bool().Draw(fd.t, "profile of a waiting device")
	shared := !waiting && rapid.Bool().Draw(fd.t, "profile of a shared device")

	profiles := map[types.NodeID]int{}
	for _, n := range fd.w.Topology.Nodes {
		profiles[n.Machine()]++
	}

	n, ok := fd.pick("profile-of", func(n policymodel.Node, _ *fdNode) bool {
		return len(others(n)) > 0 && (!waiting || n.Pending) &&
			(!shared || profiles[n.Machine()] > 1)
	})
	if !ok && (waiting || shared) {
		n, ok = fd.pick("profile-of", func(n policymodel.Node, _ *fdNode) bool {
			return len(others(n)) > 0
		})
	}

	if !ok {
		fd.run.tally.steps[stepNames[stepProfile]+" (no device)"]++

		return
	}

	// The device's decision must outlive the setting turned under it: a
	// device waiting while the setting is off, or approved while it is on.
	if n.Pending == fd.approval && rapid.Bool().Draw(fd.t, "profile after a turn") {
		fd.restart(at, true)

		// A key that ended by then can leave the device no user who is new to it.
		if n, ok = fd.w.Topology.Node(n.ID); !ok || len(others(n)) == 0 {
			return
		}
	}

	fd.joinProfile(at, n, others(n))

	// Then what happens to a device its users share, in any order: more of
	// them log in, an administrator decides on it through any of its nodes,
	// it starts again, every client with the key it has, or an administrator
	// tags its nodes, a shared machine turned server, whose clients' logins
	// then renew the tagged node whose key they present (CHANGELOG).
	for range rapid.IntRange(0, 8).Draw(fd.t, "on the device") {
		var nodes []policymodel.Node

		for _, m := range fd.w.Topology.Nodes {
			if m.Machine() == n.Machine() {
				nodes = append(nodes, m)
			}
		}

		// The collector or a login may have taken the last one.
		if len(nodes) == 0 {
			return
		}

		m := nodes[uniform(fd.t, len(nodes), "through")]

		switch rapid.IntRange(0, 5).Draw(fd.t, "device op") {
		case 0:
			if us := others(m); len(us) > 0 {
				fd.joinProfile(at, m, us)
			}
		case 1:
			fd.setPending(at, m.ID, !m.Pending)
		case 2:
			// Weather is for clients the server took in.
			fd.quiet(at)

			for _, m := range nodes {
				if m, ok := fd.w.Topology.Node(m.ID); ok && !fd.nodes[m.ID].loggedOut &&
					weathers(m, fd.nodes[m.ID]) {
					fd.weatherOn(at, stepFlap, m)
					fd.quiet(at)
					fd.elect()
				}
			}
		case 3:
			fd.tagDevice(at, n.Machine())
		default:
			fd.deviceLogin(at, n.Machine())
		}

		// Each may move a primary, read as the world step reads it.
		fd.quiet(at)
		fd.elect()
	}
}

// strangers are the users whose login takes none of n's device's nodes over,
// whatever owns them.
func (fd *frontDoor) strangers(n policymodel.Node) []policymodel.User {
	return slices.DeleteFunc(
		slices.Clone(fd.w.Topology.Users),
		func(u policymodel.User) bool {
			k := &fdKey{maker: u.ID, reusable: true}

			return fd.loginOutcome(n.Machine(), u, k, nil).id != 0
		},
	)
}

// joinProfile logs one of us in with a key of its own on n's device, as
// another profile of it.
func (fd *frontDoor) joinProfile(at string, n policymodel.Node, us []policymodel.User) {
	u := us[uniform(fd.t, len(us), "profile-user")]

	nd := &fdNode{
		Method:   util.RegisterMethodAuthKey,
		KeyUser:  u.ID,
		reusable: rapid.Bool().Draw(fd.t, "reusable"),
	}

	var out struct {
		PreAuthKey struct {
			ID  string `json:"id"`
			Key string `json:"key"`
		} `json:"preAuthKey"`
	}

	fd.mustAPI(
		at,
		http.MethodPost,
		"/api/v1/preauthkey",
		map[string]any{
			"reusable": nd.reusable, "user": strconv.FormatUint(uint64(u.ID), 10),
		},
		&out,
	)
	nd.Key, nd.keyID, nd.keyMinted = out.PreAuthKey.Key, out.PreAuthKey.ID, time.Now()
	fd.minted(nd)

	guess := policymodel.Node{
		ID: slices.MaxFunc(
			fd.w.Topology.Nodes,
			func(a, b policymodel.Node) int { return cmp.Compare(a.ID, b.ID) },
		).ID + 1,
		User: u.ID,
	}

	hi := fd.hostinfo(guess, false)
	nd.host = hi.Hostname

	fd.metLogin("key", n.Machine(), 0, u.ID)

	from := time.Now()

	tc, err := TryNewClient(
		fd.tb,
		fd.srv,
		fmt.Sprintf("n%d", guess.ID),
		withoutReport(),
		WithMachineOf(fd.nodes[n.ID].tc),
		WithAuthKey(nd.Key),
		WithHostinfo(hi),
		WithUnknownClient(),
		WithUser(&types.User{}),
		WithoutNetmapHistory(),
		WithoutPoll(),
	)
	if err != nil {
		fd.t.Fatalf("%s: a profile of n%d's device does not register: %v", at, n.ID, err)
	}

	nd.tc = tc

	nv, ok := fd.srv.State().GetNodeByNodeKey(tc.Persist().PrivateNodeKey.Public())
	if !ok {
		fd.t.Fatalf(
			"%s: a profile of n%d's device registered, and the server holds no node of its key",
			at,
			n.ID,
		)
	}

	if _, held := fd.w.Topology.Node(nv.ID()); held {
		fd.t.Fatalf(
			"%s: u%d's login on n%d's device took n%d over",
			at,
			u.ID,
			n.ID,
			nv.ID(),
		)
	}

	fd.newNodeIDs(at, nv.ID())
	fd.answered(at, nv.ID(), tc)

	reg := guess
	reg.ID, reg.Offline, reg.Device, reg.Pending = nv.ID(), true, n.Machine(), n.Pending

	reg.V4, reg.V6 = nv.IPv4().Get(), nv.IPv6().Get()

	fd.nodes[reg.ID] = nd
	fd.born(nd, from, 0)
	nd.name = fd.uniqueName(reg.ID, nd.host)
	fd.keyFirstUsed(at, reg.ID)
	fd.apply(policymodel.Join{Node: reg})
	fd.firstReport(at, reg.ID)
	fd.made("Join", "another profile of a device")

	if n.Tagged() {
		fd.made("Join", "another profile of a device, beside a tagged node")
	}

	fd.connect(at, reg.ID)
	fd.apply(policymodel.SetOnline{ID: reg.ID, Online: true})
}

// deviceLogin has the client of one of machine's tagged nodes log in
// again, with its reusable key or interactively as a user who can claim
// the node. The kind is drawn before the node: reusable keys are few.
func (fd *frontDoor) deviceLogin(at string, machine types.NodeID) {
	claimers := func(n policymodel.Node) []policymodel.User {
		var us []policymodel.User

		for _, u := range fd.w.Topology.Users {
			if fd.claims(n, u) {
				us = append(us, u)
			}
		}

		return us
	}

	keyed := func(n policymodel.Node, nd *fdNode) bool {
		return n.Machine() == machine && n.Tagged() && nd.Key != "" && nd.reusable &&
			fd.keySpeaksFor(n)
	}

	if rapid.Bool().Draw(fd.t, "device login with its key") {
		if n, ok := fd.pick("device key login", keyed); ok {
			fd.keyRelogin(at, n)

			return
		}
	}

	n, ok := fd.pick("device login", func(n policymodel.Node, _ *fdNode) bool {
		return n.Machine() == machine && n.Tagged() && len(claimers(n)) > 0
	})
	if ok {
		us := claimers(n)
		fd.untag(
			at,
			policymodel.Retag{
				ID:   n.ID,
				User: us[uniform(fd.t, len(us), "device login user")].ID,
			},
		)

		return
	}

	if n, ok := fd.pick("device key login", keyed); ok {
		fd.keyRelogin(at, n)
	}
}

// tagDevice has an admin tag each of machine's user nodes with a defined
// tag.
func (fd *frontDoor) tagDevice(at string, machine types.NodeID) {
	var defined []int

	for t := range policymodel.Tags {
		if fd.w.Policy.DefinesTag(t) {
			defined = append(defined, t)
		}
	}

	if len(defined) == 0 {
		return
	}

	var (
		ids    []types.NodeID
		owners []policymodel.User
	)

	for _, m := range fd.w.Topology.Nodes {
		if m.Machine() == machine && !m.Tagged() {
			ids = append(ids, m.ID)

			if u, ok := fd.w.Topology.User(m.User); ok {
				owners = append(owners, u)
			}
		}
	}

	// One node alone, half the time, with a tag another user of the device
	// owns: that user may then take over both.
	if len(ids) > 1 && rapid.Bool().Draw(fd.t, "tag one of the device") {
		i := uniform(fd.t, len(ids), "tagged alone")

		t, ok := fd.renewableTag(
			at,
			owners[uniform(fd.t, len(owners), "its tag's owner")],
		)
		if ok {
			ids, defined = ids[i:i+1], []int{t}
		}
	}

	// Each write may move a primary, read as the world step reads it.
	for _, id := range ids {
		t := defined[uniform(fd.t, len(defined), "device tag")]
		fd.edit(at, policymodel.Retag{ID: id, Tags: []int{t}}, nil)
		fd.quiet(at)
		fd.elect()
	}
}

// api calls the v1 API as an admin.
func (fd *frontDoor) api(method, path string, body, out any) (err error) {
	if method == http.MethodPut && path == "/api/v1/policy" {
		defer func() {
			if err == nil && !fd.racing {
				//nolint:forcetypeassert // every policy write's form
				fd.policyWritten(body.(map[string]any)["policy"].(string))
			}
		}()
	}

	// A real clock moves on between two requests; a bubble's stands still
	// until the case moves it, so a write's "now", an expiry's, would
	// still be now at the next request. While a settled state is judged it stands
	// still: every answer is then of one moment, before or after the collector.
	if !fd.settling {
		defer time.Sleep(time.Millisecond) //nolint:forbidigo // synctest fake clock
	}

	from := time.Now()
	if !fd.racing {
		fd.sent = from
	}

	defer func() {
		if err == nil {
			fd.written(method, path, body, from)
		}
	}()

	if fd.v2 {
		if kind, m2, p2, b2, ctype, raw, ok := fd.translate2(method, path, body); ok {
			// The v1 expire logs the node out whatever its key switch
			// held; the v2 one only writes the time, as on Tailscale, so
			// the switch is turned on first.
			if kind == "tags" {
				return fd.v2Tags(method, path, body, p2, b2, out)
			}

			if kind == "expired" {
				err := fd.api2(
					"key expiry on",
					http.MethodPost,
					strings.TrimSuffix(p2, "/expire")+"/key",
					map[string]any{"keyExpiryDisabled": false},
					"",
					false,
					nil,
				)
				if err != nil {
					return err
				}
			}

			return fd.api2(kind, m2, p2, b2, ctype, raw, out)
		}
	}

	return fd.send(method, path, body, out)
}

// send makes an API request as an administrator, as it is given.
func (fd *frontDoor) send(method, path string, body, out any) error {
	if fd.policyFile != "" && method == http.MethodPut && path == "/api/v1/policy" {
		//nolint:forcetypeassert // every policy write's form
		return fd.editPolicyFile(body.(map[string]any)["policy"].(string))
	}

	return fd.sendIf("", method, path, body, out)
}

// alonePolicy waits until no other edits the policy file or reads it at a start: two at
// once would each have what the other wrote. The caller ends its turn.
func (fd *frontDoor) alonePolicy() func() {
	fd.policyTurn <- struct{}{}

	return func() { <-fd.policyTurn }
}

// editPolicyFile has the operator put doc in the policy file and the server read it
// again, and take the edit back if the server refuses it, as the API answers a refusal.
func (fd *frontDoor) editPolicyFile(doc string) error {
	defer fd.alonePolicy()()

	was, err := os.ReadFile(fd.policyFile)
	if err != nil {
		return err
	}

	fd.writePolicyFile(doc)

	_, err = fd.srv.State().ReloadPolicy()
	if _, refuses := errors.AsType[*state.InvalidPolicyError](err); !refuses {
		return err
	}

	fd.writePolicyFile(string(was))

	// The one before may be refused by now too, and stays in force.
	_, again := fd.srv.State().ReloadPolicy()
	if _, refuses := errors.AsType[*state.InvalidPolicyError](again); !refuses &&
		again != nil {
		return again
	}

	return &fdRefusalError{
		method: http.MethodPut, path: fd.policyFile,
		status: http.StatusBadRequest, msg: []byte(err.Error()),
	}
}

func (fd *frontDoor) writePolicyFile(doc string) {
	//nolint:gosec // the test's own file
	err := os.WriteFile(fd.policyFile, []byte(doc), 0o600)
	if err != nil {
		fd.t.Fatal(err)
	}
}

// keptPolicy is the policy where the server keeps it, "" for none.
func (fd *frontDoor) keptPolicy() (string, error) {
	if fd.policyFile != "" {
		doc, err := os.ReadFile(fd.policyFile)

		return string(doc), err
	}

	p, err := fd.srv.State().DB().GetPolicy()
	if errors.Is(err, types.ErrPolicyNotFound) {
		return "", nil
	}

	if err != nil {
		return "", err
	}

	return p.Data, nil
}

// sendIf is [frontDoor.send] on the condition that what it writes still has revision,
// "" for none.
func (fd *frontDoor) sendIf(revision, method, path string, body, out any) error {
	var r io.Reader

	if raw, ok := body.(json.RawMessage); ok {
		r = bytes.NewReader(raw)
	} else if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}

		r = bytes.NewReader(b)
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, method, fd.srv.URL+path, r)
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", "Bearer "+fd.apiKey)
	req.Header.Set("Content-Type", "application/json")

	if revision != "" {
		req.Header.Set("If-Match", strconv.Quote(revision))
	}

	resp, err := fd.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	msg, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	err = fd.answer(method, path, resp.StatusCode, msg)
	if err != nil {
		return err
	}

	if out != nil {
		return json.Unmarshal(msg, out)
	}

	return nil
}

var (
	errCommitAnswer = errors.New("the connection broke before COMMIT was answered")
	errNoAnswerYet  = errors.New("the database does not answer yet")
	errWriteFails   = errors.New("the database refuses the write")
)

// fdRefusalError is an API answer outside 2xx.
type fdRefusalError struct {
	method, path string
	status       int
	msg          []byte
}

func (e *fdRefusalError) Error() string {
	return fmt.Sprintf("%s %s: %d: %s", e.method, e.path, e.status, e.msg)
}

// refused reports whether err is the API refusing a request: a 4xx.
func refused(err error) bool {
	var r *fdRefusalError

	return errors.As(err, &r) && r.status/100 == 4
}

// notFound reports whether err is v0's answer for a resource that does
// not exist: 404 with problem code not_found.
func notFound(err error) bool { return isProblem(err, http.StatusNotFound, "not_found") }

// isProblem reports whether err is a v0 problem of status and code
// (docs/ref/api/problems.md).
func isProblem(err error, status int, code string) bool {
	var r *fdRefusalError
	if !errors.As(err, &r) || r.status != status {
		return false
	}

	var p struct {
		Code string `json:"code"`
	}

	return json.Unmarshal(r.msg, &p) == nil && p.Code == code
}

// readFails fails for an answer to a read that failed other than its API gives. A key that
// could not be checked is known by its text, and is not one that is no good.
func (fd *frontDoor) readFails(method, path string, status int, msg []byte) {
	version, _, _ := strings.Cut(strings.TrimPrefix(path, "/api/"), "/")
	want := http.StatusInternalServerError
	unchecked := bytes.Contains(msg, []byte("could not be checked"))

	if version == "headscale" {
		unchecked = bytes.Contains(msg, []byte("cannot reach its database"))
		if unchecked {
			want = http.StatusServiceUnavailable
		}
	}

	// What the read asked is what is stored of a device in doubt, and whether it is in
	// doubt [frontDoor.excuses] tells once the race is over.
	if fd.racing && status == http.StatusServiceUnavailable &&
		bytes.Contains(msg, []byte(state.ErrDeviceUnsure.Error())) {
		want = status
	}

	if status != want {
		fd.t.Fatalf(
			"%s %s: %d for a read that failed, not %d: %s",
			method,
			path,
			status,
			want,
			msg,
		)
	}

	fd.run.tally.step(
		fmt.Sprintf("a read fails: through %s, of the key %t", version, unchecked),
	)
}

// answer holds an API answer to its class: the front door injects no
// fault, so no request may fail on the server's side; outside 2xx it is
// a refusal, which the caller judges.
func (fd *frontDoor) answer(method, path string, status int, msg []byte) error {
	// Whether it is, an order tells ([fdGoing.tells]), also as reads fail. The deletion of
	// a user and that of any key keep all owners locked, so beside either the server
	// cannot tell whose deletion took the row of a node.
	leaving := fd.racing && status == http.StatusServiceUnavailable &&
		nodeLeaving(errors.New(string(msg))) //nolint:err113 // what the server says

	if status/100 == 5 && !leaving && fd.faults != nil && fd.faults.unread.Load() {
		fd.readFails(method, path, status, msg)
	}

	if status/100 == 5 && !leaving && !fd.faultMet() {
		fd.t.Fatalf(
			"%s %s: %d with no fault injected: %s",
			method,
			path,
			status,
			bytes.TrimSpace(msg),
		)
	}

	if status/100 != 2 {
		return &fdRefusalError{
			method: method,
			path:   path,
			status: status,
			msg:    bytes.TrimSpace(msg),
		}
	}

	return nil
}

// fdV2Scopes are the scopes of the case's v2 OAuth client: every write
// the property translates.
var fdV2Scopes = []string{
	"devices:core",
	"devices:routes",
	"policy_file",
	"auth_keys:read",
}

// tagToken is a bearer for keys and devices, of an OAuth client that holds tags.
func (fd *frontDoor) tagToken(tags []int) string {
	by := strings.Join(tagNames(tags), " ")
	if fd.tagTokens[by] == nil {
		fd.tagTokens[by] = &fdToken{}
	}

	return fd.bearer(
		fd.tagTokens[by],
		[]string{"auth_keys", "devices:core"},
		tagNames(tags),
	)
}

// tagHolder draws the tags of who sets those of device id: the ones it has, one, or any.
func (fd *frontDoor) tagHolder(id types.NodeID) []int {
	n, _ := fd.w.Topology.Node(id)

	switch uniform(fd.t, 3, "who sets the tags holds") {
	case 0:
		return slices.Sorted(slices.Values(n.Tags))
	case 1:
		return []int{uniform(fd.t, len(policymodel.Tags), "the tag it holds")}
	}

	return slices.DeleteFunc(
		[]int{0, 1, 2},
		func(int) bool { return rapid.Bool().Draw(fd.t, "a tag it does not hold") },
	)
}

// v2TagsRefused is the refusal a v2 tag write of tags onto id meets from a client that
// holds held, "" when it is let through: a write that changes nothing is, which one that
// names a tag twice is not; else the client must be one that may give the tags the device
// has, then those asked (tag-current captures).
func (fd *frontDoor) v2TagsRefused(id types.NodeID, held, tags []int) string {
	n, _ := fd.w.Topology.Node(id)
	v := policymodel.NewView(fd.w)
	has := slices.Sorted(slices.Values(n.Tags))

	if slices.Equal(slices.Sorted(slices.Values(tags)), has) {
		return ""
	}

	if not := v.MayNotTake(held, has); len(not) > 0 {
		return "cannot remove current tags: " + tagsNotPermitted(not)
	}

	if not := v.MayNotGive(held, tags); len(not) > 0 {
		return tagsNotPermitted(not)
	}

	return ""
}

// tagsNotPermitted is what v2 says of tags that a token may not give.
func tagsNotPermitted(tags []int) string {
	return fmt.Sprintf(
		"requested tags %v are invalid or not permitted",
		tagNames(tags),
	)
}

// translate2 is the v2 form of one of the property's admin writes, with
// the reach tally of its kind. ok reports that the write has a v2 form
// at all: the users' writes do not (the hosted API manages users
// through the identity provider, and v2 has no user write), and neither
// do the reads. Where the two APIs differ it is the shape that differs —
// the name in the body, the expiry as a key switch, the policy as a raw
// document — each in the handler it belongs to.
func (fd *frontDoor) translate2(
	method, path string,
	body any,
) (string, string, string, any, string, bool, bool) {
	tally := func(kind string) {
		fd.run.tally.step("v2 write: " + kind)
	}

	switch method {
	case http.MethodDelete:
		if id, found := strings.CutPrefix(path, "/api/v1/node/"); found {
			tally("device deleted")

			return "device deleted", http.MethodDelete, "/api/v2/device/" + id, nil, "", false, true
		}
	case http.MethodPost:
		rest, found := strings.CutPrefix(path, "/api/v1/node/")
		if !found {
			return "", "", "", nil, "", false, false
		}

		id, sub, _ := strings.Cut(rest, "/")

		switch sub {
		case "tags":
			tally("tags")

			return "tags", http.MethodPost, "/api/v2/device/" + id + "/tags", body, "", false, true
		case "expire":
			// v1: disableExpiry => a nil expiry; absent body => now.
			// v2: the key switch is the renewal, the expire path now, once
			// [frontDoor.api] has turned the switch on.
			// v2 has no write of a given expiry: that one stays v1's.
			if body, isMap := body.(map[string]any); isMap && body["expiry"] != nil {
				return "", "", "", nil, "", false, false
			}

			if body, isMap := body.(map[string]any); isMap &&
				body["disableExpiry"] == true {
				tally("key renewed")

				return "key renewed", http.MethodPost, "/api/v2/device/" + id + "/key",
					map[string]any{"keyExpiryDisabled": true}, "", false, true
			}

			tally("expired")

			return "expired", http.MethodPost, "/api/v2/device/" + id + "/expire", nil, "", false, true
		case "approve_routes":
			tally("routes")

			return "routes", http.MethodPost, "/api/v2/device/" + id + "/routes", body, "", false, true
		default:
			if name, found := strings.CutPrefix(sub, "rename/"); found {
				tally("renamed")

				return "renamed", http.MethodPost, "/api/v2/device/" + id + "/name",
					map[string]any{"name": name}, "", false, true
			}
		}
	case http.MethodPut:
		if path == "/api/v1/policy" && fd.policyFile == "" {
			tally("policy")

			doc, _ := body.(map[string]any)["policy"].(string)

			return "policy", http.MethodPost, "/api/v2/tailnet/-/acl", doc, "application/hujson", true, true
		}
	}

	return "", "", "", nil, "", false, false
}

// v2Tags writes a device's tags through the v2 form, held to the refusal
// the client's tags give; a refused write is then made with the admin's
// key, as an admin whose token cannot would.
func (fd *frontDoor) v2Tags(method, path string, body any, p2 string, b2, out any) error {
	rest, _ := strings.CutPrefix(path, "/api/v1/node/")
	sid, _, _ := strings.Cut(rest, "/")
	id, _ := strconv.ParseUint(sid, 10, 64)

	//nolint:forcetypeassert // tagNames made it
	names := body.(map[string]any)["tags"].([]string)
	tags := make([]int, 0, len(names)+1)

	// Stored, a tag named twice is one.
	twice := len(names) > 0 && rapid.Bool().Draw(fd.t, "a tag twice")
	if twice {
		names = append(
			slices.Clone(names),
			names[uniform(fd.t, len(names), "which twice")],
		)
		b2 = map[string]any{"tags": names}
	}

	for _, name := range names {
		tags = append(tags, slices.Index(policymodel.Tags, name))
	}

	let, err := fd.v2TagsAs(
		fd.tagHolder(types.NodeID(id)),
		types.NodeID(id),
		tags,
		p2,
		b2,
		out,
	)
	if let {
		if twice {
			fd.run.tally.step("v2 write: a tag twice, by a client")
		}

		return err
	}

	if twice {
		fd.run.tally.step("v2 write: a tag twice, by an API key")

		return fd.apiBearer(fd.apiKey, "tags", http.MethodPost, p2, b2, "", false, out)
	}

	v2 := fd.v2
	fd.v2 = false

	defer func() { fd.v2 = v2 }()

	return fd.api(method, path, body, out)
}

// v2TagsAs writes tags onto id by a client that holds held, and reports whether the tags
// of that client let it; if not, the server must have refused it so.
func (fd *frontDoor) v2TagsAs(
	held []int,
	id types.NodeID,
	tags []int,
	path string,
	body, out any,
) (bool, error) {
	want := fd.v2TagsRefused(id, held, tags)

	err := fd.apiBearer(
		fd.tagToken(held),
		"tags",
		http.MethodPost,
		path,
		body,
		"",
		false,
		out,
	)
	if want == "" {
		return true, err
	}

	r, ok := errors.AsType[*fdRefusalError](err)

	switch {
	case err == nil:
		fd.t.Fatalf(
			"v2 tags %v onto n%d by a client holding %v: let through, want the refusal %q",
			tagNames(tags),
			id,
			tagNames(held),
			want,
		)
	case !ok || r.status != http.StatusBadRequest ||
		!strings.Contains(string(r.msg), `"message":"`+want+`"`):
		fd.t.Fatalf(
			"v2 tags %v onto n%d by a client holding %v: %v, want a 400 %q",
			tagNames(tags),
			id,
			tagNames(held),
			err,
			want,
		)
	}

	why, _, _ := strings.Cut(want, ":")
	why, _, _ = strings.Cut(why, " [")
	fd.run.tally.step("v2 write: tags (the client's are refused): " + why)

	return false, nil
}

// triesTags has a client of v2 write the tags of a tagged node that its own do not let it:
// few writes that a case makes are of one that has some.
func (fd *frontDoor) triesTags() {
	fd.model()

	n, ok := fd.pick("tags tried on", func(n policymodel.Node, _ *fdNode) bool {
		return fd.v2 && n.Tagged()
	})
	if !ok {
		return
	}

	held := fd.tagHolder(n.ID)
	tags := slices.DeleteFunc(
		policymodel.NewView(fd.w).DrawGive(fd.t, held),
		func(t int) bool { return !fd.w.Policy.DefinesTag(t) },
	)

	if len(tags) > 0 && rapid.Bool().Draw(fd.t, "a tag twice") {
		tags = append(tags, tags[uniform(fd.t, len(tags), "which twice")])
	}

	if len(tags) > 0 && fd.v2TagsRefused(n.ID, held, tags) != "" {
		_, _ = fd.v2TagsAs(
			held,
			n.ID,
			tags,
			fmt.Sprintf("/api/v2/device/%d/tags", n.ID),
			map[string]any{"tags": tagNames(tags)},
			nil,
		)
	}
}

// api2 is [frontDoor.api] for the v2 form of a write: the case's OAuth
// token, the content type the translated write needs.
func (fd *frontDoor) api2(
	kind, method, path string,
	body any,
	ctype string,
	raw bool,
	out any,
) error {
	return fd.apiBearer(fd.v2Token(), kind, method, path, body, ctype, raw, out)
}

// apiBearer is [frontDoor.api2] with token.
func (fd *frontDoor) apiBearer(
	token, kind, method, path string,
	body any,
	ctype string,
	raw bool,
	out any,
) error {
	var r io.Reader

	if raw {
		//nolint:forcetypeassert // translate2 made it
		r = strings.NewReader(body.(string))
	} else if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}

		r = bytes.NewReader(b)
	}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, method, fd.srv.URL+path, r)
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", "Bearer "+token)

	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	} else {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := fd.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	msg, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	err = fd.answer(method, path, resp.StatusCode, msg)
	if err != nil {
		// A refused write is the answer the step or edit expects, named
		// by the v2 form it came through.
		fd.run.tally.step("v2 write: " + kind + " (refused)")

		return err
	}

	fd.run.tally.step("v2 write: " + kind + " (done)")

	if out != nil {
		return json.Unmarshal(msg, out)
	}

	return nil
}

// v2Token is the case's v2 bearer: an OAuth client minted in process,
// its scopes every write the property translates, its tags the policy's
// own three.
func (fd *frontDoor) v2Token() string {
	fd.tb.Helper()

	return fd.bearer(&fd.v2token, fdV2Scopes, tagNames([]int{0, 1, 2}))
}

// fdToken is an OAuth access token, the client it is of, and when it was given.
type fdToken struct {
	client, access string
	given          statemodel.Window
}

const (
	// As on Tailscale, where it is no setting.
	fdTokenLives = time.Hour
	// What is drawn now may ask a little later.
	fdTokenMargin = 2 * time.Minute
)

// bearer is a token that is good for a while: tok, or a new one of its client. Past
// its hour the server must refuse tok.
func (fd *frontDoor) bearer(tok *fdToken, scopes, tags []string) string {
	fd.tb.Helper()

	now := time.Now()

	if tok.client != "" && now.Before(tok.given.From.Add(fdTokenLives-fdTokenMargin)) {
		return tok.access
	}

	if tok.client == "" {
		secret, _, err := fd.srv.State().
			CreateOAuthClient(scopes, tags, "front door", nil)
		if err != nil {
			fd.t.Fatalf("minting the OAuth client: %v", err)
		}

		tok.client = secret
	} else if now.After(tok.given.To.Add(fdTokenLives)) {
		err := fd.apiBearer(
			tok.access,
			"keys read by an old token",
			http.MethodGet,
			"/api/v2/tailnet/-/keys",
			nil,
			"",
			false,
			nil,
		)

		r, ok := errors.AsType[*fdRefusalError](err)
		if !ok || r.status != http.StatusUnauthorized {
			fd.t.Fatalf(
				"an OAuth token given at %v is not refused at %v: %v",
				tok.given,
				now,
				err,
			)
		}
	}

	from := time.Now()
	tok.access = fd.oauthToken(tok.client)
	tok.given = statemodel.Window{From: from, To: time.Now()}

	return tok.access
}

// oauthToken is a new access token of the OAuth client with secret.
func (fd *frontDoor) oauthToken(secret string) string {
	fd.tb.Helper()

	form := url.Values{"grant_type": {"client_credentials"}, "client_secret": {secret}}

	ctx, cancel := context.WithTimeout(context.Background(), fdHang)
	defer cancel()

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		fd.srv.URL+"/api/v2/oauth/token",
		strings.NewReader(form.Encode()),
	)
	if err != nil {
		fd.t.Fatalf("the v2 token request: %v", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := fd.http.Do(req)
	if err != nil {
		fd.t.Fatalf("the v2 token request: %v", err)
	}
	defer resp.Body.Close()

	var tok struct {
		AccessToken string `json:"access_token"`
	}

	err = json.NewDecoder(resp.Body).Decode(&tok)
	if err != nil {
		fd.t.Fatalf("the v2 token: %v", err)
	}

	if tok.AccessToken == "" {
		fd.t.Fatal("the v2 token is empty")
	}

	return tok.AccessToken
}

// mustAPI is api, failing the case on an error.
func (fd *frontDoor) mustAPI(at, method, path string, body, out any) {
	err := fd.api(method, path, body, out)
	if err != nil {
		fd.t.Fatalf("%s: %v", at, err)
	}
}

// elect advances the election history to the server as it is now: who
// connected when, as the server stamped it, and what each node can take.
func (fd *frontDoor) elect() {
	snap := fd.srv.State().Snapshot()

	all := snap.ListNodes().AsSlice()
	slices.SortFunc(all, func(a, b types.NodeView) int {
		if c := a.SessionStart().Compare(b.SessionStart()); c != 0 {
			return c
		}

		return int(a.ID()) - int(b.ID()) //nolint:gosec // small
	})

	for i, nv := range all {
		fd.elections.Started[nv.ID()] = uint64(i + 1) //nolint:gosec // small
	}

	nodes, unhealthy := statemodel.ElectionNodes(snap)
	fd.elections.Commit(nodes, unhealthy)

	// A client that is gone before it connects is online in the model alone: nobody took
	// the route then.
	for q := range fd.unheld {
		if slices.ContainsFunc(nodes, func(n policymodel.RefNode) bool {
			return !n.Unavailable && !unhealthy[n.ID] &&
				slices.Contains(n.Announced, q) && slices.Contains(n.Approved, q)
		}) {
			delete(fd.unheld, q)
		}
	}
}

// settle waits for quiet and holds everything to the model: what the
// server stored, who polls, and what each polling client holds.
func (fd *frontDoor) settle(at string) {
	fd.quiet(at)
	fd.model()
	fd.collect(at, true)
	fd.deadlines()
	fd.ledger()

	fd.settling = true
	defer func() { fd.settling = false }()

	fd.elect()
	fd.requireStored(at)
	fd.judgeClients(at)
	fd.judgeAPI(at)
	fd.judgePages(at)
	fd.met()
}

// collect takes from the model what the ephemeral collector deleted: an
// ephemeral node may go once it has had no session and no login for the
// inactivity timeout (`node.ephemeral.inactivity_timeout`), and must go by
// [frontDoor.mustCollect]'s bound. One gone sooner is a deletion the
// contract does not allow; one gone with a session stays in the model,
// for the stored judge to fail.
//
// Mid-step (judge false) a deletion inside the timeout may be the step's
// own, which the step then models: it is only noted, and judged at the
// settle by when it was first seen, if the step did not take it.
func (fd *frontDoor) collect(at string, judge bool) {
	timeout := fd.inactivity()

	now := time.Now()

	for _, n := range slices.Clone(fd.w.Topology.Nodes) {
		nd := fd.nodes[n.ID]
		if nd == nil {
			continue
		}

		live := nd.tc.Polling() || len(nd.extras) > 0
		streams, _ := nd.tc.Stream()
		regs := len(nd.tc.RegisterAttempts())

		// A login of another client that took the node, which the model may yet
		// have to learn of, arms it too.
		var held key.NodePublic
		if nv, ok := fd.srv.State().GetNodeByID(n.ID); ok {
			held = nv.NodeKey()
		}

		a, seen := fd.armed[n.ID]
		if !seen || live || a.live || a.tc != nd.tc || a.streams != streams ||
			a.regs != regs || a.key != held {
			fd.armed[n.ID] = fdArm{
				at:      now,
				tc:      nd.tc,
				streams: streams,
				regs:    regs,
				key:     held,
				live:    live,
			}
		}

		since := fd.idleSince(n.ID, nd, held)

		if live {
			continue
		}

		if _, ok := fd.srv.State().GetNodeByID(n.ID); ok || !nd.Ephemeral {
			if ok && nd.Ephemeral {
				fd.mustCollect(at, n.ID, now, timeout)
			}

			continue
		}

		gone, noted := fd.gone[n.ID]
		if !noted {
			gone = now
			fd.gone[n.ID] = now
		}

		if idle := gone.Sub(since); idle < timeout {
			if !judge {
				continue
			}

			fd.t.Fatalf(
				"%s: ephemeral n%d was deleted at most %v after its last session or login, before the inactivity timeout %v: idle since %v, armed %v, gone %v, expired %t, its key ends %+v, asks for %v",
				at,
				n.ID,
				idle,
				timeout,
				since,
				fd.armed[n.ID].at,
				gone,
				n.Expired,
				nd.life.Expiry,
				tagNames(nd.asked),
			)
		}

		fd.made("Leave", "ephemeral collector")
		fd.drop(n.ID)
		fd.apply(policymodel.Leave{ID: n.ID})
	}
}

// idleSince notes the earliest moment from which node id, which the server has under
// held, can have had neither a session nor a login. A client that polls has a session
// only if the server opened one: it may be refused, or not be heard yet.
func (fd *frontDoor) idleSince(
	id types.NodeID,
	nd *fdNode,
	held key.NodePublic,
) time.Time {
	since, seen := fd.idle[id]
	if !seen {
		since = fd.settled
	}

	// Of a node first seen now the login that made it is all that is known.
	if tc := nd.tc; !held.IsZero() && tc.wokeAs == held &&
		(!seen || tc.woke.After(since)) {
		since = tc.woke
	}

	if nd.tc.Polling() || len(nd.extras) > 0 {
		nv, ok := fd.srv.State().GetNodeByID(id)
		if ok && nv.ActiveSessions() > 0 {
			since = time.Now()
		}
	}

	fd.idle[id] = since

	return since
}

// mustCollect fails a sessionless ephemeral node still stored past its
// timeout: armed at the latest when its session ended (after the reconnect
// grace), it registered, or the server came up, the collector must have
// deleted it by then. The second is the look's granularity.
func (fd *frontDoor) mustCollect(
	at string,
	id types.NodeID,
	now time.Time,
	timeout time.Duration,
) {
	armed := fd.armed[id].at
	if fd.restarted.After(armed) {
		armed = fd.restarted
	}

	// The server arms the timers of a device in doubt again once it has read it.
	if fd.sure.After(armed) {
		armed = fd.sure
	}

	// The write that failed when its timer had run out can be its deletion: the
	// collector then waits the timeout again.
	if failed := fd.lastFailure(); !failed.Before(armed.Add(timeout)) {
		armed = failed
	}

	// Its timer can have begun before armed, which is the latest that it did.
	if kept := fd.lastKept(); kept.After(armed) {
		armed = kept
	}

	// The answer to its deletion may be the one that was lost ([frontDoor.reloads]).
	if due := armed.Add(
		fdGrace + timeout + time.Second,
	); now.After(due) &&
		!fd.faultMet() {
		fd.t.Fatalf(
			"%s: ephemeral n%d is still stored %v after its timer was last armed, past the inactivity timeout %v and the reconnect grace",
			at,
			id,
			now.Sub(armed),
			timeout,
		)
	}
}

// inactivity is the ephemeral inactivity timeout the case's server runs.
func (fd *frontDoor) inactivity() time.Duration {
	if fd.clock {
		return fdClock
	}

	return time.Hour
}

// collectible reports whether the collector may have taken id: the model
// no longer holds it, or it is ephemeral and has had no session for the
// inactivity timeout since it was last seen in one.
func (fd *frontDoor) collectible(id types.NodeID) bool {
	nd := fd.nodes[id]
	if _, held := fd.w.Topology.Node(id); !held || nd == nil {
		return true
	}

	if !nd.Ephemeral || nd.tc.Polling() || len(nd.extras) > 0 {
		return false
	}

	since, seen := fd.idle[id]
	if !seen {
		since = fd.settled
	}

	return !time.Now().Before(since.Add(fd.inactivity()))
}

// leftAt is when nv was last seen, or when it left as its peers are shown it, which a
// request without a session leaves as a start found it.
func leftAt(nv types.NodeView) time.Time {
	if at := nv.OfflineSince(); at.Valid() && nv.SessionStart().IsZero() {
		return at.Get()
	}

	return nv.LastSeen().GetOr(time.Time{})
}

// ledger notes the sessions the step just settled ended: a node the model
// took offline since the last settle.
//
// A client that connects and leaves in one step may be gone before the
// server took its request. No session opened then, so the last one to end
// is still the one before ([frontDoor.opened]).
func (fd *frontDoor) ledger() {
	now := time.Now()

	for _, n := range fd.w.Topology.Nodes {
		if n.Offline && fd.live[n.ID] && (fd.held[n.ID] || fd.opened(n.ID)) {
			ended := statemodel.Window{From: fd.settled, To: now}

			// The end of the session was not stored: the row says what it or memory said
			// before, and the start shows that.
			seen, untold := fd.untold[n.ID]
			if nv, ok := fd.srv.State().GetNodeByID(n.ID); untold && ok &&
				(leftAt(nv).Equal(seen.at) ||
					!seen.mem.IsZero() && leftAt(nv).Equal(seen.mem)) {
				ended = statemodel.Window{From: leftAt(nv), To: leftAt(nv)}

				if fd.run != nil {
					fd.run.tally.step(
						fdExcuse + "last seen is gone, stopped " + seen.stop,
					)
				}
			}

			fd.ended[n.ID] = ended
		}

		fd.live[n.ID] = !n.Offline
		fd.held[n.ID] = !n.Offline

		if nd := fd.nodes[n.ID]; nd != nil {
			nd.maps, nd.counted = nd.tc.UpdateCount(), nd.tc
		}
	}

	fd.settled, fd.sat = now, nil
	clear(fd.untold)
}

// opened reports whether id, offline at the last settle, had a session
// open since. A client that was sent a map had one, whatever the server
// recorded; of one that left before its first map only the server knows,
// by its session start, as [frontDoor.elect] reads who connected when.
func (fd *frontDoor) opened(id types.NodeID) bool {
	if nd := fd.nodes[id]; nd != nil {
		before := 0
		if nd.counted == nd.tc {
			before = nd.maps
		}

		if nd.tc.UpdateCount() != before {
			return true
		}
	}

	nv, ok := fd.srv.State().GetNodeByID(id)

	return fd.sat[id] || ok && !nv.SessionStart().Before(fd.settled)
}

// caseTB is the outer test as one rapid case uses it: what the case
// starts is cleaned up when it ends, failures are rapid's, so that it
// shrinks them, and the clients' logs are dropped.
type caseTB struct {
	*testing.T

	rt *rapid.T
	// ctx is the case's, made inside its bubble when it runs in one: a
	// goroutine waiting on the outer test's context is never idle there.
	ctx      context.Context //nolint:containedctx // the case's lifetime
	mu       sync.Mutex
	cleanups []func()
}

func (c *caseTB) Context() context.Context { return c.ctx }

func (c *caseTB) Helper() {}

// Cleanup may run on the goroutines of a step's concurrent ops.
func (c *caseTB) Cleanup(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.cleanups = append(c.cleanups, f)
}

func (c *caseTB) Logf(string, ...any)               {}
func (c *caseTB) Log(...any)                        {}
func (c *caseTB) Errorf(format string, args ...any) { c.rt.Errorf(format, args...) }
func (c *caseTB) Error(args ...any)                 { c.rt.Error(args...) }
func (c *caseTB) Fatalf(format string, args ...any) { c.rt.Fatalf(format, args...) }
func (c *caseTB) Fatal(args ...any)                 { c.rt.Fatal(args...) }
func (c *caseTB) FailNow()                          { c.rt.FailNow() }

// TempDir is removed when the case ends, not the test.
func (c *caseTB) TempDir() string {
	d, err := os.MkdirTemp("", "frontdoor-")
	if err != nil {
		c.rt.Fatalf("temp dir: %v", err)
	}

	c.Cleanup(func() { _ = os.RemoveAll(d) })

	return d
}

// end runs every cleanup, also when one fails the case: what the others would end keeps
// its bubble from ending, which then says that and not what failed.
func (c *caseTB) end() {
	c.mu.Lock()
	cs := c.cleanups
	c.cleanups = nil
	c.mu.Unlock()

	runAll(cs)

	// Whatever a judge makes of the 500 that a client got.
	if lines := panicked.take(); len(lines) > 0 && c.rt != nil {
		c.rt.Errorf("the server panicked: %.2000s", lines[0])
	}
}

// What a run counts of the COMMITs that got no answer.
const (
	fdGoesOn  = "a server goes on after a COMMIT unanswered"
	fdInDoubt = "a device in doubt meets "
	fdKeyLost = "the lost removal of a key meets "
)

// fdTally counts what a run did.
type fdTally struct {
	// mu guards steps for the writes a race's goroutines count.
	mu              sync.Mutex
	cases, restarts int
	steps, edits    map[string]int
	joins           map[string]int
	// clients counts the clients held to a fresh session.
	clients int
	// quiets counts the waits for quiet, and how long they took.
	quiets             int
	quietAll, quietMax time.Duration
}

// step counts a step shape from any goroutine.
func (t *fdTally) step(k string) {
	t.mu.Lock()
	t.steps[k]++
	t.mu.Unlock()
}

func newFDTally() *fdTally {
	return &fdTally{
		steps: map[string]int{},
		edits: map[string]int{},
		joins: map[string]int{},
	}
}

func (t *fdTally) String() string {
	mean := time.Duration(0)
	if t.quiets > 0 {
		mean = t.quietAll / time.Duration(t.quiets)
	}

	return fmt.Sprintf(
		"front door: cases %d, server restarts %d; steps %v; joins %v; edits %v; "+
			"clients held to a fresh session %d; quiet waits %d (mean %v, longest %v)",
		t.cases,
		t.restarts,
		t.steps,
		t.joins,
		t.edits,
		t.clients,
		t.quiets,
		mean,
		t.quietMax,
	)
}

// require fails a deep run that never took some step or join, never
// restarted, or held nothing of some kind to the reference.
//
//nolint:gocyclo // one check per thing that a deep run must have met
func (t *fdTally) require(tb testing.TB, held *policymodel.HeldJudge) {
	tb.Helper()

	for _, s := range stepNames {
		if t.steps[s] == 0 {
			tb.Errorf("no case took a %s step", s)
		}
	}

	for _, j := range joinNames {
		if t.joins[j] == 0 {
			tb.Errorf("no node joined with a %s", j)
		}
	}

	// The renewal shape the ownership step manufactures: a survivor
	// (C31) lives exactly here, so a deep run must have taken it.
	if t.steps[stepNames[stepOwnership]+": a login renews an expired tagged node"] == 0 {
		tb.Errorf("no case renewed an expired tagged node at a login")
	}

	// The key-claim shape the ownership step manufactures: two survivors
	// (C35) live exactly here, so a deep run must have taken it.
	if t.edits["a user's key takes a tagged node back"] == 0 {
		tb.Errorf("no case claimed a tagged node back with its key")
	}

	// A login telling apart a machine's tagged nodes by the key its client
	// presents (CHANGELOG), the shape a survivor (F30) lived in.
	for _, kind := range []string{"an interactive login", "a login with a key"} {
		if t.edits[fdSharedLogin+kind] == 0 {
			tb.Errorf("no case took %s", fdSharedLogin+kind)
		}
	}

	// The lifecycle the clock and the admin end a node by: the collector
	// deleting an ephemeral node past its timeout, a key deleted under
	// the node it registered.
	for _, kind := range []string{"Leave: ephemeral collector", "Login with a deleted key: refused"} {
		if t.edits[kind] == 0 {
			tb.Errorf("no case took the lifecycle edit: %s", kind)
		}
	}

	for _, what := range t.unmet(fdMustMeet) {
		tb.Errorf("no case had %s", what)
	}

	// Only PostgreSQL loses the answer to a COMMIT.
	if testDatabase != nil {
		for _, what := range t.unmet(fdMustMeetLost) {
			tb.Errorf("no case had %s", what)
		}

		if t.steps[fdGoesOn] == 0 {
			tb.Errorf("no case had %s", fdGoesOn)
		}

		for _, what := range doubtMeets {
			if t.steps[fdInDoubt+what] == 0 {
				tb.Errorf("no case had %s%s", fdInDoubt, what)
			}
		}

		for _, what := range lostKeyMeets {
			if t.steps[fdKeyLost+what] == 0 {
				tb.Logf("no case had %s%s", fdKeyLost, what)
			}
		}

		if !slices.ContainsFunc(lostKeyMeets, func(what string) bool {
			return t.steps[fdKeyLost+what] > 0
		}) {
			tb.Errorf("no case lost the answer to the removal of a node's key")
		}
	}

	if t.steps["a node key taken: its client streams true"] == 0 {
		tb.Errorf("no login took the node key of an open stream")
	}

	// What becomes of a refused ask, and that the policy told: a race that has each
	// is rarer than a run is long, for all that is known.
	for _, how := range fdRefusals {
		alone := t.steps[fdRefused+"alone: "+how]
		raced := t.steps[fdRefused+"in a race: "+how]

		switch {
		case alone+raced == 0:
			tb.Errorf("no case had %s%s", fdRefused, how)
		case alone == 0:
			tb.Logf("no case had %salone: %s", fdRefused, how)
		case raced == 0:
			tb.Logf("no case had %sin a race: %s", fdRefused, how)
		}
	}

	for _, what := range fdRefusedMeets {
		if t.steps[fdRefused+"seen in "+what] == 0 {
			tb.Errorf("no case had %sseen in %s", fdRefused, what)
		}
	}

	for _, how := range fdStops {
		if t.steps[fdStopsHow+how] == 0 {
			tb.Errorf("no case had %s%s", fdStopsHow, how)
		}
	}

	if t.steps[fdRefused+refusedServes] == 0 {
		tb.Errorf("no case had %s%s", fdRefused, refusedServes)
	}

	// Each operation of a race overlapped another on something both were on.
	met := map[string]bool{}

	for k := range t.steps {
		pair, ok := strings.CutPrefix(k, "pair, ")
		on, kinds, _ := strings.Cut(pair, ", at once: ")

		if ok && kinds != "" && on != "apart" {
			for kind := range strings.SplitSeq(kinds, " × ") {
				met[kind] = true
			}
		}
	}

	for _, kind := range raceKinds {
		switch {
		case met[kind]:
		case slices.Contains(raceRare, kind):
			tb.Logf("no race ran %s beside another operation on the same", kind)
		default:
			tb.Errorf("no race ran %s beside another operation on the same", kind)
		}
	}

	// Every kind of write the v2 translation routes must have gone
	// through it somewhere in a deep run.
	for _, kind := range []string{
		"v2 write: tags", "v2 write: expired", "v2 write: key renewed",
		"v2 write: routes", "v2 write: renamed", "v2 write: device deleted", "v2 write: policy",
		"v2 write: devices read (done)",
	} {
		if t.steps[kind] == 0 {
			tb.Errorf("no case wrote through the v2 form: %s", kind)
		}
	}

	// The SSH check's shapes: the approval and the rejection it hands the
	// follow-up, and the refusal no rule covers. A deep run must have
	// driven each.
	for _, kind := range []string{
		stepNames[stepSSHCheck] + ": approved", stepNames[stepSSHCheck] + ": rejected",
		stepNames[stepSSHCheck] + ": no rule, refused",
	} {
		if t.steps[kind] == 0 {
			tb.Errorf("no case took the ssh shape: %s", kind)
		}
	}

	// The identity provider's callback: the user its claims made, and that
	// user's changed claims.
	for _, kind := range []string{
		stepNames[stepOIDC] + ": a first login",
		stepNames[stepOIDC] + ": a changed name",
		stepNames[stepOIDC] + ": a changed e-mail",
	} {
		if t.steps[kind] == 0 {
			tb.Errorf("no case logged in through the identity provider: %s", kind)
		}
	}

	for name, n := range map[string]int{
		"clients": held.Clients, "peer sets": held.PeerSets, "route pairs": held.RoutePairs, "filters": held.Filters, "primaries": held.Primaries,
	} {
		if n == 0 {
			tb.Errorf("no case held %s to the reference", name)
		}
	}
}

// TestWaitsForOpen: who waits for a transaction that does nothing is seen, and not who
// waits no longer.
func TestWaitsForOpen(t *testing.T) {
	if testDatabase == nil {
		t.Skip("SQLite does not say who waits")
	}

	srv := NewServer(t)
	srv.CreateUser(t, "alice")

	cfg := srv.cfg.Database

	open := srv.State().DB().DB.Begin()
	require.NoError(t, open.Error)
	require.NoError(t, open.Exec("UPDATE users SET name = name").Error)
	require.False(t, waitsForOpen(t, cfg))

	started := make(chan error, 1)

	go func() {
		_, err := srv.State().DB().NodesAtStart(t.Context())
		started <- err
	}()

	require.Eventually(
		t,
		func() bool { return waitsForOpen(t, cfg) },
		10*time.Second,
		10*time.Millisecond,
	)
	require.NoError(t, open.Commit().Error)
	require.NoError(t, <-started)
	require.False(t, waitsForOpen(t, cfg))
}

func TestV1RenameToAnOIDCHeldName(t *testing.T) {
	srv := NewServer(t)

	for _, subject := range []string{"first", "second"} {
		_, err := srv.State().CreateUser(types.User{
			Name:     "alice",
			Provider: util.RegisterMethodOIDC,
			ProviderIdentifier: sql.NullString{
				String: "https://idp.example.com/" + subject,
				Valid:  true,
			},
		})
		require.NoError(t, err)
	}

	bob := srv.CreateUser(t, "bob")
	fd := &frontDoor{
		srv:    srv,
		apiKey: srv.CreateAPIKey(t, nil),
		http: &http.Client{
			Transport: &http.Transport{
				DialContext:       srv.MemNet().Dial,
				DisableKeepAlives: true,
			},
		},
	}

	err := fd.api(
		http.MethodPost,
		fmt.Sprintf("/api/v1/user/%d/rename/alice", bob.ID),
		nil,
		nil,
	)
	require.NoError(t, err)

	renamed, err := srv.State().GetUserByID(types.UserID(bob.ID))
	require.NoError(t, err)
	assert.Equal(t, "alice", renamed.Name)
}

func TestV1CreateWithAnOIDCHeldName(t *testing.T) {
	srv := NewServer(t)

	for i, name := range []string{"alice", "alice", "bob"} {
		_, err := srv.State().CreateUser(types.User{
			Name:     name,
			Provider: util.RegisterMethodOIDC,
			ProviderIdentifier: sql.NullString{
				String: fmt.Sprintf("https://idp.example.com/%d", i),
				Valid:  true,
			},
		})
		require.NoError(t, err)
	}

	fd := &frontDoor{
		srv:    srv,
		apiKey: srv.CreateAPIKey(t, nil),
		http: &http.Client{
			Transport: &http.Transport{
				DialContext:       srv.MemNet().Dial,
				DisableKeepAlives: true,
			},
		},
	}

	require.ErrorContains(
		t,
		fd.api(http.MethodPost, "/api/v1/user", map[string]any{"name": "bob"}, nil),
		"409",
		"one OIDC user holds bob",
	)
	require.NoError(
		t,
		fd.api(http.MethodPost, "/api/v1/user", map[string]any{"name": "alice"}, nil),
		"two OIDC users hold alice",
	)
}
