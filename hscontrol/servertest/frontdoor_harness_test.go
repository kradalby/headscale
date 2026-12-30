package servertest

import (
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/policy/policymodel"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/control/controlclient"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestQuietWaitsForCommands holds a command whose output is still to come
// to be work, though every goroutine waiting for it is parked.
func TestQuietWaitsForCommands(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)

	// The shell exits at once; what it left behind holds its output open. It
	// runs no program: a VM the tests run in has the shell alone.
	cmd := exec.CommandContext(t.Context(), "sh", "-c", "read -r _ <&3 &")
	cmd.ExtraFiles = []*os.File{r}
	cmd.Stdout = struct{ io.Writer }{io.Discard}

	require.NoError(t, cmd.Start())
	require.NoError(t, r.Close())

	done := make(chan error, 1)

	go func() { done <- cmd.Wait() }()

	fd := &frontDoor{stacks: make([]byte, 1<<20)}

	require.Eventually(t, func() bool {
		return slices.ContainsFunc(goroutines(fd.dump()), func(g goroutine) bool {
			return g.state == "chan receive" &&
				strings.Contains(g.stack, "os/exec.(*Cmd).Wait(")
		})
	}, 10*time.Second, time.Millisecond)

	require.Contains(
		t,
		strings.Join(pending(goroutines(fd.dump()), 0), "\n"),
		"a command running: ",
	)

	require.NoError(t, w.Close())
	require.NoError(t, <-done)
}

// TestQuietWaitsForTheFirstMap holds a stream without a map to be work,
// though every goroutine on its way is parked.
func TestQuietWaitsForTheFirstMap(t *testing.T) {
	srv := NewServer(t)
	tc := NewClient(t, srv, "n", WithoutPoll())
	nv, ok := srv.State().GetNodeByNodeKey(tc.Persist().PrivateNodeKey.Public())
	require.True(t, ok)

	fd := &frontDoor{
		run:    &fdRun{},
		stacks: make([]byte, 1<<20),
		nodes:  map[types.NodeID]*fdNode{nv.ID(): {tc: tc}},
	}
	waits := func() bool {
		return strings.Contains(strings.Join(fd.busy(), "\n"), "waits for its first map")
	}

	arrived, release := make(chan struct{}), make(chan struct{})

	srv.App.SetBeforeMapRequestForTest(t, func(_ types.NodeID, req tailcfg.MapRequest) {
		if req.Stream {
			close(arrived)
			<-release
		}
	})

	require.False(t, waits(), "a client that does not poll")

	tc.startPoll(t)
	<-arrived
	require.True(t, waits(), "a stream the server holds")

	close(release)
	require.Eventually(
		t,
		func() bool { return !waits() },
		10*time.Second,
		time.Millisecond,
	)
}

// TestIdleSince: a login counts from its start, a client only once the server has a
// session of it, and one that asks for an expiry not at all.
func TestIdleSince(t *testing.T) {
	srv := NewServer(t)
	st := srv.State()

	tc := NewClient(t, srv, "n", WithoutPoll())
	held := tc.Persist().PrivateNodeKey.Public()
	nv, ok := st.GetNodeByNodeKey(held)
	require.True(t, ok)

	id, nd := nv.ID(), &fdNode{tc: tc}
	fd := &frontDoor{
		srv:     srv,
		nodes:   map[types.NodeID]*fdNode{id: nd},
		idle:    map[types.NodeID]time.Time{},
		settled: time.Now(),
	}

	joined := tc.woke
	require.True(t, joined.Before(fd.settled))
	require.Equal(t, joined, fd.idleSince(id, nd, held), "first seen after a settle")

	// Its stream waits, or was refused.
	nd.extras = []*TestClient{tc}
	require.Equal(t, joined, fd.idleSince(id, nd, held), "a stream without a session")

	before := time.Now()
	gen := st.Connect(id)
	require.False(t, fd.idleSince(id, nd, held).Before(before), "a session")
	require.NoError(t, st.Disconnect(id, gen))

	nd.extras = nil
	last := fd.idle[id]
	require.Equal(t, last, fd.idleSince(id, nd, held), "no more")

	tc.silent = true
	require.NoError(t, tc.tryLogin(t.Context(), controlclient.LoginDefault, nil))
	require.True(t, tc.woke.After(last))
	require.Equal(t, tc.woke, fd.idleSince(id, nd, held), "it started again")
	require.Equal(t, tc.woke, fd.idleSince(id, nd, key.NodePublic{}), "now gone")

	woke := tc.woke
	tc.asks = time.Now().Add(time.Hour)
	require.NoError(t, tc.tryLogin(t.Context(), controlclient.LoginDefault, nil))
	require.Equal(t, woke, fd.idleSince(id, nd, held), "it asked for an expiry")
}

// TestAStartGivesAWholeTimeout: the client of an ephemeral node that starts again, and
// is gone before it opens a session, has a whole timeout from then on, though the timer
// of its last session runs.
func TestAStartGivesAWholeTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := NewServer(t, ForSynctest(), WithEphemeralTimeout(fdClock))
		tc := NewClient(t, srv, "n", WithEphemeral())
		held := tc.Persist().PrivateNodeKey.Public()

		there := func() bool {
			_, ok := srv.State().GetNodeByNodeKey(held)

			return ok
		}
		wait := func(d time.Duration) {
			time.Sleep(d) //nolint:forbidigo // the bubble's clock
			synctest.Wait()
		}

		wait(time.Second)
		tc.Disconnect(t)
		wait(fdClock)
		require.True(t, there(), "its last session's timer still runs")

		tc.silent = true
		require.NoError(t, tc.tryLogin(t.Context(), controlclient.LoginDefault, nil))
		wait(fdClock - 2*time.Second)
		require.True(t, there(), "within the timeout of the start")

		wait(4 * time.Second)
		require.False(t, there(), "after it")
	})
}

// TestConnectReportsWhatWasCutOff: a stream tells the server nothing of its client, so
// one whose last report never arrived reports before it opens one.
func TestConnectReportsWhatWasCutOff(t *testing.T) {
	srv := NewServer(t)
	tc := NewClient(t, srv, "n", WithoutPoll())
	held := tc.Persist().PrivateNodeKey.Public()
	made := func() types.NodeView {
		nv, ok := srv.State().GetNodeByNodeKey(held)
		require.True(t, ok)

		return nv
	}
	id := made().ID()

	fresh := key.NewDisco().Public()
	was := made().DiscoKey()
	tc.discoKey = fresh
	tc.Direct().SetDiscoPublicKey(fresh)

	tc.startPoll(t)
	tc.Disconnect(t)
	require.Equal(t, was, made().DiscoKey(), "a stream brings no disco key")

	fd := &frontDoor{
		srv:   srv,
		nodes: map[types.NodeID]*fdNode{id: {tc: tc, host: "n"}},
		keys:  map[types.NodeID]fdKeys{id: {node: held, disco: was}},
		spoke: map[types.NodeID]bool{},
	}
	fd.w.Topology.Nodes = []policymodel.Node{{ID: id}}

	fd.connect("connect", id)
	require.Equal(t, fresh, made().DiscoKey())
	require.Equal(t, fresh, fd.keys[id].disco)
}

// TestLedgerNeedsASession holds the ledger to sessions the server opened:
// a client gone before the server took its request ended none.
func TestLedgerNeedsASession(t *testing.T) {
	srv := NewServer(t)
	st := srv.State()

	tc := NewClient(t, srv, "n", WithoutPoll())
	nv, ok := st.GetNodeByNodeKey(tc.Persist().PrivateNodeKey.Public())
	require.True(t, ok)

	id := nv.ID()

	before := statemodel.Window{To: time.Now()}
	nd := &fdNode{tc: tc}
	fd := &frontDoor{
		srv:   srv,
		nodes: map[types.NodeID]*fdNode{id: nd},
		w: policymodel.World{
			Topology: policymodel.Topology{
				Nodes: []policymodel.Node{{ID: id, Offline: true}},
			},
		},
		ended:   map[types.NodeID]statemodel.Window{id: before},
		live:    map[types.NodeID]bool{id: true},
		held:    map[types.NodeID]bool{},
		settled: time.Now(),
	}

	fd.ledger()
	require.Equal(t, before, fd.ended[id])

	from := fd.settled
	fd.live[id] = true

	require.NoError(t, st.Disconnect(id, st.Connect(id)))
	fd.ledger()
	require.Equal(t, statemodel.Window{From: from, To: fd.settled}, fd.ended[id])

	// A client sent a map since had a session, whatever the server says.
	from = fd.settled
	fd.live[id], nd.maps = true, -1

	fd.ledger()
	require.Equal(t, statemodel.Window{From: from, To: fd.settled}, fd.ended[id])

	// A server that stopped while the device was in doubt may not have stored the end:
	// then the node was last seen when the row said before.
	seen := func() time.Time {
		nv, ok := st.GetNodeByID(id)
		require.True(t, ok)

		return nv.LastSeen().Get()
	}
	from, fd.live[id] = fd.settled, true
	fd.untold = map[types.NodeID]fdUntold{id: {at: seen()}}

	require.NoError(t, st.Disconnect(id, st.Connect(id)))
	fd.ledger()
	require.Equal(t, statemodel.Window{From: from, To: fd.settled}, fd.ended[id])

	fd.live[id], nd.maps = true, -1
	fd.untold[id] = fdUntold{at: seen()}

	fd.ledger()
	require.Equal(t, statemodel.Window{From: seen(), To: seen()}, fd.ended[id])

	// So it is once its client reported since that start, without a session.
	was := nv.AsStruct()
	was.SessionStart, was.OfflineSince = time.Time{}, new(from)
	was.LastSeen = new(from.Add(time.Second))
	require.Equal(t, from, leftAt(was.View()))

	was.SessionStart = from
	require.Equal(t, from.Add(time.Second), leftAt(was.View()), "a session since")

	// Another client took the node, and was sent none: no matter what the one
	// before it had been sent.
	ended := fd.ended[id]
	fd.live[id], nd.maps = true, 3
	nd.tc = NewClient(t, srv, "other", WithoutPoll())

	fd.ledger()
	require.Equal(t, ended, fd.ended[id])
}

// TestARowBehindMemoryIsForgiven: a server that stops while a device is in doubt, or that
// stores nothing more, may lose the last seen that memory alone has, and no other.
func TestARowBehindMemoryIsForgiven(t *testing.T) {
	srv := NewServer(t)
	st := srv.State()

	nv, ok := st.GetNodeByNodeKey(
		NewClient(t, srv, "n", WithoutPoll()).Persist().PrivateNodeKey.Public(),
	)
	require.True(t, ok)

	id := nv.ID()
	was := nv.LastSeen().Get().Add(-time.Hour).UTC().Truncate(time.Second)
	require.NoError(t, st.DB().DB.Exec(
		"UPDATE nodes SET last_seen = ? WHERE id = ?",
		was,
		id.Uint64(),
	).Error)

	for _, tt := range []struct {
		name                string
		doubted             time.Duration
		loses, killed, want bool
	}{
		{"in order", time.Minute, false, false, false},
		{"in doubt", time.Minute, true, false, true},
		{"another in doubt", -time.Minute, true, false, false},
		{"stores nothing", -time.Minute, true, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fd := &frontDoor{
				srv: srv, loses: tt.loses,
				doubts: map[types.NodeID]fdDoubt{id: {until: time.Now().Add(tt.doubted)}},
				untold: map[types.NodeID]fdUntold{},
			}
			fd.w.Topology.Nodes = []policymodel.Node{{ID: id}}
			fd.killed.Store(tt.killed)

			fd.stopsUnsure()

			seen, untold := fd.untold[id]
			require.Equal(t, tt.want, untold)
			require.True(t, !untold || seen.at.Equal(was))
		})
	}
}

// TestNewUserIDs holds what the front door takes for the ID of a new user, on
// each database, in turn and in a race.
func TestNewUserIDs(t *testing.T) {
	fd := &frontDoor{srv: &TestServer{cfg: &types.Config{}}}
	for _, id := range []uint{1, 5} {
		fd.w = fd.w.Apply(policymodel.AddUser{User: policymodel.User{ID: id}})
	}

	fd.w = fd.w.Apply(policymodel.DeleteUser{ID: 5})

	race := fd.fork()
	race.w = race.w.Apply(policymodel.AddUser{User: policymodel.User{ID: 8}})

	for _, tt := range []struct {
		db   types.DatabaseType
		m    *frontDoor
		want []uint
	}{
		{types.DatabaseSqlite, fd, []uint{6}},
		{types.DatabasePostgres, fd, []uint{6, 7, 8, 9}},
		{types.DatabaseSqlite, race, []uint{9}},
		{types.DatabasePostgres, race, []uint{6, 7, 9}},
	} {
		fd.srv.cfg.Database.Type = tt.db

		var got []uint

		for id := range uint(10) {
			if tt.m.newUserID(id) {
				got = append(got, id)
			}
		}

		assert.Equal(t, tt.want, got, "%s, in a race: %t", tt.db, tt.m == race)
	}
}

// TestNextNodeIDs: a number is used where a node has it, or where a client was told
// of its new node; a login that nobody was told of may have used none.
func TestNextNodeIDs(t *testing.T) {
	fd := &frontDoor{}
	fd.w.Topology.NextID = 4

	assert.Equal(t, types.NodeID(4), fd.nextNodeID(0))
	assert.Equal(t, types.NodeID(5), fd.nextNodeID(1), "one that is gone")

	fd.new = []types.NodeID{6}
	assert.Equal(t, types.NodeID(7), fd.nextNodeID(1), "PostgreSQL left one out")
}

// TestRacedClientOutlivesItsNode: a login of a race can have moved the client of a
// node that is gone to another, which only the order that explains it tells.
func TestRacedClientOutlivesItsNode(t *testing.T) {
	const id types.NodeID = 7

	srv := NewServer(t)
	user := srv.CreateUser(t, "alice")
	tc := NewClient(t, srv, "web", WithUser(user))

	fd := &frontDoor{raced: true, nodes: map[types.NodeID]*fdNode{id: {tc: tc}}}
	fd.drop(id)
	assert.True(t, tc.Polling())

	fd.raced, fd.nodes[id] = false, &fdNode{tc: tc}
	fd.drop(id)
	assert.False(t, tc.Polling())
}

// TestAPanicIsSeen: a request that panics is recovered from and answered 500, which a
// case would take for a failure of the database.
func TestAPanicIsSeen(t *testing.T) {
	p := &panicLog{to: io.Discard}
	logged := zerolog.New(p)
	logged.Error().Interface("panic", "nil pointer").Msg("http handler panic")
	logged.Error().Str("error", "reading what the database holds panicked").Send()
	logged.Error().Str("error", "the database refuses the write").Send()

	assert.Len(t, p.take(), 2)
	assert.Empty(t, p.take(), "of the case before")
}
