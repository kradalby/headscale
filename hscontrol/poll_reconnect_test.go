package hscontrol

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func registerReconnectNode(
	t *testing.T,
	app *Headscale,
	name string,
) (types.NodeID, key.NodePublic) {
	t.Helper()

	user := app.state.CreateUserForTest(name)
	pak, err := app.state.CreatePreAuthKey(user.TypedID(), true, false, nil, nil)
	require.NoError(t, err)

	nk := key.NewNode()
	_, err = app.handleRegister(
		context.Background(),
		tailcfg.RegisterRequest{
			Auth:     &tailcfg.RegisterResponseAuth{AuthKey: pak.Key},
			NodeKey:  nk.Public(),
			Hostinfo: &tailcfg.Hostinfo{Hostname: name},
			Expiry:   time.Now().Add(time.Hour),
		},
		key.NewMachine().Public(),
	)
	require.NoError(t, err)

	nv, ok := app.state.GetNodeByNodeKey(nk.Public())
	require.True(t, ok)

	return nv.ID(), nk.Public()
}

// The session state the old stream's cleanup can meet in serveLongPoll:
// the new stream holds its Connect but has not joined the hub yet. The old
// stream sees no other hub session, and its Disconnect must leave the node
// online because the new Connect still counts.
func TestReconnectBetweenConnectAndJoinKeepsNodeOnline(t *testing.T) {
	app := createTestApp(t)
	id, nk := registerReconnectNode(t, app, "reconnect-gap")

	genA := app.state.ConnectForMapRequest(id, nk, 100)
	require.NotZero(t, genA)

	sA := app.mapHub.Join(id, func() {})
	require.NotNil(t, sA)

	genB := app.state.ConnectForMapRequest(id, nk, 100)
	require.NotZero(t, genB)

	require.False(t, app.mapHub.Leave(sA), "B has not joined the hub yet")
	require.NoError(t, app.state.Disconnect(id, genA))

	n, ok := app.state.GetNodeByID(id)
	require.True(t, ok)
	require.True(t, n.IsOnline().Get(), "node offline while B holds a Connect")
	require.Equal(t, 1, n.ActiveSessions())
}

// Real serveLongPoll sessions: B starts and A ends the moment B is in the
// hub. A hub session must already hold its Connect, or A skips the
// reconnect grace and its Disconnect takes the node offline (peers see it
// flap, an HA primary fails over).
func TestReconnectDoesNotFlapNodeOffline(t *testing.T) {
	app := createTestApp(t)
	id, _ := registerReconnectNode(t, app, "reconnect-flap")

	start := func() (context.CancelFunc, chan struct{}) {
		cur, ok := app.state.GetNodeByID(id)
		require.True(t, ok)

		ctx, cancel := context.WithCancel(context.Background())
		s := app.newMapSession(
			ctx,
			tailcfg.MapRequest{Stream: true, Version: 100},
			&recordingResponseWriter{},
			cur,
		)
		done := make(chan struct{})

		go func() { s.serveLongPoll(); close(done) }()

		return cancel, done
	}

	cancelA, doneA := start()

	require.Eventually(t, func() bool {
		n, _ := app.state.GetNodeByID(id)
		return n.IsOnline().Get()
	}, 5*time.Second, time.Millisecond)

	const iters = 60

	flaps := 0

	for range iters {
		before, _ := app.state.GetNodeByID(id)
		ls0 := before.LastSeen().Get()

		cancelB, doneB := start()

		for app.mapHub.Connected()[id] < 2 {
			runtime.Gosched()
		}

		n, _ := app.state.GetNodeByID(id)
		require.Equal(t, 2, n.ActiveSessions(), "hub session without a Connect")

		cancelA()

		select {
		case <-doneA:
		case <-time.After(20 * time.Second):
			t.Fatal("A did not end")
		}

		require.Eventually(t, func() bool {
			n, _ := app.state.GetNodeByID(id)
			return n.ActiveSessions() == 1
		}, 5*time.Second, time.Millisecond)

		after, _ := app.state.GetNodeByID(id)
		if !after.LastSeen().Get().Equal(ls0) {
			flaps++
		}

		cancelA, doneA = cancelB, doneB
	}

	require.Zero(
		t,
		flaps,
		"node went offline in %d of %d reconnects with a session always live",
		flaps,
		iters,
	)

	// Closing the hub skips the last session's reconnect grace.
	cancelA()
	app.mapHub.Close()
	<-doneA
}
