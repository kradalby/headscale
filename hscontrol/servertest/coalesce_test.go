package servertest_test

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestBurstCostsOneWindow: changes that come while a stream waits out its window reach
// the client as one update at the window's end, and open no second window: a change after
// the next one would have started is sent at once.
func TestBurstCostsOneWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const window = 10 * time.Second

		srv := servertest.NewServer(
			t,
			servertest.ForSynctest(),
			servertest.WithBatchDelay(window),
		)
		client := servertest.NewClient(
			t,
			srv,
			"laptop",
			servertest.WithUser(srv.CreateUser(t, "alice")),
		)
		id := findNodeID(t, srv, "laptop")
		expiry := time.Now().Add(24 * time.Hour)

		after := func(d time.Duration) {
			time.Sleep(d) //nolint:forbidigo // the bubble's clock
			synctest.Wait()
		}
		change := func() {
			expiry = expiry.Add(time.Hour)
			_, err := srv.State().SetNodeExpiry(id, &expiry)
			require.NoError(t, err)
			synctest.Wait()
		}
		holds := func(what string) {
			assert.True(t, client.Netmap().SelfNode.KeyExpiry().Equal(expiry), what)
		}

		after(time.Minute)

		frames := client.Frames()

		change()
		holds("a change after a quiet time is sent at once")

		for range 3 {
			after(time.Second)
			change()
		}

		require.Equal(t, frames+1, client.Frames(), "the burst waits")

		after(window - 3*time.Second)
		holds("the window's end sends the whole burst")
		assert.Equal(t, frames+2, client.Frames(), "as one update")

		after(window + window/2)
		change()
		holds("a change after the window is sent at once")
		assert.Equal(t, frames+3, client.Frames())
	})
}
