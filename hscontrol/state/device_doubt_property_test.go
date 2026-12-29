package state

import (
	"errors"
	"net/netip"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

var errRowRefused = errors.New("the row is refused")

// caseTB is the test as one of its cases uses it: what the case starts ends with it.
type caseTB struct {
	*testing.T

	rt *rapid.T
}

func (c caseTB) Cleanup(f func()) { c.rt.Cleanup(f) }

func (c caseTB) TempDir() string {
	//nolint:usetesting // that of the test stays until the last case
	dir, err := os.MkdirTemp("", "state-")
	require.NoError(c.rt, err)
	c.Cleanup(func() { _ = os.RemoveAll(dir) })

	return dir
}

// TestRapidCloseDoesNotWaitForAStalledDatabase: whichever statement that nobody
// waits for stalls, a shutdown ends it.
func TestRapidCloseDoesNotWaitForAStalledDatabase(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		d := newDoubtNode(caseTB{t, rt})
		s, node := d.State, d.node
		s.beforeLearn = nil
		s.storeLastFor = 100 * time.Millisecond

		var (
			refuses, counts, stalled atomic.Bool

			left    atomic.Int64
			release = make(chan struct{})
		)

		// The clean-up closes the State too.
		defer close(release)

		at := func(tx *gorm.DB) {
			if refuses.Load() {
				_ = tx.AddError(errRowRefused)
			}

			if !counts.Load() || left.Add(-1) != 0 {
				return
			}

			stalled.Store(true)

			select {
			case <-tx.Statement.Context.Done():
				_ = tx.AddError(tx.Statement.Context.Err())
			case <-release:
			}
		}

		cb := s.db.DB.Callback()
		require.NoError(t, errors.Join(
			cb.Create().Before("*").Register("stall:create", at),
			cb.Update().Before("*").Register("stall:update", at),
			cb.Query().Before("*").Register("stall:query", at),
			cb.Row().Before("*").Register("stall:row", at),
			cb.Raw().Before("*").Register("stall:raw", at),
		))

		if rapid.Bool().Draw(rt, "a name is not stored") {
			refuses.Store(true)

			_, err := s.RenameNode(node.ID(), "wanted")
			require.ErrorIs(t, err, errRowRefused)
			refuses.Store(false)
		}

		left.Store(int64(rapid.IntRange(1, 8).Draw(rt, "which statement stalls")))
		counts.Store(true)
		d.start(key.NewNode().Public())

		require.Eventually(t, func() bool {
			held, ok := s.GetNodeByID(node.ID())

			return stalled.Load() || !s.stillInDoubt(d.dev) && ok && s.isDurable(held)
		}, 5*time.Second, time.Millisecond)

		closed := make(chan error, 1)

		go func() { closed <- s.Close() }()

		select {
		case err := <-closed:
			require.NoError(rt, err)
		case <-time.After(5 * time.Second):
			rt.Fatal("the shutdown waits for the statement")
		}
	})
}

// TestRapidReportBesideADoubt: what a client reports, of any profile of a device,
// is in memory and in the row in the end if memory had it before the device came
// in doubt, though its client gets an error. During the doubt it is refused, and
// is in neither.
func TestRapidReportBesideADoubt(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.10")

	rapid.Check(t, func(rt *rapid.T) {
		d := newDoubtNode(caseTB{t, rt})
		s, node := d.State, d.node

		if rapid.Bool().Draw(rt, "another profile reports") {
			var err error

			node, err = s.loginForTest(d.node.MachineKey(), d.bob)
			require.NoError(rt, err)
			require.NotEqual(rt, d.node.ID(), node.ID())
		}

		send := func() error {
			return s.UpdateNodeFromMapRequest(t.Context(), node.ID(), tailcfg.MapRequest{
				NodeKey:  node.NodeKey(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "login", OS: "plan9"},
			})
		}
		has := func(n types.NodeView) bool { return n.Hostinfo().OS() == "plan9" }

		if rapid.Bool().Draw(rt, "a control address") {
			send = func() error { return s.SetLastControlAddress(node.ID(), addr) }
			has = func(n types.NodeView) bool {
				return n.LastControlAddress().GetOr(netip.Addr{}) == addr
			}
		}

		served := func() bool {
			held, ok := s.GetNodeByID(node.ID())

			return ok && has(held)
		}

		// The write in doubt gave the node a new key, or did nothing.
		given := d.node.NodeKey()
		stored := rapid.Bool().Draw(rt, "the login is stored")

		if stored {
			given = key.NewNode().Public()
		}

		doubt := func() {
			if stored {
				setRow(t, s, d.node.ID(), "node_key", given.String())
			}

			d.start(given)
		}

		before := rapid.Bool().Draw(rt, "before the doubt")
		if before {
			// The report waits for its row as the doubt starts.
			unlock := sync.OnceFunc(s.rows.lock(node.ID()))
			defer unlock()

			sent := make(chan error, 1)

			go func() { sent <- send() }()

			require.Eventually(rt, served, 5*time.Second, time.Millisecond)
			doubt()
			unlock()
			require.Error(rt, <-sent)
		} else {
			doubt()
			require.ErrorIs(rt, send(), ErrDeviceUnsure)
		}

		require.Equal(rt, before, served(), "served during the doubt")
		require.NoError(rt, s.tryLearn(d.dev))
		s.storeRows()

		row, err := s.db.GetNodeByID(node.ID())
		require.NoError(rt, err)
		require.Equal(rt, before, served(), "served after the doubt")
		require.Equal(rt, before, has(row.View()), "stored after the doubt")

		held, ok := s.GetNodeByID(d.node.ID())
		require.True(rt, ok)
		require.Equal(rt, given, held.NodeKey())
	})
}

// TestRapidDoubtKeepsWhatMemoryHad: the end of a doubt changes only what the write
// in doubt did. A name or routes whose own write had failed, and an address that a
// backfill gives at any moment of it, stay served, and are stored.
func TestRapidDoubtKeepsWhatMemoryHad(t *testing.T) {
	route := netip.MustParsePrefix("10.9.0.0/24")

	rapid.Check(t, func(rt *rapid.T) {
		d := newDoubtNode(caseTB{t, rt})
		s, id := d.State, d.node.ID()

		stripped := rapid.Bool().Draw(rt, "it has no IPv6 address")
		if stripped {
			stripIPv6(t, s, id)
		}

		var refuses atomic.Bool

		require.NoError(t, s.db.DB.Callback().Update().Before("gorm:update").
			Register("refuse", func(tx *gorm.DB) {
				if refuses.Load() {
					_ = tx.AddError(errRowRefused)
				}
			}))

		refused := func(edit func() (types.NodeView, error)) {
			refuses.Store(true)
			defer refuses.Store(false)

			_, err := edit()
			require.ErrorIs(rt, err, errRowRefused)
		}

		if rapid.Bool().Draw(rt, "a name is not stored") {
			refused(func() (types.NodeView, error) { return s.RenameNode(id, "wanted") })
		}

		if rapid.Bool().Draw(rt, "routes are not stored") {
			refused(func() (types.NodeView, error) {
				return s.SetApprovedRoutes(id, []netip.Prefix{route})
			})
		}

		want, _ := s.GetNodeByID(id)
		approved, nodeKey := want.Approved(), want.NodeKey()

		switch rapid.IntRange(0, 2).Draw(rt, "the write in doubt") {
		case 0:
			approved = rapid.Bool().Draw(rt, "approved")
			setRow(t, s, id, "approved", approved)
			d.startOther()
		case 1:
			// A deletion that was not done.
			d.startOther()
		case 2:
			nodeKey = key.NewNode().Public()
			setRow(t, s, id, "node_key", nodeKey.String())
			d.start(nodeKey)
		}

		// Yield points of the settlement, or never.
		var left atomic.Int64

		left.Store(int64(rapid.IntRange(0, 8).Draw(rt, "the backfill comes at")))

		var filled chan error

		restore := util.SetYield(func(at string) {
			if at == "unlock" ||
				!strings.Contains(string(debug.Stack()), ".settleDevice(") ||
				left.Add(-1) != 0 {
				return
			}

			done := make(chan struct{})
			filled = make(chan error, 1)

			go func() {
				defer close(done)

				_, err := s.BackfillNodeIPs()
				filled <- err
			}()

			// Inside the commit of the graph the backfill has to wait for it.
			select {
			case <-done:
			case <-time.After(100 * time.Millisecond):
			}
		})
		err := s.tryLearn(d.dev)

		restore()
		require.NoError(rt, err)

		if filled != nil {
			require.NoError(rt, <-filled)
		}

		s.storeRows()

		held, ok := s.GetNodeByID(id)
		require.True(rt, ok)
		require.Equal(
			rt,
			want.GivenName(),
			held.GivenName(),
			"the name",
		)
		require.Equal(
			rt,
			want.ApprovedRoutes().AsSlice(),
			held.ApprovedRoutes().AsSlice(),
			"the routes",
		)
		require.Equal(
			rt,
			!stripped || filled != nil,
			held.IPv6().Valid(),
			"the address",
		)
		require.Equal(
			rt,
			approved,
			held.Approved(),
		)
		require.Equal(
			rt,
			nodeKey,
			held.NodeKey(),
		)

		row, err := s.db.GetNodeByID(id)
		require.NoError(rt, err)
		require.Equal(
			rt,
			held.GivenName(),
			row.GivenName,
			"the stored name",
		)
		require.Equal(
			rt,
			held.IPs(),
			row.IPs(),
			"the stored addresses",
		)
		require.Equal(
			rt,
			held.ApprovedRoutes().AsSlice(),
			[]netip.Prefix(row.ApprovedRoutes),
			"the stored routes",
		)
	})
}
