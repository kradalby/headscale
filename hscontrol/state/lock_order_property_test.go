package state_test

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/db/pgtest"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/state/statemodel"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

var errAnswerLost = errors.New("the answer to a COMMIT got lost")

// lockPauses holds the statements of one case up, each for a drawn time, and has one
// COMMIT arrive after its client gave up.
type lockPauses struct {
	pauses  []time.Duration
	late    int64
	arrives time.Duration

	points, commits atomic.Int64
}

func (p *lockPauses) point(point string) error {
	<-time.After(p.pauses[int(p.points.Add(1))%len(p.pauses)])

	if point != "commit" || p.commits.Add(1) != p.late {
		return nil
	}

	arrives := make(chan struct{})
	time.AfterFunc(p.arrives, func() { close(arrives) })

	return &statemodel.LateCommitError{Err: errAnswerLost, Arrives: arrives}
}

// TestPointsHoldALockForLong: PostgreSQL counts the wait for a lock on the real clock, and
// what is given to [statemodel.Points] holds who has the lock on another. So the limit of
// the server does not count there, but for a COMMIT on its way, for which it is made.
func TestPointsHoldALockForLong(t *testing.T) {
	cfg := dbConfig("", true)
	cfg.Database = pgDatabase(t, pgtest.New(t))

	s, err := state.NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	var late atomic.Bool

	arrives, landed := make(chan struct{}), make(chan struct{})

	require.NoError(t, statemodel.Points(s, func(point string) error {
		if point == "commit" && late.CompareAndSwap(true, false) {
			return &statemodel.LateCommitError{
				Err: errAnswerLost, Arrives: arrives, Landed: landed,
			}
		}

		return nil
	}, nil))

	waits := func() (string, error) {
		return hsdb.Write(s.DB().DB, func(tx *gorm.DB) (string, error) {
			err := hsdb.BoundLockWait(tx, time.Second)
			if err != nil {
				return "", err
			}

			var limit string

			err = tx.Raw("SHOW lock_timeout").Scan(&limit).Error

			return limit, err
		})
	}

	limit, err := waits()
	require.NoError(t, err)
	require.Equal(t, "5min", limit)

	late.Store(true)

	_, err = waits()
	require.ErrorIs(t, err, errAnswerLost)

	limit, err = waits()
	require.NoError(t, err)
	require.Equal(t, "1s", limit)

	close(arrives)
	<-landed

	limit, err = waits()
	require.NoError(t, err)
	require.Equal(t, "5min", limit)
}

// TestAWaitForALateCommitEndsAsTold: what the limit of a wait does while a COMMIT is on
// its way goes by what is given to [statemodel.Points], not by the real clock.
func TestAWaitForALateCommitEndsAsTold(t *testing.T) {
	cfg := dbConfig("", true)
	cfg.Database = pgDatabase(t, pgtest.New(t))

	s, err := state.NewState(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	user, free := s.CreateUserForTest("held"), s.CreateUserForTest("free")

	var (
		limit   error
		late    = true
		arrives = make(chan struct{})
	)

	require.NoError(t, statemodel.Points(s, func(point string) error {
		switch {
		case point == "limit":
			return limit
		case point == "commit" && late:
			late = false

			return &statemodel.LateCommitError{Err: errAnswerLost, Arrives: arrives}
		}

		return nil
	}, nil))

	locks := func(id uint) error {
		_, err := hsdb.Write(s.DB().DB, func(tx *gorm.DB) (types.User, error) {
			err := hsdb.BoundLockWait(tx, time.Millisecond)
			if err != nil {
				return types.User{}, err
			}

			var u types.User

			return u, tx.Clauses(clause.Locking{Strength: "UPDATE"}).
				First(&u, "id = ?", id).Error
		})

		return err
	}
	require.ErrorIs(t, locks(user.ID), errAnswerLost)

	limit = statemodel.ErrLimitEnds

	require.NoError(t, locks(free.ID), "nobody has it")
	require.ErrorContains(t, locks(user.ID), "55P03")

	limit = statemodel.ErrNoLimit
	waited := make(chan error)

	go func() { waited <- locks(user.ID) }()

	select {
	case err := <-waited:
		t.Fatalf("it did not wait: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	close(arrives)
	require.NoError(t, <-waited)
}

// TestRapidWritesNeverDeadlock: logins, deletions of keys, users and nodes, and other
// writes of the same rows at once end, and PostgreSQL finds no deadlock among them.
func TestRapidWritesNeverDeadlock(t *testing.T) {
	pg := pgtest.New(t)

	var (
		s      *state.State
		now    atomic.Pointer[lockPauses]
		rounds int
		err    error
	)

	rapid.Check(t, func(rt *rapid.T) {
		if s == nil {
			// The cases share a server: starting one takes most of a case's time.
			cfg := dbConfig("", true)
			cfg.Database = pgDatabase(rt, pg)
			cfg.Database.Postgres.MaxOpenConnections = 20

			s, err = state.NewState(t.Context(), cfg)
			require.NoError(rt, err)
			t.Cleanup(func() { _ = s.Close() })

			_, err = s.SetPolicy([]byte(`{"tagOwners":{"tag:a":["autogroup:member"]}}`))
			require.NoError(rt, err)
			require.NoError(rt, statemodel.Points(s, func(point string) error {
				if p := now.Load(); p != nil {
					return p.point(point)
				}

				return nil
			}, nil))
		}

		rounds++

		newUser := func(name string) *types.User {
			user, err := s.CreateUser(types.User{Name: fmt.Sprintf("%s%d", name, rounds)})
			require.NoError(rt, err)

			return user
		}
		users := []*types.User{newUser("user"), newUser("other")}

		type authKey struct {
			id     uint64
			secret string
		}

		newKey := func(user *types.User, ephemeral bool, tags ...string) authKey {
			stored, made, err := s.CreateAuthKeyIf(
				hsdb.NewPreAuthKey{
					User:      user.TypedID(),
					Reusable:  true,
					Ephemeral: ephemeral,
					Tags:      tags,
				},
				func(state.TagPolicy) error { return nil },
			)
			require.NoError(rt, err)

			return authKey{stored.ID, made.Key}
		}
		keys := []authKey{
			newKey(users[0], false),
			newKey(users[0], true),
			newKey(users[0], false, "tag:a"),
			newKey(users[1], false),
		}

		join := func(machine key.MachinePublic, k authKey) (types.NodeView, error) {
			return s.HandleNodeFromPreAuthKey(
				tailcfg.RegisterRequest{
					NodeKey:  key.NewNode().Public(),
					Auth:     &tailcfg.RegisterResponseAuth{AuthKey: k.secret},
					Hostinfo: &tailcfg.Hostinfo{Hostname: "device"},
				},
				machine,
			)
		}

		nodes := make([]types.NodeID, len(keys))
		// The last holds no node yet.
		machines := make([]key.MachinePublic, len(keys)+1)

		for i := range machines {
			machines[i] = key.NewMachine().Public()
		}

		for i, k := range keys {
			node, err := join(machines[i], k)
			require.NoError(rt, err)

			nodes[i] = node.ID()
		}

		writes := []func(string) func() error{
			func(at string) func() error {
				machine := rapid.SampledFrom(machines).Draw(rt, at+": machine")
				k := rapid.SampledFrom(keys).Draw(rt, at+": key")

				return func() error {
					_, err := join(machine, k)

					return err
				}
			},
			func(at string) func() error {
				k := rapid.SampledFrom(keys).Draw(rt, at+": deleted key")

				return func() error { return s.DeletePreAuthKey(k.id) }
			},
			func(at string) func() error {
				user := rapid.SampledFrom(users).Draw(rt, at+": deleted user")
				withNodes := rapid.IntRange(0, 3).Draw(rt, at+": with nodes") > 0

				return func() error {
					_, err := s.DeleteUserIf(types.UserID(user.ID), withNodes, false, "")

					return err
				}
			},
			func(at string) func() error {
				k := rapid.SampledFrom(keys).Draw(rt, at+": revoked key")

				return func() error {
					err := s.RevokePreAuthKey(k.id)
					_, collected := s.DestroyRevokedCredentialsBefore(
						time.Now().Add(time.Hour),
					)

					return errors.Join(err, collected)
				}
			},
			func(at string) func() error {
				id := rapid.SampledFrom(nodes).Draw(rt, at+": tagged node")

				return func() error {
					_, err := s.SetNodeTags(id, []string{"tag:a"})

					return err
				}
			},
			func(at string) func() error {
				id := rapid.SampledFrom(nodes).Draw(rt, at+": deleted node")

				return func() error { return s.DeleteNodeIf(id, "") }
			},
			func(at string) func() error {
				id := rapid.SampledFrom(nodes).Draw(rt, at+": decided node")
				approved := rapid.Bool().Draw(rt, at+": approved")

				return func() error {
					_, err := s.SetNodeApproval(id, "", approved)

					return err
				}
			},
		}

		// Logins and deletions of keys and users come most.
		which := rapid.SampledFrom([]int{0, 0, 0, 1, 1, 2, 2, 3, 4, 5, 6})

		ops := make([]func() error, rapid.IntRange(4, 16).Draw(rt, "writes"))
		for i := range ops {
			at := fmt.Sprintf("write %d", i)
			ops[i] = writes[which.Draw(rt, at)](at)
		}

		us := func(most int) *rapid.Generator[time.Duration] {
			return rapid.Map(
				rapid.IntRange(0, most),
				func(n int) time.Duration { return time.Duration(n) * time.Microsecond },
			)
		}
		pauses := &lockPauses{
			pauses:  rapid.SliceOfN(us(3000), 32, 32).Draw(rt, "pauses"),
			late:    rapid.Int64Range(0, 20).Draw(rt, "late COMMIT"),
			arrives: us(60000).Draw(rt, "arrives"),
		}

		now.Store(pauses)
		defer now.Store(nil)

		var wg sync.WaitGroup

		errs := make([]error, len(ops))
		for i, op := range ops {
			wg.Go(func() { errs[i] = op() })
		}

		done := make(chan struct{})

		go func() {
			wg.Wait()
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(90 * time.Second):
			stacks := make([]byte, 4<<20)
			t.Fatalf("the writes hang:\n%s", stacks[:runtime.Stack(stacks, true)])
		}

		for _, err := range errs {
			if err != nil && strings.Contains(err.Error(), "deadlock") {
				rt.Fatal(err)
			}
		}
	})

	if s == nil {
		return
	}

	// It also counts one whose error nobody answers with, once the sessions report.
	<-time.After(2 * time.Second)

	var deadlocks int

	require.NoError(t, s.DB().DB.Raw(
		"SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
	).Scan(&deadlocks).Error)
	require.Zero(t, deadlocks)
}
