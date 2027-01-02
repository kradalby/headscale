package statemodel

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOneConnGoesToWhoGoesOnFirst: of those that wait for the connection, the one that
// is let go on first has it, whoever came first, and one that gives up has it never.
func TestOneConnGoesToWhoGoesOnFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Each that waited stands here until it is let go on.
		held := make(chan chan struct{}, 3)
		c := &oneConn{at: func(string) error {
			goOn := make(chan struct{})
			held <- goOn

			<-goOn

			return nil
		}}

		first, err := c.take(t.Context())
		require.NoError(t, err)

		var had []int

		gives := make(chan func(), 2)

		for who := range 2 {
			go func() {
				give, err := c.take(t.Context())
				assert.NoError(t, err)

				had = append(had, who)

				gives <- give
			}()

			synctest.Wait()
		}

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		_, err = c.take(ctx)
		require.ErrorIs(t, err, context.Canceled)
		require.Empty(t, held, "nobody goes on while the connection is taken")

		first()
		// Twice is once.
		first()
		synctest.Wait()
		require.Len(t, held, 2, "all that wait are asked for")

		one, other := <-held, <-held
		close(other)
		synctest.Wait()
		require.Len(t, had, 1)

		// It is taken again, so this one waits once more.
		close(one)
		synctest.Wait()
		require.Len(t, had, 1)

		(<-gives)()
		synctest.Wait()
		close(<-held)
		synctest.Wait()
		assert.ElementsMatch(t, []int{0, 1}, had)
		(<-gives)()
	})
}
