package state

import (
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestUntendedNamesWhatIsLetGo: a node whose address the pool could give again, and an
// ephemeral one that no timer deletes, are both told of, and no node that is tended.
func TestUntendedNamesWhatIsLetGo(t *testing.T) {
	d := newDoubtNode(t)
	armed := false

	d.UseEphemeralTimers(EphemeralTimers{
		Arm:   func(types.NodeID) {},
		Armed: func(types.NodeID) bool { return armed },
	})
	assert.Empty(t, d.UntendedForTest())

	setRow(t, d.State, d.node.ID(), "ephemeral", true)
	d.login(t)
	require.NoError(t, d.tryLearn(d.dev))
	assert.Contains(t, d.UntendedForTest(), "no timer deletes it")

	armed = true

	assert.Empty(t, d.UntendedForTest())
	d.ipAlloc.FreeIPs(d.node.IPs())
	assert.Contains(t, d.UntendedForTest(), "free for the next login")
}
