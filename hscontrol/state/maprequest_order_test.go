package state

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go4.org/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestMapRequestStaleReport: each map request runs on its own, so one the
// client sent first can come to the write last. It must not put back what a
// newer one replaced: the client has its answer to that and says no more. A
// stream cannot, as it reports nothing.
func TestMapRequestStaleReport(t *testing.T) {
	type report struct {
		port      uint16
		cancelled bool
	}

	for _, tt := range []struct {
		name    string
		reports []report
		// waits cancels the request while it waits for the graph.
		waits bool
	}{
		{"a cancelled update after a newer one", []report{{2, false}, {1, true}}, false},
		{"one cancelled as it waits", []report{{2, false}, {1, true}}, true},
		{"updates in order", []report{{1, false}, {2, false}}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, s, nodeID := persistTestSetup(t)
			t.Cleanup(func() { _ = s.Close() })

			node, ok := s.GetNodeByID(nodeID)
			require.True(t, ok)

			send := func(ctx context.Context, port uint16) error {
				return s.UpdateNodeFromMapRequest(ctx, nodeID, tailcfg.MapRequest{
					Version:   tailcfg.CurrentCapabilityVersion,
					NodeKey:   node.NodeKey(),
					DiscoKey:  discoForPort(port),
					OmitPeers: true,
					Endpoints: []netip.AddrPort{
						netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), port),
					},
					Hostinfo: &tailcfg.Hostinfo{
						Hostname: node.Hostname(),
						Services: []tailcfg.Service{{Proto: tailcfg.TCP, Port: port}},
					},
				})
			}

			for _, r := range tt.reports {
				ctx, cancel := context.WithCancel(t.Context())

				switch {
				case r.cancelled && tt.waits:
					entered, release := make(chan struct{}), make(chan struct{})

					go s.world.UpdateNode(nodeID, func(*types.Node) {
						close(entered)
						<-release
					})

					<-entered

					sent := make(chan error, 1)

					go func() { sent <- send(ctx, r.port) }()

					waitParkedOnWriter(t, "UpdateNodeFromMapRequest")
					cancel()
					close(release)
					require.ErrorIs(t, <-sent, context.Canceled)
				case r.cancelled:
					cancel()
					require.ErrorIs(t, send(ctx, r.port), context.Canceled)
				default:
					require.NoError(t, send(ctx, r.port))
				}

				cancel()
			}

			got, ok := s.GetNodeByID(nodeID)
			require.True(t, ok)

			row, err := s.DB().GetNodeByID(nodeID)
			require.NoError(t, err)

			const want = 2

			for _, n := range []*types.Node{got.AsStruct(), row} {
				require.Len(t, n.Endpoints, 1)
				assert.EqualValues(t, want, n.Endpoints[0].Port())
				require.Len(t, n.Hostinfo.Services, 1)
				assert.EqualValues(t, want, n.Hostinfo.Services[0].Port)
			}

			assert.Equal(t, discoForPort(want), got.DiscoKey())
		})
	}
}

func discoForPort(port uint16) key.DiscoPublic {
	var raw [32]byte

	binary.BigEndian.PutUint16(raw[:], port)

	return key.DiscoPublicFromRaw32(mem.B(raw[:]))
}
