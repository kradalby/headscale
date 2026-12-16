package servertest_test

import (
	"context"
	"net/http"
	"net/netip"
	"strconv"
	"testing"
	"time"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
)

// TestAPIv0ImportRelogin imports a tailnet through the generated client and
// points its clients at the server, as `tailscale up --login-server` does
// with the state of a tailscaled that kept its machine key. Each client that
// logs in as the imported node's owner comes back as that node: same ID,
// addresses, name and owner, its approved route still served. A machine the
// import does not know gets a node of its own.
//
//nolint:tparallel // the subtests read what the steps before made
func TestAPIv0ImportRelogin(t *testing.T) {
	t.Parallel()

	srv := servertest.NewServer(t)
	st := srv.State()

	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	subnet := netip.MustParsePrefix("10.1.0.0/24")

	type device struct {
		machine key.MachinePrivate
		body    clientv0.ImportNodeBody
	}

	newDevice := func(name, hostname string, n int) device {
		return device{
			machine: key.NewMachine(),
			body: clientv0.ImportNodeBody{
				NodeKey:        key.NewNode().Public().String(),
				Name:           name,
				Hostname:       hostname,
				Ipv4:           "100.64.5." + strconv.Itoa(n),
				Ipv6:           "fd7a:115c:a1e0::5:" + strconv.Itoa(n),
				User:           "alice",
				Tags:           []string{},
				ApprovedRoutes: []string{},
				Created:        time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC),
				Approved:       true,
			},
		}
	}

	// Renamed on the other server: its name is not its hostname, and stays.
	laptop := newDevice("laptop", "kristoffers-macbook", 1)
	laptop.body.ApprovedRoutes = []string{subnet.String()}

	server := newDevice("server", "server", 2)
	server.body.User, server.body.Tags = "", []string{"tag:server"}
	server.body.KeyExpiryDisabled = true

	desktop := newDevice("desktop", "desktop", 3)

	devices := []*device{&laptop, &server, &desktop}

	body := clientv0.ImportBody{
		Users: []clientv0.ImportUserBody{{Name: "alice", Email: "alice@example.com"}},
		Policy: new(`{
			"tagOwners": {"tag:server": ["alice@"]},
			"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
		}`),
	}
	for _, d := range devices {
		d.body.MachineKey = d.machine.Public().String()
		body.Nodes = append(body.Nodes, d.body)
	}

	resp, err := v0Client(t, srv).ImportTailnetWithResponse(
		ctx,
		&clientv0.ImportTailnetParams{},
		body,
	)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode(), string(resp.Body))

	// By name, as the client sees it and as the server keeps it.
	imported := map[string]tailcfg.NodeID{}
	ids := map[string]types.NodeID{}

	for _, n := range resp.JSON200.Nodes {
		id, err := strconv.ParseInt(n.Id, 10, 64)
		require.NoError(t, err)

		imported[n.Name] = tailcfg.NodeID(id)

		uid, err := strconv.ParseUint(n.Id, 10, 64)
		require.NoError(t, err)

		ids[n.Name] = types.NodeID(uid)
	}

	alice, err := st.GetUserByName("alice")
	require.NoError(t, err)

	clients := map[string]*servertest.TestClient{
		// A pre-auth key of the imported user.
		"laptop": servertest.NewClient(
			t,
			srv,
			"laptop",
			servertest.WithUser(alice),
			servertest.WithMachineKey(laptop.machine),
			servertest.WithHostinfo(&tailcfg.Hostinfo{
				BackendLogID: "servertest-laptop",
				Hostname:     "kristoffers-macbook",
				RoutableIPs:  []netip.Prefix{subnet},
			}),
		),
		// A tagged key with the node's tags.
		"server": servertest.NewClient(
			t,
			srv,
			"server",
			servertest.WithUser(alice),
			servertest.WithTags("tag:server"),
			servertest.WithMachineKey(server.machine),
		),
		// An admin's `headscale auth register --user alice`.
		"desktop": servertest.NewClient(
			t,
			srv,
			"desktop",
			servertest.WithUser(alice),
			servertest.WithMachineKey(desktop.machine),
			servertest.WithInteractiveLogin(func(id string) error {
				return srv.ApproveAuth(ctx, id, alice.Name)
			}),
		),
	}

	for _, d := range devices {
		t.Run(d.body.Name, func(t *testing.T) {
			self := clients[d.body.Name].Netmap().SelfNode
			require.Equal(
				t,
				imported[d.body.Name],
				self.ID(),
				"the imported node",
			)
			require.Equal(
				t,
				[]netip.Prefix{
					netip.PrefixFrom(netip.MustParseAddr(d.body.Ipv4), 32),
					netip.PrefixFrom(netip.MustParseAddr(d.body.Ipv6), 128),
				},
				self.Addresses().AsSlice(),
			)

			node, ok := st.GetNodeByID(ids[d.body.Name])
			require.True(t, ok)
			require.Equal(t, d.body.Name, node.GivenName())
			require.ElementsMatch(t, d.body.Tags, node.Tags().AsSlice())

			if d.body.User != "" {
				require.Equal(t, alice.ID, node.UserID().Get())
			}
		})
	}

	node, _ := st.GetNodeByID(ids["laptop"])
	require.Equal(t, []netip.Prefix{subnet}, node.ApprovedRoutes().AsSlice())
	clients["laptop"].WaitForCondition(t, "the laptop serves its subnet", 15*time.Second,
		func(nm *netmap.NetworkMap) bool {
			return views.SliceContains(nm.SelfNode.PrimaryRoutes(), subnet)
		})

	// A machine the import does not know is a new node, at new addresses.
	stranger := servertest.NewClient(t, srv, "stranger", servertest.WithUser(alice))
	self := stranger.Netmap().SelfNode

	require.NotContains(t, imported, "stranger")

	for _, id := range imported {
		require.NotEqual(t, id, self.ID())
	}

	for _, d := range devices {
		require.False(t, views.SliceContains(
			self.Addresses(),
			netip.PrefixFrom(netip.MustParseAddr(d.body.Ipv4), 32),
		))
	}

	require.Equal(t, len(devices)+1, st.ListNodes().Len())
	stranger.WaitForPeerCount(t, len(devices), 15*time.Second)
}
