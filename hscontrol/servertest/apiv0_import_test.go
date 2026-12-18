package servertest_test

import (
	"cmp"
	"context"
	"net/http"
	"net/netip"
	"strconv"
	"testing"
	"time"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/tscompat"
	"github.com/juanfont/headscale/tscompat/crawl"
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

	laptop.body.StableId = "nLaptop11CNTRL"

	server := newDevice("server", "server", 2)
	server.body.User, server.body.Tags = "", []string{"tag:server"}
	server.body.KeyExpiryDisabled = true
	server.body.StableId = "nServer11CNTRL"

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
		// An admin registers it to alice, as `auth register` does.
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

	// A client holds its exit node by stable ID: every node is known by the
	// one it had, to itself and to its peers; the desktop had none given.
	stable := map[tailcfg.NodeID]tailcfg.StableNodeID{}
	for _, d := range devices {
		stable[imported[d.body.Name]] = cmp.Or(
			tailcfg.StableNodeID(d.body.StableId),
			ids[d.body.Name].StableID(),
		)
	}

	for name, c := range clients {
		c.WaitForPeerCount(t, len(devices)-1, 15*time.Second)

		nm := c.Netmap()
		require.Equal(t, stable[imported[name]], nm.SelfNode.StableID(), name)

		for _, p := range nm.Peers {
			require.Equal(t, stable[p.ID()], p.StableID(), "%s sees %s", name, p.Name())
		}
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

// TestImportFromAnotherServer moves a tailnet the whole way the CLI does:
// server A plays Tailscale, with real clients, a policy with grants and an
// SSH rule, a tagged node and an approved route. Its /api/v2 is read by the
// real crawl, checked by verify, mapped by Plan and imported into server B
// through the v0 client. The same machines then log in to B with a key of
// their owner, or a tagged key, and each lands on its imported node.
//
//nolint:tparallel // the subtests read what the steps before made
func TestImportFromAnotherServer(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	subnet := netip.MustParsePrefix("10.33.0.0/24")

	// Users are named by Headscale user name: A's /api/v2 gives the email
	// as loginName when a user has one, and a policy naming "alice@" would
	// then not find the imported user.
	const policy = `{
	"groups": {"group:devs": ["alice@", "bob@"]},
	"tagOwners": {"tag:server": ["alice@"]},
	"grants": [
		{"src": ["group:devs"], "dst": ["tag:server"], "ip": ["tcp:22"]},
		{"src": ["alice@"], "dst": ["10.33.0.0/24"], "ip": ["*"]},
	],
	"ssh": [
		{"action": "accept", "src": ["group:devs"], "dst": ["tag:server"], "users": ["root"]},
	],
}`

	a := servertest.NewServer(t)
	stA := a.State()

	_, err := stA.SetPolicyInDB(policy)
	require.NoError(t, err)
	_, err = stA.SetPolicy([]byte(policy))
	require.NoError(t, err)

	aliceA := a.CreateUser(t, "alice")
	bobA := a.CreateUser(t, "bob")

	// A deleted node moves A's IDs off those B hands out, as a tailnet of
	// Tailscale's is, so an import that does not keep IDs shows.
	_, err = stA.DeleteNode(a.CreateRegisteredNode(t, aliceA, "gone"))
	require.NoError(t, err)

	machines := map[string]key.MachinePrivate{
		"laptop":  key.NewMachine(),
		"desktop": key.NewMachine(),
		"server":  key.NewMachine(),
	}

	routes := &tailcfg.Hostinfo{
		BackendLogID: "servertest-laptop",
		Hostname:     "laptop",
		RoutableIPs:  []netip.Prefix{subnet},
	}

	onA := map[string]*servertest.TestClient{
		"laptop": servertest.NewClient(
			t,
			a,
			"laptop",
			servertest.WithUser(aliceA),
			servertest.WithMachineKey(machines["laptop"]),
			servertest.WithHostinfo(routes),
		),
		"desktop": servertest.NewClient(
			t,
			a,
			"desktop",
			servertest.WithUser(bobA),
			servertest.WithMachineKey(machines["desktop"]),
		),
		"server": servertest.NewClient(
			t,
			a,
			"server",
			servertest.WithUser(aliceA),
			servertest.WithTags("tag:server"),
			servertest.WithMachineKey(machines["server"]),
		),
	}

	before := map[string]tailcfg.NodeView{}
	for name, c := range onA {
		before[name] = c.Netmap().SelfNode
	}

	//nolint:gosec // a node ID is positive
	laptopA := types.NodeID(before["laptop"].ID())

	_, _, err = stA.SetApprovedRoutes(laptopA, []netip.Prefix{subnet})
	require.NoError(t, err)

	// What the CLI does: crawl, verify, plan, import.
	snap, err := crawl.Tailnet(ctx, crawl.Config{
		BaseURL: a.URL,
		APIKey:  a.CreateAPIKey(t, nil),
		Client: &http.Client{
			Transport: &http.Transport{DialContext: a.MemNet().Dial},
		},
	})
	require.NoError(t, err)

	report := tscompat.Verify(snap, nil)
	require.False(t, report.Blocked(), "%+v", report.Findings)

	// What Headscale's /api/v2 does not serve, and so a Headscale source
	// does not give: DNS settings, contacts, webhooks, services, invites,
	// posture integrations and log streams.
	unread := make([]string, 0, len(snap.Unread))
	for _, u := range snap.Unread {
		unread = append(unread, u.Path)
	}

	require.ElementsMatch(
		t,
		[]string{
			"/tailnet/-/dns/nameservers",
			"/tailnet/-/dns/searchpaths",
			"/tailnet/-/dns/split-dns",
			"/tailnet/-/dns/preferences",
			"/tailnet/-/dns/configuration",
			"/tailnet/-/contacts",
			"/tailnet/-/webhooks",
			"/tailnet/-/services",
			"/tailnet/-/user-invites",
			"/tailnet/-/posture/integrations",
			"/tailnet/-/logging/configuration/stream",
			"/tailnet/-/logging/network/stream",
		},
		unread,
	)

	body := tscompat.Plan(snap)
	require.Len(t, body.Nodes, len(machines))

	b := servertest.NewServer(t)
	stB := b.State()

	resp, err := v0Client(t, b).ImportTailnetWithResponse(
		ctx,
		&clientv0.ImportTailnetParams{},
		body,
	)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode(), string(resp.Body))

	// The ID each peer had on A under its key, as a running tailscaled
	// keeps it: its magicsock refuses a key that comes back under another
	// ID.
	knownA := map[key.NodePublic]tailcfg.NodeID{}
	stableA := map[key.NodePublic]tailcfg.StableNodeID{}

	for _, p := range onA["laptop"].Netmap().Peers {
		knownA[p.Key()] = p.ID()
		stableA[p.Key()] = p.StableID()
	}

	require.NotEmpty(t, knownA)

	for _, c := range onA {
		c.Disconnect(t)
	}

	aliceB, err := stB.GetUserByName("alice")
	require.NoError(t, err)
	bobB, err := stB.GetUserByName("bob")
	require.NoError(t, err)

	// The laptop moves first: its peers are still at their keys of A.
	laptopB := servertest.NewClient(
		t,
		b,
		"laptop",
		servertest.WithUser(aliceB),
		servertest.WithMachineKey(machines["laptop"]),
		servertest.WithHostinfo(routes),
	)

	for _, p := range laptopB.Netmap().Peers {
		id, ok := knownA[p.Key()]
		require.True(t, ok, "%s is still at its key of A", p.Name())
		require.Equal(
			t,
			id,
			p.ID(),
			"%s keeps its ID under its key",
			p.Name(),
		)
		require.Equal(
			t,
			stableA[p.Key()],
			p.StableID(),
			"%s keeps its stable ID",
			p.Name(),
		)
	}

	onB := map[string]*servertest.TestClient{
		"laptop": laptopB,
		"desktop": servertest.NewClient(
			t,
			b,
			"desktop",
			servertest.WithUser(bobB),
			servertest.WithMachineKey(machines["desktop"]),
		),
		"server": servertest.NewClient(
			t,
			b,
			"server",
			servertest.WithUser(aliceB),
			servertest.WithTags("tag:server"),
			servertest.WithMachineKey(machines["server"]),
		),
	}

	ids := map[string]string{}
	for _, n := range resp.JSON200.Nodes {
		ids[n.Name] = n.Id
	}

	for name, c := range onB {
		t.Run(name, func(t *testing.T) {
			was, self := before[name], c.Netmap().SelfNode

			require.Equal(
				t,
				ids[name],
				strconv.FormatInt(int64(self.ID()), 10),
				"the imported node",
			)
			require.Equal(
				t,
				was.ID(),
				self.ID(),
				"the node keeps its ID of A",
			)
			require.Equal(
				t,
				was.Addresses().AsSlice(),
				self.Addresses().AsSlice(),
			)

			//nolint:gosec // a node ID is positive
			node, ok := stB.GetNodeByID(types.NodeID(self.ID()))
			require.True(t, ok)

			//nolint:gosec // a node ID is positive
			nodeA, ok := stA.GetNodeByID(types.NodeID(was.ID()))
			require.True(t, ok)

			require.Equal(t, nodeA.GivenName(), node.GivenName())
			require.Equal(t, nodeA.Tags().AsSlice(), node.Tags().AsSlice())
			require.Equal(t, nodeA.IsTagged(), node.IsTagged())

			if !nodeA.IsTagged() {
				require.Equal(t, nodeA.Owner().Name(), node.Owner().Name())
			}

			require.ElementsMatch(
				t,
				nodeA.ApprovedRoutes().AsSlice(),
				node.ApprovedRoutes().AsSlice(),
			)
		})
	}

	onB["laptop"].WaitForCondition(t, "the laptop serves its subnet on B", 15*time.Second,
		func(nm *netmap.NetworkMap) bool {
			return views.SliceContains(nm.SelfNode.PrimaryRoutes(), subnet)
		})

	polA, err := stA.GetPolicy()
	require.NoError(t, err)
	polB, err := stB.GetPolicy()
	require.NoError(t, err)
	require.Equal(t, polA.Data, polB.Data)
}
