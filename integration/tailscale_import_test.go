package integration

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/juanfont/headscale/integration/hsic"
	"github.com/juanfont/headscale/integration/integrationutil"
	"github.com/juanfont/headscale/integration/tsic"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// importPolicy has grants and an SSH rule. It names users by email, as
// A's /api/v2 gives a user with one as loginName: B names them so.
const importPolicy = `{
	"groups": {"group:all": ["user1@test.no", "user2@test.no"]},
	"grants": [{"src": ["group:all"], "dst": ["group:all"], "ip": ["*"]}],
	"ssh": [{"action": "accept", "src": ["user1@test.no"], "dst": ["user1@test.no"], "users": ["root"]}]
}`

// TestTailscaleImport moves a tailnet from one Headscale to another through
// the CLI: server A plays Tailscale, B reads its /api/v2 with tailscale
// verify and tailscale import, and each running client of A switches to B
// with a key of its owner, as `tailscale up --force-reauth` does, and lands
// on its imported node, with the same ID and addresses, still alive.
func TestTailscaleImport(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: 1,
		Users:        []string{"user1", "user2"},
		// The last unstable track that crashes on a peer key that moves
		// between node IDs, which a client switching servers without a
		// restart meets when IDs are not kept; later ones log it.
		Versions: []string{"unstable-v1.105"},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)

	defer scenario.ShutdownAssertNoPanics(t)

	database := hsic.WithConfigEnv(map[string]string{"HEADSCALE_POLICY_MODE": "database"})

	// Without TLS: the CLI of B trusts the system roots, not A's test CA.
	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{tsic.WithExtraLoginArgs([]string{"--force-reauth"})},
		hsic.WithTestName("tsimport-a"),
		hsic.WithoutTLS(),
		database,
	)
	require.NoError(t, err)

	a, err := scenario.Headscale()
	require.NoError(t, err)

	require.NoError(t, a.WriteFile("/etc/headscale/import.hujson", []byte(importPolicy)))
	_, err = a.Execute(
		[]string{"headscale", "policy", "set", "/etc/headscale/import.hujson"},
	)
	require.NoError(t, err)

	clients, err := scenario.ListTailscaleClients()
	require.NoError(t, err)
	require.NoError(t, scenario.WaitForTailscaleSync())

	for _, c := range clients {
		renumber(t, a, c)
	}

	require.NoError(t, scenario.WaitForTailscaleSync())

	var before, idsA map[string]string

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		before = map[string]string{}

		for _, c := range clients {
			ips, err := addrs(c)
			assert.NoError(ct, err)

			before[c.Hostname()] = ips
		}

		assert.Len(ct, before, len(clients))
	}, readTimeout, integrationutil.FastPoll, "addresses of the clients of A")

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		idsA = map[string]string{}

		nodesA, err := a.ListNodes()
		assert.NoError(ct, err)

		for _, n := range nodesA {
			idsA[n.Name] = n.Id
		}

		assert.Len(ct, idsA, len(clients))
	}, readTimeout, integrationutil.FastPoll, "nodes of A")

	optsB := []hsic.Option{hsic.WithTestName("tsimport-b"), hsic.WithoutTLS(), database}
	// B is built by hand, so it does not get the PostgreSQL of the scenario.
	if usePostgresForTest {
		optsB = append(optsB, hsic.WithPostgres())
	}

	b, err := hsic.New(scenario.Pool(), scenario.Networks(), optsB...)
	require.NoError(t, err)

	defer func() { _, _, _ = b.Shutdown() }()

	require.NoError(t, b.WaitForRunning())

	if usePostgresForTest {
		dbType, err := b.Execute([]string{"printenv", "HEADSCALE_DATABASE_TYPE"})
		require.NoError(t, err)
		require.Equal(t, "postgres", strings.TrimSpace(dbType))
	}

	apiKey, err := a.Execute(
		[]string{"headscale", "api", "keys", "create", "--expiry", "1h"},
	)
	require.NoError(t, err)

	key, url := strings.TrimSpace(apiKey), a.GetEndpoint()

	// The key goes in the environment, never on the command line.
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		out, err := b.Execute([]string{
			"sh",
			"-c",
			fmt.Sprintf(
				"TAILSCALE_API_KEY=%s headscale tailscale verify --api-url %s -o json",
				key,
				url,
			),
		})
		assert.NoError(ct, err, out)

		var verdict struct{ Importable bool }
		assert.NoError(ct, json.Unmarshal([]byte(out), &verdict))
		assert.True(ct, verdict.Importable)
	}, readTimeout, integrationutil.FastPoll, "tailscale verify")

	out, err := b.Execute([]string{
		"sh",
		"-c",
		fmt.Sprintf(
			"TAILSCALE_API_KEY=%s headscale tailscale import --api-url %s --dry-run",
			key,
			url,
		),
	})
	require.NoError(t, err, out)

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		users, err := b.ListUsers()
		assert.NoError(ct, err)
		assert.Empty(ct, users, "a dry run writes nothing")
	}, readTimeout, integrationutil.FastPoll, "users of B after the dry run")

	out, err = b.Execute([]string{
		"sh",
		"-c",
		fmt.Sprintf(
			"TAILSCALE_API_KEY=%s headscale tailscale import --api-url %s --force -o json",
			key,
			url,
		),
	})
	require.NoError(t, err, out)

	var res clientv0.ImportResult
	require.NoError(t, json.Unmarshal([]byte(out), &res))
	require.True(t, res.PolicySet)
	require.Len(t, res.Nodes, len(clients))

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		var policyB clientv0.Policy
		assert.NoError(ct, executeAndUnmarshal(
			b,
			[]string{"headscale", "policy", "get", "-o", "json"},
			&policyB,
		))
		assert.JSONEq(ct, importPolicy, policyB.Policy)
	}, readTimeout, integrationutil.FastPoll, "policy of B")

	var ids map[string]uint64

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		ids = map[string]uint64{}

		users, err := b.ListUsers()
		assert.NoError(ct, err)

		for _, u := range users {
			id, err := strconv.ParseUint(u.Id, 10, 64)
			assert.NoError(ct, err)

			ids[u.Name] = id
		}

		for _, user := range spec.Users {
			assert.Contains(ct, ids, user+"@test.no")
		}
	}, readTimeout, integrationutil.FastPoll, "users of B")

	for _, user := range spec.Users {
		key, err := b.CreateAuthKey(ids[user+"@test.no"], false, false)
		require.NoError(t, err)

		userClients, err := scenario.GetClients(user)
		require.NoError(t, err)

		for _, c := range userClients {
			// Not logged out: tailscaled keeps its peers of A while the
			// netmap of B comes in. By address: the client still asks
			// MagicDNS of A for B's name.
			require.NoError(t, c.Login(b.GetIPEndpoint(), key.Key))

			timeout := integrationutil.ScaledTimeout(30 * time.Second)
			require.NoError(t, c.WaitForRunning(timeout))
			requireNoPanic(t, c)

			require.EventuallyWithT(t, func(ct *assert.CollectT) {
				ips, err := addrs(c)
				assert.NoError(ct, err)
				assert.Equal(
					ct,
					before[c.Hostname()],
					ips,
					"%s keeps its addresses",
					c.Hostname(),
				)
			}, readTimeout, integrationutil.FastPoll, "addresses of %s", c.Hostname())
		}
	}

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		nodes, err := b.ListNodes()
		assert.NoError(ct, err)
		assert.Len(ct, nodes, len(clients), "each client landed on its imported node")

		for _, n := range nodes {
			assert.Equal(ct, idsA[n.Name], n.Id, "%s keeps its ID of A", n.Name)
			// A still runs: a client that never left it would pass the rest.
			assert.True(ct, n.ConnectedToControl, "%s is connected to B", n.Name)
		}
	}, readTimeout, integrationutil.FastPoll, "nodes of B")

	all := make([]string, 0, 2*len(before))
	for _, ips := range before {
		all = append(all, strings.Fields(ips)...)
	}

	assertPingAll(t, clients, all)
}

// renumber deletes c's node on hs and logs c in again under a new ID. With
// every client renumbered, no ID of A is one B would hand out, as with
// Tailscale's IDs.
func renumber(t *testing.T, hs ControlServer, c TailscaleClient) {
	t.Helper()

	var id, uid uint64

	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		nodes, err := hs.ListNodes()
		assert.NoError(ct, err)

		i := slices.IndexFunc(nodes, func(n *clientv0.Node) bool {
			return n.Name == c.Hostname()
		})
		if !assert.GreaterOrEqual(ct, i, 0) {
			return
		}

		id, err = strconv.ParseUint(nodes[i].Id, 10, 64)
		assert.NoError(ct, err)

		uid, err = strconv.ParseUint(integrationutil.OwnerUser(nodes[i].Owner).Id, 10, 64)
		assert.NoError(ct, err)
	}, readTimeout, integrationutil.FastPoll, "node of %s", c.Hostname())

	require.NoError(t, c.Logout())
	require.NoError(t, hs.DeleteNode(id))

	key, err := hs.CreateAuthKey(uid, false, false)
	require.NoError(t, err)
	// By address: by name, a logged-out client ends up dialling port 443.
	require.NoError(t, c.Login(hs.GetIPEndpoint(), key.Key))
	require.NoError(t, c.WaitForRunning(integrationutil.ScaledTimeout(30*time.Second)))
}

// requireNoPanic fails when tailscaled of c panicked: the container
// restarts it, so only its log tells.
func requireNoPanic(t *testing.T, c TailscaleClient) {
	t.Helper()

	var stdout, stderr strings.Builder
	require.NoError(t, c.WriteLogs(&stdout, &stderr))
	require.NotContains(
		t,
		stdout.String()+stderr.String(),
		"panic:",
		"%s stayed up",
		c.Hostname(),
	)
}

// readTimeout bounds each read of a server or a client.
var readTimeout = integrationutil.ScaledTimeout(10 * time.Second)

// addrs are the addresses of c, as one string to compare.
func addrs(c TailscaleClient) (string, error) {
	ips, err := c.IPs()
	if err != nil {
		return "", err
	}

	s := make([]string, 0, len(ips))
	for _, ip := range ips {
		s = append(s, ip.String())
	}

	return strings.Join(s, " "), nil
}
