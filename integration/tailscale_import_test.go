package integration

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/juanfont/headscale/integration/hsic"
	"github.com/juanfont/headscale/integration/integrationutil"
	"github.com/juanfont/headscale/integration/tsic"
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
// verify and tailscale import, and each client of A logs in to B with a key
// of its owner and lands on its imported node, with the same addresses.
func TestTailscaleImport(t *testing.T) {
	IntegrationSkip(t)

	spec := ScenarioSpec{
		NodesPerUser: 1,
		Users:        []string{"user1", "user2"},
	}

	scenario, err := NewScenario(spec)
	require.NoError(t, err)

	defer scenario.ShutdownAssertNoPanics(t)

	database := hsic.WithConfigEnv(map[string]string{"HEADSCALE_POLICY_MODE": "database"})

	// Without TLS: the CLI of B trusts the system roots, not A's test CA.
	err = scenario.CreateHeadscaleEnv(
		[]tsic.Option{},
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

	before := map[string]string{}
	for _, c := range clients {
		before[c.Hostname()] = addrs(t, c)
	}

	b, err := hsic.New(
		scenario.Pool(),
		scenario.Networks(),
		hsic.WithTestName("tsimport-b"),
		hsic.WithoutTLS(),
		database,
	)
	require.NoError(t, err)

	defer func() { _, _, _ = b.Shutdown() }()

	require.NoError(t, b.WaitForRunning())

	apiKey, err := a.Execute(
		[]string{"headscale", "api", "keys", "create", "--expiry", "1h"},
	)
	require.NoError(t, err)

	key, url := strings.TrimSpace(apiKey), a.GetEndpoint()

	// The key goes in the environment, never on the command line.
	out, err := b.Execute([]string{
		"sh",
		"-c",
		fmt.Sprintf(
			"TAILSCALE_API_KEY=%s headscale tailscale verify --api-url %s -o json",
			key,
			url,
		),
	})
	require.NoError(t, err, out)

	var verdict struct{ Importable bool }
	require.NoError(t, json.Unmarshal([]byte(out), &verdict))
	require.True(t, verdict.Importable)

	out, err = b.Execute([]string{
		"sh",
		"-c",
		fmt.Sprintf(
			"TAILSCALE_API_KEY=%s headscale tailscale import --api-url %s --dry-run",
			key,
			url,
		),
	})
	require.NoError(t, err, out)

	users, err := b.ListUsers()
	require.NoError(t, err)
	require.Empty(t, users, "a dry run writes nothing")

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

	var policyB clientv0.Policy
	require.NoError(t, executeAndUnmarshal(
		b,
		[]string{"headscale", "policy", "get", "-o", "json"},
		&policyB,
	))
	require.JSONEq(t, importPolicy, policyB.Policy)

	users, err = b.ListUsers()
	require.NoError(t, err)

	ids := map[string]uint64{}

	for _, u := range users {
		id, err := strconv.ParseUint(u.Id, 10, 64)
		require.NoError(t, err)

		ids[u.Name] = id
	}

	for _, user := range spec.Users {
		key, err := b.CreateAuthKey(ids[user+"@test.no"], false, false)
		require.NoError(t, err)

		userClients, err := scenario.GetClients(user)
		require.NoError(t, err)

		for _, c := range userClients {
			require.NoError(t, c.Logout())
			// By address: a logged-out client still asks MagicDNS of A for
			// B's name, and after a failed dial it tries B on 443 alone.
			require.NoError(t, c.Login(b.GetIPEndpoint(), key.Key))

			timeout := integrationutil.ScaledTimeout(30 * time.Second)
			require.NoError(t, c.WaitForRunning(timeout))

			require.Equal(
				t,
				before[c.Hostname()],
				addrs(t, c),
				"%s keeps its addresses",
				c.Hostname(),
			)
		}
	}

	nodes, err := b.ListNodes()
	require.NoError(t, err)
	require.Len(t, nodes, len(clients), "each client landed on its imported node")
}

// addrs are the addresses of c, as one string to compare.
func addrs(t *testing.T, c TailscaleClient) string {
	t.Helper()

	ips, err := c.IPs()
	require.NoError(t, err)

	s := make([]string, 0, len(ips))
	for _, ip := range ips {
		s = append(s, ip.String())
	}

	return strings.Join(s, " ")
}
