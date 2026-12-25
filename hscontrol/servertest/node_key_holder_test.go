package servertest_test

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/juanfont/headscale/hscontrol/servertest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestShadowedNodeStaysWithTheAdmin: a node that shares its node key with the
// node in use is hidden from peers, not from the admin, who lists it in every
// API and can rename, expire and delete it.
func TestShadowedNodeStaysWithTheAdmin(t *testing.T) {
	t.Parallel()

	srv := servertest.NewServer(t)
	user := srv.CreateUser(t, "alice")
	authKey := srv.CreatePreAuthKey(t, types.UserID(user.ID))

	nodes := make([]types.NodeView, 0, 3)

	for range cap(nodes) {
		node, err := srv.State().HandleNodeFromPreAuthKey(
			tailcfg.RegisterRequest{
				Auth:     &tailcfg.RegisterResponseAuth{AuthKey: authKey},
				NodeKey:  key.NewNode().Public(),
				Hostinfo: &tailcfg.Hostinfo{Hostname: "laptop"},
			},
			key.NewMachine().Public(),
		)
		require.NoError(t, err)

		nodes = append(nodes, node)
	}

	observer, hidden, holder := nodes[0], nodes[1], nodes[2]

	// Only an older version's database has such a double.
	srv.RestartWith(t, func(cfg *types.Config) {
		db, err := sql.Open("sqlite", cfg.Database.Sqlite.Path)
		require.NoError(t, err)

		defer db.Close()

		_, err = db.ExecContext(
			t.Context(),
			`UPDATE nodes SET last_seen = NULL, node_key = ?, machine_key = ?
			 WHERE id = ?`,
			holder.NodeKey().String(),
			holder.MachineKey().String(),
			hidden.ID(),
		)
		require.NoError(t, err)
	})

	require.Equal(
		t,
		[]types.NodeID{holder.ID()},
		srv.State().Snapshot().ListPeerIDs(observer.ID()),
	)

	c, id := v0Client(t, srv), hidden.StringID()

	list, err := c.ListNodesWithResponse(t.Context(), nil)
	require.NoError(t, err)
	require.NotNil(t, list.JSON200)

	v0IDs := make([]string, 0, len(nodes))
	for _, n := range list.JSON200.Nodes {
		v0IDs = append(v0IDs, n.Id)
	}

	assert.Contains(t, v0IDs, id)

	apiKey := srv.CreateAPIKey(t, nil)

	for path, field := range map[string]string{
		"/api/v1/node":              "nodes",
		"/api/v2/tailnet/-/devices": "devices",
	} {
		req, err := http.NewRequestWithContext(
			t.Context(),
			http.MethodGet,
			srv.URL+path,
			nil,
		)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+apiKey)

		client := &http.Client{Transport: &http.Transport{DialContext: srv.MemNet().Dial}}

		resp, err := client.Do(req)
		require.NoError(t, err)

		var body map[string][]map[string]any
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body), path)
		require.NoError(t, resp.Body.Close())

		ids := make([]any, 0, len(nodes))
		for _, n := range body[field] {
			ids = append(ids, n["id"])
		}

		assert.Contains(t, ids, id, path)
	}

	renamed, err := c.UpdateNodeWithResponse(
		t.Context(),
		id,
		nil,
		clientv0.UpdateNodeBody{Name: new("old-laptop")},
	)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, renamed.StatusCode(), string(renamed.Body))

	expired, err := c.ExpireNodeWithResponse(t.Context(), id, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, expired.StatusCode(), string(expired.Body))

	shown, ok := srv.State().GetNodeByID(hidden.ID())
	require.True(t, ok)
	assert.Equal(t, "old-laptop", shown.GivenName())
	assert.True(t, shown.IsExpired())

	deleted, err := c.DeleteNodeWithResponse(t.Context(), id, nil)
	require.NoError(t, err)
	require.Less(
		t,
		deleted.StatusCode(),
		http.StatusMultipleChoices,
		string(deleted.Body),
	)

	_, ok = srv.State().GetNodeByID(hidden.ID())
	assert.False(t, ok)

	got, ok := srv.State().GetNodeByNodeKey(holder.NodeKey())
	require.True(t, ok)
	assert.Equal(
		t,
		holder.ID(),
		got.ID(),
	)
	assert.Equal(
		t,
		[]types.NodeID{holder.ID()},
		srv.State().Snapshot().ListPeerIDs(observer.ID()),
	)
}
