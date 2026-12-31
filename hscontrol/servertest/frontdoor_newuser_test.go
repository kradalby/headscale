package servertest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/control/controlclient"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/persist"
)

// How the two logins of [TestNewUserAtProviderMeetsTaggedKey] meet.
const (
	keyFirst = iota
	personFirst
	// keyAtPage has the key's login come between the callback, which makes the user,
	// and the confirmation, which gives that user a node.
	keyAtPage
	atOnce
)

// TestNewUserAtProviderMeetsTaggedKey: the login that makes its user does so before it
// waits for the device's turn. A login on the same device by a tagged key can come in
// between, and what both leave must still be what one after the other leaves.
func TestNewUserAtProviderMeetsTaggedKey(t *testing.T) {
	const rounds = 10

	for _, before := range []string{"no node", "a node of bob", "a tagged node"} {
		for _, asks := range [][]string{nil, {"tag:member"}} {
			t.Run(fmt.Sprintf("%s, asks for %v", before, asks), func(t *testing.T) {
				first := newUserMeetsKey(t, before, asks, keyFirst)
				second := newUserMeetsKey(t, before, asks, personFirst)

				// The new user is a member from the start, so the tag is theirs to ask for.
				theirs := "carol [] key of person"
				if asks != nil {
					theirs = "nobody [tag:member] key of person"
				}

				assert.Contains(t, first, theirs)

				for _, end := range []string{first, second} {
					assert.Contains(t, end, "nobody [tag:key] key of key")
					assert.Contains(t, end, "key: <nil>, person: <nil>")
				}

				assert.Equal(t, first, newUserMeetsKey(t, before, asks, keyAtPage))

				allowed := []string{first, second}
				if !strings.Contains(second, "key of person") {
					// The key's login may take the person's node before their first map, or
					// before they are told of it: they then start over.
					for _, told := range []string{
						"servertest: Login(person): node removed from tailnet: " +
							"initial fetch failed 404: node not found",
						errLoginStartedOver.Error(),
					} {
						allowed = append(allowed, strings.Replace(
							second,
							"person: <nil>",
							"person: "+told,
							1,
						))
					}
				}

				for range rounds {
					assert.Contains(
						t,
						allowed,
						newUserMeetsKey(t, before, asks, atOnce),
					)
				}
			})
		}
	}
}

// newUserMeetsKey runs both logins on one device of a new server, and says what nodes
// they leave: whose each is, its tags, and the login that has its node key.
func newUserMeetsKey(t *testing.T, before string, asks []string, how int) string {
	t.Helper()

	idp := NewMockIDP()
	t.Cleanup(idp.Close)
	idp.SetClaims(map[string]any{
		"sub": "carol", "preferred_username": "carol", "email": "carol@example.com",
		"email_verified": true,
	})

	srv := NewServer(t, WithOIDC(idp))
	bob := srv.CreateUser(t, "bob")
	_, err := srv.State().SetPolicy([]byte(`{
		"tagOwners": {"tag:member": ["autogroup:member"], "tag:key": ["bob@"]},
		"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
	}`))
	require.NoError(t, err)

	device := &TestClient{machineKey: key.NewMachine(), discoKey: key.NewDisco().Public()}
	client := func(name string) *TestClient {
		tc, err := idleClient(t, srv, name, device, persist.Persist{}, &tailcfg.Hostinfo{
			BackendLogID: "servertest-device",
		})
		require.NoError(t, err)

		return tc
	}
	login := func(tc *TestClient, secret string, tags []string, flow func(string) error) error {
		ctx, cancel := context.WithTimeout(t.Context(), fdHang)
		defer cancel()

		return tc.login(
			ctx,
			persist.Persist{},
			secret,
			controlclient.LoginInteractive,
			&tailcfg.Hostinfo{
				BackendLogID: "servertest-device", Hostname: "device", RequestTags: tags,
			},
			flow,
			false,
		)
	}

	clients := map[string]*TestClient{"key": client("key"), "person": client("person")}
	tagged := srv.CreateTaggedPreAuthKey(t, types.UserID(bob.ID), []string{"tag:key"})

	switch before {
	case "a node of bob":
		clients["start"] = client("start")
		own := srv.CreatePreAuthKey(t, types.UserID(bob.ID))
		require.NoError(t, login(clients["start"], own, nil, nil))
	case "a tagged node":
		clients["start"] = client("start")
		require.NoError(t, login(clients["start"], tagged, nil, nil))
	}

	var byKey, byPerson error

	useKey := func() { byKey = login(clients["key"], tagged, nil, nil) }
	person := func(atPage ...func(string, string)) {
		byPerson = login(clients["person"], "", asks, func(authID string) error {
			return DriveOIDCLogin(t, srv, idp, authID, atPage...)
		})
	}

	switch how {
	case keyFirst:
		useKey()
		person()
	case personFirst:
		person()
		useKey()
	case keyAtPage:
		person(func(string, string) {
			users, err := srv.State().ListAllUsers()
			require.NoError(t, err)
			assert.Len(t, users, 2, "the callback made the user")
			useKey()
		})
	case atOnce:
		var both sync.WaitGroup

		both.Go(useKey)
		person()
		both.Wait()
	}

	// Its URL is another each time.
	if errors.Is(byPerson, errLoginStartedOver) && !errors.Is(byPerson, errNotApproved) {
		byPerson = errLoginStartedOver
	}

	nodes := make([]string, 0, 3)

	for _, nv := range srv.State().ListNodes().All() {
		has := "nobody"

		for name, tc := range clients {
			k := tc.Persist().PrivateNodeKey
			if !k.IsZero() && k.Public() == nv.NodeKey() {
				has = name
			}
		}

		owner := "nobody"
		if !nv.IsTagged() {
			owner = nv.User().Name()
		}

		nodes = append(
			nodes,
			fmt.Sprintf("%s %v key of %s", owner, nv.Tags().AsSlice(), has),
		)
	}

	slices.Sort(nodes)

	return fmt.Sprintf(
		"[%s] key: %v, person: %v",
		strings.Join(nodes, "; "),
		byKey,
		byPerson,
	)
}
