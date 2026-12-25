package tscompat

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/stretchr/testify/require"
)

func TestPlanUser(t *testing.T) {
	tests := []struct {
		name string
		in   User
		want clientv0.ImportUserBody
	}{
		{
			name: "an email login is the name and the email",
			in: User{
				LoginName:     "alice@example.com",
				DisplayName:   "Alice",
				ProfilePicURL: "https://example.com/a.png",
			},
			want: clientv0.ImportUserBody{
				Name:          "alice@example.com",
				DisplayName:   "Alice",
				Email:         "alice@example.com",
				ProfilePicUrl: "https://example.com/a.png",
			},
		},
		{
			name: "an email that is no user name is the email, and named without the +",
			in:   User{LoginName: "a+b@example.com"},
			want: clientv0.ImportUserBody{
				Name:  "a_b@example.com",
				Email: "a+b@example.com",
			},
		},
		{
			name: "a GitHub login is no email",
			in:   User{LoginName: "alice@github"},
			want: clientv0.ImportUserBody{Name: "alice@github"},
		},
		{
			name: "a passkey login is no email",
			in:   User{LoginName: "alice@passkey"},
			want: clientv0.ImportUserBody{Name: "alice@passkey"},
		},
		{
			name: "a Headscale user name, crawled from Headscale, is no email",
			in:   User{LoginName: "alice"},
			want: clientv0.ImportUserBody{Name: "alice"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if diff := cmp.Diff(tt.want, importUser(tt.in)); diff != "" {
				t.Errorf("importUser (-want +got):\n%s", diff)
			}
		})
	}
}

func TestPlanNode(t *testing.T) {
	const (
		mkey = "mkey:1111111111111111111111111111111111111111111111111111111111111111"
		nkey = "nodekey:2222222222222222222222222222222222222222222222222222222222222222"
	)

	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	expires := time.Date(2026, 7, 1, 3, 4, 5, 0, time.UTC)

	tests := []struct {
		name string
		in   Device
		want clientv0.ImportNodeBody
	}{
		{
			name: "a user's device",
			in: Device{
				ID:            "4867598326464975",
				NodeID:        "nL1Yo8ZY1f11CNTRL",
				Name:          "laptop.tail1234.ts.net",
				Hostname:      "kristoffers-macbook",
				Addresses:     []string{"fd7a:115c:a1e0::1", "100.64.0.1"},
				User:          "alice@example.com",
				MachineKey:    mkey,
				NodeKey:       nkey,
				Created:       "2026-01-02T03:04:05Z",
				Expires:       "2026-07-01T03:04:05Z",
				Authorized:    true,
				EnabledRoutes: []string{"10.0.0.0/24"},
				// Advertised goes along for the server's policy check only.
				AdvertisedRoutes: []string{"10.0.0.0/24", "10.1.0.0/24"},
			},
			want: clientv0.ImportNodeBody{
				Id:              "4867598326464975",
				StableId:        "nL1Yo8ZY1f11CNTRL",
				MachineKey:      mkey,
				NodeKey:         nkey,
				Name:            "laptop",
				Hostname:        "kristoffers-macbook",
				Ipv4:            "100.64.0.1",
				Ipv6:            "fd7a:115c:a1e0::1",
				User:            "alice@example.com",
				Tags:            []string{},
				ApprovedRoutes:  []string{"10.0.0.0/24"},
				AnnouncedRoutes: &[]string{"10.0.0.0/24", "10.1.0.0/24"},
				Expiry:          &expires,
				Created:         created,
				Approved:        true,
			},
		},
		{
			name: "a tagged device is owned by its tags, not its user",
			// An ID the server could not store; it picks one.
			in: Device{
				ID:                "n1234",
				Name:              "server.tail1234.ts.net",
				Hostname:          "server",
				Addresses:         []string{"100.64.0.2"},
				User:              "alice@example.com",
				Tags:              []string{"tag:server"},
				Expires:           "0001-01-01T00:00:00Z",
				KeyExpiryDisabled: true,
			},
			want: clientv0.ImportNodeBody{
				Name:              "server",
				Hostname:          "server",
				Ipv4:              "100.64.0.2",
				Tags:              []string{"tag:server"},
				ApprovedRoutes:    []string{},
				AnnouncedRoutes:   &[]string{},
				KeyExpiryDisabled: true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if diff := cmp.Diff(
				tt.want,
				importNode(
					tt.in,
					map[string]string{"alice@example.com": "alice@example.com"},
				),
			); diff != "" {
				t.Errorf("importNode (-want +got):\n%s", diff)
			}
		})
	}
}

// TestPlanLeavesOutWhatIsLost: a device or a user the plan leaves out is
// one a Lost finding names, so verify tells the admin of every one.
func TestPlanLeavesOutWhatIsLost(t *testing.T) {
	for _, name := range []string{"live.json", "nasty.json"} {
		t.Run(name, func(t *testing.T) {
			s := loadSnapshot(t, name)
			s.Devices = append(
				s.Devices,
				Device{Name: "eph.tail.ts.net", IsEphemeral: true},
				Device{Name: "ext.other.ts.net", IsExternal: true},
			)
			s.Users = append(
				s.Users,
				User{LoginName: "sh@example.com", Type: "shared"},
			)

			body := Plan(s)
			r := Verify(s, defaults(t))

			lost := map[string]bool{}

			for _, f := range r.Findings {
				if f.Import != Lost {
					continue
				}

				for _, u := range f.Uses {
					lost[u.Where] = true
				}
			}

			for _, d := range s.Devices {
				planned := slices.ContainsFunc(
					body.Nodes,
					func(n clientv0.ImportNodeBody) bool { return n.Name == label(d.Name) },
				)
				if !planned {
					require.True(t, lost["device "+deviceName(d)], "device %s", d.Name)
				}
			}

			for _, u := range s.Users {
				planned := slices.ContainsFunc(
					body.Users,
					func(b clientv0.ImportUserBody) bool { return b.Name == userName(u.LoginName) },
				)
				if !planned {
					require.True(t, lost["user "+u.LoginName], "user %s", u.LoginName)
				}
			}
		})
	}
}

// TestPlanPolicyResolves: the policy, as Tailscale wrote it, still names
// the users the import makes, whatever form their login has. Its tests
// fail, and so block, when a login does not resolve.
func TestPlanPolicyResolves(t *testing.T) {
	s := &Snapshot{
		Users: []User{
			{LoginName: "alice@github"},
			{LoginName: "bob@example.com"},
			{LoginName: "carol@passkey"},
			// No Headscale user name: named dave_ops@example.com, and found
			// by the policy through its email.
			{LoginName: "dave+ops@example.com"},
		},
		Devices: keyed([]Device{
			{
				Name:      "a.t.ts.net",
				User:      "alice@github",
				Addresses: []string{"100.64.0.1"},
			},
			{
				Name:      "b.t.ts.net",
				User:      "bob@example.com",
				Addresses: []string{"100.64.0.2"},
			},
			{
				Name:      "c.t.ts.net",
				User:      "carol@passkey",
				Addresses: []string{"100.64.0.3"},
			},
			{
				Name:      "d.t.ts.net",
				User:      "dave+ops@example.com",
				Addresses: []string{"100.64.0.5"},
			},
			{
				Name:      "srv.t.ts.net",
				User:      "bob@example.com",
				Tags:      []string{"tag:srv"},
				Addresses: []string{"100.64.0.4"},
			},
		}),
		Policy: `{
			"groups": {"group:devs": ["alice@github", "bob@example.com"]},
			"tagOwners": {"tag:srv": ["carol@passkey"]},
			"grants": [
				{"src": ["group:devs"], "dst": ["tag:srv"], "ip": ["tcp:22"]},
				{"src": ["dave+ops@example.com"], "dst": ["tag:srv"], "ip": ["tcp:80"]},
			],
			"tests": [
				{"src": "dave+ops@example.com", "accept": ["tag:srv:80"], "deny": ["tag:srv:22"]},
				{"src": "alice@github", "accept": ["tag:srv:22"]},
				{"src": "bob@example.com", "accept": ["tag:srv:22"]},
				{"src": "carol@passkey", "deny": ["tag:srv:22"]},
			],
		}`,
	}

	r := Verify(s, defaults(t))
	require.False(t, r.Blocked(), "%+v", r.Findings)

	// The same policy with a user the tailnet does not have fails its test.
	s.Policy = `{
		"tagOwners": {"tag:srv": ["carol@passkey"]},
		"grants": [{"src": ["dave@github"], "dst": ["tag:srv"], "ip": ["tcp:22"]}],
		"tests": [{"src": "dave@github", "accept": ["tag:srv:22"]}],
	}`
	require.Contains(t, ids(Verify(s, defaults(t)), Blocks), "policy.check")
}

// TestPlanUnownedTag: a device's tag the policy does not own blocks, as the
// server would refuse its node.
func TestPlanUnownedTag(t *testing.T) {
	s := &Snapshot{
		Devices: []Device{{Name: "a.t.ts.net", Tags: []string{"tag:gone"}}},
		Policy:  `{"tagOwners": {"tag:srv": []}}`,
	}

	fs := policyCheck(s)
	require.Len(t, fs, 1)
	require.Equal(t, "device.tag-not-in-policy", fs[0].ID)
	require.Equal(t, []Use{{Where: "device a", What: "tag:gone"}}, fs[0].Uses)
}

// TestTooLarge: a tailnet whose import is more than the server
// takes in one request blocks.
func TestTooLarge(t *testing.T) {
	ds := make([]Device, 4000)
	for i := range ds {
		ds[i] = Device{
			Name: fmt.Sprintf("d%d", i),
			Tags: []string{"tag:a"},
			Addresses: []string{
				netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}).String(),
			},
		}
	}

	require.NotContains(
		t,
		ids(Verify(&Snapshot{Devices: keyed(ds[:1])}, nil), Blocks),
		"import.too-large",
	)
	require.Contains(
		t,
		ids(Verify(&Snapshot{Devices: keyed(ds)}, nil), Blocks),
		"import.too-large",
	)
}

// keyed gives each device keys of its own, as the server takes them.
func keyed(ds []Device) []Device {
	for i := range ds {
		hex := fmt.Sprintf("%064x", i+1)
		ds[i].MachineKey = "mkey:" + hex
		ds[i].NodeKey = "nodekey:" + hex
	}

	return ds
}

// TestRefused: what the server refuses of an import, before it reads its
// own state, blocks verify, by the device or the user that holds it.
func TestRefused(t *testing.T) {
	s := &Snapshot{
		Users: []User{
			{LoginName: "alice@example.com", ProfilePicURL: "ftp://example.com/a.png"},
			{LoginName: "carol@example.net", Type: "shared"},
			// Past the schema, which the server checks first.
			{LoginName: "long@example.com", DisplayName: strings.Repeat("a", 129)},
			// A valid name past the schema's length.
			{LoginName: strings.Repeat("a", 255)},
			// user.login-name-clash blocks it and says why.
			{LoginName: "two words"},
		},
		Devices: keyed([]Device{
			{
				Name:      "ok",
				User:      "alice@example.com",
				Addresses: []string{"100.64.0.1"},
			},
			{
				Name: "noaddr",
				User: "alice@example.com",
			},
			// Shared in from carol's tailnet without isExternal: carol is
			// not imported.
			{
				Name:      "carols",
				User:      "carol@example.net",
				Addresses: []string{"100.64.0.2"},
			},
			// Its login would be renamed to alice's name; it is not alice.
			{
				Name:      "plus",
				User:      "+alice@example.com",
				Addresses: []string{"100.64.0.4"},
			},
			{
				Name:      "huge",
				ID:        "9223372036854775808",
				User:      "alice@example.com",
				Addresses: []string{"100.64.0.3"},
				Created:   "yesterday",
			},
			{
				Name:      "nobodys",
				Addresses: []string{"100.64.0.5"},
			},
			// Shared in, left out: nothing of it is refused.
			{
				Name:       "ext",
				IsExternal: true,
			},
		}),
	}
	s.Devices[0].MachineKey = "mkey:01"

	r := Verify(s, defaults(t))
	require.True(t, r.Blocked())

	byID := map[string][]Use{}
	for _, f := range r.Findings {
		byID[f.ID] = f.Uses
	}

	require.Equal(
		t,
		[]Use{
			{
				Where: "user long@example.com",
				What:  "displayName expected length <= 128",
			},
			{
				Where: "user " + strings.Repeat("a", 255),
				What:  "name expected length <= 254",
			},
			{
				Where: "user alice@example.com",
				What:  "profilePicUrl is not an absolute http or https URL with a host and no user info",
			},
		},
		byID["user.refused"],
	)

	where := make([]string, 0, len(byID["device.refused"]))
	for _, u := range byID["device.refused"] {
		where = append(where, u.Where+": "+strings.SplitN(u.What, " ", 2)[0])
	}

	require.Equal(
		t,
		[]string{
			"device carols: user",
			"device plus: user",
			"device nobodys: it",
			"device huge: created",
			"device ok: machineKey",
			"device noaddr: ipv4",
			"device huge: id",
		},
		where,
	)
	require.Contains(
		t,
		byID["device.refused"],
		Use{Where: "device nobodys", What: "it has neither user nor tags"},
	)
}

// TestPastExpiryKept: only the zero time means never; any other date, however
// old, is one the device has.
func TestPastExpiryKept(t *testing.T) {
	require.Nil(t, timeOrNil("0001-01-01T00:00:00Z"))
	require.NotNil(t, timeOrNil("0001-01-02T00:00:00Z"))
}
