package policyutil_test

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/juanfont/headscale/hscontrol/policy"
	"github.com/juanfont/headscale/hscontrol/policy/policyutil"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
	"go4.org/netipx"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/util/must"
)

var ap = func(ipStr string) *netip.Addr {
	ip := netip.MustParseAddr(ipStr)
	return &ip
}

var p = func(prefStr string) netip.Prefix {
	ip := netip.MustParsePrefix(prefStr)
	return ip
}

// hsExitNodeDestForTest is the list of destination IP ranges that are allowed when
// we use headscale "autogroup:internet".
var hsExitNodeDestForTest = []tailcfg.NetPortRange{
	{IP: "0.0.0.0/5", Ports: tailcfg.PortRangeAny},
	{IP: "8.0.0.0/7", Ports: tailcfg.PortRangeAny},
	{IP: "11.0.0.0/8", Ports: tailcfg.PortRangeAny},
	{IP: "12.0.0.0/6", Ports: tailcfg.PortRangeAny},
	{IP: "16.0.0.0/4", Ports: tailcfg.PortRangeAny},
	{IP: "32.0.0.0/3", Ports: tailcfg.PortRangeAny},
	{IP: "64.0.0.0/3", Ports: tailcfg.PortRangeAny},
	{IP: "96.0.0.0/6", Ports: tailcfg.PortRangeAny},
	{IP: "100.0.0.0/10", Ports: tailcfg.PortRangeAny},
	{IP: "100.128.0.0/9", Ports: tailcfg.PortRangeAny},
	{IP: "101.0.0.0/8", Ports: tailcfg.PortRangeAny},
	{IP: "102.0.0.0/7", Ports: tailcfg.PortRangeAny},
	{IP: "104.0.0.0/5", Ports: tailcfg.PortRangeAny},
	{IP: "112.0.0.0/4", Ports: tailcfg.PortRangeAny},
	{IP: "128.0.0.0/3", Ports: tailcfg.PortRangeAny},
	{IP: "160.0.0.0/5", Ports: tailcfg.PortRangeAny},
	{IP: "168.0.0.0/8", Ports: tailcfg.PortRangeAny},
	{IP: "169.0.0.0/9", Ports: tailcfg.PortRangeAny},
	{IP: "169.128.0.0/10", Ports: tailcfg.PortRangeAny},
	{IP: "169.192.0.0/11", Ports: tailcfg.PortRangeAny},
	{IP: "169.224.0.0/12", Ports: tailcfg.PortRangeAny},
	{IP: "169.240.0.0/13", Ports: tailcfg.PortRangeAny},
	{IP: "169.248.0.0/14", Ports: tailcfg.PortRangeAny},
	{IP: "169.252.0.0/15", Ports: tailcfg.PortRangeAny},
	{IP: "169.255.0.0/16", Ports: tailcfg.PortRangeAny},
	{IP: "170.0.0.0/7", Ports: tailcfg.PortRangeAny},
	{IP: "172.0.0.0/12", Ports: tailcfg.PortRangeAny},
	{IP: "172.32.0.0/11", Ports: tailcfg.PortRangeAny},
	{IP: "172.64.0.0/10", Ports: tailcfg.PortRangeAny},
	{IP: "172.128.0.0/9", Ports: tailcfg.PortRangeAny},
	{IP: "173.0.0.0/8", Ports: tailcfg.PortRangeAny},
	{IP: "174.0.0.0/7", Ports: tailcfg.PortRangeAny},
	{IP: "176.0.0.0/4", Ports: tailcfg.PortRangeAny},
	{IP: "192.0.0.0/9", Ports: tailcfg.PortRangeAny},
	{IP: "192.128.0.0/11", Ports: tailcfg.PortRangeAny},
	{IP: "192.160.0.0/13", Ports: tailcfg.PortRangeAny},
	{IP: "192.169.0.0/16", Ports: tailcfg.PortRangeAny},
	{IP: "192.170.0.0/15", Ports: tailcfg.PortRangeAny},
	{IP: "192.172.0.0/14", Ports: tailcfg.PortRangeAny},
	{IP: "192.176.0.0/12", Ports: tailcfg.PortRangeAny},
	{IP: "192.192.0.0/10", Ports: tailcfg.PortRangeAny},
	{IP: "193.0.0.0/8", Ports: tailcfg.PortRangeAny},
	{IP: "194.0.0.0/7", Ports: tailcfg.PortRangeAny},
	{IP: "196.0.0.0/6", Ports: tailcfg.PortRangeAny},
	{IP: "200.0.0.0/5", Ports: tailcfg.PortRangeAny},
	{IP: "208.0.0.0/4", Ports: tailcfg.PortRangeAny},
	{IP: "224.0.0.0/3", Ports: tailcfg.PortRangeAny},
	{IP: "2000::/3", Ports: tailcfg.PortRangeAny},
}

func TestTheInternet(t *testing.T) {
	internetSet := util.TheInternet()

	internetPrefs := internetSet.Prefixes()

	for i := range internetPrefs {
		if internetPrefs[i].String() != hsExitNodeDestForTest[i].IP {
			t.Errorf(
				"prefix from internet set %q != hsExit list %q",
				internetPrefs[i].String(),
				hsExitNodeDestForTest[i].IP,
			)
		}
	}

	if len(internetPrefs) != len(hsExitNodeDestForTest) {
		t.Fatalf(
			"expected same length of prefixes, internet: %d, hsExit: %d",
			len(internetPrefs),
			len(hsExitNodeDestForTest),
		)
	}
}

func TestReduceFilterRules(t *testing.T) {
	users := types.Users{
		types.User{ID: 1, Name: "mickael"},
		types.User{ID: 2, Name: "user1"},
		types.User{ID: 3, Name: "user2"},
		types.User{ID: 4, Name: "user100"},
		types.User{ID: 5, Name: "user3"},
	}

	tests := []struct {
		name  string
		node  *types.Node
		peers types.Nodes
		pol   string
		want  []tailcfg.FilterRule
	}{
		{
			name: "host1-can-reach-host2-no-rules",
			pol: `
{
  "acls": [
    {
      "action": "accept",
      "proto": "",
      "src": [
        "100.64.0.1"
      ],
      "dst": [
        "100.64.0.2:*"
      ]
    }
  ],
}
`,
			node: &types.Node{
				IPv4: ap("100.64.0.1"),
				IPv6: ap("fd7a:115c:a1e0:ab12:4843:2222:6273:2221"),
				User: new(users[0]),
			},
			peers: types.Nodes{
				&types.Node{
					IPv4: ap("100.64.0.2"),
					IPv6: ap("fd7a:115c:a1e0:ab12:4843:2222:6273:2222"),
					User: new(users[0]),
				},
			},
			want: []tailcfg.FilterRule{},
		},
		{
			name: "1604-subnet-routers-are-preserved",
			pol: `
{
  "groups": {
    "group:admins": [
      "user1@"
    ]
  },
  "acls": [
    {
      "action": "accept",
      "proto": "",
      "src": [
        "group:admins"
      ],
      "dst": [
        "group:admins:*"
      ]
    },
    {
      "action": "accept",
      "proto": "",
      "src": [
        "group:admins"
      ],
      "dst": [
        "10.33.0.0/16:*"
      ]
    }
  ],
}
`,
			node: &types.Node{
				IPv4: ap("100.64.0.1"),
				IPv6: ap("fd7a:115c:a1e0::1"),
				User: new(users[1]),
				Hostinfo: &tailcfg.Hostinfo{
					RoutableIPs: []netip.Prefix{
						netip.MustParsePrefix("10.33.0.0/16"),
					},
				},
				ApprovedRoutes: []netip.Prefix{
					netip.MustParsePrefix("10.33.0.0/16"),
				},
			},
			peers: types.Nodes{
				&types.Node{
					IPv4: ap("100.64.0.2"),
					IPv6: ap("fd7a:115c:a1e0::2"),
					User: new(users[1]),
				},
			},
			want: []tailcfg.FilterRule{
				// Merged: Both ACL rules combined (same SrcIPs)
				{
					SrcIPs: []string{
						"100.64.0.1",
						"100.64.0.2",
						"fd7a:115c:a1e0::1",
						"fd7a:115c:a1e0::2",
					},
					DstPorts: []tailcfg.NetPortRange{
						{
							IP:    "100.64.0.1",
							Ports: tailcfg.PortRangeAny,
						},
						{
							IP:    "fd7a:115c:a1e0::1",
							Ports: tailcfg.PortRangeAny,
						},
						{
							IP:    "10.33.0.0/16",
							Ports: tailcfg.PortRangeAny,
						},
					},
				},
			},
		},
		{
			name: "1786-reducing-breaks-exit-nodes-the-client",
			pol: `
{
  "groups": {
    "group:team": [
      "user3@",
      "user2@",
      "user1@"
    ]
  },
  "hosts": {
    "internal": "100.64.0.100/32"
  },
  "acls": [
    {
      "action": "accept",
      "proto": "",
      "src": [
        "group:team"
      ],
      "dst": [
        "internal:*"
      ]
    },
    {
      "action": "accept",
      "proto": "",
      "src": [
        "group:team"
      ],
      "dst": [
        "autogroup:internet:*"
      ]
    }
  ],
}
`,
			node: &types.Node{
				IPv4: ap("100.64.0.1"),
				IPv6: ap("fd7a:115c:a1e0::1"),
				User: new(users[1]),
			},
			peers: types.Nodes{
				&types.Node{
					IPv4: ap("100.64.0.2"),
					IPv6: ap("fd7a:115c:a1e0::2"),
					User: new(users[2]),
				},
				// "internal" exit node
				&types.Node{
					IPv4: ap("100.64.0.100"),
					IPv6: ap("fd7a:115c:a1e0::100"),
					User: new(users[3]),
					Hostinfo: &tailcfg.Hostinfo{
						RoutableIPs: tsaddr.ExitRoutes(),
					},
				},
			},
			want: []tailcfg.FilterRule{},
		},
		{
			name: "1786-reducing-breaks-exit-nodes-the-exit",
			pol: `
{
  "groups": {
    "group:team": [
      "user3@",
      "user2@",
      "user1@"
    ]
  },
  "hosts": {
    "internal": "100.64.0.100/32"
  },
  "acls": [
    {
      "action": "accept",
      "proto": "",
      "src": [
        "group:team"
      ],
      "dst": [
        "internal:*"
      ]
    },
    {
      "action": "accept",
      "proto": "",
      "src": [
        "group:team"
      ],
      "dst": [
        "autogroup:internet:*"
      ]
    }
  ],
}
`,
			node: &types.Node{
				IPv4: ap("100.64.0.100"),
				IPv6: ap("fd7a:115c:a1e0::100"),
				User: new(users[3]),
				Hostinfo: &tailcfg.Hostinfo{
					RoutableIPs: tsaddr.ExitRoutes(),
				},
			},
			peers: types.Nodes{
				&types.Node{
					IPv4: ap("100.64.0.2"),
					IPv6: ap("fd7a:115c:a1e0::2"),
					User: new(users[2]),
				},
				&types.Node{
					IPv4: ap("100.64.0.1"),
					IPv6: ap("fd7a:115c:a1e0::1"),
					User: new(users[1]),
				},
			},
			want: []tailcfg.FilterRule{
				// Only the internal:* rule generates filters.
				// autogroup:internet does NOT generate packet filters - it's handled
				// by exit node routing via AllowedIPs, not by packet filtering.
				{
					SrcIPs: []string{
						"100.64.0.1",
						"100.64.0.2",
						"fd7a:115c:a1e0::1",
						"fd7a:115c:a1e0::2",
					},
					DstPorts: []tailcfg.NetPortRange{
						{
							IP:    "100.64.0.100",
							Ports: tailcfg.PortRangeAny,
						},
					},
				},
			},
		},
		{
			name: "1786-reducing-breaks-exit-nodes-the-example-from-issue",
			pol: `
{
  "groups": {
    "group:team": [
      "user3@",
      "user2@",
      "user1@"
    ]
  },
  "hosts": {
    "internal": "100.64.0.100/32"
  },
  "acls": [
    {
      "action": "accept",
      "proto": "",
      "src": [
        "group:team"
      ],
      "dst": [
        "internal:*"
      ]
    },
    {
      "action": "accept",
      "proto": "",
      "src": [
        "group:team"
      ],
      "dst": [
        "0.0.0.0/5:*",
        "8.0.0.0/7:*",
        "11.0.0.0/8:*",
        "12.0.0.0/6:*",
        "16.0.0.0/4:*",
        "32.0.0.0/3:*",
        "64.0.0.0/2:*",
        "128.0.0.0/3:*",
        "160.0.0.0/5:*",
        "168.0.0.0/6:*",
        "172.0.0.0/12:*",
        "172.32.0.0/11:*",
        "172.64.0.0/10:*",
        "172.128.0.0/9:*",
        "173.0.0.0/8:*",
        "174.0.0.0/7:*",
        "176.0.0.0/4:*",
        "192.0.0.0/9:*",
        "192.128.0.0/11:*",
        "192.160.0.0/13:*",
        "192.169.0.0/16:*",
        "192.170.0.0/15:*",
        "192.172.0.0/14:*",
        "192.176.0.0/12:*",
        "192.192.0.0/10:*",
        "193.0.0.0/8:*",
        "194.0.0.0/7:*",
        "196.0.0.0/6:*",
        "200.0.0.0/5:*",
        "208.0.0.0/4:*"
      ]
    }
  ],
}
`,
			node: &types.Node{
				IPv4: ap("100.64.0.100"),
				IPv6: ap("fd7a:115c:a1e0::100"),
				User: new(users[3]),
				Hostinfo: &tailcfg.Hostinfo{
					RoutableIPs: tsaddr.ExitRoutes(),
				},
			},
			peers: types.Nodes{
				&types.Node{
					IPv4: ap("100.64.0.2"),
					IPv6: ap("fd7a:115c:a1e0::2"),
					User: new(users[2]),
				},
				&types.Node{
					IPv4: ap("100.64.0.1"),
					IPv6: ap("fd7a:115c:a1e0::1"),
					User: new(users[1]),
				},
			},
			want: []tailcfg.FilterRule{
				// Exit routes (0.0.0.0/0, ::/0) are skipped when checking RoutableIPs
				// overlap, matching Tailscale SaaS behavior. Only destinations that
				// contain the node's own Tailscale IP (via InIPSet) are kept.
				// Here, 64.0.0.0/2 contains 100.64.0.100 (CGNAT range), so it matches.
				{
					SrcIPs: []string{
						"100.64.0.1",
						"100.64.0.2",
						"fd7a:115c:a1e0::1",
						"fd7a:115c:a1e0::2",
					},
					DstPorts: []tailcfg.NetPortRange{
						{
							IP:    "100.64.0.100",
							Ports: tailcfg.PortRangeAny,
						},
						{
							IP:    "64.0.0.0/2",
							Ports: tailcfg.PortRangeAny,
						},
					},
				},
			},
		},
		{
			name: "1786-reducing-breaks-exit-nodes-app-connector-like",
			pol: `
{
  "groups": {
    "group:team": [
      "user3@",
      "user2@",
      "user1@"
    ]
  },
  "hosts": {
    "internal": "100.64.0.100/32"
  },
  "acls": [
    {
      "action": "accept",
      "proto": "",
      "src": [
        "group:team"
      ],
      "dst": [
        "internal:*"
      ]
    },
    {
      "action": "accept",
      "proto": "",
      "src": [
        "group:team"
      ],
      "dst": [
        "8.0.0.0/8:*",
        "16.0.0.0/8:*"
      ]
    }
  ],
}
`,
			node: &types.Node{
				IPv4: ap("100.64.0.100"),
				IPv6: ap("fd7a:115c:a1e0::100"),
				User: new(users[3]),
				Hostinfo: &tailcfg.Hostinfo{
					RoutableIPs: []netip.Prefix{
						netip.MustParsePrefix("8.0.0.0/16"),
						netip.MustParsePrefix("16.0.0.0/16"),
					},
				},
				ApprovedRoutes: []netip.Prefix{
					netip.MustParsePrefix("8.0.0.0/16"),
					netip.MustParsePrefix("16.0.0.0/16"),
				},
			},
			peers: types.Nodes{
				&types.Node{
					IPv4: ap("100.64.0.2"),
					IPv6: ap("fd7a:115c:a1e0::2"),
					User: new(users[2]),
				},
				&types.Node{
					IPv4: ap("100.64.0.1"),
					IPv6: ap("fd7a:115c:a1e0::1"),
					User: new(users[1]),
				},
			},
			want: []tailcfg.FilterRule{
				// Merged: Both ACL rules combined (same SrcIPs)
				{
					SrcIPs: []string{
						"100.64.0.1",
						"100.64.0.2",
						"fd7a:115c:a1e0::1",
						"fd7a:115c:a1e0::2",
					},
					DstPorts: []tailcfg.NetPortRange{
						{
							IP:    "100.64.0.100",
							Ports: tailcfg.PortRangeAny,
						},
						{
							IP:    "8.0.0.0/8",
							Ports: tailcfg.PortRangeAny,
						},
						{
							IP:    "16.0.0.0/8",
							Ports: tailcfg.PortRangeAny,
						},
					},
				},
			},
		},
		{
			name: "1786-reducing-breaks-exit-nodes-app-connector-like2",
			pol: `
{
  "groups": {
    "group:team": [
      "user3@",
      "user2@",
      "user1@"
    ]
  },
  "hosts": {
    "internal": "100.64.0.100/32"
  },
  "acls": [
    {
      "action": "accept",
      "proto": "",
      "src": [
        "group:team"
      ],
      "dst": [
        "internal:*"
      ]
    },
    {
      "action": "accept",
      "proto": "",
      "src": [
        "group:team"
      ],
      "dst": [
        "8.0.0.0/16:*",
        "16.0.0.0/16:*"
      ]
    }
  ],
}
`,
			node: &types.Node{
				IPv4: ap("100.64.0.100"),
				IPv6: ap("fd7a:115c:a1e0::100"),
				User: new(users[3]),
				Hostinfo: &tailcfg.Hostinfo{
					RoutableIPs: []netip.Prefix{
						netip.MustParsePrefix("8.0.0.0/8"),
						netip.MustParsePrefix("16.0.0.0/8"),
					},
				},
				ApprovedRoutes: []netip.Prefix{
					netip.MustParsePrefix("8.0.0.0/8"),
					netip.MustParsePrefix("16.0.0.0/8"),
				},
			},
			peers: types.Nodes{
				&types.Node{
					IPv4: ap("100.64.0.2"),
					IPv6: ap("fd7a:115c:a1e0::2"),
					User: new(users[2]),
				},
				&types.Node{
					IPv4: ap("100.64.0.1"),
					IPv6: ap("fd7a:115c:a1e0::1"),
					User: new(users[1]),
				},
			},
			want: []tailcfg.FilterRule{
				// Merged: Both ACL rules combined (same SrcIPs)
				{
					SrcIPs: []string{
						"100.64.0.1",
						"100.64.0.2",
						"fd7a:115c:a1e0::1",
						"fd7a:115c:a1e0::2",
					},
					DstPorts: []tailcfg.NetPortRange{
						{
							IP:    "100.64.0.100",
							Ports: tailcfg.PortRangeAny,
						},
						{
							IP:    "8.0.0.0/16",
							Ports: tailcfg.PortRangeAny,
						},
						{
							IP:    "16.0.0.0/16",
							Ports: tailcfg.PortRangeAny,
						},
					},
				},
			},
		},
		{
			name: "1817-reduce-breaks-32-mask",
			pol: `
{
  "tagOwners": {
    "tag:access-servers": ["user100@"],
  },
  "groups": {
    "group:access": [
      "user1@"
    ]
  },
  "hosts": {
    "dns1": "172.16.0.21/32",
    "vlan1": "172.16.0.0/24"
  },
  "acls": [
    {
      "action": "accept",
      "proto": "",
      "src": [
        "group:access"
      ],
      "dst": [
        "tag:access-servers:*",
        "dns1:*"
      ]
    }
  ],
}
`,
			node: &types.Node{
				IPv4: ap("100.64.0.100"),
				IPv6: ap("fd7a:115c:a1e0::100"),
				User: new(users[3]),
				Hostinfo: &tailcfg.Hostinfo{
					RoutableIPs: []netip.Prefix{netip.MustParsePrefix("172.16.0.0/24")},
				},
				ApprovedRoutes: []netip.Prefix{netip.MustParsePrefix("172.16.0.0/24")},
				Tags:           []string{"tag:access-servers"},
			},
			peers: types.Nodes{
				&types.Node{
					IPv4: ap("100.64.0.1"),
					IPv6: ap("fd7a:115c:a1e0::1"),
					User: new(users[1]),
				},
			},
			want: []tailcfg.FilterRule{
				{
					SrcIPs: []string{
						"100.64.0.1",
						"fd7a:115c:a1e0::1",
					},
					DstPorts: []tailcfg.NetPortRange{
						{
							IP:    "100.64.0.100",
							Ports: tailcfg.PortRangeAny,
						},
						{
							IP:    "fd7a:115c:a1e0::100",
							Ports: tailcfg.PortRangeAny,
						},
						{
							IP:    "172.16.0.21",
							Ports: tailcfg.PortRangeAny,
						},
					},
				},
			},
		},
		{
			name: "2365-only-route-policy",
			pol: `
{
  "hosts": {
    "router": "100.64.0.1/32",
    "node": "100.64.0.2/32"
  },
  "acls": [
    {
      "action": "accept",
      "src": [
        "*"
      ],
      "dst": [
        "router:8000"
      ]
    },
    {
      "action": "accept",
      "src": [
        "node"
      ],
      "dst": [
        "172.26.0.0/16:*"
      ]
    }
  ],
}
`,
			node: &types.Node{
				IPv4: ap("100.64.0.2"),
				IPv6: ap("fd7a:115c:a1e0::2"),
				User: new(users[3]),
			},
			peers: types.Nodes{
				&types.Node{
					IPv4: ap("100.64.0.1"),
					IPv6: ap("fd7a:115c:a1e0::1"),
					User: new(users[1]),
					Hostinfo: &tailcfg.Hostinfo{
						RoutableIPs: []netip.Prefix{
							p("172.16.0.0/24"),
							p("10.10.11.0/24"),
							p("10.10.12.0/24"),
						},
					},
					ApprovedRoutes: []netip.Prefix{
						p("172.16.0.0/24"),
						p("10.10.11.0/24"),
						p("10.10.12.0/24"),
					},
				},
			},
			want: []tailcfg.FilterRule{},
		},
	}

	for _, tt := range tests {
		for idx, pmf := range policy.PolicyManagerFuncsForTest(
			[]byte(tt.pol),
		) {
			t.Run(fmt.Sprintf("%s-index%d", tt.name, idx), func(t *testing.T) {
				var (
					pm  policy.PolicyManager
					err error
				)

				pm, err = pmf(users, append(tt.peers, tt.node).ViewSlice())
				require.NoError(t, err)

				compiled, ok := pm.(*policyv2.PolicyManager)
				require.True(t, ok, "test sanity: a v2 policy")

				got, _ := compiled.Filter()
				t.Logf("full filter:\n%s", must.Get(json.MarshalIndent(got, "", "  ")))
				got = policyutil.ReduceFilterRules(tt.node.View(), got)

				if diff := cmp.Diff(tt.want, got); diff != "" {
					log.Trace().Interface("got", got).Msg("result")
					t.Errorf(
						"TestReduceFilterRules() unexpected result (-want +got):\n%s",
						diff,
					)
				}
			})
		}
	}
}

// TestReduceFilterRulesPartialApproval verifies that ReduceFilterRules
// only preserves filter rules for routes that are both advertised
// (RoutableIPs) AND approved (ApprovedRoutes), matching Tailscale
// SaaS behavior. Advertised-but-unapproved routes do not cause rule
// preservation: SaaS never generates filter rules for unapproved
// routes, and headscale consults node.SubnetRoutes() (which filters
// by approval) rather than Hostinfo.RoutableIPs() (which does not).
func TestReduceFilterRulesPartialApproval(t *testing.T) {
	tests := []struct {
		name       string
		node       *types.Node
		rules      []tailcfg.FilterRule
		wantCount  int
		wantRoutes []string
	}{
		{
			name: "approved-route-included",
			node: &types.Node{
				IPv4: ap("100.64.0.1"),
				IPv6: ap("fd7a:115c:a1e0::1"),
				Hostinfo: &tailcfg.Hostinfo{
					RoutableIPs: []netip.Prefix{
						netip.MustParsePrefix("10.33.0.0/16"),
					},
				},
				ApprovedRoutes: []netip.Prefix{
					netip.MustParsePrefix("10.33.0.0/16"),
				},
			},
			rules: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"*"},
					DstPorts: []tailcfg.NetPortRange{
						{IP: "10.33.0.0/16", Ports: tailcfg.PortRangeAny},
					},
				},
			},
			wantCount:  1,
			wantRoutes: []string{"10.33.0.0/16"},
		},
		{
			name: "unapproved-route-excluded",
			node: &types.Node{
				IPv4: ap("100.64.0.1"),
				IPv6: ap("fd7a:115c:a1e0::1"),
				Hostinfo: &tailcfg.Hostinfo{
					RoutableIPs: []netip.Prefix{
						netip.MustParsePrefix("10.33.0.0/16"),
						// Advertised but NOT approved:
						netip.MustParsePrefix("172.16.0.0/24"),
					},
				},
				ApprovedRoutes: []netip.Prefix{
					// Only 10.33.0.0/16 approved
					netip.MustParsePrefix("10.33.0.0/16"),
				},
			},
			rules: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"*"},
					DstPorts: []tailcfg.NetPortRange{
						// Targets the unapproved route
						{IP: "172.16.0.0/24", Ports: tailcfg.PortRangeAny},
					},
				},
			},
			// SubnetRoutes() does NOT contain 172.16.0.0/24
			// (only approved routes), and the ACL dst does not
			// overlap the node's own IPs, so the rule is
			// dropped. This matches Tailscale SaaS behavior.
			wantCount: 0,
		},
		{
			name: "neither-advertised-nor-approved-excluded",
			node: &types.Node{
				IPv4: ap("100.64.0.1"),
				IPv6: ap("fd7a:115c:a1e0::1"),
				Hostinfo: &tailcfg.Hostinfo{
					RoutableIPs: []netip.Prefix{
						netip.MustParsePrefix("10.33.0.0/16"),
					},
				},
				ApprovedRoutes: []netip.Prefix{
					netip.MustParsePrefix("10.33.0.0/16"),
				},
			},
			rules: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"*"},
					DstPorts: []tailcfg.NetPortRange{
						// Not advertised, not approved
						{IP: "192.168.0.0/16", Ports: tailcfg.PortRangeAny},
					},
				},
			},
			wantCount: 0,
		},
		{
			// Tailscale SaaS delivers every rule to an approved exit
			// node: its exit routes contain every destination.
			name: "approved-exit-route-includes-tailnet-host",
			node: &types.Node{
				IPv4:     ap("100.64.0.1"),
				IPv6:     ap("fd7a:115c:a1e0::1"),
				Hostinfo: &tailcfg.Hostinfo{RoutableIPs: tsaddr.ExitRoutes()},

				ApprovedRoutes: tsaddr.ExitRoutes(),
			},
			rules: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"100.64.0.17"},
					DstPorts: []tailcfg.NetPortRange{
						{
							IP:    "100.64.0.16",
							Ports: tailcfg.PortRange{First: 53, Last: 53},
						},
						{
							IP:    "fd7a:115c:a1e0::10",
							Ports: tailcfg.PortRange{First: 53, Last: 53},
						},
					},
				},
			},
			wantCount:  1,
			wantRoutes: []string{"100.64.0.16", "fd7a:115c:a1e0::10"},
		},
		{
			name: "approved-exit-route-includes-private-subnet",
			node: &types.Node{
				IPv4:     ap("100.64.0.1"),
				IPv6:     ap("fd7a:115c:a1e0::1"),
				Hostinfo: &tailcfg.Hostinfo{RoutableIPs: tsaddr.ExitRoutes()},

				ApprovedRoutes: tsaddr.ExitRoutes(),
			},
			rules: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"100.64.0.17"},
					DstPorts: []tailcfg.NetPortRange{
						{IP: "10.33.0.0/16", Ports: tailcfg.PortRangeAny},
					},
				},
			},
			wantCount:  1,
			wantRoutes: []string{"10.33.0.0/16"},
		},
		{
			name: "unapproved-exit-route-excluded",
			node: &types.Node{
				IPv4:     ap("100.64.0.1"),
				IPv6:     ap("fd7a:115c:a1e0::1"),
				Hostinfo: &tailcfg.Hostinfo{RoutableIPs: tsaddr.ExitRoutes()},
			},
			rules: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"100.64.0.17"},
					DstPorts: []tailcfg.NetPortRange{
						{IP: "100.64.0.16", Ports: tailcfg.PortRangeAny},
					},
				},
			},
			wantCount: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := policyutil.ReduceFilterRules(tt.node.View(), tt.rules)
			require.Len(t, got, tt.wantCount, "rule count mismatch")

			if tt.wantCount > 0 {
				var gotRoutes []string
				for _, dp := range got[0].DstPorts {
					gotRoutes = append(gotRoutes, dp.IP)
				}

				require.Equal(t, tt.wantRoutes, gotRoutes)
			}
		})
	}
}

// TestReduceFilterRulesCapGrant tests the CapGrant branch of
// ReduceFilterRules, which was previously untested. All existing
// test cases use ACL-only policies with DstPorts rules.
func TestReduceFilterRulesCapGrant(t *testing.T) {
	tests := []struct {
		name  string
		node  *types.Node
		rules []tailcfg.FilterRule
		want  []tailcfg.FilterRule
	}{
		{
			name: "capgrant-matches-node-ip-narrowed",
			node: &types.Node{
				IPv4: ap("100.64.0.1"),
				IPv6: ap("fd7a:115c:a1e0::1"),
			},
			rules: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"10.0.0.0/8"},
					CapGrant: []tailcfg.CapGrant{
						{
							Dsts: []netip.Prefix{
								// Broad IPv4 prefix containing node IP
								netip.MustParsePrefix("100.64.0.0/10"),
							},
							CapMap: tailcfg.PeerCapMap{
								"tailscale.com/cap/drive-sharer": nil,
							},
						},
					},
				},
			},
			want: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"10.0.0.0/8"},
					CapGrant: []tailcfg.CapGrant{
						{
							Dsts: []netip.Prefix{
								// Only IPv4 narrowed (IPv6 not in /10)
								netip.MustParsePrefix("100.64.0.1/32"),
							},
							CapMap: tailcfg.PeerCapMap{
								"tailscale.com/cap/drive-sharer": nil,
							},
						},
					},
				},
			},
		},
		{
			name: "capgrant-no-match-filtered-out",
			node: &types.Node{
				IPv4: ap("100.64.0.1"),
				IPv6: ap("fd7a:115c:a1e0::1"),
			},
			rules: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"10.0.0.0/8"},
					CapGrant: []tailcfg.CapGrant{
						{
							Dsts: []netip.Prefix{
								// Different IP — doesn't match this node
								netip.MustParsePrefix("100.64.0.99/32"),
							},
							CapMap: tailcfg.PeerCapMap{
								"tailscale.com/cap/drive-sharer": nil,
							},
						},
					},
				},
			},
			want: []tailcfg.FilterRule{},
		},
		{
			name: "capgrant-with-subnet-route-overlap",
			node: &types.Node{
				IPv4: ap("100.64.0.1"),
				IPv6: ap("fd7a:115c:a1e0::1"),
				Hostinfo: &tailcfg.Hostinfo{
					RoutableIPs: []netip.Prefix{
						netip.MustParsePrefix("10.33.0.0/16"),
					},
				},
				ApprovedRoutes: []netip.Prefix{
					netip.MustParsePrefix("10.33.0.0/16"),
				},
			},
			rules: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"*"},
					CapGrant: []tailcfg.CapGrant{
						{
							Dsts: []netip.Prefix{
								// Subnet route overlap
								netip.MustParsePrefix("10.0.0.0/8"),
							},
							CapMap: tailcfg.PeerCapMap{
								"tailscale.com/cap/relay-target": nil,
							},
						},
					},
				},
			},
			// 10.0.0.0/8 doesn't contain the node's CGNAT IP (100.64.0.1),
			// and routing part of it delivers no capability.
			want: []tailcfg.FilterRule{},
		},
		{
			name: "capgrant-exit-route-skipped",
			node: &types.Node{
				IPv4: ap("100.64.0.1"),
				IPv6: ap("fd7a:115c:a1e0::1"),
				Hostinfo: &tailcfg.Hostinfo{
					RoutableIPs: tsaddr.ExitRoutes(),
				},
				ApprovedRoutes: tsaddr.ExitRoutes(),
			},
			rules: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"*"},
					CapGrant: []tailcfg.CapGrant{
						{
							Dsts: []netip.Prefix{
								// 0.0.0.0/0 overlaps the exit route
								// but exit routes should be skipped
								netip.MustParsePrefix("0.0.0.0/0"),
							},
							CapMap: tailcfg.PeerCapMap{
								"tailscale.com/cap/drive-sharer": nil,
							},
						},
					},
				},
			},
			want: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"*"},
					CapGrant: []tailcfg.CapGrant{
						{
							Dsts: []netip.Prefix{
								// Node IP narrowed (0.0.0.0/0
								// contains the node's IP)
								netip.MustParsePrefix("100.64.0.1/32"),
							},
							CapMap: tailcfg.PeerCapMap{
								"tailscale.com/cap/drive-sharer": nil,
							},
						},
					},
				},
			},
		},
		{
			name: "mixed-dstports-and-capgrant-rules",
			node: &types.Node{
				IPv4: ap("100.64.0.1"),
				IPv6: ap("fd7a:115c:a1e0::1"),
			},
			rules: []tailcfg.FilterRule{
				{
					// DstPorts rule that matches
					SrcIPs: []string{"10.0.0.0/8"},
					DstPorts: []tailcfg.NetPortRange{
						{IP: "100.64.0.1", Ports: tailcfg.PortRangeAny},
					},
				},
				{
					// CapGrant rule that matches
					SrcIPs: []string{"10.0.0.0/8"},
					CapGrant: []tailcfg.CapGrant{
						{
							Dsts: []netip.Prefix{
								netip.MustParsePrefix("100.64.0.1/32"),
							},
							CapMap: tailcfg.PeerCapMap{
								"tailscale.com/cap/drive-sharer": nil,
							},
						},
					},
				},
				{
					// CapGrant rule that doesn't match
					SrcIPs: []string{"10.0.0.0/8"},
					CapGrant: []tailcfg.CapGrant{
						{
							Dsts: []netip.Prefix{
								netip.MustParsePrefix("100.64.0.99/32"),
							},
							CapMap: tailcfg.PeerCapMap{
								"tailscale.com/cap/drive-sharer": nil,
							},
						},
					},
				},
			},
			want: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"10.0.0.0/8"},
					DstPorts: []tailcfg.NetPortRange{
						{IP: "100.64.0.1", Ports: tailcfg.PortRangeAny},
					},
				},
				{
					SrcIPs: []string{"10.0.0.0/8"},
					CapGrant: []tailcfg.CapGrant{
						{
							Dsts: []netip.Prefix{
								netip.MustParsePrefix("100.64.0.1/32"),
							},
							CapMap: tailcfg.PeerCapMap{
								"tailscale.com/cap/drive-sharer": nil,
							},
						},
					},
				},
				// Third rule filtered out — doesn't match node
			},
		},
		{
			name: "capgrant-ipv4-only-node",
			node: &types.Node{
				IPv4: ap("100.64.0.1"),
				// IPv6 is nil, single-IP node
			},
			rules: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"10.0.0.0/8"},
					CapGrant: []tailcfg.CapGrant{
						{
							Dsts: []netip.Prefix{
								netip.MustParsePrefix("100.64.0.1/32"),
							},
							CapMap: tailcfg.PeerCapMap{
								"tailscale.com/cap/drive-sharer": nil,
							},
						},
					},
				},
			},
			want: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"10.0.0.0/8"},
					CapGrant: []tailcfg.CapGrant{
						{
							Dsts: []netip.Prefix{
								netip.MustParsePrefix("100.64.0.1/32"),
							},
							CapMap: tailcfg.PeerCapMap{
								"tailscale.com/cap/drive-sharer": nil,
							},
						},
					},
				},
			},
		},
		{
			name: "capgrant-zero-ip-node-no-panic",
			node: &types.Node{
				// Both IPv4 and IPv6 are nil, zero IPs.
				// Must not panic.
			},
			rules: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"10.0.0.0/8"},
					CapGrant: []tailcfg.CapGrant{
						{
							Dsts: []netip.Prefix{
								netip.MustParsePrefix("100.64.0.1/32"),
							},
							CapMap: tailcfg.PeerCapMap{
								"tailscale.com/cap/drive-sharer": nil,
							},
						},
					},
				},
			},
			want: []tailcfg.FilterRule{},
		},
		{
			// Broad prefixes that contain the node IP narrow to the same
			// /32, and routing them keeps nothing more.
			name: "capgrant-broad-dsts-narrow-once",
			node: &types.Node{
				IPv4: ap("100.64.0.1"),
				IPv6: ap("fd7a:115c:a1e0::1"),
				Hostinfo: &tailcfg.Hostinfo{
					RoutableIPs: []netip.Prefix{
						netip.MustParsePrefix("100.64.0.0/24"),
					},
				},
				ApprovedRoutes: []netip.Prefix{
					netip.MustParsePrefix("100.64.0.0/24"),
				},
			},
			rules: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"*"},
					CapGrant: []tailcfg.CapGrant{
						{
							Dsts: []netip.Prefix{
								netip.MustParsePrefix("100.64.0.0/24"),
								netip.MustParsePrefix("100.64.0.0/16"),
							},
							CapMap: tailcfg.PeerCapMap{
								"tailscale.com/cap/relay-target": nil,
							},
						},
					},
				},
			},
			want: []tailcfg.FilterRule{
				{
					SrcIPs: []string{"*"},
					CapGrant: []tailcfg.CapGrant{
						{
							Dsts: []netip.Prefix{
								netip.MustParsePrefix("100.64.0.1/32"),
							},
							CapMap: tailcfg.PeerCapMap{
								"tailscale.com/cap/relay-target": nil,
							},
						},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := policyutil.ReduceFilterRules(tt.node.View(), tt.rules)

			require.Len(t, got, len(tt.want), "rule count mismatch")

			for i := range tt.want {
				require.Equal(t, tt.want[i].SrcIPs, got[i].SrcIPs, "rule[%d] SrcIPs", i)
				require.Len(
					t,
					got[i].DstPorts,
					len(tt.want[i].DstPorts),
					"rule[%d] DstPorts count",
					i,
				)
				require.Len(
					t,
					got[i].CapGrant,
					len(tt.want[i].CapGrant),
					"rule[%d] CapGrant count",
					i,
				)

				for j := range tt.want[i].CapGrant {
					require.ElementsMatch(
						t,
						tt.want[i].CapGrant[j].Dsts,
						got[i].CapGrant[j].Dsts,
						"rule[%d].CapGrant[%d] Dsts",
						i,
						j,
					)
				}
			}
		})
	}
}

// TestReduceFilterRulesDestForms reduces one rule holding every DstPorts form
// for a node at 100.64.0.1 routing 10.0.0.0/24, and pins which entries reach
// it. Malformed entries fail closed.
func TestReduceFilterRulesDestForms(t *testing.T) {
	node := &types.Node{
		IPv4: ap("100.64.0.1"),
		IPv6: ap("fd7a:115c:a1e0::1"),
		Hostinfo: &tailcfg.Hostinfo{
			RoutableIPs: []netip.Prefix{p("10.0.0.0/24")},
		},
		ApprovedRoutes: []netip.Prefix{p("10.0.0.0/24")},
	}

	dsts := map[string]bool{
		"*":                         true,
		"100.64.0.1":                true,
		"fd7a:115c:a1e0::1":         true,
		"100.64.0.2":                false,
		"100.64.0.0/10":             true,
		"100.128.0.0/10":            false,
		"10.0.0.128/25":             true,
		"10.0.1.0/24":               false,
		"100.64.0.0-100.64.0.9":     true,
		"100.64.0.2-100.64.0.9":     false,
		"10.0.0.200-10.0.1.5":       true,
		"100.64.0.1/10":             false, // host bits set
		"100.64.0.9-100.64.0.1":     false, // reversed range
		"100.64.0.1-fd7a:115c::1":   false, // mixed families
		"not-an-ip":                 false,
		"100.64.0.1-100.64.0.2-100": false,
	}

	rule := tailcfg.FilterRule{SrcIPs: []string{"*"}}
	for dst := range dsts {
		rule.DstPorts = append(
			rule.DstPorts,
			tailcfg.NetPortRange{IP: dst, Ports: tailcfg.PortRangeAny},
		)
	}

	got := policyutil.ReduceFilterRules(node.View(), []tailcfg.FilterRule{rule})
	require.Len(t, got, 1)

	kept := make(map[string]bool)
	for _, dp := range got[0].DstPorts {
		kept[dp.IP] = true
	}

	for dst, want := range dsts {
		require.Equal(t, want, kept[dst], "DstPorts %q", dst)
	}
}

// TestReduceFilterRulesAllocsIndependentOfDests reduces the global filter as
// every node does on every policy change. Its DstPorts are plain strings, so
// anything allocated per entry, such as building an IPSet to test one
// address, is paid nodes × entries times per change.
func TestReduceFilterRulesAllocsIndependentOfDests(t *testing.T) {
	node := (&types.Node{IPv4: ap("100.64.0.1"), IPv6: ap("fd7a:115c:a1e0::1")}).View()

	allocs := func(n int) int {
		rule := tailcfg.FilterRule{SrcIPs: []string{"*"}}
		for i := range n {
			rule.DstPorts = append(rule.DstPorts, tailcfg.NetPortRange{
				IP:    fmt.Sprintf("100.64.%d.%d", i/250, i%250+2),
				Ports: tailcfg.PortRangeAny,
			})
		}

		rules := []tailcfg.FilterRule{rule}

		return int(
			testing.AllocsPerRun(
				10,
				func() { policyutil.ReduceFilterRules(node, rules) },
			),
		)
	}

	require.Equal(
		t,
		allocs(10),
		allocs(1000),
		"reducing a filter must not allocate per DstPorts entry",
	)
}

// TestReduceFilterRulesKeepsDestsAsWritten checks that a node keeps the
// destinations that reach it exactly as written: its own addresses, not a
// neighbour's, and a written prefix whole; an exit node keeps them all.
func TestReduceFilterRulesKeepsDestsAsWritten(t *testing.T) {
	node := &types.Node{IPv4: ap("100.64.0.6"), IPv6: ap("fd7a:115c:a1e0::6")}

	rules := []tailcfg.FilterRule{{
		SrcIPs: []string{"100.64.0.1"},
		DstPorts: []tailcfg.NetPortRange{
			{IP: "100.64.0.6", Ports: tailcfg.PortRange{First: 22, Last: 22}},
			{IP: "100.64.0.7", Ports: tailcfg.PortRange{First: 22, Last: 22}},
			{IP: "fd7a:115c:a1e0::6", Ports: tailcfg.PortRange{First: 22, Last: 22}},
			{IP: "100.64.0.0/12", Ports: tailcfg.PortRangeAny},
		},
	}}

	got := policyutil.ReduceFilterRules(node.View(), rules)
	require.Equal(
		t,
		[]tailcfg.NetPortRange{
			{IP: "100.64.0.6", Ports: tailcfg.PortRange{First: 22, Last: 22}},
			{IP: "fd7a:115c:a1e0::6", Ports: tailcfg.PortRange{First: 22, Last: 22}},
			{IP: "100.64.0.0/12", Ports: tailcfg.PortRangeAny},
		},
		got[0].DstPorts,
	)

	// An exit node forwards to every destination, so it keeps them all.
	node.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: tsaddr.ExitRoutes()}
	node.ApprovedRoutes = tsaddr.ExitRoutes()

	got = policyutil.ReduceFilterRules(node.View(), rules)
	require.Equal(t, rules[0].DstPorts, got[0].DstPorts)
}

func TestReducerMatchesLinearReduction(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6)) //nolint:gosec // deterministic test input

	addr := func() string { return fmt.Sprintf("100.64.0.%d", r.IntN(8)) }

	dst := func() string {
		switch r.IntN(6) {
		case 0:
			return "*"
		case 1:
			return "100.64.0.0/29"
		case 2:
			return fmt.Sprintf("100.64.0.%d-100.64.0.%d", r.IntN(4), 4+r.IntN(4))
		case 3:
			return "not-an-ip"
		case 4:
			return "10.0.0.5"
		default:
			return addr()
		}
	}

	for round := range 200 {
		rules := make([]tailcfg.FilterRule, 1+r.IntN(6))
		for i := range rules {
			if r.IntN(5) == 0 {
				rules[i] = tailcfg.FilterRule{
					SrcIPs: []string{"*"},
					CapGrant: []tailcfg.CapGrant{
						{Dsts: []netip.Prefix{netip.MustParsePrefix(addr() + "/32")}},
					},
				}

				continue
			}

			for range 1 + r.IntN(5) {
				rules[i].DstPorts = append(
					rules[i].DstPorts,
					tailcfg.NetPortRange{IP: dst(), Ports: tailcfg.PortRangeAny},
				)
			}
		}

		red := policyutil.NewReducer(rules)

		// One cache across the round's nodes, as a compile shares it.
		var cache policyutil.DstCache
		if round%2 == 0 {
			cache.Prime(rules)
		}

		for range 5 {
			ip := netip.MustParseAddr(addr())
			n := &types.Node{IPv4: &ip, Hostinfo: &tailcfg.Hostinfo{}}

			if r.IntN(3) == 0 {
				route := netip.MustParsePrefix("10.0.0.0/24")
				n.Hostinfo.RoutableIPs = []netip.Prefix{route}
				n.ApprovedRoutes = []netip.Prefix{route}
			}

			want := policyutil.ReduceFilterRules(n.View(), rules)
			got := red.Reduce(n.View())
			require.Equal(
				t,
				want,
				got,
				"round %d, node %s, routes %v",
				round,
				ip,
				n.ApprovedRoutes,
			)
			require.Equal(
				t,
				want,
				cache.Reduce(n.View(), rules),
				"cached, round %d, node %s",
				round,
				ip,
			)

			a, b := rules[r.IntN(len(rules))], rules[r.IntN(len(rules))]
			merged := append(slices.Clone(rules), tailcfg.FilterRule{
				SrcIPs:   []string{"*"},
				DstPorts: slices.Concat(a.DstPorts, b.DstPorts),
			})
			require.Equal(
				t,
				policyutil.ReduceFilterRules(n.View(), merged),
				cache.Reduce(n.View(), merged),
				"cached with a merged rule, round %d, node %s",
				round,
				ip,
			)
		}
	}
}

func BenchmarkReduceFilterRules(b *testing.B) {
	rules := make([]tailcfg.FilterRule, 400)
	for i := range rules {
		rules[i] = tailcfg.FilterRule{
			SrcIPs: []string{"100.64.0.0/10"},
			DstPorts: []tailcfg.NetPortRange{
				{
					IP:    fmt.Sprintf("100.64.%d.%d/32", i/250, i%250),
					Ports: tailcfg.PortRangeAny,
				},
				{
					IP:    fmt.Sprintf("10.%d.0.0/16", i%250),
					Ports: tailcfg.PortRangeAny,
				},
			},
		}
	}

	ip := netip.MustParseAddr("100.64.0.7")
	node := (&types.Node{IPv4: &ip}).View()

	b.Run("parse-each", func(b *testing.B) {
		for b.Loop() {
			policyutil.ReduceFilterRules(node, rules)
		}
	})

	b.Run("reducer", func(b *testing.B) {
		red := policyutil.NewReducer(rules)

		for b.Loop() {
			red.Reduce(node)
		}
	})
}

func BenchmarkReducerTagFanout(b *testing.B) {
	rules := make([]tailcfg.FilterRule, 400)
	for i := range rules {
		dsts := make([]tailcfg.NetPortRange, 100)
		for j := range dsts {
			n := i*100 + j
			dsts[j] = tailcfg.NetPortRange{
				IP:    fmt.Sprintf("100.%d.%d.%d", 64+n/65536, n/256%256, n%256),
				Ports: tailcfg.PortRangeAny,
			}
		}

		rules[i] = tailcfg.FilterRule{SrcIPs: []string{"100.64.0.0/10"}, DstPorts: dsts}
	}

	ip := netip.MustParseAddr("100.64.0.7")
	node := (&types.Node{IPv4: &ip}).View()
	red := policyutil.NewReducer(rules)

	b.ReportAllocs()

	for b.Loop() {
		red.Reduce(node)
	}
}

// linearRouteReduction deliberately checks every approved prefix for every
// destination, independently of the reducer's route representation.
func linearRouteReduction(
	node types.NodeView,
	rules []tailcfg.FilterRule,
) []tailcfg.FilterRule {
	ret := []tailcfg.FilterRule{}
	ips, subnets, exits := node.IPs(), node.SubnetRoutes(), node.ExitRoutes()

	for _, rule := range rules {
		var dests []tailcfg.NetPortRange

		for _, dest := range rule.DstPorts {
			if dest.IP == "*" {
				if len(ips)+len(subnets)+len(exits) > 0 {
					dests = append(dests, dest)
				}

				continue
			}

			r, err := util.ParseIPRange(dest.IP)
			if err != nil {
				continue
			}

			overlaps := func(prefix netip.Prefix) bool { return r.Overlaps(netipx.RangeOfPrefix(prefix)) }
			if slices.ContainsFunc(ips, r.Contains) ||
				slices.ContainsFunc(subnets, overlaps) ||
				slices.ContainsFunc(exits, overlaps) {
				dests = append(dests, dest)
			}
		}

		if len(dests) > 0 {
			out := rule
			out.DstPorts = dests
			ret = append(ret, out)
		}
	}

	return ret
}

func TestRouterReduction(t *testing.T) {
	type routeCase struct {
		name       string
		advertised []netip.Prefix
		approved   []netip.Prefix
	}

	tests := make([]routeCase, 0, 14)
	tests = append(tests, []routeCase{
		{
			name: "no-routes",
		},
		{
			name:       "unapproved",
			advertised: []netip.Prefix{p("10.0.0.0/24"), p("::/0")},
		},
		{
			name:     "unadvertised",
			approved: []netip.Prefix{p("10.0.0.0/24"), p("0.0.0.0/0")},
		},
		{
			name: "partial-approval",
			advertised: []netip.Prefix{
				p("10.0.0.0/24"),
				p("10.0.1.0/24"),
				p("2001:db8::/64"),
				p("0.0.0.0/0"),
			},
			approved: []netip.Prefix{
				p("10.0.0.0/24"),
				p("2001:db8::/64"),
				p("10.0.2.0/24"),
			},
		},
		{
			name: "overlapping-adjacent-unsorted",
			advertised: []netip.Prefix{
				p(
					"10.0.1.0/24",
				),
				p(
					"2001:db8::/64",
				),
				p(
					"10.0.0.0/24",
				),
				p(
					"10.0.0.0/25",
				),
				p(
					"10.0.0.0/24",
				),
			},
			approved: []netip.Prefix{
				p("10.0.0.0/25"),
				p("10.0.0.0/24"),
				p("10.0.1.0/24"),
				p("2001:db8::/64"),
			},
		},
		{
			name:       "containing-after-contained",
			advertised: []netip.Prefix{p("10.0.0.0/25"), p("10.0.0.0/24")},
			approved:   []netip.Prefix{p("10.0.0.0/25"), p("10.0.0.0/24")},
		},
		{
			name:       "v4-exit",
			advertised: []netip.Prefix{p("0.0.0.0/0")},
			approved:   []netip.Prefix{p("0.0.0.0/0")},
		},
		{
			name:       "v6-exit",
			advertised: []netip.Prefix{p("::/0")},
			approved:   []netip.Prefix{p("::/0")},
		},
		{
			name:       "dual-exit",
			advertised: tsaddr.ExitRoutes(),
			approved:   tsaddr.ExitRoutes(),
		},
	}...)

	for _, count := range []int{1, 10, 100, 1000, 10000} {
		routes := routerReductionRoutes(count, true)
		tests = append(
			tests,
			routeCase{fmt.Sprintf("disjoint-%d", count), routes, routes},
		)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node := (&types.Node{
				IPv4: ap("100.64.0.1"), IPv6: ap("fd7a:115c:a1e0::1"),
				Hostinfo: &tailcfg.Hostinfo{RoutableIPs: tt.advertised}, ApprovedRoutes: tt.approved,
			}).View()

			rule := tailcfg.FilterRule{
				SrcIPs:  []string{"100.64.0.2"},
				IPProto: []int{6, 17},
			}
			for _, ip := range []string{
				"10.0.0.0", "10.0.0.255", "10.0.1.1", "10.0.2.1", "10.0.3.1", "10.0.255.250-10.1.0.1",
				"10.0.0.0/8", "2001:db8::", "2001:db8::ffff", "2001:db8:0:1::", "2001:db8::/32",
				"100.64.0.1", "fd7a:115c:a1e0::1", "172.16.0.1", "2001:db9::1", "*",
				"", "invalid", "10.0.0.1/24", "10.0.0.2-10.0.0.1", "10.0.0.1-2001:db8::1", "10.0.0.0",
			} {
				rule.DstPorts = append(rule.DstPorts, tailcfg.NetPortRange{
					IP: ip, Ports: tailcfg.PortRange{First: 22, Last: 443},
				})
			}

			if len(tt.advertised) > 0 {
				rule.DstPorts = append(rule.DstPorts, tailcfg.NetPortRange{
					IP: tt.advertised[len(tt.advertised)-1].Addr().
						String(),
					Ports: tailcfg.PortRangeAny,
				})
			}

			rule.DstPorts = append(rule.DstPorts, rule.DstPorts[0], rule.DstPorts[0])
			rules := []tailcfg.FilterRule{rule, {}, rule, {}}
			want := linearRouteReduction(node, rules)
			// Capability destinations only match node addresses, never its routes.
			capRule := tailcfg.FilterRule{
				SrcIPs: []string{"*"},
				CapGrant: []tailcfg.CapGrant{
					{
						Dsts: []netip.Prefix{
							p("10.0.0.0/8"),
							p("2001:db8::/32"),
							p("100.64.0.0/10"),
							p("fd7a:115c:a1e0::/48"),
						},
						CapMap: tailcfg.PeerCapMap{"test-cap": {"true"}},
					},
				},
			}
			rules[3] = capRule
			capRule.CapGrant = slices.Clone(capRule.CapGrant)
			capRule.CapGrant[0].Dsts = []netip.Prefix{
				p("100.64.0.1/32"),
				p("fd7a:115c:a1e0::1/128"),
			}
			want = append(want, capRule)

			withoutRoutes := (&types.Node{IPv4: ap("100.64.0.1"), IPv6: ap("fd7a:115c:a1e0::1")}).View()
			wantWithoutRoutes := append(
				linearRouteReduction(withoutRoutes, rules[:3]),
				capRule,
			)
			before := must.Get(json.Marshal(rules))
			nodeBefore := must.Get(json.Marshal(node))
			red := policyutil.NewReducer(rules)

			var cold, primed policyutil.DstCache
			primed.Prime(rules)

			for range 2 {
				require.Equal(t, want, policyutil.ReduceFilterRules(node, rules))
				require.Equal(t, want, policyutil.NewReducer(rules).Reduce(node))
				require.Equal(t, want, red.Reduce(node))
				require.Equal(t, want, cold.Reduce(node, rules))
				require.Equal(t, want, primed.Reduce(node, rules))
			}

			retained := red.Reduce(node)
			require.Equal(t, wantWithoutRoutes, red.Reduce(withoutRoutes))

			// Concurrent callers share only immutable rules and parsed destinations.
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() {
					for range 3 {
						if !reflect.DeepEqual(want, red.Reduce(node)) ||
							!reflect.DeepEqual(
								wantWithoutRoutes,
								red.Reduce(withoutRoutes),
							) ||
							!reflect.DeepEqual(want, primed.Reduce(node, rules)) ||
							!reflect.DeepEqual(want, cold.Reduce(node, rules)) {
							t.Error("concurrent reduction differs from linear oracle")
							return
						}
					}
				})
			}

			wg.Wait()
			require.Equal(
				t,
				want,
				retained,
				"later reductions changed retained output",
			)
			require.Equal(
				t,
				before,
				must.Get(json.Marshal(rules)),
				"retained rules changed",
			)
			require.Equal(
				t,
				nodeBefore,
				must.Get(json.Marshal(node)),
				"retained node changed",
			)
		})
	}
}

func routerReductionRoutes(count int, mixed bool) []netip.Prefix {
	routes := make([]netip.Prefix, count)
	for i := range routes {
		if mixed && i%2 == 1 {
			routes[i] = netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/64", i*2))
		} else {
			routes[i] = netip.PrefixFrom(
				netip.AddrFrom4([4]byte{10, byte(i * 2 / 256), byte(i * 2 % 256), 0}),
				24,
			)
		}
	}

	return routes
}

func BenchmarkRouterReduction(b *testing.B) {
	for _, count := range []int{0, 1, 10, 100, 1000, 10000} {
		for _, destCount := range []int{1, 100, 1000} {
			for _, shape := range []string{"miss", "first-hit", "last-hit", "mixed"} {
				b.Run(
					fmt.Sprintf("routes=%d/dests=%d/%s", count, destCount, shape),
					func(b *testing.B) {
						routes := routerReductionRoutes(count, shape == "mixed")
						node := (&types.Node{
							IPv4: ap("100.64.0.1"), IPv6: ap("fd7a:115c:a1e0::1"),
							Hostinfo: &tailcfg.Hostinfo{RoutableIPs: routes}, ApprovedRoutes: routes,
						}).View()
						rules := []tailcfg.FilterRule{{SrcIPs: []string{"*"}}}

						for i := range destCount {
							ip := "172.16.0.1"

							if count > 0 {
								switch shape {
								case "first-hit":
									ip = routes[0].Addr().String()
								case "last-hit":
									ip = routes[count-1].Addr().String()
								case "mixed":
									if i%2 == 0 {
										ip = routes[(i/2)%count].Addr().String()
									}
								}
							}

							rules[0].DstPorts = append(
								rules[0].DstPorts,
								tailcfg.NetPortRange{IP: ip, Ports: tailcfg.PortRangeAny},
							)
						}

						red := policyutil.NewReducer(rules)

						want := 0
						if count > 0 && shape != "miss" {
							want = destCount
							if shape == "mixed" {
								want = (destCount + 1) / 2
							}
						}

						b.ReportAllocs()
						b.ResetTimer()

						for b.Loop() {
							got := red.Reduce(node)
							if want == 0 {
								if len(got) != 0 {
									b.Fatal("unrelated destination reached router")
								}
							} else if len(got) != 1 || len(got[0].DstPorts) != want {
								b.Fatal("reduced destination count differs")
							}
						}
					},
				)
			}
		}
	}
}

func TestRouterReductionEmptyAddresses(t *testing.T) {
	for _, routes := range [][]netip.Prefix{
		nil, {p("10.0.0.0/24")}, {p("::/0")}, {{}, p("10.0.0.0/24")}, {{}},
	} {
		node := (&types.Node{Hostinfo: &tailcfg.Hostinfo{RoutableIPs: routes}, ApprovedRoutes: routes}).View()
		rules := []tailcfg.FilterRule{
			{
				SrcIPs: []string{"*"},
				DstPorts: []tailcfg.NetPortRange{
					{IP: "*"}, {IP: "10.0.0.1"}, {IP: "2001:db8::1"}, {IP: "invalid"},
				},
			},
		}
		want := linearRouteReduction(node, rules)
		require.Equal(
			t,
			want,
			policyutil.ReduceFilterRules(node, rules),
			"routes %v",
			routes,
		)
		require.Equal(
			t,
			want,
			policyutil.NewReducer(rules).Reduce(node),
			"routes %v",
			routes,
		)

		var cache policyutil.DstCache
		require.Equal(t, want, cache.Reduce(node, rules), "routes %v", routes)
	}
}

func TestRouterReductionAllocsIndependentOfDests(t *testing.T) {
	routes := routerReductionRoutes(10, true)
	node := (&types.Node{IPv4: ap("100.64.0.1"), Hostinfo: &tailcfg.Hostinfo{RoutableIPs: routes}, ApprovedRoutes: routes}).View()
	allocs := func(count int) int {
		rules := []tailcfg.FilterRule{{SrcIPs: []string{"*"}}}
		for range count {
			rules[0].DstPorts = append(
				rules[0].DstPorts,
				tailcfg.NetPortRange{IP: "172.16.0.1"},
			)
		}

		return int(
			testing.AllocsPerRun(
				10,
				func() { policyutil.ReduceFilterRules(node, rules) },
			),
		)
	}
	require.Equal(
		t,
		allocs(10),
		allocs(1000),
		"router reduction must not allocate per destination",
	)
}

func BenchmarkRouterReductionRouteShapes(b *testing.B) {
	for _, shape := range []string{"adjacent", "overlapping", "partial", "v4-exit", "v6-exit", "dual-exit"} {
		for _, destCount := range []int{1, 1000} {
			b.Run(fmt.Sprintf("%s/dests=%d", shape, destCount), func(b *testing.B) {
				routes := routerReductionRoutes(1000, true)
				if shape == "adjacent" {
					for i := range routes {
						routes[i] = netip.PrefixFrom(
							netip.AddrFrom4([4]byte{10, byte(i / 256), byte(i % 256), 0}),
							24,
						)
					}
				}

				if shape == "overlapping" {
					routes = append(routes, p("10.0.0.0/8"), p("2001:db8::/32"))
				}

				switch shape {
				case "v4-exit":
					routes = append(routes, p("0.0.0.0/0"))
				case "v6-exit":
					routes = append(routes, p("::/0"))
				case "dual-exit":
					routes = append(routes, tsaddr.ExitRoutes()...)
				}

				approved := routes
				if shape == "partial" {
					approved = routes[:len(routes)/2]
				}

				node := (&types.Node{
					IPv4: ap("100.64.0.1"), Hostinfo: &tailcfg.Hostinfo{RoutableIPs: routes}, ApprovedRoutes: approved,
				}).View()
				rules := []tailcfg.FilterRule{{SrcIPs: []string{"*"}}}

				dests := []string{
					"10.0.0.1",
					"10.7.204.1",
					"172.16.0.1",
					"2001:db8:7ce::1",
					"2001:db9::1",
				}
				for i := range destCount {
					rules[0].DstPorts = append(
						rules[0].DstPorts,
						tailcfg.NetPortRange{
							IP:    dests[i%len(dests)],
							Ports: tailcfg.PortRangeAny,
						},
					)
				}

				red := policyutil.NewReducer(rules)
				want := linearRouteReduction(node, rules)
				require.Equal(b, want, red.Reduce(node))
				b.ReportAllocs()
				b.ResetTimer()

				for b.Loop() {
					got := red.Reduce(node)
					if len(got) != len(want) ||
						(len(want) > 0 && len(got[0].DstPorts) != len(want[0].DstPorts)) {
						b.Fatal("reduced destination count differs")
					}
				}
			})
		}
	}
}
