package policymodel

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"go4.org/mem"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// Topology is the users and nodes a policy is compiled against.
type Topology struct {
	// Users and Nodes are in ID order.
	Users []User
	Nodes []Node

	// NextID and NextUserID are the IDs the next node and the next user
	// take. Neither is ever handed out twice: both columns autoincrement.
	NextID     types.NodeID
	NextUserID uint
}

// User is a user as a policy's tokens resolve it.
type User struct {
	ID          uint
	Name, Email string
	// DisplayName is the name profiles show, "" for none: set at creation
	// or later, through the API or an identity provider's name claim.
	DisplayName string
	// Provider is the provider identifier of a user who logged in through
	// OIDC, and "" for one created through the API. API users' names are
	// unique among themselves; OIDC users' names and e-mails are whatever
	// the identity provider says.
	Provider string
}

// OIDC reports whether u logged in through an identity provider.
func (u User) OIDC() bool { return u.Provider != "" }

// Node is a node as the policy and its client see it.
type Node struct {
	ID types.NodeID
	// User owns an untagged node; a tagged node has none, as headscale
	// clears it on every path that tags a node.
	User uint
	// Tags holds indices into Tags; a node with tags is owned by them.
	Tags []int

	// V4 and V6 are the node's addresses; the zero Addr is none.
	V4, V6 netip.Addr

	// Announced and Approved hold indices into Prefixes, sorted: what the
	// node advertises and what is approved for it, apart. AutoApproved
	// holds the approved routes the policy's auto-approvers approved,
	// which go again when the node withdraws them.
	Announced, Approved, AutoApproved []int
	// Undecided holds the announced routes the auto-approvers approved
	// while the device waited for approval, until a report, a tag write
	// or an admin's approvals take them up again: main approves them
	// then, graph does not, and nothing documents which is right, so no
	// judge reads them.
	// TODO(kradalby): approval/auto-approve-waiting: decide, then drop.
	Undecided []int

	Client           Client
	Expired, Offline bool
	// Pending is a device that waits for an administrator's approval: it
	// is registered but not part of the tailnet (docs/ref/registration.md,
	// "Device approval").
	Pending bool
	// Device is the node whose device n is another profile of, one login
	// of another user on the same machine; zero for a device of its own.
	// The profiles of a device share its approval.
	Device types.NodeID
	// Deadline is when the node's key expires on the clock; zero is never.
	// Expired says the sweep or a write applied it.
	Deadline time.Time
}

// Due reports whether n's key passed its deadline at now and nothing has
// applied it yet.
func (n Node) Due(now time.Time) bool {
	return !n.Expired && !n.Deadline.IsZero() && now.After(n.Deadline)
}

// Client is what a node's client reports of itself.
type Client uint8

const (
	// Official is the current Tailscale client.
	Official Client = iota
	// Unknown reports no versions.
	Unknown
	// TailscaleRS is tailscale-rs, which parses capability sources but
	// looks none up.
	TailscaleRS
	// AppConnector is the official client running as an app connector.
	AppConnector
)

const numClients = int(AppConnector) + 1

func (c Client) String() string {
	return [...]string{"official", "unknown-client", "tailscale-rs", "app-connector"}[c]
}

// Unheld are the prefixes some node holds undecided ([Node.Undecided]):
// whether and where they are served, no judge says.
func (t Topology) Unheld() map[netip.Prefix]bool {
	out := map[netip.Prefix]bool{}

	for _, n := range t.Nodes {
		for _, r := range n.Undecided {
			out[Prefixes[r]] = true
		}
	}

	return out
}

// Tagged reports whether tags own n.
func (n Node) Tagged() bool { return len(n.Tags) > 0 }

// Machine is the device n runs on, named by its first profile's ID.
func (n Node) Machine() types.NodeID {
	if n.Device != 0 {
		return n.Device
	}

	return n.ID
}

// Addrs is n's addresses, IPv4 first.
func (n Node) Addrs() []netip.Addr {
	var out []netip.Addr

	for _, a := range []netip.Addr{n.V4, n.V6} {
		if a.IsValid() {
			out = append(out, a)
		}
	}

	return out
}

// Addr is n's address in family 4 or 6.
func (n Node) Addr(family int) netip.Addr {
	if family == 4 {
		return n.V4
	}

	return n.V6
}

func setAddr(n *Node, family int, a netip.Addr) {
	if family == 4 {
		n.V4 = a
	} else {
		n.V6 = a
	}
}

// Exit reports whether n is an exit node: an exit route announced and
// approved.
func (n Node) Exit() bool {
	for _, r := range []int{exit4, exit6} {
		if slices.Contains(n.Announced, r) && slices.Contains(n.Approved, r) {
			return true
		}
	}

	return false
}

// Node returns the node with id.
func (t Topology) Node(id types.NodeID) (Node, bool) {
	i, ok := slices.BinarySearchFunc(
		t.Nodes,
		id,
		func(n Node, id types.NodeID) int { return cmp.Compare(n.ID, id) },
	)
	if !ok {
		return Node{}, false
	}

	return t.Nodes[i], true
}

// User returns the user with id.
func (t Topology) User(id uint) (User, bool) {
	i := slices.IndexFunc(t.Users, func(u User) bool { return u.ID == id })
	if i < 0 {
		return User{}, false
	}

	return t.Users[i], true
}

// nextID is the ID a plain join takes.
func (t Topology) nextID() types.NodeID {
	next := t.NextID
	if len(t.Nodes) > 0 {
		next = max(next, t.Nodes[len(t.Nodes)-1].ID+1)
	}

	return max(next, 1)
}

// nextUserID is the ID the next user takes.
func (t Topology) nextUserID() uint {
	next := t.NextUserID
	if len(t.Users) > 0 {
		next = max(next, t.Users[len(t.Users)-1].ID+1)
	}

	return max(next, 1)
}

// officialHostinfo is what a current Tailscale client reports of itself:
// built with Go, a release headscale serves.
func officialHostinfo(hi *tailcfg.Hostinfo) {
	hi.GoVersion, hi.IPNVersion = "go1.27.3", "1.94.1-t0123456789ab-g0123456789ab"

	// What its peers are served of its host: an OS, its SSH host keys,
	// and its services, one announcing the DNS proxy that a peer's entry
	// leaves out ([types.PeerHostinfo]).
	hi.OS = "linux"
	hi.SSH_HostKeys = []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILdBfhO0SK09YQ"}
	hi.Services = append(
		hi.Services,
		tailcfg.Service{Proto: "peerapi", Port: 1},
		tailcfg.Service{Proto: tailcfg.PeerAPIDNS, Port: 1},
	)
}

// HostMove is what a client's report changes of its host, part by part:
// 0 leaves a part as it is, any other value reports that part anew. Peers
// are served the hostname, OS, services and SSH host keys; the OS
// version only the node itself.
type HostMove struct{ Hostname, OS, OSVersion, Services, SSHKeys int }

// hostParts is how many parts a HostMove moves, and how many values each
// part takes.
const hostParts, hostValues = 5, 3

// HostMoves draws a move of one part alone or of any parts together;
// shrunk, the hostname alone.
var HostMoves = rapid.Custom(func(t *rapid.T) HostMove {
	var v [hostParts]int

	if rapid.Bool().Draw(t, "together") {
		for i := range v {
			v[i] = rapid.IntRange(0, hostValues).Draw(t, "host part")
		}
	} else {
		v[index(t, hostParts, "host part")] = rapid.IntRange(1, hostValues).
			Draw(t, "host value")
	}

	if v == [hostParts]int{} {
		v[0] = 1
	}

	return HostMove{v[0], v[1], v[2], v[3], v[4]}
})

// Apply reports m in hi, the host of node id.
func (m HostMove) Apply(hi *tailcfg.Hostinfo, id types.NodeID) {
	if m.Hostname > 0 {
		hi.Hostname = fmt.Sprintf("h%d-%d", id, m.Hostname-1)
	}

	if m.OS > 0 {
		hi.OS = [...]string{"windows", "macOS", "linux"}[m.OS-1]
	}

	if m.OSVersion > 0 {
		hi.OSVersion = fmt.Sprintf("%d.0", m.OSVersion)
	}

	// The PeerAPI port moves, or its description, or it goes; the DNS
	// proxy stays, as a client runs it whatever its PeerAPI does.
	if m.Services > 0 {
		hi.Services = []tailcfg.Service{{Proto: tailcfg.PeerAPIDNS, Port: 1}}

		switch m.Services {
		case 1:
			hi.Services = append(
				hi.Services,
				tailcfg.Service{Proto: tailcfg.PeerAPI4, Port: 2},
			)
		case 2:
			hi.Services = append(
				hi.Services,
				tailcfg.Service{Proto: tailcfg.PeerAPI4, Port: 1, Description: "peerapi"},
			)
		}
	}

	// A key rotated, or the host's SSH server gone.
	if m.SSHKeys > 0 {
		hi.SSH_HostKeys = nil
		if m.SSHKeys < hostValues {
			hi.SSH_HostKeys = []string{
				fmt.Sprintf("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK%d", m.SSHKeys),
			}
		}
	}
}

func (m HostMove) String() string {
	var parts []string

	for _, p := range []struct {
		name string
		v    int
	}{{"hostname", m.Hostname}, {"OS", m.OS}, {"OS version", m.OSVersion}, {"services", m.Services}, {"SSH keys", m.SSHKeys}} {
		if p.v > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", p.name, p.v))
		}
	}

	return strings.Join(parts, " ")
}

// expiredAt is when expired nodes expired: a fixed time in the past, so
// building twice gives the same nodes.
var expiredAt = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

// Build returns t's users and nodes as headscale holds them; each node's
// User points into the users returned. Keys derive from the node ID, so
// building twice gives equal values.
func (t Topology) Build() (types.Users, types.Nodes) {
	users := make(types.Users, len(t.Users))
	for i, u := range t.Users {
		users[i] = types.User{Name: u.Name, Email: u.Email, DisplayName: u.DisplayName}
		users[i].ID = u.ID

		if u.OIDC() {
			users[i].Provider = "oidc"
			users[i].ProviderIdentifier.String, users[i].ProviderIdentifier.Valid = u.Provider, true
		}
	}

	nodes := make(types.Nodes, len(t.Nodes))
	for i, n := range t.Nodes {
		nodes[i] = n.build(users)
	}

	return users, nodes
}

// BuildNode is n as headscale holds it beside t's users, its User
// pointing into them, whether t holds n or not.
func (t Topology) BuildNode(n Node) *types.Node {
	users, _ := Topology{Users: t.Users}.Build()

	return n.build(users)
}

func (n Node) build(users types.Users) *types.Node {
	name := fmt.Sprintf("n%d", n.ID)

	tn := &types.Node{
		Approved:   !n.Pending,
		ID:         n.ID,
		MachineKey: key.MachinePublicFromRaw32(mem.B(rawKey(1, n.Machine()))),
		NodeKey:    key.NodePublicFromRaw32(mem.B(rawKey(2, n.ID))),
		DiscoKey:   key.DiscoPublicFromRaw32(mem.B(rawKey(3, n.ID))),
		Hostname:   name,
		GivenName:  name,
		Hostinfo:   &tailcfg.Hostinfo{Hostname: name},
		IsOnline:   new(!n.Offline),
	}

	for _, tag := range n.Tags {
		tn.Tags = append(tn.Tags, Tags[tag])
	}

	slices.Sort(tn.Tags)

	if n.User != 0 {
		i := slices.IndexFunc(users, func(u types.User) bool { return u.ID == n.User })
		if i >= 0 {
			tn.User, tn.UserID = &users[i], new(users[i].ID)
		}
	}

	if n.V4.IsValid() {
		tn.IPv4 = new(n.V4)
	}

	if n.V6.IsValid() {
		tn.IPv6 = new(n.V6)
	}

	for _, r := range n.Announced {
		tn.Hostinfo.RoutableIPs = append(tn.Hostinfo.RoutableIPs, Prefixes[r])
	}

	for _, r := range n.Approved {
		tn.ApprovedRoutes = append(tn.ApprovedRoutes, Prefixes[r])
	}

	for _, r := range n.AutoApproved {
		tn.AutoApprovedRoutes = append(tn.AutoApprovedRoutes, Prefixes[r])
	}

	switch n.Client {
	case Official:
		officialHostinfo(tn.Hostinfo)
	case Unknown:
	case TailscaleRS:
		tn.Hostinfo.App = "tailscale-rs"
		tn.Hostinfo.IPNVersion = "1.94.1"
	case AppConnector:
		officialHostinfo(tn.Hostinfo)
		tn.Hostinfo.AppConnector.Set(true)
	}

	if at, ok := n.KeyExpiry(); ok {
		tn.Expiry = new(at)
	}

	return tn
}

// KeyExpiry is when n's key expires, as headscale stores it and maps
// carry it: its deadline, or the fixed past instant of a key expired
// with none; false when it never expires.
func (n Node) KeyExpiry() (time.Time, bool) {
	switch {
	case !n.Deadline.IsZero():
		return n.Deadline, true
	case n.Expired:
		return expiredAt, true
	}

	return time.Time{}, false
}

func rawKey(kind byte, id types.NodeID) []byte {
	b := make([]byte, 32)
	b[0] = kind
	binary.BigEndian.PutUint64(b[24:], uint64(id))

	return b
}

func (u User) String() string {
	s := fmt.Sprintf("u%d %s", u.ID, u.Name)
	if u.Email != "" {
		s += " <" + u.Email + ">"
	}

	if u.DisplayName != "" {
		s += fmt.Sprintf(" display=%q", u.DisplayName)
	}

	if u.OIDC() {
		s += " oidc=" + u.Provider
	}

	return s
}

// String is n as a row of the node table: only what differs from a plain
// node is shown, apart from the owner and addresses.
func (n Node) String() string {
	var b strings.Builder

	fmt.Fprintf(&b, "n%d", n.ID)

	if n.Tagged() {
		tags := make([]string, len(n.Tags))
		for i, t := range n.Tags {
			tags[i] = Tags[t]
		}

		fmt.Fprintf(&b, " tags=[%s]", strings.Join(tags, " "))
	} else {
		fmt.Fprintf(&b, " u%d", n.User)
	}

	addr := func(a netip.Addr) string {
		if a.IsValid() {
			return a.String()
		}

		return "-"
	}

	fmt.Fprintf(&b, " %s %s", addr(n.V4), addr(n.V6))

	if len(n.Announced) > 0 {
		fmt.Fprintf(&b, " announces=[%s]", strings.Join(routeStrings(n.Announced), " "))
	}

	if len(n.Approved) > 0 {
		fmt.Fprintf(&b, " approved=[%s]", strings.Join(routeStrings(n.Approved), " "))
	}

	if len(n.AutoApproved) > 0 {
		fmt.Fprintf(&b, " auto=[%s]", strings.Join(routeStrings(n.AutoApproved), " "))
	}

	if len(n.Undecided) > 0 {
		fmt.Fprintf(&b, " undecided=[%s]", strings.Join(routeStrings(n.Undecided), " "))
	}

	if n.Client != Official {
		b.WriteString(" " + n.Client.String())
	}

	if n.Expired {
		b.WriteString(" expired")
	}

	if !n.Deadline.IsZero() {
		b.WriteString(" deadline=" + n.Deadline.Format(time.TimeOnly))
	}

	if n.Offline {
		b.WriteString(" offline")
	}

	if n.Pending {
		b.WriteString(" pending")
	}

	if n.Device != 0 {
		fmt.Fprintf(&b, " device=n%d", n.Device)
	}

	return b.String()
}

// GoString prints t as a user and a node table.
func (t Topology) GoString() string {
	var b strings.Builder

	b.WriteString("users:\n")

	for _, u := range t.Users {
		b.WriteString("  " + u.String() + "\n")
	}

	b.WriteString("nodes:\n")

	for _, n := range t.Nodes {
		b.WriteString("  " + n.String() + "\n")
	}

	return b.String()
}
