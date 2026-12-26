// The tests and sshTests blocks of a policy: entries drawn for a world, the
// document that holds them with the place of each, and what each assertion
// gets, by the reference: tests from the client's own packet filter over
// its rules, which the hosted service was seen to answer alike
// (saas-policy-tests.json), sshTests from [Ref.SSH].

package policymodel

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/juanfont/headscale/hscontrol/types"
	"go4.org/netipx"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/filter"
)

// PolicyTest is an entry of tests; SSHTest one of sshTests.
type (
	PolicyTest struct {
		Src, Proto   string
		Accept, Deny []TestDst
	}
	SSHTest struct {
		Src                 string
		Dst                 []string
		Accept, Deny, Check []string
	}
	// TestDst is a destination of a tests entry.
	TestDst struct {
		Host string
		Port string
	}
)

func (d TestDst) String() string {
	if strings.Contains(d.Host, ":") && netipAddr(d.Host).IsValid() {
		return "[" + d.Host + "]:" + d.Port
	}

	return d.Host + ":" + d.Port
}

// PolicyTests are the two blocks of a document.
type PolicyTests struct {
	Tests []PolicyTest
	SSH   []SSHTest
	// Margins are what stands before each entry on its line.
	Margins []string
}

// Place is a line and a column of a text, from 1, the column in bytes.
type Place struct{ Line, Column int }

// Document is doc, a document of [Policy.HuJSON], with the two blocks at its
// end, and where each entry starts, by kind and index.
func (pt PolicyTests) Document(doc []byte) ([]byte, map[string][]Place) {
	out := bytes.NewBuffer(bytes.TrimSuffix(bytes.TrimSpace(doc), []byte("}")))
	places := map[string][]Place{}
	n := 0

	block := func(kind, name string, entries []string) {
		if len(entries) == 0 {
			return
		}

		// A document always has a section before the first block, but the
		// one that allows everything.
		if t := bytes.TrimSpace(out.Bytes()); t[len(t)-1] != '{' {
			out.WriteString("  ,")
		}

		out.WriteString(quote(name) + ": [\n")

		for i, e := range entries {
			margin := pt.Margins[n%len(pt.Margins)]
			n++

			places[kind] = append(
				places[kind],
				Place{
					Line:   1 + bytes.Count(out.Bytes(), []byte("\n")),
					Column: 1 + len(margin),
				},
			)
			out.WriteString(margin + e)

			if i < len(entries)-1 {
				out.WriteByte(',')
			}

			out.WriteByte('\n')
		}

		out.WriteString("  ]\n")
	}

	tests, ssh := make([]string, 0, len(pt.Tests)), make([]string, 0, len(pt.SSH))

	list := func(ms []member, key string, l []string) []member {
		if len(l) == 0 {
			return ms
		}

		return append(ms, member{key, strs(l)})
	}

	for _, e := range pt.Tests {
		ms := []member{{"src", quote(e.Src)}}
		if e.Proto != "" {
			ms = append(ms, member{"proto", quote(e.Proto)})
		}

		tests = append(
			tests,
			object(
				list(
					list(ms, "accept", dstStrings(e.Accept)),
					"deny",
					dstStrings(e.Deny),
				)...),
		)
	}

	for _, e := range pt.SSH {
		ms := []member{{"src", quote(e.Src)}, {"dst", strs(e.Dst)}}
		ssh = append(
			ssh,
			object(
				list(
					list(list(ms, "accept", e.Accept), "deny", e.Deny),
					"check",
					e.Check,
				)...),
		)
	}

	block("acl", "tests", tests)
	block("ssh", "sshTests", ssh)
	out.WriteString("}\n")

	return out.Bytes(), places
}

func dstStrings(dsts []TestDst) []string {
	out := make([]string, len(dsts))
	for i, d := range dsts {
		out[i] = d.String()
	}

	return out
}

func netipAddr(s string) netip.Addr {
	a, _ := netip.ParseAddr(s)

	return a
}

// rangeName is a source or destination of more than one address.
const rangeName = "10.0.0.0/24"

// Pools of the test draws. The ports are each edge of [Ports] and one past
// it. A protocol by number is one by name too.
var (
	testPorts   = []string{"22", "80", "443", "444", "79", "1", "2", "65535", "0", "300"}
	testProtos  = []string{"tcp", "udp", "sctp", "icmp", "ipv6-icmp", "gre", "6", "17"}
	testLogins  = []string{"root", "alice", "bob", "carol", "nobody"}
	testMargins = []string{"    ", "\t", "    /* é */ ", ""}
	// testAddrs are addresses rule prefixes hold, their edges and one past
	// them, and some no rule names; the first ones may be nodes'.
	testAddrs = []string{
		"100.64.0.1",
		"100.64.0.2",
		"100.64.0.3",
		"100.64.0.4",
		"fd7a:115c:a1e0::1",
		"fd7a:115c:a1e0::2",
		"10.0.0.0",
		"10.0.0.255",
		"10.0.1.0",
		"10.1.0.0",
		"8.8.8.8",
		"100.127.0.9",
		"fd00:1::7",
		"2001:4860::8",
		"192.0.2.1",
	}
	// manyNames are what names more than one thing, which neither side of a
	// test may (saas-policy-tests.json, policytest-src-wildcard-*,
	// policytest-src-cidr-*, sshtest-src-cidr24-deny).
	manyNames = []string{
		"*",
		Sel{Kind: SelMember}.String(),
		Sel{Kind: SelTagged}.String(),
		Sel{Kind: SelDangerAll}.String(),
		selfSel,
		internetSel,
		UserRefs[domainRef],
		rangeName,
	}
	badPorts = []string{"*", "80-443", "22,443", "65536", "-1", "ssh"}
)

// DrawPolicyTests draws tests for w, whose names are mostly ones w's rules
// and nodes have, so that rules and tests meet, and at times ssh rules for
// w. It returns w with those, and every tag a test names defined.
func DrawPolicyTests(t *rapid.T, w World) (World, PolicyTests) {
	w = w.clone()

	ssh := chance(t, 2, "more-ssh")
	twin := chance(t, 3, "ssh-twin")
	rules := sshRules(w.sw).Draw(t, "ssh")

	// A copy of a rule with the other action, where a check may stand: a
	// tagged source cannot be checked.
	if twin {
		r := rules[0]
		r.Check, r.Period = !r.Check, 0

		if !slices.ContainsFunc(
			r.Src,
			func(s Sel) bool { return s.Kind == SelTag || s.Kind == SelTagged },
		) {
			rules = append(rules, r)
		}
	}

	if ssh {
		w.Policy.SSH = append(w.Policy.SSH, rules...)
		w = settle(w)
	}

	p, names := w.Policy, testNamesOf(w)
	atoms := names.atoms

	var srcs, dsts, sshSrcs, sshDsts []string

	for _, r := range slices.Concat(p.ACLs, p.Grants) {
		for _, s := range r.Src {
			srcs = append(srcs, atoms(s)...)
		}

		for _, d := range r.Dst {
			dsts = append(dsts, atoms(d.Sel)...)
		}
	}

	for _, r := range p.SSH {
		for _, s := range r.Src {
			sshSrcs = append(sshSrcs, atoms(s)...)
		}

		for _, d := range r.Dst {
			sshDsts = append(sshDsts, atoms(d)...)
		}
	}

	name := func(named []string) string {
		n := names.draw(t, named)
		if i := slices.Index(Tags, n); i >= 0 {
			w.Policy.Defined[i] = true
		}

		return n
	}

	dstGen := rapid.Custom(
		func(t *rapid.T) TestDst { return TestDst{Port: pick(t, testPorts, "port")} },
	)
	drawDsts := func(label string, least int) []TestDst {
		out := rapid.SliceOfN(dstGen, least, 2).Draw(t, label)
		for i := range out {
			out[i].Host = name(dsts)
		}

		if chance(t, 6, "repeated") && len(out) > 0 {
			out = append(out, out[0])
		}

		return out
	}

	var pt PolicyTests

	for range rapid.IntRange(0, 3).Draw(t, "tests") {
		e := PolicyTest{Src: name(srcs)}

		if chance(t, 2, "proto") {
			e.Proto = pick(t, testProtos, "proto")
		}

		e.Accept = drawDsts("accept", 0)
		e.Deny = drawDsts("deny", max(0, 1-len(e.Accept)))
		pt.Tests = append(pt.Tests, e)
	}

	logins := func(label string, least int) []string {
		return rapid.SliceOfN(rapid.SampledFrom(testLogins), least, 2).Draw(t, label)
	}

	for range rapid.IntRange(0, 3).Draw(t, "sshTests") {
		e := SSHTest{Src: name(sshSrcs)}

		for range rapid.IntRange(1, 2).Draw(t, "dst") {
			e.Dst = append(e.Dst, name(sshDsts))
		}

		e.Accept, e.Deny = logins("accept", 0), logins("deny", 0)
		e.Check = logins("check", max(0, 1-len(e.Accept)-len(e.Deny)))
		pt.SSH = append(pt.SSH, e)
	}

	pt.Margins = rapid.SliceOfN(rapid.SampledFrom(testMargins), 1, 3).Draw(t, "margins")

	return w, pt
}

// testNames are the names a test of a world may use.
type testNames struct {
	v *View
	// groups and hosts are the defined ones, hosts those of one address.
	groups, hosts []string
}

func testNamesOf(w World) testNames {
	p := w.Policy
	n := testNames{v: NewView(w)}
	ns := p.referenced()

	for h := range numHosts {
		if pfx := Prefixes[p.HostPrefix(h)]; ns.hosts[h] && pfx.IsSingleIP() {
			n.hosts = append(n.hosts, Hosts[h])
		}
	}

	for g := range numGroups {
		if ns.groups[g] || len(p.Groups[g]) > 0 {
			n.groups = append(n.groups, Groups[g])
		}
	}

	return n
}

// atoms are the names of one thing that s meets: itself, and each user,
// group and tag with a node s names.
func (tn testNames) atoms(s Sel) []string {
	var out []string

	switch s.Kind { //nolint:exhaustive // the rest name many
	case SelGroup, SelTag:
		out = append(out, s.String())
	case SelUser:
		if s.I != domainRef {
			out = append(out, s.String())
		}
	case SelPrefix:
		out = append(out, Prefixes[s.I].Addr().String())
	case SelHost:
		if slices.Contains(tn.hosts, Hosts[s.I]) {
			out = append(out, Hosts[s.I])
		}

		out = append(out, Prefixes[tn.v.World.Policy.HostPrefix(s.I)].Addr().String())
	case SelInternet:
		out = append(out, "8.8.8.8")
	case SelSelf:
		s = Sel{Kind: SelMember}
	}

	var named []Sel

	for i := range UserRefs {
		if i != domainRef {
			named = append(named, Sel{Kind: SelUser, I: i})
		}
	}

	for i, g := range Groups {
		if slices.Contains(tn.groups, g) {
			named = append(named, Sel{Kind: SelGroup, I: i})
		}
	}

	for i := range Tags {
		named = append(named, Sel{Kind: SelTag, I: i})
	}

	for _, name := range named {
		if slices.ContainsFunc(
			tn.v.MembersOf(name),
			func(n Node) bool { return tn.v.names(s, n) },
		) &&
			!slices.Contains(out, name.String()) {
			out = append(out, name.String())
		}
	}

	return out
}

// draw draws a name, mostly one of named.
func (tn testNames) draw(t *rapid.T, named []string) string {
	fresh := chance(t, 4, "fresh")
	at := rapid.IntRange(0, anyOf).Draw(t, "which")
	kind := index(t, 5, "kind")
	i := rapid.IntRange(0, anyOf).Draw(t, "name")

	if !fresh && len(named) > 0 {
		return named[at%len(named)]
	}

	users := []int{0, 1, 2, 3, providerRef}

	switch {
	case kind == 1:
		return Tags[i%numTags]
	case kind == 2 && len(tn.groups) > 0:
		return tn.groups[i%len(tn.groups)]
	case kind == 3:
		return testAddrs[i%len(testAddrs)]
	case kind == 4 && len(tn.hosts) > 0:
		return tn.hosts[i%len(tn.hosts)]
	}

	return UserRefs[users[i%len(users)]]
}

// Misshape draws a change to one entry of pt that the hosted service
// refuses whatever the policy, and names the entry; the kind is "" when pt
// has none. It reports whether headscale refuses the policy before its
// tests, at boot too. Those are the forms it always did: a stored policy with
// any other loads, and only running its tests refuses the entry.
func (pt PolicyTests) Misshape(t *rapid.T) (PolicyTests, string, int, bool) {
	at := rapid.IntRange(0, anyOf).Draw(t, "entry")
	how := index(t, 4, "defect")
	many := pick(t, manyNames, "many")
	port := pick(t, badPorts, "bad-port")

	if len(pt.Tests)+len(pt.SSH) == 0 {
		return pt, "", 0, false
	}

	at %= len(pt.Tests) + len(pt.SSH)
	pt.Tests, pt.SSH = slices.Clone(pt.Tests), slices.Clone(pt.SSH)

	if at < len(pt.Tests) {
		e := &pt.Tests[at]

		switch how {
		case 0:
			e.Src = many
		case 1:
			e.Deny = append(slices.Clone(e.Deny), TestDst{Host: many, Port: "22"})
		case 2:
			e.Accept = append(
				slices.Clone(e.Accept),
				TestDst{Host: "100.64.0.1", Port: port},
			)
		default:
			e.Accept, e.Deny = nil, nil
		}

		return pt, "acl", at, how > 1 ||
			how == 1 && (many == rangeName || many == internetSel)
	}

	at -= len(pt.Tests)
	e := &pt.SSH[at]

	switch how {
	case 0:
		e.Src = many
	case 1:
		e.Dst = append(slices.Clone(e.Dst), many)
	case 2:
		e.Dst = nil
	default:
		e.Accept, e.Deny, e.Check = nil, nil, nil
	}

	return pt, "ssh", at, how == 2 || how < 2 && many == rangeName ||
		how == 1 && (many == internetSel || many == Sel{Kind: SelMember}.String())
}

// The results of an assertion.
const (
	TestAccept = "accept"
	TestDeny   = "deny"
	TestCheck  = "check"
)

// Assertion is one thing a test entry asserts and what the reference makes
// of it.
type Assertion struct {
	// Kind is acl or ssh, Index the entry's place in its list.
	Kind           string
	Index          int
	Src, Dst, User string
	Want           string
	// Got is each result a pair of its devices gets, sorted: more than one
	// where they differ.
	Got []string
	// Untestable is an entry headscale has nothing to test with: its names
	// have no address among the nodes (DECISIONS.md, "Empty tags use live
	// inventory"), a name stands for many, or it asserts nothing.
	Untestable bool
	// InPart is an assertion whose devices do not all get the same.
	InPart bool
	// Open says why neither the documentation nor a capture decides whether
	// it holds, "" where one does (PBT.md).
	Open string
}

// Fails reports whether a does not hold.
func (a Assertion) Fails() bool { return !slices.Equal(a.Got, []string{a.Want}) }

func (a Assertion) String() string {
	return fmt.Sprintf(
		"%s[%d] %s/%s -> %s: want %s, got %v (untestable %t, open %q)",
		a.Kind,
		a.Index,
		a.Src,
		a.User,
		a.Dst,
		a.Want,
		a.Got,
		a.Untestable,
		a.Open,
	)
}

// Assert is every assertion of pt against r, in order.
func (r *Ref) Assert(pt PolicyTests) []Assertion {
	var out []Assertion

	all, noSelf := r.anywhere(true), r.anywhere(false)

	for i, e := range pt.Tests {
		for _, l := range []struct {
			want string
			dsts []TestDst
		}{{TestAccept, e.Accept}, {TestDeny, e.Deny}} {
			for _, d := range l.dsts {
				a := Assertion{
					Kind:  "acl",
					Index: i,
					Src:   e.Src,
					Dst:   d.String(),
					Want:  l.want,
				}
				srcs, dsts := r.testDevices(e.Src), r.testDevices(d.Host)
				a.Untestable = len(srcs) == 0 || len(dsts) == 0

				if !a.Untestable {
					a = a.judged(all, noSelf, srcs, dsts, e.Proto, d.Port)
				}

				out = append(out, a)
			}
		}
	}

	for i, e := range pt.SSH {
		srcs := r.testDevices(e.Src)

		many := slices.ContainsFunc(
			append([]string{e.Src}, e.Dst...),
			func(n string) bool { return slices.Contains(manyNames, n) },
		)

		if len(e.Accept)+len(e.Deny)+len(e.Check) == 0 {
			out = append(
				out,
				Assertion{
					Kind:       "ssh",
					Index:      i,
					Src:        e.Src,
					Want:       TestAccept,
					Untestable: true,
				},
			)
		}

		for _, l := range []struct {
			want   string
			logins []string
		}{{TestAccept, e.Accept}, {TestDeny, e.Deny}, {TestCheck, e.Check}} {
			for _, login := range l.logins {
				for _, d := range e.Dst {
					a := Assertion{
						Kind:       "ssh",
						Index:      i,
						Src:        e.Src,
						Dst:        d,
						User:       login,
						Want:       l.want,
						Untestable: many || len(srcs) == 0,
					}
					if !a.Untestable {
						a.Got = r.sshGot(srcs, r.testDevices(d), login)
						a.InPart = len(a.Got) > 1

						// The service tests a group as one device, which a
						// deny holds of where a rule names a member alone.
						if l.want == TestDeny && len(a.Got) > 1 &&
							slices.Contains(a.Got, TestDeny) {
							a.Open = "deny-in-part"
						}
					}

					out = append(out, a)
				}
			}
		}
	}

	return out
}

// Holding is pt with only the assertions that want, what [Ref.Assert] made of
// it, decides and holds: a policy with those alone is accepted.
func (pt PolicyTests) Holding(want []Assertion) PolicyTests {
	out := PolicyTests{Margins: pt.Margins}
	next := func() bool {
		a := want[0]
		want = want[1:]

		return !a.Untestable && a.Open == "" && !a.Fails()
	}

	for _, e := range pt.Tests {
		e.Accept = slices.DeleteFunc(
			slices.Clone(e.Accept),
			func(TestDst) bool { return !next() },
		)
		e.Deny = slices.DeleteFunc(
			slices.Clone(e.Deny),
			func(TestDst) bool { return !next() },
		)

		if len(e.Accept)+len(e.Deny) > 0 {
			out.Tests = append(out.Tests, e)
		}
	}

	for _, e := range pt.SSH {
		if len(e.Accept)+len(e.Deny)+len(e.Check) == 0 {
			next()
		}

		// A login holds where it does for each destination.
		fails := func(string) bool {
			all := true
			for range e.Dst {
				all = next() && all
			}

			return !all
		}

		e.Accept = slices.DeleteFunc(slices.Clone(e.Accept), fails)
		e.Deny = slices.DeleteFunc(slices.Clone(e.Deny), fails)
		e.Check = slices.DeleteFunc(slices.Clone(e.Check), fails)

		if len(e.Accept)+len(e.Deny)+len(e.Check) > 0 {
			out.SSH = append(out.SSH, e)
		}
	}

	return out
}

// testDevice is a device a test speaks of: a node, or an address of no node.
type testDevice struct {
	addrs []netip.Addr
	node  types.NodeID
}

// testDevices are the devices name stands for: the nodes of a user, group
// or tag, or the one address of a host or an address.
func (r *Ref) testDevices(name string) []testDevice {
	var out []testDevice

	if slices.Contains(manyNames, name) {
		return nil
	}

	if identity(name) {
		for _, n := range r.nodes {
			if r.member(n, name) && len(n.Addrs) > 0 {
				out = append(out, testDevice{addrs: n.Addrs, node: n.ID})
			}
		}

		return out
	}

	a := netipAddr(name)
	if p, ok := r.doc.Hosts[name]; ok {
		a = p.Addr()
	}

	if !a.IsValid() {
		return nil
	}

	d := testDevice{addrs: []netip.Addr{a}}

	for _, n := range r.nodes {
		if slices.Contains(n.Addrs, a) {
			d.node = n.ID
		}
	}

	return []testDevice{d}
}

// anywhere is the client's filter over every rule of r, as a node that takes
// packets for every address would run it; without the autogroup:self rules
// unless self.
func (r *Ref) anywhere(self bool) *filter.Filter {
	var rules []tailcfg.FilterRule

	for _, rl := range r.rules {
		if rl.owner != 0 && !self {
			continue
		}

		var b netipx.IPSetBuilder

		b.AddSet(rl.dst)

		if rl.internet {
			b.AddSet(internet)
		}

		dst, _ := b.IPSet()

		for _, spec := range rl.ip {
			fr := tailcfg.FilterRule{
				SrcIPs:  prefixStrings(rl.src.Prefixes()),
				IPProto: spec.Protos,
			}

			for _, p := range dst.Prefixes() {
				for _, ports := range spec.Ports {
					fr.DstPorts = append(
						fr.DstPorts,
						tailcfg.NetPortRange{IP: p.String(), Ports: ports},
					)
				}
			}

			if len(fr.SrcIPs) > 0 && len(fr.DstPorts) > 0 {
				rules = append(rules, fr)
			}
		}
	}

	matches, err := filter.MatchesFromFilterRules(rules)
	if err != nil {
		panic(fmt.Sprintf("the reference writes rules the client cannot read: %v", err))
	}

	return filter.New(matches, nil, everything, nil, nil, logger.Discard)
}

// probesTest reports whether f lets src reach dst on port under proto, a
// test's: either TCP or UDP when omitted (Tailscale's policy syntax).
func probesTest(f *filter.Filter, src, dst netip.Addr, proto, port string) bool {
	n, _ := strconv.ParseUint(port, 10, 16)
	protos, _ := protoNumbers(proto)

	if protos == nil {
		protos = []int{int(ipproto.TCP), int(ipproto.UDP)}
	}

	return slices.ContainsFunc(protos, func(p int) bool {
		//nolint:gosec // a protocol number
		pr := Probe{Proto: ipproto.Proto(p), Src: src, Dst: dst, Port: uint16(n)}

		return f.RunIn(pr.Packet(), 0) == filter.Accept
	})
}

// judged is a with what it gets: each source device to each destination device,
// over IPv4 where both have it, as the service tests, else over IPv6.
func (a Assertion) judged(
	all, noSelf *filter.Filter,
	srcs, dsts []testDevice,
	proto, port string,
) Assertion {
	got := map[string]bool{}

	for _, s := range srcs {
		here := map[string]bool{}

		for _, d := range dsts {
			res, open := reaches(all, s, d, proto, port)
			if without, _ := reaches(noSelf, s, d, proto, port); without != res {
				open = "autogroup-self"
			}

			if a.Open == "" && (open != noCommonFamily || a.Want == TestDeny) {
				a.Open = open
			}

			here[res], got[res] = true, true
		}

		// The service tests a group as one device; here a deny fails where
		// one of the nodes behind its destination is reached.
		if a.Want == TestDeny && len(here) > 1 && a.Open == "" {
			a.Open = "deny-in-part"
		}
	}

	a.Got = slices.Sorted(maps.Keys(got))

	// One source of several that is not reached is a drop of the whole, for
	// a deny as for an accept (saas-policy-tests.json, group-reached-in-part).
	if len(a.Got) > 1 {
		a.Got, a.InPart = []string{TestDeny}, true
	}

	return a
}

const noCommonFamily = "no-common-family"

// reaches is what s gets of d, and why that is open.
func reaches(f *filter.Filter, s, d testDevice, proto, port string) (string, string) {
	over := map[bool]string{}

	for _, src := range s.addrs {
		for _, dst := range d.addrs {
			if src.Is4() != dst.Is4() {
				continue
			}

			res := TestDeny
			if probesTest(f, src, dst, proto, port) {
				res = TestAccept
			}

			over[src.Is4()] = res
		}
	}

	v4, has4 := over[true]
	v6, has6 := over[false]

	switch {
	case !has4 && !has6:
		// No packet goes from one family to the other; the service calls
		// it an error, for a deny too.
		return TestDeny, noCommonFamily
	case !has4:
		return v6, ""
	case has6 && v4 != v6 && v4 == TestDeny:
		// The service's made-up devices have no IPv6 address.
		return v4, "ipv6-alone"
	}

	return v4, ""
}

// sshGot is each result srcs get logging in to dsts as login; a deny where
// there is nothing to log in to (sshtest-report-multi,
// sshtest-fail-label-ip-no-device, sshtest-src-unassigned-ip-accept).
func (r *Ref) sshGot(srcs, dsts []testDevice, login string) []string {
	if len(dsts) == 0 {
		return []string{TestDeny}
	}

	got := map[string]bool{}

	for _, s := range srcs {
		for _, d := range dsts {
			g, ok := r.SSH(s.node, d.node, login)

			switch {
			case !ok:
				got[TestDeny] = true
			case g.Check:
				got[TestCheck] = true
			default:
				got[TestAccept] = true
			}
		}
	}

	return slices.Sorted(maps.Keys(got))
}

// Defected documents: refused before any test runs, so that every entry is
// counted as not run.

// UndefineTag is doc, w's document, with the definition of a tag its rules
// name taken away, and that tag; "" when they name none.
func UndefineTag(t *rapid.T, w World, doc []byte) ([]byte, string) {
	at := rapid.IntRange(0, anyOf).Draw(t, "undefined")

	var used []string

	for _, s := range w.Policy.Selectors() {
		if s.Kind == SelTag {
			used = append(used, s.String())
		}
	}

	if len(used) == 0 {
		return doc, ""
	}

	tag := used[at%len(used)]

	return bytes.Replace(
		doc,
		[]byte(quote(tag)+": ["),
		[]byte(`"tag:elsewhere": [`),
		1,
	), tag
}

// ShareName is w with two more users of the name or e-mail a token of its
// policy names, and that token; "" when it has none such.
func ShareName(t *rapid.T, w World) (World, string) {
	at := rapid.IntRange(0, anyOf).Draw(t, "shared")
	refs := slices.DeleteFunc(
		w.Policy.userRefs(),
		func(i int) bool { return i >= refUsers },
	)

	if len(refs) == 0 {
		return w, ""
	}

	tok := UserRefs[refs[at%len(refs)]]
	value := strings.TrimSuffix(tok, "@")
	w = w.clone()

	for range 2 {
		id := w.Topology.NextUserID
		u := User{
			ID:       id,
			Name:     value,
			Provider: providerPrefix + strconv.FormatUint(uint64(id), 10),
		}

		if strings.Contains(value, "@") {
			u.Email = value
		}

		w.Topology.Users = append(w.Topology.Users, u)
		w.Topology.NextUserID++
	}

	return w, tok
}

// AmbiguousTokens are the user tokens w's policy names that several of its
// users answer to.
func (w World) AmbiguousTokens() []string {
	refs := NewView(w).AmbiguousRefs()
	out := make([]string, len(refs))

	for i, ref := range refs {
		out[i] = UserRefs[ref]
	}

	return out
}

// TestReach names what pt, tested against r, reaches, for a property to
// count.
func (r *Ref) TestReach(pt PolicyTests) []string {
	got := map[string]bool{}
	note := func(name string, is bool) { got[name] = got[name] || is }
	unheld := func(name string) bool {
		d := r.testDevices(name)

		return len(d) == 1 && d[0].node == 0
	}

	edge := slices.ContainsFunc(r.doc.Rules, func(rl DocRule) bool {
		return slices.ContainsFunc(rl.IP, func(s IPSpec) bool {
			return slices.ContainsFunc(
				s.Ports,
				func(p tailcfg.PortRange) bool { return p.First < p.Last && p.Last == 443 },
			)
		})
	})

	for _, a := range r.Assert(pt) {
		note(a.Kind+"-want-"+a.Want, true)

		for _, g := range a.Got {
			note(a.Kind+"-got-"+g, true)
		}

		note(a.Kind+"-untestable", a.Untestable)
		note(a.Kind+"-in-part-want-"+a.Want, a.InPart)
		note("open-"+a.Open, a.Open != "")
	}

	for _, e := range pt.Tests {
		note("proto-omitted", e.Proto == "")
		note("proto-set", e.Proto != "")
		note("proto-sctp", e.Proto == "sctp")
		note("src-unheld", unheld(e.Src))
		note("src-not-evaluable", len(r.testDevices(e.Src)) == 0)

		note("src-several-nodes", len(r.testDevices(e.Src)) > 1)

		for _, d := range slices.Concat(e.Accept, e.Deny) {
			note("dst-several-nodes", len(r.testDevices(d.Host)) > 1)
			note("dst-unheld", unheld(d.Host))
			note("port-above-range", edge && d.Port == "444")
		}
	}

	for _, e := range pt.SSH {
		note("ssh-two-dsts", len(e.Dst) > 1)
		note("ssh-src-unheld", unheld(e.Src))

		for _, d := range e.Dst {
			dsts := r.testDevices(d)
			note("ssh-dst-several-nodes", len(dsts) > 1)
			note("ssh-dst-unheld", unheld(d))

			for _, login := range slices.Concat(e.Accept, e.Deny, e.Check) {
				for _, s := range r.testDevices(e.Src) {
					for _, dd := range dsts {
						r.noteSSH(note, s.node, dd.node, login)
					}
				}
			}
		}
	}

	return slices.DeleteFunc(
		slices.Sorted(maps.Keys(got)),
		func(k string) bool { return !got[k] },
	)
}

func (r *Ref) noteSSH(note func(string, bool), srcID, dstID types.NodeID, login string) {
	src, ok := r.node(srcID)
	dst, ok2 := r.node(dstID)

	if !ok || !ok2 {
		return
	}

	var check, accept, nonroot, self bool

	for _, rl := range r.ssh {
		grants := r.sshGrants(rl, src, dst, login)
		check, accept = check || grants && rl.check, accept || grants && !rl.check
		nonroot = nonroot ||
			login == "root" && !grants && r.sshGrants(rl, src, dst, "nobody")
		self = self ||
			rl.self && !rl.others && src.owner() != 0 && dst.owner() != 0 &&
				src.owner() != dst.owner()
	}

	note("ssh-check-alone", check && !accept)
	note("ssh-accept-alone", accept && !check)
	note("ssh-check-and-accept", check && accept)
	note("ssh-root-by-nonroot-alone", nonroot && !check && !accept)
	note("ssh-self-of-two-users", self)
}

// StandIns is the reference for the policy p with the blocks pt, checked
// without a tailnet: one user, with one device, for each user the document
// names, a device for each tag it defines, and none at an address it names
// (docs/ref/cli.md, "check policy").
func StandIns(p Policy, pt PolicyTests) *Ref {
	doc, err := ParseDoc(p.HuJSON())
	if err != nil {
		panic(fmt.Sprintf("the model writes a document it cannot read: %v", err))
	}

	named := map[string]bool{}
	for _, r := range p.userRefs() {
		named[UserRefs[r]] = true
	}

	add := func(names ...string) {
		for _, n := range names {
			if slices.Contains(UserRefs, n) {
				named[n] = true
			}
		}
	}

	for _, e := range pt.Tests {
		add(e.Src)

		for _, d := range slices.Concat(e.Accept, e.Deny) {
			add(d.Host)
		}
	}

	for _, e := range pt.SSH {
		add(e.Src)
		add(e.Dst...)
	}

	users := make([]User, 0, len(named))

	var nodes []RefNode

	device := func(n RefNode) {
		//nolint:gosec // small
		n.ID = types.NodeID(len(nodes) + 1)
		//nolint:gosec // small
		n.Addrs = []netip.Addr{
			netip.AddrFrom4([4]byte{100, 100, 0, byte(n.ID)}),
			movedAddr(6, uint64(n.ID)),
		}
		nodes = append(nodes, n)
	}

	for _, tok := range slices.Sorted(maps.Keys(named)) {
		value := strings.TrimSuffix(strings.TrimPrefix(tok, "user:"), "@")
		u := User{ID: uint(len(users) + 1), Name: value}

		if strings.Contains(value, "@") {
			u.Email = value
		}

		users = append(users, u)
		device(RefNode{User: u.ID})
	}

	for i, tag := range Tags {
		if p.DefinesTag(i) {
			device(RefNode{Tags: []string{tag}})
		}
	}

	return NewRef(doc, users, nodes)
}

// UsersOnlyDenied are the users pt names in deny lists of tests and nowhere
// else, nor p.
func (pt PolicyTests) UsersOnlyDenied(p Policy) []string {
	var denied, named []string

	for _, r := range p.userRefs() {
		named = append(named, UserRefs[r])
	}

	for _, e := range pt.Tests {
		named = append(named, e.Src)

		for _, d := range e.Accept {
			named = append(named, d.Host)
		}

		for _, d := range e.Deny {
			denied = append(denied, d.Host)
		}
	}

	for _, e := range pt.SSH {
		named = append(append(named, e.Src), e.Dst...)
	}

	return slices.DeleteFunc(
		denied,
		func(n string) bool { return !slices.Contains(UserRefs, n) || slices.Contains(named, n) },
	)
}

// TestEntry is an entry of a block, by kind and index.
type TestEntry struct {
	Kind  string
	Index int
}

// PolicyProblem is a problem a refused policy has, FailedAssertion an
// assertion of its tests that did not hold, both as the server reports them.
type (
	PolicyProblem struct {
		Message      string
		Line, Column int
	}
	FailedAssertion struct {
		Kind         string
		Index        int
		Src, Dst     string
		User         string
		Want, Got    string
		Line, Column int
	}
)

// EntriesNamed holds problems to be of exactly entries, each at its place.
func EntriesNamed(
	problems []PolicyProblem,
	places map[string][]Place,
	entries []TestEntry,
) string {
	named := map[TestEntry]bool{}

	for _, p := range problems {
		var (
			at TestEntry
			ok bool
		)

		for kind, block := range map[string]string{"acl": "tests", "ssh": "sshTests"} {
			_, err := fmt.Sscanf(p.Message, block+"[%d]: ", &at.Index)
			if err == nil {
				at.Kind, ok = kind, true
			}
		}

		if !ok || !slices.Contains(entries, at) {
			return fmt.Sprintf("%q is no problem of %v", p.Message, entries)
		}

		if where := (Place{Line: p.Line, Column: p.Column}); where != places[at.Kind][at.Index] {
			return fmt.Sprintf(
				"%q is placed at %+v, the entry is at %+v",
				p.Message,
				where,
				places[at.Kind][at.Index],
			)
		}

		named[at] = true
	}

	for _, at := range entries {
		if !named[at] {
			return fmt.Sprintf("%v cannot be tested and is not named: %+v", at, problems)
		}
	}

	return ""
}

// NamedAt counts the problems that say what, and says when one is not where
// doc names name, or two are at one place.
func NamedAt(problems []PolicyProblem, doc []byte, what, name string) (int, string) {
	lines := bytes.Split(doc, []byte("\n"))
	seen := map[Place]bool{}

	for _, p := range problems {
		if !strings.HasPrefix(p.Message, what) {
			continue
		}

		at := Place{Line: p.Line, Column: p.Column}
		if seen[at] || p.Line == 0 ||
			!bytes.HasPrefix(lines[p.Line-1][p.Column-1:], []byte(`"`+name)) {
			return 0, fmt.Sprintf("%q is placed at %+v", p.Message, at)
		}

		seen[at] = true
	}

	return len(seen), ""
}

// SharedNamesDiffer holds problems to name each of tokens, names several users
// have, once, and nothing else.
func SharedNamesDiffer(problems []PolicyProblem, doc []byte, tokens []string) string {
	for _, tok := range tokens {
		n, msg := NamedAt(
			problems,
			doc,
			fmt.Sprintf("%q matches more than one user", tok),
			tok,
		)
		if msg != "" || n != 1 {
			return cmp.Or(msg, fmt.Sprintf("%s is named %d times: %+v", tok, n, problems))
		}
	}

	if len(problems) != len(tokens) {
		return fmt.Sprintf(
			"%d problems for the shared names %v: %+v",
			len(problems),
			tokens,
			problems,
		)
	}

	return ""
}

// AssertionsDiffer holds what a run of tests reported, problems and failed, to
// want.
func AssertionsDiffer(
	problems []PolicyProblem,
	failed []FailedAssertion,
	places map[string][]Place,
	want []Assertion,
) string {
	var (
		untestable []TestEntry
		expected   = map[FailedAssertion]Assertion{}
		times      = map[FailedAssertion]int{}
	)

	for _, a := range want {
		if at := (TestEntry{a.Kind, a.Index}); a.Untestable &&
			!slices.Contains(untestable, at) {
			untestable = append(untestable, at)
		}

		at := places[a.Kind][a.Index]
		key := FailedAssertion{
			Kind:   a.Kind,
			Index:  a.Index,
			Src:    a.Src,
			Dst:    a.Dst,
			User:   a.User,
			Want:   a.Want,
			Line:   at.Line,
			Column: at.Column,
		}
		expected[key] = a
		times[key]++
	}

	if msg := EntriesNamed(problems, places, untestable); msg != "" {
		return msg
	}

	got := map[FailedAssertion]int{}

	for _, f := range failed {
		key := f
		key.Got = ""
		got[key]++

		a, ok := expected[key]

		switch {
		case !ok:
			return fmt.Sprintf("%+v is no assertion of the policy", f)
		case f.Got == f.Want || a.Open == "" && !slices.Contains(a.Got, f.Got):
			return fmt.Sprintf("%+v is reported, the policy gives %v", f, a)
		}
	}

	keys := slices.SortedFunc(maps.Keys(expected), func(a, b FailedAssertion) int {
		return cmp.Or(
			cmp.Compare(a.Kind, b.Kind),
			cmp.Compare(a.Index, b.Index),
			cmp.Compare(a.Dst, b.Dst),
			cmp.Compare(a.User, b.User),
			cmp.Compare(a.Want, b.Want),
		)
	})

	for _, key := range keys {
		a, n := expected[key], got[key]

		switch {
		case a.Open != "" && !a.Untestable:
			if n != 0 && n != times[key] {
				return fmt.Sprintf("%v is reported %d of %d times", a, n, times[key])
			}
		case !a.Untestable && a.Fails() && n != times[key]:
			return fmt.Sprintf(
				"%v fails and is reported %d of %d times",
				a,
				n,
				times[key],
			)
		case (a.Untestable || !a.Fails()) && n != 0:
			return fmt.Sprintf("%v is reported as failed", a)
		}
	}

	return ""
}
