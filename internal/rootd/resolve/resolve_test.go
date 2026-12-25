package resolve

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/fw"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/nl"

	_ "modernc.org/sqlite"
)

func TestCheckPrefix(t *testing.T) {
	for a, want := range map[string]string{
		"93.184.215.14": "", "2606:2800:21f:cb07::1": "", "64:ff9b::808:808": "",
		"10.1.2.3": "private4", "100.64.0.1": "private4", "127.0.0.1": "private4", "169.254.1.1": "private4",
		"198.51.100.7": "private4", "224.0.0.251": "private4", "255.255.255.255": "private4", "0.1.2.3": "private4",
		"::1": "private6", "::ffff:8.8.8.8": "private6", "fd00::1": "private6", "fe80::1": "private6", "ff02::1": "private6",
		"2001:db8::1": "private6", "64:ff9b:1::1": "private6", "100::1": "private6", "3fff::10": "private6",
		"2001:2::5": "private6", "2001:1ff::1": "private6", "5f00::1": "private6", "2001:200::1": "",
		"64:ff9b::a00:1": "nat64_private", "64:ff9b::7f00:1": "nat64_private", "fe80::1%eth0": "zoned",
		// 6to4 (RFC 3056) wraps an IPv4 address in bits 16-47, as NAT64 does in its low bits (#219 R147)
		"2002:c0a8:10a::1": "6to4_private", "2002:a00:1:2::3": "6to4_private", "2002:f000:1::": "6to4_private",
		"2002:5db8:d70e::1": "",
	} {
		if got := CheckPrefix(netip.MustParseAddr(a)); got != want {
			t.Errorf("CheckPrefix(%s) = %q, want %q", a, got, want)
		}
	}
}

func TestOwnAddrs(t *testing.T) {
	if as, err := OwnAddrs(); err != nil || !slices.Contains(as, netip.MustParsePrefix("127.0.0.1/8")) {
		t.Fatalf("%v %v: want the loopback address, in its 4-byte form, with its /8", as, err)
	}
}

// A network-specific NAT64 prefix (RFC 6052) wraps an IPv4 address just as 64:ff9b::/96 does, at any of its lengths.
func TestCheckPrefixNSP(t *testing.T) {
	nsp := []netip.Prefix{netip.MustParsePrefix("2a01:5c0:64::/96"), netip.MustParsePrefix("2a01:5c0:1:64::/64"),
		netip.MustParsePrefix("2a01:5c00::/40")}
	for a, want := range map[string]string{
		"2a01:5c0:64::c0a8:101": "nat64_private", "2a01:5c0:64::808:808": "", "2a01:5c0:1:64:a:0:100:0": "nat64_private",
		"2a01:5c00:7f:0:1::": "nat64_private", "2a01:5c00:c0:0:a0::": "nat64_private", "2a01:5c1::c0a8:101": "",
		"64:ff9b::a00:1": "nat64_private",
	} {
		if got := CheckPrefix(netip.MustParseAddr(a), nsp...); got != want {
			t.Errorf("CheckPrefix(%s) = %q, want %q", a, got, want)
		}
	}
	if CheckPrefix(netip.MustParseAddr("2a01:5c0:64::c0a8:101")) != "" {
		t.Error("without the NSP the address is just public IPv6")
	}
}

func TestNAT64Prefixes(t *testing.T) {
	dns := fakeDNS{"ipv4only.arpa": {netip.MustParseAddr("192.0.0.170"), netip.MustParseAddr("2a01:5c0:64::c000:aa"),
		netip.MustParseAddr("2a01:5c00:c0:0:ab::")}}
	ra := func(context.Context) ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("2a01:5c0:1:64::/64")}, nil
	}
	got, err := NAT64Prefixes(context.Background(), dns.ResolveHostname, ra)
	want := []netip.Prefix{netip.MustParsePrefix("2a01:5c0:1:64::/64"), netip.MustParsePrefix("2a01:5c0:64::/96"),
		netip.MustParsePrefix("2a01:5c00::/40")}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %v %v, want %v", got, err, want)
	}
	v4only := fakeDNS{"ipv4only.arpa": wka}
	if got, err := NAT64Prefixes(context.Background(), v4only.ResolveHostname, nil); err != nil || len(got) != 0 {
		t.Fatalf("no DNS64, no RA: %v %v", got, err)
	}
	if _, err := NAT64Prefixes(context.Background(), fakeDNS{}.ResolveHostname, nil); err == nil {
		t.Fatal("NXDOMAIN for ipv4only.arpa must not read as no DNS64")
	}
	down := func(context.Context, string) ([]netip.Addr, error) { return nil, &Refused{Unavailable, "down"} }
	if _, err := NAT64Prefixes(context.Background(), down, nil); err == nil {
		t.Fatal("a failed ipv4only.arpa lookup must not read as no DNS64")
	}
}

// #219 R148, RFC 7050 §3: an answer that carries a well-known address at more than one RFC 6052 position is read at
// the one where another answer under the same prefix carries the other well-known address. Both cases share the
// answer 2a01:5c0:c000:aa::c000:aa, which carries 192.0.0.170 at /32 and at /96. Its prefix is the /96 when the other
// answer carries .171 at /96, and the /32 when it carries .171 at /32 (the /32's suffix, which RFC 6052 says SHOULD be
// zero, holds .170). With no answer to settle it, discovery fails, and Resolve refuses every name unavailable.
func TestNAT64PrefixesRFC7050(t *testing.T) {
	a := netip.MustParseAddr
	for _, c := range []struct {
		other string
		want  netip.Prefix
	}{{"2a01:5c0:c000:aa::c000:ab", netip.MustParsePrefix("2a01:5c0:c000:aa::/96")},
		{"2a01:5c0:c000:ab::c000:aa", netip.MustParsePrefix("2a01:5c0::/32")}} {
		dns := fakeDNS{"ipv4only.arpa": {wka[0], wka[1], a("2a01:5c0:c000:aa::c000:aa"), a(c.other)}}
		got, err := NAT64Prefixes(context.Background(), dns.ResolveHostname, nil)
		if err != nil || !slices.Equal(got, []netip.Prefix{c.want, c.want}) {
			t.Errorf("with %s: %v %v, want %v for each answer", c.other, got, err, c.want)
		}
	}
	// under the /32, 2a01:5c0:c0a8:101:: wraps 192.168.1.1
	dns := fakeDNS{"ipv4only.arpa": {a("2a01:5c0:c000:aa::c000:aa"), a("2a01:5c0:c000:ab::c000:aa")}}
	if nsp, _ := NAT64Prefixes(context.Background(), dns.ResolveHostname, nil); CheckPrefix(a("2a01:5c0:c0a8:101::"), nsp...) != "nat64_private" {
		t.Errorf("2a01:5c0:c0a8:101:: under %v passes check 2", nsp)
	}
	alone := fakeDNS{"ipv4only.arpa": {wka[0], wka[1], a("2a01:5c0:c000:aa::c000:aa")}}
	if got, err := NAT64Prefixes(context.Background(), alone.ResolveHostname, nil); err == nil {
		t.Errorf("an answer that carries 192.0.0.170 twice, alone: %v, want an error", got)
	}
}

func TestParsePref64(t *testing.T) {
	msg := `{"parameters":{"Interfaces":[{"Name":"lo"},{"Name":"eth0","NetworkFile":"/run/systemd/network/10-netplan-eth0.network",` +
		`"NetworkFileDropins":["/etc/systemd/network/10-netplan-eth0.network.d/90-agentbox-pref64.conf"],` +
		`"NDisc":{"PREF64":[{"Prefix":[42,1,5,192,0,100,0,0,0,0,0,0,0,0,0,0],"PrefixLength":96,"LifetimeUSec":1800000000}]}}]}}`
	got, err := parsePref64([]byte(msg))
	if err != nil || !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("2a01:5c0:64::/96")}) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{`{"error":"io.systemd.System"}`, `{"parameters":{"Interfaces":[{"NDisc":{"PREF64":[{"Prefix":[1,2,3,4],"PrefixLength":96}]}}]}}`,
		// 298 is not a byte: it must not wrap to 42
		`{"parameters":{"Interfaces":[{"NDisc":{"PREF64":[{"Prefix":[298,1,5,192,0,100,0,0,0,0,0,0,0,0,0,0],"PrefixLength":96}]}}]}}`} {
		if _, err := parsePref64([]byte(bad)); err == nil {
			t.Errorf("%s parsed", bad)
		}
	}
	// networkd drops the PREF64 options of a link it runs without the drop-in: its prefixes are unknown, not none
	for _, d := range []string{`[]`, `["/etc/systemd/network/10-netplan-eth1.network.d/50-other.conf"]`} {
		m := `{"parameters":{"Interfaces":[{"Name":"eth1","NetworkFile":"/run/systemd/network/10-netplan-eth1.network","NetworkFileDropins":` + d + `}]}}`
		if _, err := parsePref64([]byte(m)); err == nil || !strings.Contains(err.Error(), "eth1 runs /run/systemd/network/10-netplan-eth1.network without 90-agentbox-pref64.conf") {
			t.Errorf("drop-ins %s: %v", d, err)
		}
	}
}

// reconcile gives every .network file networkd may read the drop-in, in /etc, and rewrites only what changed.
func TestWritePref64DropIns(t *testing.T) {
	root := t.TempDir()
	etc, run, lib := filepath.Join(root, "etc"), filepath.Join(root, "run"), filepath.Join(root, "lib")
	for _, f := range []string{filepath.Join(run, "10-netplan-eth0.network"), filepath.Join(run, "10-netplan-eth0.link"),
		filepath.Join(lib, "80-container-ve.network"), filepath.Join(lib, "10-netplan-eth0.network"), filepath.Join(etc, "50-lan.network")} {
		os.MkdirAll(filepath.Dir(f), 0o755)
		os.WriteFile(f, []byte("[Match]\n"), 0o644)
	}
	dirs := []string{etc, run, filepath.Join(root, "none"), lib}
	want := []string{"10-netplan-eth0.network.d", "50-lan.network", "50-lan.network.d", "80-container-ve.network.d"}
	if ch, err := WritePref64DropIns(dirs); err != nil || !ch {
		t.Fatalf("first run: %v %v", ch, err)
	}
	if got, _ := os.ReadDir(etc); !slices.Equal(names(got), want) {
		t.Fatalf("%s holds %v, want %v", etc, names(got), want)
	}
	p := filepath.Join(etc, "10-netplan-eth0.network.d", Pref64DropIn)
	if b, err := os.ReadFile(p); err != nil || !strings.Contains(string(b), "[IPv6AcceptRA]\nUsePREF64=yes\n") {
		t.Fatalf("%s: %q %v", p, b, err)
	}
	if ch, err := WritePref64DropIns(dirs); err != nil || ch {
		t.Fatalf("second run: %v %v, want no change", ch, err)
	}
	os.WriteFile(p, []byte("[IPv6AcceptRA]\nUsePREF64=no\n"), 0o644)
	if ch, err := WritePref64DropIns(dirs); err != nil || !ch {
		t.Fatalf("an edited drop-in: %v %v, want it rewritten", ch, err)
	}
}

func names(es []os.DirEntry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func TestParseEntry(t *testing.T) {
	if e, err := ParseEntry("API.Anthropic.com:443"); err != nil || e != (Entry{"api.anthropic.com", 443}) {
		t.Fatalf("got %v %v", e, err)
	}
	for _, s := range []string{"example.com", "example.com:0", "example.com:65536", "example.com:080", "localhost:443",
		"1.2.3.4:443", "[::1]:443", "*.example.com:443", "example.com.:443", "-x.example.com:443", "bücher.de:443",
		"xn--bcher-kva.de:443x", "example.123:443"} {
		if _, err := ParseEntry(s); err == nil {
			t.Errorf("ParseEntry(%q) accepted", s)
		}
	}
	if _, err := ParseEntry("xn--bcher-kva.de:443"); err != nil {
		t.Errorf("A-label refused: %v", err)
	}
}

// An edit matches rows as LoadLists parses them: a removal takes every row that names the entry, in any spelling, and
// an add finds an entry that is already listed in another spelling.
func TestEditListParsedRows(t *testing.T) {
	dir := t.TempDir()
	svcList, common := filepath.Join(dir, "service.list"), filepath.Join(dir, "common.list")
	os.WriteFile(svcList, []byte("keys API.Example.com:443 # by hand\ngit a.example.com:443\ngit a.example.com:443\nkeys a.example.com:443\n"), 0o644)
	os.WriteFile(common, []byte("GitHub.com:443\ngithub.com:443\n"), 0o644)
	allowed := func(svc string, e Entry) bool {
		l, err := LoadLists(dir)
		if err != nil {
			t.Fatal(err)
		}
		return l.Allowed(svc, "", e)
	}
	for _, c := range []struct {
		svc string
		e   Entry
	}{{"keys", Entry{"api.example.com", 443}}, {"git", Entry{"a.example.com", 443}}, {"proxy", Entry{"github.com", 443}}} {
		if ch, err := EditList(dir, c.svc, "", c.e, true); err != nil || ch {
			t.Errorf("allow %s %s: listed already, got changed=%v %v", c.svc, c.e, ch, err)
		}
		if ch, err := EditList(dir, c.svc, "", c.e, false); err != nil || !ch || allowed(c.svc, c.e) {
			t.Errorf("remove %s %s: changed=%v %v, still allowed: %v", c.svc, c.e, ch, err, allowed(c.svc, c.e))
		}
	}
	if !allowed("keys", Entry{"a.example.com", 443}) {
		t.Error("removing git's a.example.com:443 took keys' row too")
	}
	if ch, err := EditList(dir, "keys", "", Entry{"B.Example.com", 443}, true); err != nil || !ch {
		t.Fatalf("allow B.Example.com: %v %v", ch, err)
	}
	if b, _ := os.ReadFile(svcList); string(b) != "# managed by agentbox egress allow/remove (rootd)\nkeys a.example.com:443\nkeys b.example.com:443\n" {
		t.Errorf("service.list is not canonical:\n%s", b)
	}
	// a row whose entry does not parse fails the edit, and the file stays as it was
	os.WriteFile(common, []byte("example.com:080\n"), 0o644)
	if _, err := EditList(dir, "proxy", "", Entry{"b.example.com", 443}, true); err == nil {
		t.Error("an edit of a list with a bad row went through")
	}
	if b, _ := os.ReadFile(common); string(b) != "example.com:080\n" {
		t.Errorf("the failed edit wrote common.list:\n%s", b)
	}
}

// The proxy's lists: common.list for every agent, <agent>.list for that agent only, and never an LLM vendor host, even
// one written into a list by hand (§6.2).
func TestProxyLists(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "common.list"), []byte("pypi.org:443\napi.anthropic.com:443\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "ga.list"), []byte("registry.npmjs.org:443\napi.openai.com:443\n"), 0o644)
	l, err := LoadLists(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		agent, host string
		want        bool
	}{{"ga", "pypi.org", true}, {"gb", "pypi.org", true}, {"ga", "registry.npmjs.org", true}, {"gb", "registry.npmjs.org", false},
		{"", "registry.npmjs.org", false}, {"ga", "api.anthropic.com", false}, {"ga", "api.openai.com", false}} {
		if got := l.Allowed("proxy", c.agent, Entry{c.host, 443}); got != c.want {
			t.Errorf("Allowed(proxy, %q, %s:443) = %v, want %v", c.agent, c.host, got, c.want)
		}
	}
	if l.AllowedAny("proxy", Entry{"api.openai.com", 443}) || !l.AllowedAny("proxy", Entry{"registry.npmjs.org", 443}) {
		t.Error("AllowedAny: a vendor host is listed, or an agent's own entry is not")
	}
	if !(&Lists{Service: map[string][]Entry{"keys": {{"api.anthropic.com", 443}}}}).Allowed("keys", "", Entry{"api.anthropic.com", 443}) {
		t.Error("keys' service.list lost its vendor upstream")
	}
	for _, h := range VendorHosts {
		for _, agent := range []string{"", "ga"} {
			if _, err := EditList(dir, "proxy", agent, Entry{h, 443}, true); err == nil {
				t.Errorf("an add of %s:443 to agent %q's proxy list went through", h, agent)
			}
		}
	}
}

// #953: a chain is one human:<name> or none, then an agent:<name> each (§4.2). ChainAgents is its agents in order, and none
// for a chain of any other form, whichever member is the odd one, so a task reaches nothing that way.
func TestChainAgents(t *testing.T) {
	for _, c := range []struct{ chain, want []string }{
		{[]string{"human:x", "agent:ga", "agent:gb", "agent:ga"}, []string{"ga", "gb", "ga"}},
		{[]string{"agent:ga"}, []string{"ga"}},
		{nil, nil}, {[]string{"human:x"}, nil}, {[]string{"ga"}, nil}, {[]string{"human", "agent:ga"}, nil}, {[]string{"agent:ga", "gb"}, nil},
		{[]string{"agent:ga", "human:x", "agent:gb"}, nil}, {[]string{"human:x", "human:y", "agent:ga"}, nil}, {[]string{"", "agent:ga"}, nil},
	} {
		if got := ChainAgents(c.chain); !slices.Equal(got, c.want) {
			t.Errorf("ChainAgents(%q) = %q, want %q", c.chain, got, c.want)
		}
	}
}

// #359: an edit names its list: keys' or git's rows of service.list, or for the proxy common.list (no agent) or an
// agent's own list, and no other, so no edit writes another file of the dir: an agent named keys or git has its own
// list, never service.list. A deputy host goes on an agent's own list, never common.list, and an agent's list leaves
// the other lists as they were.
func TestEditListLists(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range [][2]string{{"keys", "ga"}, {"git", "ga"}, {"proxy", "service"}, {"proxy", "common"}, {"proxy", "app-x"}, {"proxy", "../ga"},
		{"proxy", "ga.list"}, {"proxy", "Ga"}, {"proxy", "a/b"}, {"proxy", "1a"}, {"", ""}, {"common", ""}, {"ntfy", ""}} {
		if _, err := EditList(dir, bad[0], bad[1], Entry{"x.example.com", 443}, true); err == nil {
			t.Errorf("an edit of service %q, agent %q went through", bad[0], bad[1])
		}
	}
	if fs, _ := os.ReadDir(dir); len(fs) != 0 {
		t.Fatalf("refused edits wrote %v", fs)
	}
	for _, h := range ops.DeputyHosts {
		if _, err := EditList(dir, "proxy", "", Entry{h, 443}, true); err == nil {
			t.Errorf("%s:443 went on common.list", h)
		}
		if ch, err := EditList(dir, "proxy", "ga", Entry{h, 443}, true); err != nil || !ch {
			t.Errorf("%s:443 on ga.list: %v %v", h, ch, err)
		}
	}
	for _, a := range []string{"ga", "git", "keys"} {
		if ch, err := EditList(dir, "proxy", a, Entry{"Registry.NPMjs.org", 443}, true); err != nil || !ch {
			t.Fatalf("registry.npmjs.org on %s.list: %v %v", a, ch, err)
		}
	}
	l, err := LoadLists(dir)
	if err != nil {
		t.Fatal(err)
	}
	npm := Entry{"registry.npmjs.org", 443}
	if len(l.Common) != 0 || len(l.Service) != 0 || len(l.Agent) != 3 || len(l.Agent["ga"]) != 3 || !l.Allowed("proxy", "git", npm) ||
		!l.Allowed("proxy", "ga", npm) || l.Allowed("proxy", "gb", npm) || l.Allowed("git", "", npm) {
		t.Fatalf("lists %+v", l)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "ga.list")); string(b) != "# managed by agentbox egress allow/remove (rootd)\nproxy.golang.org:443\nsum.golang.org:443\nregistry.npmjs.org:443\n" {
		t.Errorf("ga.list:\n%s", b)
	}
	if ch, err := EditList(dir, "proxy", "ga", Entry{"proxy.golang.org", 443}, false); err != nil || !ch {
		t.Fatalf("a removal from ga.list: %v %v", ch, err)
	}
}

// Concurrent edits each keep the others' changes: no removed entry comes back and no added one is lost.
func TestEditListConcurrent(t *testing.T) {
	dir := t.TempDir()
	const n = 16
	host := func(s string, i int) Entry { return Entry{fmt.Sprintf("%s%d.example.com", s, i), 443} }
	for i := range n {
		if _, err := EditList(dir, "keys", "", host("old", i), true); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	for i := range n {
		for _, c := range []struct {
			s   string
			add bool
		}{{"old", false}, {"new", true}} {
			wg.Go(func() {
				if ch, err := EditList(dir, "keys", "", host(c.s, i), c.add); err != nil || !ch {
					t.Errorf("%s%d: %v %v", c.s, i, ch, err)
				}
			})
		}
	}
	wg.Wait()
	l, err := LoadLists(dir)
	if err != nil {
		t.Fatal(err)
	}
	var want []Entry
	for i := range n {
		want = append(want, host("new", i))
	}
	got := l.Service["keys"]
	slices.SortFunc(got, func(a, b Entry) int { return strings.Compare(a.Host, b.Host) })
	slices.SortFunc(want, func(a, b Entry) int { return strings.Compare(a.Host, b.Host) })
	if !slices.Equal(got, want) {
		t.Fatalf("after concurrent edits keys has %v, want %v", got, want)
	}
}

func TestAddScript(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	got := AddScript([]Timed{{Elem{"keys_dst4", a, 443}, 10 * time.Minute}, {Elem{"keys_dst4", a, 80}, 5 * time.Minute}}, 30*time.Second)
	// an element recorded under a longer timeout keeps its remaining time as its timeout: nft refuses expires > timeout
	want := "add element inet agentbox keys_dst4 { 192.0.2.1 . 443 timeout 600000ms expires 600000ms }\n" +
		"add element inet agentbox keys_dst4 { 192.0.2.1 . 80 timeout 300000ms expires 300000ms }\n"
	if got != want {
		t.Fatalf("got\n%swant\n%s", got, want)
	}
	if got := AddScript([]Timed{{Elem{"git_dst6", netip.MustParseAddr("2001:db8::1"), 22}, time.Minute}}, 10*time.Minute); got != "add element inet agentbox git_dst6 { 2001:db8::1 . 22 timeout 600000ms expires 60000ms }\n" {
		t.Fatalf("got %s", got)
	}
}

func TestParseSetJSON(t *testing.T) {
	j := `{"nftables":[{"metainfo":{}},{"set":{"family":"inet","name":"keys_dst4","table":"agentbox","type":["ipv4_addr","inet_service"],
	"flags":["timeout"],"elem":[{"elem":{"val":{"concat":["192.0.2.1",443]},"timeout":600,"expires":512}},{"concat":["192.0.2.2",80]}]}}]}`
	got, err := ParseSetJSON([]byte(j))
	if err != nil || !slices.Equal(got, []string{"192.0.2.1 . 443", "192.0.2.2 . 80"}) {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := ParseSetJSON([]byte(`{"nftables":[{"set":{"elem":[{"concat":["192.0.2.1"]}]}}]}`)); err == nil {
		t.Fatal("a one-part element parsed")
	}
	if got, err := ParseSetJSON([]byte(`{"nftables":[{"set":{"elem":[{"concat":["192.0.2.1",65979]}]}}]}`)); err == nil {
		t.Fatalf("port 65979 parsed as %v", got) // it must not wrap to 443
	}
}

func TestParseVarlink(t *testing.T) {
	ok := `{"parameters":{"addresses":[{"ifindex":2,"family":2,"address":[93,184,215,14]},{"family":10,"address":[32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,1]}],"name":"example.com","flags":0}}`
	got, err := parseVarlink([]byte(ok))
	if err != nil || len(got) != 2 || got[0].String() != "93.184.215.14" || got[1].String() != "2001:db8::1" {
		t.Fatalf("%v %v", got, err)
	}
	for msg, want := range map[string]string{
		`{"error":"io.systemd.Resolve.DNSError","parameters":{"rcode":3}}`:    NoSuchName,
		`{"error":"io.systemd.Resolve.NoSuchResourceRecord","parameters":{}}`: NoSuchName,
		`{"error":"io.systemd.Resolve.DNSError","parameters":{"rcode":2}}`:    Unavailable,
		`{"error":"io.systemd.Resolve.NoNameServers","parameters":{}}`:        Unavailable,
		`{"parameters":{"addresses":[{"family":2,"address":[1,2,3,4,5,6]}]}}`: Unavailable,
		`{"parameters":{"addresses":[{"family":10,"address":[1,2,3,4]}]}}`:    Unavailable,
		`{"parameters":{"addresses":[{"family":2,"address":[1,2,3,256]}]}}`:   Unavailable,
		`{"parameters":{"addresses":[]}}`:                                     NoSuchName,
	} {
		_, err := parseVarlink([]byte(msg))
		if r, ok := err.(*Refused); !ok || r.Reason != want {
			t.Errorf("%s: %v, want %s", msg, err, want)
		}
	}
}

// The reply's flags say where resolved got the answer: DNS from the network or its cache passes, with or without
// DNSSEC and DoT. A resolve hook's answer (systemd 259, #145), a synthesized one (/etc/hosts) and one from the local
// zone are refused non_public, and the detail names why.
func TestParseVarlinkFlags(t *testing.T) {
	reply := func(flags uint64) []byte {
		return fmt.Appendf(nil, `{"parameters":{"addresses":[{"family":2,"address":[93,184,215,14]}],"name":"a.example","flags":%d}}`, flags)
	}
	const dns, authenticated, confidential, fromCache, fromNetwork = 1, 1 << 9, 1 << 18, 1 << 20, 1 << 23
	for _, f := range []uint64{dns | fromNetwork, dns | fromCache, dns | authenticated | confidential | fromNetwork} {
		if a, err := parseVarlink(reply(f)); err != nil || len(a) != 1 {
			t.Errorf("flags %#x: %v %v", f, a, err)
		}
	}
	for f, want := range map[uint64]string{dns | sdResolvedFromHook: "from_hook", sdResolvedFromHook | fromNetwork: "from_hook",
		dns | authenticated | confidential | sdResolvedSynthetic: "synthetic", 1<<1 | sdResolvedFromZone: "from_zone"} {
		_, err := parseVarlink(reply(f))
		if r, ok := err.(*Refused); !ok || r.Reason != NonPublic || !strings.HasPrefix(r.Detail, want+" (answers [93.184.215.14])") {
			t.Errorf("flags %#x: %v, want non_public %s", f, err, want)
		}
	}
}

// #219 R155: a Varlink reply is read up to a cap, its NUL included: 1 MiB for resolved's answer for one name, and 16 MiB,
// sd-varlink's own message cap, for networkd's Describe, which lists every link. A longer reply, or one with no NUL
// within the cap, is an error at the cap: ResolveHostname refuses unavailable and Pref64 fails, so Resolve refuses.
func TestVarlinkReplyCap(t *testing.T) {
	dir, err := os.MkdirTemp("", "vl") // short: a socket path holds 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	n := 0
	// serve answers each call on a new socket with reply, then keeps the connection until the caller hangs up
	serve := func(reply []byte) string {
		n++
		p := filepath.Join(dir, strconv.Itoa(n))
		ln, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					if _, err := bufio.NewReader(c).ReadBytes(0); err == nil {
						c.Write(reply)
						io.Copy(io.Discard, c)
					}
				}()
			}
		}()
		return p
	}
	// reply is a well-formed reply of size bytes, its NUL included
	reply := func(params string, size int) []byte {
		b := fmt.Appendf(nil, `{"parameters":%s,"pad":"`, params)
		return append(append(b, bytes.Repeat([]byte{'x'}, size-len(b)-3)...), '"', '}', 0)
	}
	// ctx is a fresh context for each call: one reply held past its deadline must not fail the next
	ctx := func() context.Context {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		t.Cleanup(cancel)
		return c
	}
	addr := `{"addresses":[{"family":2,"address":[93,184,215,14]}],"flags":0}`
	if as, err := (Varlink{Path: serve(reply(addr, 1<<20))}).ResolveHostname(ctx(), "a.example.com"); err != nil || len(as) != 1 {
		t.Fatalf("a 1 MiB reply: %v %v", as, err)
	}
	for name, r := range map[string][]byte{"1 MiB and 1 byte": reply(addr, 1<<20+1), "no NUL": bytes.Repeat([]byte{'x'}, 2<<20)} {
		as, err := (Varlink{Path: serve(r)}).ResolveHostname(ctx(), "a.example.com")
		if f, ok := err.(*Refused); !ok || f.Reason != Unavailable || !strings.Contains(f.Detail, "reply over 1048576 bytes") {
			t.Errorf("%s: %v %v, want unavailable: reply over 1048576 bytes", name, as, err)
		}
	}
	ifs := `{"Interfaces":[]}`
	if ps, err := (Networkd{serve(reply(ifs, 2<<20))}).Pref64(ctx()); err != nil || len(ps) != 0 {
		t.Fatalf("a 2 MiB Describe reply: %v %v", ps, err)
	}
	if ps, err := (Networkd{serve(reply(ifs, 16<<20+1))}).Pref64(ctx()); err == nil || !strings.Contains(err.Error(), "reply over 16777216 bytes") {
		t.Fatalf("a Describe reply of 16 MiB and 1 byte: %v %v, want reply over 16777216 bytes", ps, err)
	}
}

// fakes for the resolver's dependencies
func fixedClock() (string, int64) { return "boot-1", 0 }

func noOwn() ([]netip.Prefix, error) { return nil, nil }

type fakeDNS map[string][]netip.Addr

func (f fakeDNS) ResolveHostname(_ context.Context, n string) ([]netip.Addr, error) {
	if a, ok := f[n]; ok {
		return a, nil
	}
	return nil, &Refused{NoSuchName, "nx"}
}

type fakeNft struct{ sets map[string]map[string]bool }

func (n *fakeNft) Run(script string) error {
	for _, l := range strings.Split(strings.TrimSpace(script), "\n") {
		f := strings.Fields(l)
		if len(f) < 8 {
			continue
		}
		set, key := f[4], f[6]+" . "+f[8]
		if n.sets[set] == nil {
			n.sets[set] = map[string]bool{}
		}
		if f[0] == "add" {
			n.sets[set][key] = true
		} else {
			delete(n.sets[set], key)
		}
	}
	return nil
}

func (n *fakeNft) List(set string) ([]string, error) {
	var out []string
	for k := range n.sets[set] {
		out = append(out, k)
	}
	return out, nil
}

func TestResolveAndRefill(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(Schema); err != nil {
		t.Fatal(err)
	}
	// fw's exact-set rows share set_elements with no expiry; the refill must leave them alone
	if _, err := db.Exec(`INSERT INTO set_elements VALUES ('port_allow', '0 . 43100', NULL)`); err != nil {
		t.Fatal(err)
	}
	pub4, pub6 := netip.MustParseAddr("93.184.215.14"), netip.MustParseAddr("2606:2800:21f:cb07::1")
	own := netip.MustParseAddr("93.184.215.99")
	dad := netip.MustParseAddr("2606:2800:21f:cb99::99") // the box's, still in DAD: no local route yet
	ifAddrs := []netip.Prefix{netip.PrefixFrom(own, 32), netip.MustParsePrefix("10.0.2.15/24"), netip.PrefixFrom(dad, 128)}
	now := time.UnixMilli(1_800_000_000_000)
	nft := &fakeNft{map[string]map[string]bool{}}
	noV6 := false // the box has no IPv6 default route (an IPv4-only LAN)
	var cut []string
	var denied []string
	s := &Service{
		DB: db, Dir: dir, Now: func() time.Time { return now }, Clock: fixedClock, Timeout: 10 * time.Minute, Nft: nft,
		Resolver: fakeDNS{"api.example.com": {pub4, pub6}, "own.example.com": {pub4, own}, "v4only.example.com": {pub4, pub6},
			"priv.example.com": {pub4, netip.MustParseAddr("10.0.0.1")},
			// DNS64 with a network-specific prefix, and a name that publishes only an AAAA wrapping a LAN address
			"ipv4only.arpa":   {netip.MustParseAddr("192.0.0.170"), netip.MustParseAddr("2a01:5c0:64::c000:aa")},
			"nsp.example.com": {netip.MustParseAddr("2a01:5c0:64::c0a8:101")}, "ra.example.com": {netip.MustParseAddr("2a01:5c0:1:64:a:0:100:0")},
			"dad.example.com": {pub4, dad}},
		Own: func() ([]netip.Prefix, error) { return ifAddrs, nil },
		Pref64: func(context.Context) ([]netip.Prefix, error) {
			return []netip.Prefix{netip.MustParsePrefix("2a01:5c0:1:64::/64")}, nil
		},
		Route: func(a netip.Addr) string {
			switch {
			case a == own:
				return "route_not_unicast"
			case a.Is6() && noV6:
				return nl.NoDefaultRoute
			}
			return ""
		},
		Flows: func(a netip.Addr, p uint16, _ uint32) (int, error) { cut = append(cut, a.String()); return 1, nil },
		Deny:  func(svc, entry, reason, detail string) { denied = append(denied, svc+" "+entry+" "+reason+" "+detail) },
	}
	resolve := func(svc, host string) (string, []netip.Addr) {
		addrs, _, err := s.Resolve(context.Background(), svc, "", Entry{host, 443})
		if r, ok := err.(*Refused); ok {
			return r.Reason, nil
		} else if err != nil {
			t.Fatal(err)
		}
		return "ok", addrs
	}

	if r, _ := resolve("keys", "api.example.com"); r != NotAllowlisted {
		t.Fatalf("unlisted: %s", r)
	}
	for _, h := range []string{"api.example.com", "own.example.com", "priv.example.com", "nx.example.com", "nsp.example.com", "ra.example.com", "dad.example.com"} {
		if _, err := EditList(dir, "keys", "", Entry{h, 443}, true); err != nil {
			t.Fatal(err)
		}
	}
	if r, a := resolve("keys", "api.example.com"); r != "ok" || len(a) != 2 {
		t.Fatalf("listed: %s %v", r, a)
	}
	if !nft.sets["keys_dst4"]["93.184.215.14 . 443"] || !nft.sets["keys_dst6"]["2606:2800:21f:cb07::1 . 443"] {
		t.Fatalf("sets: %v", nft.sets)
	}
	for h, want := range map[string]string{"own.example.com": NonPublic, "priv.example.com": NonPublic, "nx.example.com": NoSuchName,
		"nsp.example.com": NonPublic, "ra.example.com": NonPublic, "dad.example.com": NonPublic} {
		if r, _ := resolve("keys", h); r != want {
			t.Errorf("%s: %s, want %s", h, r, want)
		}
	}
	// the box's addresses are read again at each resolution: once dad is gone from the box, its name resolves
	ifAddrs = ifAddrs[:2]
	if r, a := resolve("keys", "dad.example.com"); r != "ok" || len(a) != 2 {
		t.Fatalf("dad.example.com once the box no longer holds the address: %s %v", r, a)
	}
	EditList(dir, "keys", "", Entry{"dad.example.com", 443}, false)
	ownFn := s.Own
	s.Own = func() ([]netip.Prefix, error) { return nil, errors.New("netlink: injected failure") }
	if r, _ := resolve("keys", "api.example.com"); r != Unavailable {
		t.Fatalf("no interface addresses: %s, want unavailable", r)
	}
	s.Own = ownFn
	// on an IPv4-only LAN the AAAA answers are unusable, not a reason to refuse the name; they reach no set
	EditList(dir, "keys", "", Entry{"v4only.example.com", 443}, true)
	noV6 = true
	if r, a := resolve("keys", "v4only.example.com"); r != "ok" || !slices.Equal(a, []netip.Addr{pub4}) {
		t.Fatalf("v4-only box: %s %v", r, a)
	}
	noV6 = false
	EditList(dir, "keys", "", Entry{"v4only.example.com", 443}, false)
	if r, _ := resolve("git", "api.example.com"); r != NotAllowlisted {
		t.Fatal("git used keys' list")
	}
	if r, _ := resolve("proxy", "api.example.com"); r != NotAllowlisted {
		t.Fatal("proxy resolved with no task registry")
	}
	if len(nft.sets["git_dst4"])+len(nft.sets["proxy_dst4"]) != 0 || len(nft.sets["keys_dst4"]) != 1 {
		t.Fatalf("a refused name reached a set: %v", nft.sets)
	}

	// refill after the kernel lost everything (reboot): the live answers come back, an unknown element goes
	nft.sets = map[string]map[string]bool{"keys_dst4": {"1.1.1.1 . 80": true}}
	now = now.Add(time.Minute)
	if res, err := s.Refill(); err != nil || res.Added != 2 || res.Extra != 1 {
		t.Fatalf("refill: %+v %v", res, err)
	}
	if !nft.sets["keys_dst4"]["93.184.215.14 . 443"] || nft.sets["keys_dst4"]["1.1.1.1 . 80"] {
		t.Fatalf("after refill: %v", nft.sets)
	}

	// expiry: the element leaves the set, but its answer and its row are kept so a removal still cuts the flow. An
	// expiry writes nothing: fwcheck judges expires_at itself (#219 R154)
	now = now.Add(10 * time.Minute)
	if res, err := s.Refill(); err != nil || res.Added != 0 || res.Expired != 2 {
		t.Fatalf("refill after expiry: %+v %v", res, err)
	}
	var n int
	db.QueryRow(`SELECT count(*) FROM set_elements WHERE set_name != 'port_allow'`).Scan(&n)
	rows, err := fw.ReadRows(db)
	live := map[string][]string{"port_allow": {"0 . 43100"}, "keys_dst4": {"93.184.215.14 . 443"}}
	if bad := fw.Compare(live, rows, now); n != 2 || err != nil || len(bad) != 1 {
		t.Fatalf("%d expired rows in set_elements (%v); fwcheck with their element in the set: %v", n, err, bad)
	}
	if db.QueryRow(`SELECT count(*) FROM set_elements WHERE set_name = 'port_allow'`).Scan(&n); n != 1 {
		t.Fatal("the refill dropped fw's port_allow row")
	}
	if _, err := EditList(dir, "keys", "", Entry{"api.example.com", 443}, false); err != nil {
		t.Fatal(err)
	}
	if res, err := s.Refill(); err != nil || res.Revoked != 2 || res.Flows != 2 || !slices.Contains(cut, "93.184.215.14") {
		t.Fatalf("removal: %+v %v cut=%v", res, err, cut)
	}
	if r, _ := resolve("keys", "api.example.com"); r != NotAllowlisted {
		t.Fatal("a removed entry still resolves")
	}

	// a deputy host never lands in common.list, and a hand-edited one makes the whole load fail
	if _, err := EditList(dir, "proxy", "", Entry{"proxy.golang.org", 443}, true); err == nil {
		t.Fatal("deputy host in common.list")
	}
	os.WriteFile(filepath.Join(dir, "common.list"), []byte("sum.golang.org:443\n"), 0o644)
	if _, err := LoadLists(dir); err == nil {
		t.Fatal("loaded a common.list naming a deputy host")
	}
	if d := strings.Join(denied, "\n"); !strings.Contains(d, "keys own.example.com:443 non_public 93.184.215.99: route_not_unicast") ||
		!strings.Contains(d, "keys dad.example.com:443 non_public 2606:2800:21f:cb99::99: own_address") {
		t.Fatalf("denials: %v", denied)
	}
}

// The box's own networks (Appendix B check 3): under a prefix the router marks off-link (an RA with A=1, L=0) the
// box's SLAAC address has no on-link route, so the route check passes the rest of its /64; a DHCPv6 /128 covers its
// /64 too. A NAT64 or 6to4 answer is checked on the IPv4 address it carries as well: the box's own and an on-link
// neighbor are refused, a public one passes, also on a box with no IPv4 default route.
func TestResolveOwnNetworks(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(Schema); err != nil {
		t.Fatal(err)
	}
	own4, lan4 := netip.MustParseAddr("93.184.215.99"), netip.MustParseAddr("93.184.216.7") // lan4: an on-link neighbor
	noV4 := false
	a := netip.MustParseAddr
	dns := fakeDNS{"ipv4only.arpa": wka,
		"slaac.example.com": {a("2600:ffff:200::abcd")}, "lan6.example.com": {a("2600:ffff:200::99")},
		"dhcp6.example.com": {a("2600:ffff:300::77")}, "pub6.example.com": {a("2600:ffff:201::99")},
		"nat64own.example.com": {a("64:ff9b::5db8:d763")}, "nat64lan.example.com": {a("64:ff9b::5db8:d807")},
		"sixto4own.example.com": {a("2002:5db8:d763::1")}, "sixto4lan.example.com": {a("2002:5db8:d807::1")},
		"nat64pub.example.com": {a("64:ff9b::808:808")}}
	var denied []string
	s := &Service{DB: db, Dir: dir, Now: time.Now, Clock: fixedClock, Timeout: 10 * time.Minute, Nft: &fakeNft{map[string]map[string]bool{}},
		Resolver: dns, Flows: func(netip.Addr, uint16, uint32) (int, error) { return 0, nil },
		Own: func() ([]netip.Prefix, error) {
			return []netip.Prefix{netip.MustParsePrefix("2600:ffff:200::abcd/64"), netip.MustParsePrefix("2600:ffff:300::5/128"),
				netip.PrefixFrom(own4, 32), netip.MustParsePrefix("127.0.0.1/8"), netip.MustParsePrefix("::1/128"),
				netip.MustParsePrefix("fe80::1/64")}, nil
		},
		// the off-link case: every IPv6 address of the box's networks goes out the default route, as public ones do
		Route: func(x netip.Addr) string {
			switch {
			case x == own4:
				return "route_not_unicast"
			case x == lan4:
				return "route_on_link"
			case x.Is4() && noV4:
				return nl.NoDefaultRoute
			}
			return ""
		},
		Deny: func(svc, entry, reason, detail string) { denied = append(denied, entry+" "+reason+" "+detail) }}
	resolve := func(host string) string {
		EditList(dir, "keys", "", Entry{host, 443}, true)
		_, _, err := s.Resolve(context.Background(), "keys", "", Entry{host, 443})
		if r, ok := err.(*Refused); ok {
			return r.Reason + " " + r.Detail
		} else if err != nil {
			t.Fatal(err)
		}
		return "ok"
	}
	for h, want := range map[string]string{
		"slaac.example.com":     "2600:ffff:200::abcd: own_address",
		"lan6.example.com":      "2600:ffff:200::99: own_prefix",
		"dhcp6.example.com":     "2600:ffff:300::77: own_prefix",
		"nat64own.example.com":  "64:ff9b::5db8:d763: wraps 93.184.215.99 route_not_unicast",
		"nat64lan.example.com":  "64:ff9b::5db8:d807: wraps 93.184.216.7 route_on_link",
		"sixto4own.example.com": "2002:5db8:d763::1: wraps 93.184.215.99 route_not_unicast",
		"sixto4lan.example.com": "2002:5db8:d807::1: wraps 93.184.216.7 route_on_link",
	} {
		if got := resolve(h); !strings.HasPrefix(got, NonPublic+" "+want+" (answers ") {
			t.Errorf("%s: %q, want non_public %s", h, got, want)
		}
	}
	for _, h := range []string{"pub6.example.com", "nat64pub.example.com"} {
		if got := resolve(h); got != "ok" {
			t.Errorf("%s: %s, want ok", h, got)
		}
	}
	noV4 = true // an IPv6-only NAT64 box: the wrapped public address still passes, the box's own still doesn't
	if got := resolve("nat64pub.example.com"); got != "ok" {
		t.Errorf("nat64pub.example.com with no IPv4 default route: %s", got)
	}
	if got := resolve("nat64own.example.com"); !strings.HasPrefix(got, NonPublic+" 64:ff9b::5db8:d763: wraps 93.184.215.99 route_not_unicast") {
		t.Errorf("nat64own.example.com with no IPv4 default route: %s", got)
	}
	if len(denied) != 8 {
		t.Errorf("denials %q", denied)
	}
}

// rootd checks a proxy resolution again against the lists of the agents of the task's chain, whatever the proxy checked
// (§6.2): an entry only another agent's list names, and a task rootd doesn't know, get not_allowlisted, and one that the
// task's own agent may reach and an agent above it may not gets not_in_chain (#953). None of them reaches a set.
func TestProxyResolutionChecksTaskAgent(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(Schema); err != nil {
		t.Fatal(err)
	}
	for n, b := range map[string]string{"ga.list": "a.example.com:443\nd.example.com:443\n", "gb.list": "b.example.com:443\nd.example.com:443\n", "common.list": "c.example.com:443\n"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	a := netip.MustParseAddr
	nft := &fakeNft{map[string]map[string]bool{}}
	s := &Service{DB: db, Dir: dir, Now: time.Now, Clock: fixedClock, Timeout: 10 * time.Minute, Nft: nft, Own: noOwn,
		Resolver: fakeDNS{"a.example.com": {a("93.184.215.1")}, "b.example.com": {a("93.184.215.2")}, "c.example.com": {a("93.184.215.3")},
			"d.example.com": {a("93.184.215.4")}, "ipv4only.arpa": wka},
		Route: func(netip.Addr) string { return "" }, Flows: func(netip.Addr, uint16, uint32) (int, error) { return 0, nil },
		TaskAgents: func(task string) []string {
			return map[string][]string{"T1": {"ga"}, "T2": {"gb"}, "T3": {"ga", "gb"}, "T4": {"gb", "ga", "gb"}}[task]
		}}
	for _, c := range []struct{ task, host, want string }{
		{"T2", "a.example.com", NotAllowlisted + " "}, {"T1", "b.example.com", NotAllowlisted + " "},
		{"T9", "a.example.com", NotAllowlisted + " no live task T9"},
		{"T3", "b.example.com", NotInChain + " "}, {"T3", "a.example.com", NotAllowlisted + " "}, {"T4", "b.example.com", NotInChain + " "},
		{"T1", "a.example.com", "ok"}, {"T2", "b.example.com", "ok"}, {"T1", "c.example.com", "ok"}, {"T2", "c.example.com", "ok"},
		{"T3", "d.example.com", "ok"}, {"T3", "c.example.com", "ok"}, {"T4", "d.example.com", "ok"},
	} {
		got := "ok"
		if _, _, err := s.Resolve(context.Background(), "proxy", c.task, Entry{c.host, 443}); err != nil {
			r, ok := err.(*Refused)
			if !ok {
				t.Fatal(err)
			}
			got = r.Reason + " " + r.Detail
		}
		if got != c.want {
			t.Errorf("task %s, %s: %q, want %q", c.task, c.host, got, c.want)
		}
		if c.want != "ok" && len(nft.sets["proxy_dst4"]) != 0 {
			t.Fatalf("task %s, %s: a refused name reached proxy_dst4: %v", c.task, c.host, nft.sets)
		}
	}
	// a list that loses the entry while its name resolves
	for list, want := range map[string]string{"ga": NotInChain, "gb": NotAllowlisted} {
		for _, l := range []string{"ga", "gb"} {
			EditList(dir, "proxy", l, Entry{"e.example.com", 443}, true)
		}
		s.Resolver = resolverFunc(func(string) ([]netip.Addr, error) {
			EditList(dir, "proxy", list, Entry{"e.example.com", 443}, false)
			return []netip.Addr{a("93.184.215.5")}, nil
		})
		_, _, err := s.Resolve(context.Background(), "proxy", "T3", Entry{"e.example.com", 443})
		if r, ok := err.(*Refused); !ok || r.Reason != want || r.Detail != "removed during resolution" {
			t.Errorf("%s.list lost the entry during the resolution: %v, want %s", list, err, want)
		}
	}
}

type resolverFunc func(name string) ([]netip.Addr, error)

func (f resolverFunc) ResolveHostname(_ context.Context, n string) ([]netip.Addr, error) { return f(n) }

type failNft struct {
	*fakeNft
	fail bool
}

func (n *failNft) Run(script string) error {
	if n.fail {
		return errors.New("nft: injected failure")
	}
	return n.fakeNft.Run(script)
}

// A revocation whose nft run or conntrack cut fails (or is interrupted) keeps its rows, so the next refill cuts again;
// and fwcheck accepts a kernel element for fw.ElementSlack past its row's expiry, and no longer. The row stays: an
// expiry writes nothing (#219 R154).
func TestRevocationRetriedAndSlack(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(Schema); err != nil {
		t.Fatal(err)
	}
	a1, a2 := netip.MustParseAddr("93.184.215.14"), netip.MustParseAddr("93.184.215.15")
	now := time.UnixMilli(1_800_000_000_000)
	nft := &failNft{fakeNft: &fakeNft{map[string]map[string]bool{}}}
	flowsFail := 0
	var cut []string
	s := &Service{DB: db, Dir: dir, Now: func() time.Time { return now }, Clock: fixedClock, Timeout: 10 * time.Minute, Nft: nft,
		Resolver: fakeDNS{"a.example.com": {a1}, "b.example.com": {a2}, "ipv4only.arpa": wka}, Route: func(netip.Addr) string { return "" }, Own: noOwn,
		Flows: func(a netip.Addr, p uint16, _ uint32) (int, error) {
			if flowsFail > 0 {
				flowsFail--
				return 0, errors.New("conntrack: injected failure")
			}
			cut = append(cut, a.String())
			return 1, nil
		}}
	rows := func(q string) (n int) { db.QueryRow(q).Scan(&n); return }
	for _, h := range []string{"a.example.com", "b.example.com"} {
		EditList(dir, "keys", "", Entry{h, 443}, true)
		if _, _, err := s.Resolve(context.Background(), "keys", "", Entry{h, 443}); err != nil {
			t.Fatal(err)
		}
	}
	EditList(dir, "keys", "", Entry{"a.example.com", 443}, false)
	EditList(dir, "keys", "", Entry{"b.example.com", 443}, false)
	nft.fail = true
	if _, err := s.Refill(); err == nil {
		t.Fatal("nft failure not reported")
	}
	nft.fail, flowsFail = false, 1
	if _, err := s.Refill(); err == nil {
		t.Fatal("conntrack failure not reported")
	}
	if n := rows(`SELECT count(*) FROM set_answers`); n != 2 {
		t.Fatalf("a failed revocation dropped its rows: %d left", n)
	}
	if res, err := s.Refill(); err != nil || res.Revoked != 2 || len(cut) != 3 || rows(`SELECT count(*) FROM set_answers`) != 0 {
		t.Fatalf("retry: %+v %v cut=%v", res, err, cut) // both cut on the retry, a2 also on the failed run (it went on)
	}

	EditList(dir, "keys", "", Entry{"a.example.com", 443}, true)
	EditList(dir, "keys", "", Entry{"b.example.com", 443}, true)
	s.Resolve(context.Background(), "keys", "", Entry{"a.example.com", 443})
	fwcheck := func() []string {
		rs, err := fw.ReadRows(db)
		if err != nil || rows(`SELECT count(*) FROM set_elements WHERE element = '93.184.215.14 . 443'`) != 1 {
			t.Fatalf("the expired row left set_elements: %v", err)
		}
		return fw.Compare(map[string][]string{"keys_dst4": {"93.184.215.14 . 443"}}, rs, now)
	}
	now = now.Add(10*time.Minute + 2*time.Second)
	s.Resolve(context.Background(), "keys", "", Entry{"b.example.com", 443})
	if bad := fwcheck(); len(bad) != 0 {
		t.Fatalf("2 s past its row's expiry, fwcheck refuses an element nft may still hold: %v", bad)
	}
	now = now.Add(4 * time.Second)
	s.Resolve(context.Background(), "keys", "", Entry{"b.example.com", 443})
	if bad := fwcheck(); len(bad) != 1 {
		t.Fatalf("past the slack, fwcheck takes the element: %v", bad)
	}
}

// A revocation cuts only the revoked service's flows (#219 R153). keys and git list names that answer one CDN address.
// Removing one of keys' two entries cuts nothing: the other still answers the address in keys_dst4. Removing the last
// cuts the address's flows with keys' mark only, and git keeps its element; git's own removal then cuts with git's mark.
func TestRevocationCutsOnlyItsService(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(Schema); err != nil {
		t.Fatal(err)
	}
	cdn := netip.MustParseAddr("93.184.215.14")
	type cut struct {
		addr string
		port uint16
		mark uint32
	}
	var cuts []cut
	nft := &fakeNft{map[string]map[string]bool{}}
	s := &Service{DB: db, Dir: dir, Now: func() time.Time { return time.UnixMilli(1_800_000_000_000) }, Clock: fixedClock,
		Timeout: 10 * time.Minute, Nft: nft, Route: func(netip.Addr) string { return "" }, Own: noOwn,
		Resolver: fakeDNS{"a.example.com": {cdn}, "b.example.com": {cdn}, "g.example.com": {cdn}, "ipv4only.arpa": wka},
		Flows: func(a netip.Addr, p uint16, m uint32) (int, error) {
			cuts = append(cuts, cut{a.String(), p, m})
			return 1, nil
		}}
	for _, x := range [][2]string{{"keys", "a.example.com"}, {"keys", "b.example.com"}, {"git", "g.example.com"}} {
		EditList(dir, x[0], "", Entry{x[1], 443}, true)
		if _, _, err := s.Resolve(context.Background(), x[0], "", Entry{x[1], 443}); err != nil {
			t.Fatal(err)
		}
	}
	el := cdn.String() + " . 443"
	EditList(dir, "keys", "", Entry{"a.example.com", 443}, false)
	if res, err := s.Refill(); err != nil || res.Revoked != 0 || len(cuts) != 0 || !nft.sets["keys_dst4"][el] {
		t.Fatalf("one of keys' two entries removed: %+v %v cuts=%v", res, err, cuts)
	}
	EditList(dir, "keys", "", Entry{"b.example.com", 443}, false)
	keys := cut{cdn.String(), 443, fw.DstMark("keys_dst4")}
	if res, err := s.Refill(); err != nil || res.Revoked != 1 || !slices.Equal(cuts, []cut{keys}) {
		t.Fatalf("keys' last entry removed: %+v %v cuts=%v, want %v", res, err, cuts, keys)
	}
	if nft.sets["keys_dst4"][el] || !nft.sets["git_dst4"][el] {
		t.Fatalf("after keys' removal: %v", nft.sets)
	}
	EditList(dir, "git", "", Entry{"g.example.com", 443}, false)
	git := cut{cdn.String(), 443, fw.DstMark("git_dst4")}
	if res, err := s.Refill(); err != nil || res.Revoked != 1 || !slices.Equal(cuts, []cut{keys, git}) || keys.mark == git.mark || git.mark == 0 {
		t.Fatalf("git's entry removed: %+v %v cuts=%v, want %v then %v", res, err, cuts, keys, git)
	}
}

// A wall step moves Now but not the kernel's element timeouts: rootd rebases the rows by the step (same boot only), so
// a forward step neither expires live elements early nor makes fwcheck see them as alterations, and a backward step
// never asks nft for an expiry past the timeout.
func TestRebaseOnClockStep(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(Schema); err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(1_800_000_000_000)
	boot, off := "boot-1", int64(0)
	nft := &fakeNft{map[string]map[string]bool{}}
	s := &Service{DB: db, Dir: dir, Now: func() time.Time { return now }, Clock: func() (string, int64) { return boot, off },
		Timeout: 10 * time.Minute, Nft: nft, Resolver: fakeDNS{"a.example.com": {netip.MustParseAddr("93.184.215.14")},
			"ipv4only.arpa": wka}, Route: func(netip.Addr) string { return "" }, Own: noOwn,
		Flows: func(netip.Addr, uint16, uint32) (int, error) { return 0, nil }}
	EditList(dir, "keys", "", Entry{"a.example.com", 443}, true)
	if _, _, err := s.Resolve(context.Background(), "keys", "", Entry{"a.example.com", 443}); err != nil {
		t.Fatal(err)
	}
	expires := func() (e int64) {
		db.QueryRow(`SELECT expires_at FROM set_elements WHERE set_name = 'keys_dst4'`).Scan(&e)
		return
	}
	want := now.Add(10 * time.Minute).UnixMilli()
	for _, step := range []time.Duration{time.Hour, -2 * time.Hour} {
		now, off = now.Add(time.Minute+step), off+step.Milliseconds()
		want += step.Milliseconds()
		res, err := s.Refill()
		if err != nil || res.Expired != 0 || res.Added != 1 || expires() != want {
			t.Fatalf("step %v: %+v %v, expires %d want %d", step, res, err, expires(), want)
		}
		rows, _ := fw.ReadRows(db)
		if bad := fw.Compare(map[string][]string{"keys_dst4": {"93.184.215.14 . 443"}}, rows, now); len(bad) != 0 {
			t.Fatalf("step %v: %v", step, bad)
		}
	}
	// a new boot: no rebase (the refill at boot re-adds with the wall-clock time left)
	boot, off = "boot-2", off+time.Hour.Milliseconds()
	if _, err := s.Refill(); err != nil || expires() != want {
		t.Fatalf("new boot: %v, expires %d want %d", err, expires(), want)
	}
}
