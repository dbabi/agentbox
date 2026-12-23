package fw

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// testdata/table.json is `nft -j -s list table inet agentbox` from nftables 1.1.6 after `agentbox fw load` and three
// rootd-style adds: port_allow 0 . 43100, proxy_dst4 1.2.3.4 . 443 and git_dst6 2001:db8::1 . 443 (timeout 10m). Its
// ssh-from is fixtureSSH.
func fixture(t *testing.T) []byte {
	b, err := os.ReadFile("testdata/table.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func defaultSSH(t *testing.T) []netip.Prefix {
	ps, err := ParseSSHFrom([]byte(strings.Join(DefaultSSHFrom, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func fixtureSSH(t *testing.T) []netip.Prefix {
	ps, err := ParseSSHFrom([]byte("# the fw gate's seed\n10.0.2.2/32\n\n192.0.2.0/25\nfd00:ab::/112\n"))
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func TestParseSSHFrom(t *testing.T) {
	for in, want := range map[string]string{"10.1.2.3/8": "10.0.0.0/8", " fd00::1/128 ": "fd00::1/128", "0.0.0.0/0\n::/0": "0.0.0.0/0 ::/0"} {
		ps, err := ParseSSHFrom([]byte(in))
		var got []string
		for _, p := range ps {
			got = append(got, p.String())
		}
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "# none\n", "10.0.0.1", "fe80::/10%eth0", "::ffff:10.0.0.0/104", "10.0.0.0/8\n10.1.0.0/16",
		"10.0.0.0/8 ; flush ruleset", "example.com/8"} {
		if _, err := ParseSSHFrom([]byte(in)); err == nil {
			t.Errorf("%q: accepted", in)
		}
	}
}

func TestRender(t *testing.T) {
	rs := Render(defaultSSH(t))
	r := string(rs[0]) + string(rs[1])
	if strings.Contains(r, "{{") {
		t.Fatal("unfilled placeholder in the ruleset")
	}
	for _, w := range []string{"tcp dport 43000-45999 ct state new meta skuid . tcp dport @port_allow accept",
		"ct direction original ct state established accept", "1879048192-2013265919", "::ffff:0:0/96, 64:ff9b:1::/48",
		"type filter hook input priority filter; policy drop;", "tcp dport 22 ip saddr @ssh_from4 accept",
		"set ssh_from6  { typeof ip6 saddr; flags interval; elements = { fc00::/7, fe80::/10 } }",
		// the default SSH sources leave out 100.64.0.0/10, which ISPs also use for carrier-grade NAT; the tailnet's
		// addresses come from it, but its traffic arrives on tailscale0 (#219)
		"set ssh_from4  { typeof ip saddr; flags interval; elements = { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } }",
		`iifname "tailscale0" accept`} {
		if !strings.Contains(r, w) {
			t.Errorf("ruleset lacks %q", w)
		}
	}
	// add-only: no destroy or delete (TestTransactions checks the flushes)
	for _, l := range strings.Split(r, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "#") {
			continue
		}
		if strings.Contains(l, "destroy") || strings.Contains(l, "delete") {
			t.Errorf("not add-only: %q", l)
		}
		// §6.1 (v5.3): no ruleset change for denials; a drop stays silent and nft logs nothing anyone could read
		for _, w := range strings.Fields(l) {
			if slices.Contains([]string{"log", "queue", "notrack", "dup", "fwd"}, w) {
				t.Errorf("ruleset statement %q in %q: drops must stay silent", w, l)
			}
		}
	}
}

// #218: nft resolves user names at load and fails a whole transaction on one it can't, so the input chain and the SSH
// sources load first, in a transaction that names no user: a missing user fails the load, and every Requires= unit,
// but leaves the inbound filter. Each transaction stands alone, as nft -c checks it, and flushes only its own chain and
// static sets, so neither one's load leaves the other's chain open and every set rootd fills keeps its elements. Each
// adds its own chain alone: fwcheck's hash takes the chains in any order (#490).
func TestTransactions(t *testing.T) {
	rs := Render(defaultSSH(t))
	parts := []struct {
		name, text string
		holds      []string
		flushes    []string // all of them, in order
	}{
		{"input", string(rs[0]), []string{"chain input {", "set ssh_from4 ", "set ssh_from6 "},
			[]string{"flush chain inet agentbox input", "flush set inet agentbox ssh_from4", "flush set inet agentbox ssh_from6"}},
		{"output", string(rs[1]), []string{"add chain inet agentbox output ", "chain output {", "set confined ", "set port_allow ", "set proxy_dst4 "},
			[]string{"flush chain inet agentbox output", "flush set inet agentbox confined", "flush set inet agentbox private4", "flush set inet agentbox private6"}},
	}
	decl, read := regexp.MustCompile(`(?m)^\s*set ([a-z0-9_]+) +\{`), regexp.MustCompile(`@([a-z0-9_]+)`)
	for i, p := range parts {
		for _, w := range p.holds {
			if !strings.Contains(p.text, w) || strings.Contains(parts[1-i].text, w) {
				t.Errorf("%q is not in the %s transaction alone", w, p.name)
			}
		}
		var fl []string
		for _, l := range strings.Split(p.text, "\n") {
			if strings.HasPrefix(l, "flush") {
				fl = append(fl, l)
			}
		}
		if !slices.Equal(fl, p.flushes) {
			t.Errorf("the %s transaction flushes %q, want %q", p.name, fl, p.flushes)
		}
		sets := map[string]bool{}
		for _, m := range decl.FindAllStringSubmatch(p.text, -1) {
			sets[m[1]] = true
		}
		for _, m := range read.FindAllStringSubmatch(p.text, -1) {
			if !sets[m[1]] {
				t.Errorf("a rule of the %s transaction reads @%s, which it doesn't declare", p.name, m[1])
			}
		}
	}
	// meta skuid and skgid are the keys whose values nft looks up as user and group names
	if m := regexp.MustCompile(`\bsk[ug]id\b`).FindString(parts[0].text); m != "" {
		t.Errorf("the input transaction names a user or group (%s)", m)
	}
}

// Each dst set's accept gives the new flow its service's conntrack mark, and a revocation cuts by that mark (#219
// R153): the marks are nonzero, one per service and the same for both families, and no other rule sets a mark, so a
// flow that another rule admits, or the host's, carries none. The fixture, nft's own listing, has them too.
func TestDstMarks(t *testing.T) {
	r := string(Render(defaultSSH(t))[1])
	svcOf := map[uint32]string{}
	for _, set := range DstSets {
		svc, fam, _ := strings.Cut(set, "_dst")
		m := DstMark(set)
		if o, ok := svcOf[m]; m == 0 || ok && o != svc {
			t.Errorf("%s: mark %d, which %q has too", set, m, o)
		}
		svcOf[m] = svc
		user, ip := "agentbox-"+svc, map[string]string{"4": "ip", "6": "ip6"}[fam]
		if svc == "ntfy" {
			user = "_ntfy"
		}
		if w := fmt.Sprintf("meta skuid %q %s daddr . tcp dport @%s ct mark set %d accept", user, ip, set, m); !strings.Contains(r, w) {
			t.Errorf("ruleset lacks %q", w)
		}
	}
	if n := strings.Count(r, "ct mark set"); n != len(DstSets) {
		t.Errorf("%d mark statements, want one per dst set (%d)", n, len(DstSets))
	}
	for _, s := range []string{"port_allow", "allow_private4", "private6", "keys", "x_dst4", "keys_dst"} {
		if m := DstMark(s); m != 0 {
			t.Errorf("DstMark(%q) = %d, want 0", s, m)
		}
	}
	var doc struct {
		Nftables []struct {
			Rule *struct {
				Expr []map[string]json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(fixture(t), &doc); err != nil {
		t.Fatal(err)
	}
	marked := map[string]uint32{}
	for _, o := range doc.Nftables {
		if o.Rule == nil {
			continue
		}
		set, mark := "", uint32(0)
		for _, e := range o.Rule.Expr {
			var m struct {
				Right any `json:"right"`
			}
			var g struct {
				Key   map[string]map[string]string `json:"key"`
				Value uint32                       `json:"value"`
			}
			if json.Unmarshal(e["match"], &m) == nil {
				if s, ok := m.Right.(string); ok && strings.HasPrefix(s, "@") {
					set = s[1:]
				}
			}
			if json.Unmarshal(e["mangle"], &g) == nil && g.Key["ct"]["key"] == "mark" {
				mark = g.Value
			}
		}
		if mark != 0 {
			marked[set] = mark
		}
	}
	for _, set := range DstSets {
		if marked[set] != DstMark(set) {
			t.Errorf("fixture: the accept for %s sets mark %d, want %d", set, marked[set], DstMark(set))
		}
	}
	if len(marked) != len(DstSets) {
		t.Errorf("fixture: marks %v, want one per dst set", marked)
	}
}

// nft's own printing of the static sets must canonicalize to the Go constants, or every fwcheck fails.
func TestParseTableStatic(t *testing.T) {
	tb, err := ParseTable(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if bad := Static(tb.Elems, fixtureSSH(t)); len(bad) > 0 {
		t.Fatalf("static sets differ from the constants: %v", bad)
	}
	for s, w := range map[string][]string{"port_allow": {"0 . 43100"}, "proxy_dst4": {"1.2.3.4 . 443"},
		"git_dst6": {"2001:db8::1 . 443"}, "keys_dst4": {}} {
		if !slices.Equal(tb.Elems[s], w) {
			t.Errorf("set %s: got %q, want %q", s, tb.Elems[s], w)
		}
	}
	if len(tb.Hash) != 64 {
		t.Fatalf("hash %q", tb.Hash)
	}
}

// edit decodes the fixture, applies f and re-encodes it.
func edit(t *testing.T, f func([]map[string]map[string]any) []map[string]map[string]any) []byte {
	var doc struct {
		Nftables []map[string]map[string]any `json:"nftables"`
	}
	if err := json.Unmarshal(fixture(t), &doc); err != nil {
		t.Fatal(err)
	}
	doc.Nftables = f(doc.Nftables)
	b, _ := json.Marshal(doc)
	return b
}

func TestHash(t *testing.T) {
	base, err := ParseTable(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	hash := func(b []byte) string {
		tb, err := ParseTable(b)
		if err != nil {
			t.Fatal(err)
		}
		return tb.Hash
	}
	same := map[string][]byte{
		// a reload renumbers every rule
		"new handles": edit(t, func(o []map[string]map[string]any) []map[string]map[string]any {
			for i, x := range o {
				for _, v := range x {
					if _, ok := v["handle"]; ok {
						v["handle"] = 1000 + i
					}
				}
			}
			return o
		}),
		// elements are excluded: rootd adds and expiry never move the hash
		"no elements": edit(t, func(o []map[string]map[string]any) []map[string]map[string]any {
			for _, x := range o {
				delete(x["set"], "elem")
			}
			return o
		}),
		// a set created by a later load lists after the chain
		"sets reordered": edit(t, func(o []map[string]map[string]any) []map[string]map[string]any {
			slices.Reverse(o[3:6])
			return o
		}),
		// the output chain deleted and made again by the next load: nft lists it, then its rules, after the input
		// chain's (#490)
		"the output chain made last": edit(t, func(o []map[string]map[string]any) []map[string]map[string]any {
			var first, last []map[string]map[string]any
			for _, x := range o {
				if x["chain"]["name"] == "output" || x["rule"]["chain"] == "output" {
					last = append(last, x)
				} else {
					first = append(first, x)
				}
			}
			return append(first, last...)
		}),
	}
	for name, b := range same {
		if h := hash(b); h != base.Hash {
			t.Errorf("%s: hash changed", name)
		}
	}
	diff := map[string][]byte{
		"rule dropped": edit(t, func(o []map[string]map[string]any) []map[string]map[string]any {
			i := slices.IndexFunc(o, func(x map[string]map[string]any) bool { return x["rule"] != nil })
			return slices.Delete(o, i, i+1)
		}),
		"rules swapped": edit(t, func(o []map[string]map[string]any) []map[string]map[string]any {
			var r []int
			for i, x := range o {
				if x["rule"] != nil {
					r = append(r, i)
				}
			}
			o[r[0]], o[r[1]] = o[r[1]], o[r[0]]
			return o
		}),
		"policy drop": edit(t, func(o []map[string]map[string]any) []map[string]map[string]any {
			for _, x := range o {
				if c := x["chain"]; c != nil {
					c["policy"] = "drop"
				}
			}
			return o
		}),
		"extra chain": edit(t, func(o []map[string]map[string]any) []map[string]map[string]any {
			return append(o, map[string]map[string]any{"chain": {"family": "inet", "table": "agentbox", "name": "evil"}})
		}),
		"set flags": edit(t, func(o []map[string]map[string]any) []map[string]map[string]any {
			for _, x := range o {
				if s := x["set"]; s != nil && s["name"] == "keys_dst4" {
					delete(s, "flags")
				}
			}
			return o
		}),
	}
	for name, b := range diff {
		if h := hash(b); h == base.Hash {
			t.Errorf("%s: hash unchanged", name)
		}
	}
	if _, err := ParseTable([]byte(`{"nftables":[{"metainfo":{}}]}`)); err == nil {
		t.Error("an empty listing must not parse as a table")
	}
}

func TestCanon(t *testing.T) {
	for in, want := range map[string]string{"0 . 43100": "0 . 43100", "1.2.3.4 . 443": "1.2.3.4 . 443",
		"2001:DB8::0:1 . 443": "2001:db8::1 . 443", "990 . 10.0.0.5 . 22": "990 . 10.0.0.5 . 22",
		"::ffff:0:0/96": "::ffff:0.0.0.0/96", "70001-70999": "70001-70999"} {
		if got, err := Canon(in); err != nil || got != want {
			t.Errorf("Canon(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	// rootd.db text goes into an nft script: anything but numbers, ranges, addresses and prefixes is refused
	for _, in := range []string{"1.2.3.4 . 443 }\nflush ruleset", "1.2.3.4 . 443 timeout 1d", "fe80::1%eth0 . 443",
		"10.0.0.1/8", "", "1.2.3.4 .443", "+1 . 2", "99999999999 . 1", "a-b"} {
		if got, err := Canon(in); err == nil {
			t.Errorf("Canon(%q) = %q, want an error", in, got)
		}
	}
}

func i64(v int64) *int64 { return &v }

func TestCompare(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	rows := []Row{{"port_allow", "0 . 43100", nil}, {"proxy_dst4", "1.2.3.4 . 443", i64(now.UnixMilli() + 300_000)},
		{"keys_dst4", "5.6.7.8 . 443", i64(now.UnixMilli() - 60_000)}}
	live := map[string][]string{"port_allow": {"0 . 43100"}, "proxy_dst4": {"1.2.3.4 . 443"}}
	if bad := Compare(live, rows, now); len(bad) > 0 {
		t.Fatalf("matching sets: %v", bad)
	}
	for name, c := range map[string]struct {
		live map[string][]string
		rows []Row
		want string
	}{
		"port_allow missing":  {map[string][]string{}, rows[:1], "set port_allow: missing element 0 . 43100"},
		"port_allow extra":    {map[string][]string{"port_allow": {"0 . 43100", "1000 . 43100"}}, rows[:1], "set port_allow: unexpected element 1000 . 43100"},
		"dst not recorded":    {map[string][]string{"git_dst4": {"9.9.9.9 . 443"}}, nil, "set git_dst4: element 9.9.9.9 . 443 is not an unexpired rootd answer"},
		"dst expired row":     {map[string][]string{"keys_dst4": {"5.6.7.8 . 443"}}, rows, "set keys_dst4: element 5.6.7.8 . 443 is not an unexpired rootd answer"},
		"dst in another set":  {map[string][]string{"keys_dst4": {"1.2.3.4 . 443"}}, rows, "set keys_dst4: element 1.2.3.4 . 443 is not an unexpired rootd answer"},
		"row for static set":  {map[string][]string{}, []Row{{"confined", "1000", nil}}, `rootd.db names set "confined", which rootd may not fill`},
		"bad row":             {map[string][]string{}, []Row{{"port_allow", "0 . 43100 }", nil}}, `rootd.db set port_allow: bad set element "0 . 43100 }"`},
		"allow_private extra": {map[string][]string{"allow_private4": {"994 . 10.0.0.1 . 22"}}, nil, "set allow_private4: unexpected element 994 . 10.0.0.1 . 22"},
	} {
		if bad := Compare(c.live, c.rows, now); !slices.Contains(bad, c.want) {
			t.Errorf("%s: got %q, want %q", name, bad, c.want)
		}
	}
	// a dynamic set that is empty always passes
	if bad := Compare(map[string][]string{}, rows[1:], now); len(bad) > 0 {
		t.Errorf("empty dst sets: %v", bad)
	}
	if bad := Static(map[string][]string{"confined": append(slices.Clone(Confined), "1000"), "private4": Private4[1:]}, nil); len(bad) != 2+len(Private6) {
		t.Errorf("static: %q", bad)
	}
	// the SSH sources come from ssh-from: a prefix added in nft, or one missing, is a problem
	tb, err := ParseTable(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	tb.Elems["ssh_from4"] = []string{"10.0.2.2", "0.0.0.0/0"}
	delete(tb.Elems, "ssh_from6")
	if bad := Static(tb.Elems, fixtureSSH(t)); !slices.Equal(bad, []string{"set ssh_from4: missing element 192.0.2.0/25",
		"set ssh_from4: unexpected element 0.0.0.0/0", "set ssh_from6: missing element fd00:ab::/112"}) {
		t.Errorf("ssh sets: %q", bad)
	}
}

func TestRefillScript(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	rows := []Row{{"port_allow", "0 . 43100", nil}, {"port_allow", "0 . 43200", nil},
		{"proxy_dst4", "1.2.3.4 . 443", i64(now.UnixMilli() + 312_000)}, {"keys_dst4", "5.6.7.8 . 443", i64(now.UnixMilli() - 1000)}}
	live := map[string][]string{"port_allow": {"0 . 43100", "1000 . 43100"}, "keys_dst4": {"5.6.7.8 . 443"}, "proxy_dst4": {}}
	got, err := RefillScript(live, rows)
	if err != nil {
		t.Fatal(err)
	}
	// the dst sets are rootd's resolver's: untouched here
	want := `delete element inet agentbox port_allow { 1000 . 43100 }
add element inet agentbox port_allow { 0 . 43200 }
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if s, err := RefillScript(map[string][]string{"port_allow": {"0 . 43100"}}, rows[:1]); err != nil || s != "" {
		t.Errorf("matching sets: %q, %v", s, err)
	}
	for _, r := range []Row{{"private4", "10.0.0.0/8", nil}, {"port_allow", "0 . 1 } ; flush ruleset ; add element inet agentbox port_allow { 0 . 2", nil}} {
		if _, err := RefillScript(nil, []Row{r}); err == nil {
			t.Errorf("row %v: want an error", r)
		}
	}
}

// fwcheck looks at rootd's sets a second time before it calls them altered: rootd writes an app's port row before its
// element (§6.1), and a look between the two must not restart the firewall. A difference that stays is reported, as
// the second look sees it, and an error of either look, or of the listing between them, is Check's.
func TestSettled(t *testing.T) {
	diff, gone, boom := []string{"set port_allow: missing element 0 . 45001"}, []string(nil), errors.New("boom")
	for name, c := range map[string]struct {
		looks     [][]string
		errs      []error
		again     error
		want      []string
		wantErr   bool
		wantAgain int
	}{
		"no difference":        {[][]string{gone}, []error{nil}, nil, nil, false, 0},
		"gone at the second":   {[][]string{diff, gone}, []error{nil, nil}, nil, nil, false, 1},
		"stays":                {[][]string{diff, diff}, []error{nil, nil}, nil, diff, false, 1},
		"the first look fails": {[][]string{nil}, []error{boom}, nil, nil, true, 0},
		"the listing fails":    {[][]string{diff}, []error{nil}, boom, nil, true, 1},
		"the second fails":     {[][]string{diff, nil}, []error{nil, boom}, nil, nil, true, 1},
	} {
		n, agains := 0, 0
		got, err := settled(func() ([]string, error) { n++; return c.looks[n-1], c.errs[n-1] }, func() error { agains++; return c.again })
		if !slices.Equal(got, c.want) || (err != nil) != c.wantErr || agains != c.wantAgain || n != len(c.looks) {
			t.Errorf("%s: %q %v after %d looks and %d listings", name, got, err, n, agains)
		}
	}
}

// Refills run one at a time: rootd's timer and an app's start each run one, and one that read the rows before the
// other's came would delete that one's element. The stand-in nft notes a call that overlaps another refill's.
func TestRefillSerial(t *testing.T) {
	d := t.TempDir()
	table, err := filepath.Abs("testdata/table.json")
	if err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\ncd " + d + "\nmkdir busy 2>/dev/null || touch overlap\nsleep 0.1\ncase $1 in -j) cat " + table + " ;; *) cat >> adds ;; esac\nrmdir busy 2>/dev/null || :\n"
	if err := os.WriteFile(filepath.Join(d, "nft"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", d+":"+os.Getenv("PATH"))
	db, err := sql.Open("sqlite", "file:"+filepath.Join(d, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE set_elements(set_name TEXT NOT NULL, element TEXT NOT NULL, expires_at INTEGER,
		PRIMARY KEY(set_name, element)) STRICT; INSERT INTO set_elements VALUES ('port_allow', '0 . 45001', NULL)`); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 2)
	for range 2 {
		go func() { errs <- Refill(db) }()
	}
	if err := errors.Join(<-errs, <-errs); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(d, "overlap")); err == nil {
		t.Error("two refills ran at once")
	}
	if b, _ := os.ReadFile(filepath.Join(d, "adds")); strings.Count(string(b), "add element inet agentbox port_allow { 0 . 45001 }") != 2 {
		t.Errorf("nft got %q", b)
	}
}

func TestReadDB(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rootd.db")
	if rows, _, err := readDB(p, "b", 0); rows != nil || err != nil {
		t.Fatalf("no rootd.db: %v %v", rows, err)
	}
	db, err := sql.Open("sqlite", "file:"+p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE x(a)`); err != nil {
		t.Fatal(err)
	}
	if rows, _, err := readDB(p, "b", 0); rows != nil || err != nil {
		t.Fatalf("no set_elements table: %v %v", rows, err)
	}
	if _, err := db.Exec(`CREATE TABLE set_elements(set_name TEXT NOT NULL, element TEXT NOT NULL, expires_at INTEGER,
		PRIMARY KEY(set_name, element)) STRICT; INSERT INTO set_elements VALUES ('port_allow', '0 . 43100', NULL),
		('keys_dst4', '1.2.3.4 . 443', 1800000000000)`); err != nil {
		t.Fatal(err)
	}
	rows, step, err := readDB(p, "b", 0)
	if err != nil || step != 0 || len(rows) != 2 || rows[0].Expires != nil || rows[1].Expires == nil || *rows[1].Expires != 1_800_000_000_000 {
		t.Fatalf("rows %+v %d %v", rows, step, err)
	}
	// rootd recorded the clock at offset 1000; a +1 h wall step since then in this boot is a step, in another boot not
	if _, err := db.Exec(`CREATE TABLE clock(id INTEGER PRIMARY KEY CHECK (id = 1), boot_id TEXT NOT NULL,
		offset_ms INTEGER NOT NULL) STRICT; INSERT INTO clock VALUES (1, 'b', 1000)`); err != nil {
		t.Fatal(err)
	}
	if _, step, err := readDB(p, "b", 1000+3_600_000); err != nil || step != 3_600_000 {
		t.Fatalf("same boot: step %d %v", step, err)
	}
	if _, step, err := readDB(p, "c", 1000+3_600_000); err != nil || step != 0 {
		t.Fatalf("new boot: step %d %v", step, err)
	}
}

// A forward wall step moves now but not the kernel's element timeouts: fwcheck compares on the rows' clock, so a live
// element is not an alteration, while one past its row's expiry on that clock still is.
func TestCompareAcrossClockStep(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	rows := []Row{{"ntfy_dst4", "1.2.3.4 . 443", i64(t0.Add(10 * time.Minute).UnixMilli())}}
	live := map[string][]string{"ntfy_dst4": {"1.2.3.4 . 443"}}
	stepped, step := t0.Add(time.Minute+time.Hour), time.Hour
	if bad := Compare(live, rows, stepped); len(bad) == 0 {
		t.Fatal("the unrebased compare should see the element as expired")
	}
	if bad := Compare(live, rows, stepped.Add(-step)); len(bad) != 0 {
		t.Fatalf("rebased: %v", bad)
	}
	if bad := Compare(live, rows, stepped.Add(-step+10*time.Minute)); len(bad) == 0 {
		t.Fatal("an element past its row's expiry on the rows' clock passed")
	}
}

func TestReservedOK(t *testing.T) {
	for v, want := range map[string]bool{"43000-45999\n": true, "8080,43000-45999": true, "42000-46000": true,
		"": false, "43000-45998": false, "43001-45999": false, "43000": false, "x": false} {
		if ReservedOK(v) != want {
			t.Errorf("ReservedOK(%q) != %v", v, want)
		}
	}
}

// rootd records the fixed port_allow tuples itself; twice is the same as once, and they are what fwcheck then expects.
func TestRecordFixed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rootd.db")
	db, err := sql.Open("sqlite", "file:"+p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE set_elements(set_name TEXT NOT NULL, element TEXT NOT NULL, expires_at INTEGER,
		PRIMARY KEY(set_name, element)) STRICT`); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(RecordFixed(db), RecordFixed(db)); err != nil {
		t.Fatal(err)
	}
	rows, _, err := readDB(p, "b", 0)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows %+v %v", rows, err)
	}
	if bad := Compare(map[string][]string{"port_allow": {"0 . 43100", "0 . 43200"}}, rows, time.Now()); len(bad) != 0 {
		t.Fatal(bad)
	}
}

// nft sees only IP: resolved's Varlink socket (mode 0666) and its D-Bus API would give a broker DNS, and a DNS-name
// exfiltration channel, over AF_UNIX (§6.1). Each broker unit must hide both; this holds from the day the units land.
func TestBrokerUnitsHideResolved(t *testing.T) {
	for _, b := range []string{"proxy", "keys", "git"} {
		u, err := os.ReadFile(filepath.Join("..", "..", "systemd", "agentbox-"+b+".service"))
		if err != nil { // all three brokers are built
			t.Fatal(err)
		}
		var hidden []string
		for _, l := range strings.Split(string(u), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "InaccessiblePaths="); ok {
				hidden = append(hidden, strings.Fields(v)...)
			}
		}
		for _, p := range []string{"/run/systemd/resolve", "/run/dbus/system_bus_socket"} {
			if !slices.Contains(hidden, p) {
				t.Errorf("agentbox-%s.service: InaccessiblePaths= lacks %s", b, p)
			}
		}
	}
}

// #218: PrivateTmp=yes keeps a service's private /tmp and /var/tmp in the host's /var/tmp, on the root subvolume and
// outside every qgroup, so a compromised service could fill the pool. Every unit that runs as a user gets one tmpfs of
// its own for both instead, charged to its memory. With DefaultDependencies=no that tmpfs covers /tmp alone, and
// /var/tmp stays the host's (systemd.exec(5)). A DynamicUser= unit (the ntfy front, #344) runs as a user too.
func TestUnitsPrivateTmp(t *testing.T) {
	users := 0
	for u, keys := range unitKeys(t) {
		if keys["[Service]User"] == nil && !slices.Equal(keys["[Service]DynamicUser"], []string{"yes"}) {
			continue
		}
		users++
		if tmp := keys["[Service]PrivateTmp"]; !slices.Equal(tmp, []string{"disconnected"}) || slices.Contains(keys["[Unit]DefaultDependencies"], "no") {
			t.Errorf("%s runs as a user: PrivateTmp=%q, DefaultDependencies=%q; want PrivateTmp=disconnected alone, in [Service], and the default dependencies",
				u, tmp, keys["[Unit]DefaultDependencies"])
		}
	}
	if users < 5 { // agentboxd, auditd, proxy, keys and git
		t.Fatalf("only %d units run as a user", users)
	}
}

// #876: RestrictAddressFamilies= filters socket(2) only, and not on 32-bit x86 (systemd.exec(5)). io_uring (@aio) makes
// sockets without that call, so each unit that limits its families takes @system-service less @aio, adds none of @aio's
// calls back, and runs native calls only. osbuild-pull@'s and osbuild-fetch@'s own tests hold them to the same.
func TestUnitsSocketCalls(t *testing.T) {
	n := 0
	for u, keys := range unitKeys(t) {
		if keys["[Service]RestrictAddressFamilies"] == nil {
			continue
		}
		n++
		f := keys["[Service]SystemCallFilter"]
		if len(f) < 2 || f[0] != "@system-service" || f[1] != "~@aio" ||
			slices.ContainsFunc(f[2:], func(v string) bool { return v == "" || strings.Contains(v, "@") || strings.Contains(v, "io_") }) {
			t.Errorf("%s limits its address families: SystemCallFilter=%q; want @system-service, ~@aio, then no group and no io_ call", u, f)
		}
		if a := keys["[Service]SystemCallArchitectures"]; !slices.Equal(a, []string{"native"}) {
			t.Errorf("%s limits its address families: SystemCallArchitectures=%q; want native", u, a)
		}
	}
	if n < 5 { // agentboxd, auditd, proxy, keys and git
		t.Fatalf("only %d units limit their address families", n)
	}
}

// unitKeys is each service file in systemd/ by its name: "[Section]Key" -> its values, in order.
func unitKeys(t *testing.T) map[string]map[string][]string {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join("..", "..", "systemd", "*.service"))
	units := map[string]map[string][]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		keys, sec := map[string][]string{}, ""
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "[") {
				sec = l
			} else if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(l, "#") {
				keys[sec+k] = append(keys[sec+k], v)
			}
		}
		units[filepath.Base(f)] = keys
	}
	return units
}
