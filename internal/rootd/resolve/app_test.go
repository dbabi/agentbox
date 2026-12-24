package resolve

import (
	"context"
	"database/sql"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ops"
)

func writeLists(t *testing.T, dir string, lists map[string]string) {
	t.Helper()
	for n, b := range lists {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// #750: app-<M>.list is app M's own list, never an agent's, and the only list that lets M out: neither common.list nor
// its owner's list does, and a vendor or deputy host passes from no list. A name that is no app's number is no one's
// list, whatever it holds, though a bad line in it still fails the load.
func TestAppLists(t *testing.T) {
	dir := t.TempDir()
	writeLists(t, dir, map[string]string{
		"common.list": "common.example.com:443\n", "ga.list": "owner.example.com:443\nproxy.golang.org:443\n",
		"app-7.list":   "# app 7\nown.example.com:443\nown.example.com:8443\napi.anthropic.com:443\nproxy.golang.org:443\n",
		"app-999.list": "last.example.com:443\n", "app-8.list": "",
		"app-0.list": "stray.example.com:443\n", "app-1000.list": "stray.example.com:443\n", "app-07.list": "stray.example.com:443\n",
		"app-x.list": "stray.example.com:443\n", "app-.list": "stray.example.com:443\n", "app--7.list": "stray.example.com:443\n", "app-+7.list": "stray.example.com:443\n",
	})
	l, err := LoadLists(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.App) != 2 || len(l.App[7]) != 4 || len(l.App[999]) != 1 || len(l.Agent) != 1 || len(l.Common) != 1 {
		t.Fatalf("lists %+v", l)
	}
	for _, c := range []struct {
		m    int
		e    Entry
		want bool
	}{
		{7, Entry{"own.example.com", 443}, true}, {7, Entry{"own.example.com", 8443}, true}, {7, Entry{"own.example.com", 80}, false},
		{7, Entry{"common.example.com", 443}, false}, {7, Entry{"owner.example.com", 443}, false}, {7, Entry{"last.example.com", 443}, false},
		{7, Entry{"api.anthropic.com", 443}, false}, {7, Entry{"proxy.golang.org", 443}, false}, {7, Entry{"stray.example.com", 443}, false},
		{8, Entry{"own.example.com", 443}, false}, {0, Entry{"stray.example.com", 443}, false}, {999, Entry{"last.example.com", 443}, true},
	} {
		if got := l.AllowedApp(c.m, c.e); got != c.want {
			t.Errorf("AllowedApp(%d, %s) = %v, want %v", c.m, c.e, got, c.want)
		}
	}
	// no agent, not even one named like the file, gets an app's entry; proxy_dst keeps it while the app's list names it
	for _, a := range []string{"", "ga", "app-7"} {
		if l.Allowed("proxy", a, Entry{"own.example.com", 443}) {
			t.Errorf("agent %q may use app 7's entry", a)
		}
	}
	for host, want := range map[string]bool{"own.example.com": true, "last.example.com": true, "stray.example.com": false, "api.anthropic.com": false} {
		if got := l.AllowedAny("proxy", Entry{host, 443}); got != want {
			t.Errorf("AllowedAny(%s) = %v, want %v", host, got, want)
		}
	}
	if l.AllowedAny("keys", Entry{"own.example.com", 443}) || l.AllowedAny("git", Entry{"own.example.com", 443}) {
		t.Error("an app's entry is on a broker's list")
	}
	for _, n := range []string{"app-7.list", "app-x.list"} {
		b, _ := os.ReadFile(filepath.Join(dir, n))
		writeLists(t, dir, map[string]string{n: string(b) + "1.2.3.4:443\n"})
		if _, err := LoadLists(dir); err == nil {
			t.Errorf("a bad line in %s loads", n)
		}
		writeLists(t, dir, map[string]string{n: string(b)})
	}
}

// The list rootd writes for an app reads back as its signed egress, 0644 like every list, a second write replaces the
// first, and a bad entry or a number that is no app's writes nothing. agentbox egress allow never edits it.
func TestWriteAppList(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "egress")
	p := filepath.Join(dir, "app-7.list")
	if HasAppList(dir, 7) || RemoveAppList(dir, 7) != nil {
		t.Fatal("app 7 has a list before its first start, or removing none fails")
	}
	for _, egress := range [][]string{{"a.example.com:443", "b.example.com:8443"}, {"b.example.com:8443"}} {
		if err := WriteAppList(dir, 7, egress); err != nil {
			t.Fatal(err)
		}
		l, err := LoadLists(dir)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range l.App[7] {
			got = append(got, e.String())
		}
		if !slices.Equal(got, egress) || !HasAppList(dir, 7) || HasAppList(dir, 8) {
			t.Fatalf("%q reads back as %q", egress, got)
		}
		if st, err := os.Stat(p); err != nil || st.Mode() != 0o644 {
			t.Fatalf("%s: %v %v", p, st, err)
		}
	}
	before, _ := os.ReadFile(p)
	for _, c := range []struct {
		m int
		e string
	}{{7, "1.2.3.4:443"}, {7, "a.example.com"}, {7, "a.example.com:443\nb.example.com:443"}, {0, "a.example.com:443"}, {-1, "a.example.com:443"}, {ops.MaxApp + 1, "a.example.com:443"}} {
		if err := WriteAppList(dir, c.m, []string{c.e}); err == nil {
			t.Errorf("app %d's list took %q", c.m, c.e)
		}
	}
	if ch, err := EditList(dir, "proxy", "app-7", Entry{"x.example.com", 443}, true); err == nil {
		t.Errorf("agentbox egress allow --agent app-7 went through (%v)", ch)
	}
	if _, err := EditList(dir, "proxy", "app-7", Entry{"b.example.com", 8443}, false); err == nil {
		t.Error("agentbox egress remove --agent app-7 went through")
	}
	if after, _ := os.ReadFile(p); string(after) != string(before) {
		t.Errorf("a refused edit changed the list:\n%s", after)
	}
	if fs, _ := os.ReadDir(dir); len(fs) != 1 {
		t.Errorf("the dir holds %v", fs)
	}
	if err := RemoveAppList(dir, 7); err != nil || HasAppList(dir, 7) {
		t.Errorf("the removed list is still there (%v)", err)
	}
	if HasAppList(dir, 0) || RemoveAppList(dir, 0) != nil {
		t.Error("app 0 has a list")
	}
}

// rootd checks an app's resolution against that app's list, whatever the proxy checked: a name on common.list, on its
// owner's list or on another app's gets not_allowlisted and reaches no set, and so does every name once rootd took the
// list away.
func TestResolveApp(t *testing.T) {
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
	writeLists(t, dir, map[string]string{"common.list": "common.example.com:443\n", "ga.list": "owner.example.com:443\n",
		"app-7.list": "own.example.com:443\n", "app-8.list": "other.example.com:443\n"})
	a := netip.MustParseAddr
	nft := &fakeNft{map[string]map[string]bool{}}
	s := &Service{DB: db, Dir: dir, Now: time.Now, Clock: fixedClock, Timeout: 10 * time.Minute, Nft: nft, Own: noOwn,
		Resolver: fakeDNS{"own.example.com": {a("93.184.215.1")}, "other.example.com": {a("93.184.215.2")}, "common.example.com": {a("93.184.215.3")},
			"owner.example.com": {a("93.184.215.4")}, "ipv4only.arpa": wka},
		Route: func(netip.Addr) string { return "" }, Flows: func(netip.Addr, uint16, uint32) (int, error) { return 0, nil },
		TaskAgent: func(string) (string, bool) { return "", false }}
	ask := func(m int, host string) string {
		if _, _, err := s.ResolveApp(context.Background(), m, Entry{host, 443}); err != nil {
			r, ok := err.(*Refused)
			if !ok {
				t.Fatal(err)
			}
			return r.Reason
		}
		return "ok"
	}
	for _, host := range []string{"common.example.com", "owner.example.com", "other.example.com", "api.anthropic.com"} {
		if got := ask(7, host); got != NotAllowlisted {
			t.Errorf("app 7, %s: %s", host, got)
		}
	}
	if got := ask(9, "own.example.com"); got != NotAllowlisted || len(nft.sets["proxy_dst4"]) != 0 {
		t.Fatalf("app 9 has no list: %s, sets %v", got, nft.sets)
	}
	if got := ask(7, "own.example.com"); got != "ok" || !nft.sets["proxy_dst4"]["93.184.215.1 . 443"] || len(nft.sets["proxy_dst4"]) != 1 {
		t.Fatalf("app 7's own host: %s, sets %v", got, nft.sets)
	}
	if err := RemoveAppList(dir, 7); err != nil {
		t.Fatal(err)
	}
	if got := ask(7, "own.example.com"); got != NotAllowlisted {
		t.Errorf("with its list gone app 7 still resolves: %s", got)
	}
}

// appListsSeeds are FuzzAppLists' seeds: an app list's file name and its bytes. They are held as a table until #745's
// pull request 2 makes it a target: to make it one, f.Add each of them, then
// f.Fuzz(func(t *testing.T, name string, b []byte) { checkAppLists(t, name, b) }).
var appListsSeeds = []struct{ name, body string }{
	{"app-7", "own.example.com:443\n"}, {"app-7", "# app 7\n\nOwn.Example.COM:8443 # note\n"}, {"app-999", "a.example.com:443\nb.example.com:443\n"},
	{"app-1", "api.anthropic.com:443\nproxy.golang.org:443\n"}, {"app-7", "1.2.3.4:443\n"}, {"app-7", "own.example.com:0443\n"},
	{"app-7", "keys own.example.com:443\n"}, {"app-7", ""}, {"app-7", "\xff\xfe:443\n"}, {"app-7", "own.example.com:443\r\n"},
	{"app-07", "own.example.com:443\n"}, {"app-0", "own.example.com:443\n"}, {"app-1000", "own.example.com:443\n"}, {"app-", "own.example.com:443\n"},
	{"app-7 ", "own.example.com:443\n"}, {"app-99999999999999999999", "own.example.com:443\n"}, {"app-7.list", "own.example.com:443\n"},
}

// checkAppLists: whatever an app list file holds, the load fails or its entries go to the one app its name spells, never
// to an agent, common.list or a broker, no vendor or deputy host passes, and the entries write back to the same list.
func checkAppLists(t *testing.T, name string, b []byte) {
	if strings.ContainsAny(name, "/\x00") || !strings.HasPrefix(name, "app-") || len(name) > 200 {
		return
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name+".list"), b, 0o644); err != nil {
		return // a name the file system refuses
	}
	l, err := LoadLists(dir)
	if err != nil {
		return
	}
	if len(l.Agent) != 0 || len(l.Common) != 0 || len(l.Service) != 0 || len(l.App) > 1 {
		t.Fatalf("%q: %q loads as %+v", name, b, l)
	}
	for m, es := range l.App {
		if filepath.Base(appList(dir, m)) != name+".list" {
			t.Fatalf("%q is app %d's list", name, m)
		}
		var lines []string
		for _, e := range es {
			if l.AllowedApp(m, e) == (slices.Contains(VendorHosts, e.Host) || slices.Contains(ops.DeputyHosts, e.Host)) {
				t.Fatalf("%q: app %d and %s", b, m, e)
			}
			lines = append(lines, e.String())
		}
		again := t.TempDir()
		if err := WriteAppList(again, m, lines); err != nil {
			t.Fatal(err)
		}
		if l2, err := LoadLists(again); err != nil || !slices.Equal(l2.App[m], es) {
			t.Fatalf("app %d's %v reads back as %+v %v", m, es, l2, err)
		}
	}
}

func TestAppListsFuzzSeeds(t *testing.T) {
	for _, s := range appListsSeeds {
		checkAppLists(t, s.name, []byte(s.body))
	}
}
