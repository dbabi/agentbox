package resolve

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/fw"
	"agentbox/internal/rootd/nl"
)

// logNft is fakeNft that keeps each script it ran, and runs then after each one.
type logNft struct {
	*fakeNft
	scripts []string
	then    func()
}

func (n *logNft) Run(script string) error {
	n.scripts = append(n.scripts, script)
	err := n.fakeNft.Run(script)
	if n.then != nil {
		n.then()
	}
	return err
}

// refill is a Service on a fresh rootd.db (rollback journal, one connection) with fake nft, conntrack and clocks.
type refill struct {
	t    *testing.T
	dir  string
	db   *sql.DB
	nft  *logNft
	s    *Service
	now  time.Time
	boot string
	off  int64
	cuts []string
}

var (
	addrA, addrX = netip.MustParseAddr("93.184.215.14"), netip.MustParseAddr("93.184.215.20")
	elA, elX     = addrA.String() + " . 443", addrX.String() + " . 443"
)

func newRefill(t *testing.T) *refill {
	r := &refill{t: t, dir: t.TempDir(), nft: &logNft{fakeNft: &fakeNft{map[string]map[string]bool{}}},
		now: time.UnixMilli(1_800_000_000_000), boot: "boot-1"}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(r.dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(Schema); err != nil {
		t.Fatal(err)
	}
	r.db = db
	r.s = r.service()
	return r
}

// service is a Service on r's rootd.db, lists, nft and clocks, with its own lock.
func (r *refill) service() *Service {
	return &Service{DB: r.db, Dir: r.dir, Nft: r.nft, Timeout: 10 * time.Minute, Own: noOwn,
		Resolver: fakeDNS{"a.example.com": {addrA}, "b.example.com": {addrA}, "x.example.com": {addrX},
			"ntfy.sh": {netip.MustParseAddr("159.203.148.75")}, "ipv4only.arpa": wka},
		Route: func(netip.Addr) string { return "" }, Now: func() time.Time { return r.now },
		Clock: func() (string, int64) { return r.boot, r.off },
		Flows: func(a netip.Addr, p uint16, m uint32) (int, error) {
			r.cuts = append(r.cuts, fmt.Sprintf("%s:%d mark %d", a, p, m))
			return 1, nil
		}}
}

// resolve lists host for svc (ntfy reads no list) and resolves it.
func (r *refill) resolve(svc, host string) {
	r.t.Helper()
	if svc != "ntfy" {
		if _, err := EditList(r.dir, svc, "", Entry{host, 443}, true); err != nil {
			r.t.Fatal(err)
		}
	}
	if _, _, err := r.s.Resolve(context.Background(), svc, "", Entry{host, 443}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *refill) remove(svc, host string) {
	r.t.Helper()
	if _, err := EditList(r.dir, svc, "", Entry{host, 443}, false); err != nil {
		r.t.Fatal(err)
	}
}

func (r *refill) count(q string) (n int) {
	r.t.Helper()
	if err := r.db.QueryRow(q).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

// changes is the rows rootd.db's one connection has written so far (total_changes()).
func (r *refill) changes() int { return r.count(`SELECT total_changes()`) }

// parked waits until a goroutine is blocked on a mutex in (*Service).Refill.
func parked(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		b := make([]byte, 1<<20)
		for _, g := range strings.Split(string(b[:runtime.Stack(b, true)]), "\n\n") {
			if strings.Contains(g, " [sync.Mutex.Lock") && strings.Contains(g, "resolve.(*Service).Refill(") {
				return
			}
		}
	}
	t.Fatal("no Refill waits on the lock")
}

// #219 R150: Refill reads the lists under s.mu. A refill that read them before the lock, while a Resolve held it,
// would revoke the answer that Resolve had just checked, added and returned as allowed.
func TestRefillReadsListsUnderLock(t *testing.T) {
	r := newRefill(t)
	r.resolve("keys", "a.example.com")
	r.s.mu.Lock()
	done := make(chan error)
	var res RefillResult
	go func() {
		var err error
		res, err = r.s.Refill()
		done <- err
	}()
	parked(t)
	// x is listed and resolved meanwhile: another Service on the same rootd.db, lists and nft, whose lock is free
	if _, err := EditList(r.dir, "keys", "", Entry{"x.example.com", 443}, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.service().Resolve(context.Background(), "keys", "", Entry{"x.example.com", 443}); err != nil {
		t.Fatal(err)
	}
	r.s.mu.Unlock()
	if err := <-done; err != nil || res.Revoked != 0 || len(r.cuts) != 0 || !r.nft.sets["keys_dst4"][elX] {
		t.Fatalf("refill %+v %v; cuts %v; keys_dst4 %v", res, err, r.cuts, r.nft.sets["keys_dst4"])
	}
}

// slowList is logNft whose List says it started on listing, then waits for release.
type slowList struct {
	*logNft
	listing chan<- string
	release <-chan struct{}
}

func (n *slowList) List(set string) ([]string, error) {
	n.listing <- set
	<-n.release
	return n.logNft.List(set)
}

// #26 (C-G7): Refill lists the kernel's sets before its transaction. Each list is an nft run and rootd.db has one
// connection, so a refill that listed them inside held every task op's write, a miss's task_denials row included,
// until the last run ended: on a loaded box, past the miss's 200 ms floor. The refill still keeps the live element.
func TestRefillListsBeforeItsTransaction(t *testing.T) {
	r := newRefill(t)
	r.resolve("keys", "a.example.com")
	listing, release := make(chan string, len(Sets)), make(chan struct{})
	r.s.Nft = &slowList{logNft: r.nft, listing: listing, release: release}
	done := make(chan error, 1)
	go func() { _, err := r.s.Refill(); done <- err }()
	<-listing
	wrote := make(chan error, 1)
	go func() { _, err := r.db.Exec(`CREATE TABLE w26(x INTEGER)`); wrote <- err }()
	select {
	case err := <-wrote:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("a write waited for the refill's nft list")
	}
	close(release)
	if err := <-done; err != nil || !r.nft.sets["keys_dst4"][elA] {
		t.Fatalf("refill %v; keys_dst4 %v", err, r.nft.sets["keys_dst4"])
	}
}

// #219 R149: a list that fails to load fails closed. Every broker entry is revoked: its elements leave the sets, its
// flows are cut, its rows go. ntfy's entry is rootd's own and reads no list, so it stays. The error says what happened.
func TestRefillFailsClosed(t *testing.T) {
	r := newRefill(t)
	r.resolve("keys", "a.example.com")
	r.resolve("git", "x.example.com")
	r.resolve("ntfy", "ntfy.sh")
	if err := os.WriteFile(filepath.Join(r.dir, "service.list"), []byte("keys a.example.com:443 by hand\ngit x.example.com:443\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := r.s.Refill()
	if err == nil || !strings.Contains(err.Error(), "every broker entry was revoked") || !strings.Contains(err.Error(), "service.list:1: bad line") {
		t.Fatalf("refill error %v", err)
	}
	slices.Sort(r.cuts)
	if res.Revoked != 2 || !slices.Equal(r.cuts, []string{"93.184.215.14:443 mark 2", "93.184.215.20:443 mark 3"}) ||
		len(r.nft.sets["keys_dst4"])+len(r.nft.sets["git_dst4"]) != 0 || len(r.nft.sets["ntfy_dst4"]) != 1 {
		t.Fatalf("refill %+v; cuts %v; sets %v", res, r.cuts, r.nft.sets)
	}
	if n := r.count(`SELECT count(*) FROM set_answers WHERE entry != 'ntfy ntfy.sh:443'`); n != 0 {
		t.Fatalf("%d broker answers left in rootd.db", n)
	}
}

// #432: the ntfy_dst refresh reads no list, so a list that fails to load stops no ntfy push. The refresh resolves and
// adds its element; every broker resolution is refused unavailable; ntfy still resolves NtfyEntry alone.
func TestNtfyRefreshReadsNoList(t *testing.T) {
	r := newRefill(t)
	r.s.TaskAgent = func(string) (string, bool) { return "claude", true }
	var denied []string
	r.s.Deny = func(svc, entry, reason, detail string) { denied = append(denied, svc+" "+entry+" "+reason) }
	if err := os.WriteFile(filepath.Join(r.dir, "service.list"), []byte("keys a.example.com:443 by hand\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.s.Resolve(context.Background(), "ntfy", "", NtfyEntry); err != nil {
		t.Fatalf("ntfy refresh with a bad list: %v", err)
	}
	if len(r.nft.sets["ntfy_dst4"]) != 1 || r.count(`SELECT count(*) FROM set_answers WHERE entry = 'ntfy ntfy.sh:443'`) != 1 {
		t.Fatalf("ntfy element not added: sets %v", r.nft.sets)
	}
	for _, svc := range Brokers {
		_, _, err := r.s.Resolve(context.Background(), svc, "T1", Entry{"a.example.com", 443})
		if rf, ok := err.(*Refused); !ok || rf.Reason != Unavailable || !strings.Contains(rf.Detail, "service.list:1: bad line") {
			t.Errorf("%s with a bad list: %v, want unavailable naming the bad line", svc, err)
		}
	}
	if _, _, err := r.s.Resolve(context.Background(), "ntfy", "", Entry{"a.example.com", 443}); err == nil || err.(*Refused).Reason != NotAllowlisted {
		t.Errorf("ntfy a.example.com:443: %v, want not_allowlisted", err)
	}
	want := []string{"proxy a.example.com:443 unavailable", "keys a.example.com:443 unavailable",
		"git a.example.com:443 unavailable", "ntfy a.example.com:443 not_allowlisted"}
	if !slices.Equal(denied, want) || len(r.nft.sets["keys_dst4"])+len(r.nft.sets["git_dst4"])+len(r.nft.sets["proxy_dst4"]) != 0 {
		t.Fatalf("denials %q, want %q; sets %v", denied, want, r.nft.sets)
	}
}

// #219 R152: a boot with the wall clock behind. rebase can't see a step across boots, so the refill would re-add an
// answer from the last boot with all that time left, and fwcheck would accept it. Resolve never writes an expiry past
// now+Timeout, so rootd caps every later one there: the element gets the 10-min timeout, and an hour on it is gone.
func TestRefillCapsExpiryAfterBoot(t *testing.T) {
	r := newRefill(t)
	r.resolve("keys", "a.example.com")
	t0 := r.now
	r.now = t0.Add(72 * time.Hour)
	if _, err := r.s.Refill(); err != nil {
		t.Fatal(err)
	}
	r.boot, r.now = "boot-2", t0.Add(-24*time.Hour) // the clock came up a day behind
	r.nft.scripts = nil
	res, err := r.s.Refill()
	want := "add element inet agentbox keys_dst4 { " + elA + " timeout 600000ms expires 600000ms }\n"
	if err != nil || res.Added != 1 || strings.Join(r.nft.scripts, "") != want {
		t.Fatalf("refill at boot-2: %+v %v, nft ran %q", res, err, r.nft.scripts)
	}
	if exp := r.count(`SELECT expires_at FROM set_answers`); int64(exp) != r.now.Add(10*time.Minute).UnixMilli() {
		t.Fatalf("the answer's row expires at %d, want %d", exp, r.now.Add(10*time.Minute).UnixMilli())
	}
	r.now = r.now.Add(time.Hour)
	if res, err := r.s.Refill(); err != nil || res.Added != 0 || res.Expired != 1 || r.nft.sets["keys_dst4"][elA] {
		t.Fatalf("an hour later: %+v %v, keys_dst4 %v", res, err, r.nft.sets["keys_dst4"])
	}
}

// #219 R154: a refill with nothing to change writes nothing, so a full control state can't stop one. Not the clock
// row, which moved by nothing or by the 1 ms its reading rounds to, and not set_elements, also once the answer
// expired: fw.Compare judges expires_at itself. A real change still commits.
func TestRefillWritesOnlyChanges(t *testing.T) {
	r := newRefill(t)
	r.resolve("keys", "a.example.com")
	c := r.changes()
	for i, step := range []func(){func() {}, func() { r.off++ }, func() { r.off--; r.now = r.now.Add(time.Minute) },
		func() { r.now = r.now.Add(10 * time.Minute) }} {
		step()
		if res, err := r.s.Refill(); err != nil || r.changes() != c {
			t.Fatalf("refill %d: %+v %v wrote %d rows", i, res, err, r.changes()-c)
		}
	}
	if r.nft.sets["keys_dst4"][elA] {
		t.Fatal("the expired element is still in keys_dst4")
	}
	rows, err := fw.ReadRows(r.db)
	if bad := fw.Compare(map[string][]string{"keys_dst4": {elA}}, rows, r.now); err != nil || len(bad) != 1 {
		t.Fatalf("fwcheck with the expired element: %v %v", bad, err)
	}
	r.remove("keys", "a.example.com")
	if res, err := r.s.Refill(); err != nil || res.Revoked != 1 || r.changes() == c || r.count(`SELECT count(*) FROM set_elements`) != 0 {
		t.Fatalf("removal: %+v %v, %d rows written", res, err, r.changes()-c)
	}
}

// #219 R154: a COMMIT that fails after nft ran leaves rootd.db's rows as they were, and the kernel a subset of them.
// The error says so (rootd's start alerts on it instead of exiting). The next refill does it all again and commits.
// A failed nft run is no such error: the kernel may then hold what rootd.db does not.
func TestRefillCommitFailsAfterNft(t *testing.T) {
	r := newRefill(t)
	r.resolve("keys", "a.example.com")
	r.remove("keys", "a.example.com")
	// from the nft run on, another connection reads: in rollback-journal mode the refill's COMMIT can't lock
	other, err := sql.Open("sqlite", "file:"+filepath.Join(r.dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	var reader *sql.Tx
	r.nft.then = func() {
		if reader, err = other.Begin(); err == nil {
			var n int
			err = reader.QueryRow(`SELECT count(*) FROM set_answers`).Scan(&n)
		}
	}
	res, rerr := r.s.Refill()
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(rerr, ErrNotRecorded) || res.Revoked != 1 || len(r.cuts) != 1 || r.nft.sets["keys_dst4"][elA] {
		t.Fatalf("refill %+v %v; cuts %v; keys_dst4 %v", res, rerr, r.cuts, r.nft.sets["keys_dst4"])
	}
	if n := r.count(`SELECT count(*) FROM set_answers`); n != 1 {
		t.Fatalf("the failed commit left %d answers, want the one it had", n)
	}
	reader.Rollback()
	r.nft.then = nil
	if res, err := r.s.Refill(); err != nil || res.Revoked != 1 || len(r.cuts) != 2 || r.count(`SELECT count(*) FROM set_answers`) != 0 {
		t.Fatalf("retry: %+v %v; cuts %v", res, err, r.cuts)
	}
	r.resolve("keys", "x.example.com")
	r.remove("keys", "x.example.com")
	r.s.Nft = &failNft{fakeNft: r.nft.fakeNft, fail: true}
	if _, err := r.s.Refill(); err == nil || errors.Is(err, ErrNotRecorded) {
		t.Fatalf("failed nft run: %v", err)
	}
}

// #219 R151: an answer past AnswerRetention whose broker still has a flow to it keeps its row, so removing its entry
// later still finds and cuts that flow. Only that broker's mark counts. conntrack is dumped only by a refill that has
// answers to age out, and a dump that fails changes nothing. An answer that aged out keeps nothing reachable: another
// entry's answer for the same address is cut at that entry's removal.
func TestRetentionKeepsLiveFlows(t *testing.T) {
	r := newRefill(t)
	r.resolve("keys", "a.example.com")
	r.resolve("keys", "x.example.com")
	dumps, flows := 0, map[nl.Flow]bool{{Dst: addrA, Port: 443, Mark: fw.DstMark("keys_dst4")}: true,
		{Dst: addrX, Port: 443, Mark: fw.DstMark("git_dst4")}: true}
	var derr error
	r.s.TCPFlows = func() (map[nl.Flow]bool, error) { dumps++; return flows, derr }
	if _, err := r.s.Refill(); err != nil || dumps != 0 {
		t.Fatalf("a refill with no old answer: %v, %d dumps", err, dumps)
	}
	r.now = r.now.Add(AnswerRetention + 11*time.Minute)
	derr = errors.New("conntrack: injected failure")
	if _, err := r.s.Refill(); err == nil || r.count(`SELECT count(*) FROM set_answers`) != 2 {
		t.Fatalf("a failed dump: %v, %d answers left", err, r.count(`SELECT count(*) FROM set_answers`))
	}
	derr = nil
	if _, err := r.s.Refill(); err != nil || dumps != 2 || r.count(`SELECT count(*) FROM set_answers WHERE element = '`+elA+`'`) != 1 ||
		r.count(`SELECT count(*) FROM set_answers`) != 1 {
		t.Fatalf("refill past retention: %v, %d dumps, %d answers", err, dumps, r.count(`SELECT count(*) FROM set_answers`))
	}
	r.remove("keys", "a.example.com")
	if res, err := r.s.Refill(); err != nil || res.Revoked != 1 || !slices.Equal(r.cuts, []string{"93.184.215.14:443 mark 2"}) {
		t.Fatalf("removal: %+v %v; cuts %v", res, err, r.cuts)
	}
	r.resolve("keys", "b.example.com")
	r.now = r.now.Add(AnswerRetention + 11*time.Minute)
	r.resolve("keys", "a.example.com")
	r.remove("keys", "a.example.com")
	flows, r.cuts = nil, nil
	if res, err := r.s.Refill(); err != nil || res.Revoked != 1 || !slices.Equal(r.cuts, []string{"93.184.215.14:443 mark 2"}) {
		t.Fatalf("removal with b's answer aged out: %+v %v; cuts %v", res, err, r.cuts)
	}
}
