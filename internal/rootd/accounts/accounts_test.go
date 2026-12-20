package accounts

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"agentbox/internal/fw"

	_ "modernc.org/sqlite"
)

func openDB(t *testing.T) *sql.DB {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "rootd.db")+"?_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(Schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// §4.1: N only grows, so removing the newest agent and adding another never reuses its uid or sub-id range.
func TestNeverReused(t *testing.T) {
	db := openDB(t)
	now := time.Now()
	a, _ := Add(db, "a", 0, now)
	b, _ := Add(db, "b", 0, now)
	if a.N != 1 || b.N != 2 || b.UID() != 70002 || b.SubID() != 0x70020000 {
		t.Fatalf("a %+v b %+v", a, b)
	}
	if again, err := Add(db, "b", 0, now); err != nil || again != b {
		t.Fatalf("re-adding an active agent: %+v %v", again, err)
	}
	if _, err := Retire(db, "b", now, nil); err != nil {
		t.Fatal(err)
	}
	c, _ := Add(db, "c", 0, now)
	b2, _ := Add(db, "b", 0, now)
	if c.N != 3 || b2.N != 4 || c.UID() == b.UID() || c.SubID() == b.SubID() {
		t.Fatalf("after removing b: c %+v, b again %+v", c, b2)
	}
	if _, err := Retire(db, "b", now, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Retire(db, "b", now, nil); err != ErrNotFound {
		t.Fatalf("retiring twice: %v", err)
	}
	// also runs in the retire's transaction (#363): its error leaves the agent active
	if _, err := Retire(db, "c", now, func(*sql.Tx) error { return fmt.Errorf("boom") }); err == nil || err.Error() != "boom" {
		t.Fatalf("a retire whose also fails: %v", err)
	}
	if a, err := Lookup(db, "c"); err != nil || a.N != 3 {
		t.Fatalf("after a failed retire, c is %+v %v", a, err)
	}
	for _, q := range []string{`DELETE FROM ids WHERE n=2`, `UPDATE ids SET state='active' WHERE n=2`, `UPDATE ids SET n=9 WHERE n=1`,
		`UPDATE ids SET name='z' WHERE n=1`} {
		if _, err := db.Exec(q); err == nil {
			t.Errorf("%s: allowed", q)
		}
	}
	all, _ := List(db)
	if len(all) != 4 || all[1].Active || !all[2].Active || all[3].Active {
		t.Fatalf("rows: %+v", all)
	}
	sub, err := RenderSubids(nil, all)
	if err != nil || string(sub) != "ag-a:1879113728:65536\nag-c:1879244800:65536\n" {
		t.Fatalf("subids %q %v", sub, err)
	}
}

func TestFull(t *testing.T) {
	db := openDB(t)
	if _, err := db.Exec(`INSERT INTO ids(kind, n, name, state, created_at) VALUES('agent', 999, 'last', 'retired', 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := Add(db, "x", 0, time.Now()); err != ErrFull {
		t.Fatalf("past N=999: %v", err)
	}
	for _, n := range []string{"", "A", "1a", "ag_x", strings.Repeat("a", 30), "a/b", "a\n"} {
		if ValidName(n) {
			t.Errorf("ValidName(%q)", n)
		}
	}
	fresh := openDB(t) // the full one refuses every name, with or without the reserved-name check
	for _, n := range []string{"common", "service", "app-", "app-1"} {
		if _, err := Add(fresh, n, 0, time.Now()); err == nil || !strings.Contains(err.Error(), "reserved egress list name") || !Reserved(n) {
			t.Errorf("Add(%q) of a reserved egress list name: %v", n, err)
		}
	}
	if Reserved("commons") || Reserved("apps") || Reserved("services") {
		t.Error("Reserved is wider than common, service and app-*")
	}
	if !ValidName(strings.Repeat("a", 29)) {
		t.Error("a 29-character name (32 with ag-) is valid")
	}
}

// Every uid and sub-id block lies in the static nft confined set (§4.1), so adding an agent never edits the firewall.
func TestInsideConfined(t *testing.T) {
	var lo, hi int
	fmt.Sscanf(fw.Confined[0], "%d-%d", &lo, &hi)
	var slo, shi int
	fmt.Sscanf(fw.Confined[2], "%d-%d", &slo, &shi)
	for _, n := range []int{1, MaxN} {
		a := Agent{N: n}
		if a.UID() < lo || a.UID() > hi || a.SubID() < slo || a.SubID()+SubSize-1 > shi || a.SubID()%SubSize != 0 {
			t.Errorf("N=%d: uid %d sub-ids %#x outside %v", n, a.UID(), a.SubID(), fw.Confined)
		}
	}
	if SubBase != slo || SubEnd != shi+1 {
		t.Errorf("sub-id span %#x-%#x, fw.Confined %v", SubBase, SubEnd, fw.Confined)
	}
}

func TestRenderSubids(t *testing.T) {
	cur := "# kept\nboxadmin:100000:65536\nag-old:1879113728:65536\n\n"
	got, err := RenderSubids([]byte(cur), []Agent{{N: 2, Name: "x", Active: true}})
	if err != nil || string(got) != "# kept\nboxadmin:100000:65536\nag-x:1879179264:65536\n" {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{"evil:1879048192:1\n", "evil:1879000000:100000\n", "evil:2013265919:1\n", "bad line\n", "x:1:y\n"} {
		if _, err := RenderSubids([]byte(bad), nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := RenderSubids([]byte("ok:2013265920:65536\nok2:1878982656:65536\n"), nil); err != nil {
		t.Errorf("entries just outside the span: %v", err)
	}
	// #209: lines shadow reads differently (it takes 0-prefixed numbers as octal and a numeric owner as a uid, and
	// count 0 or a wrapped count spans every id), and lines that reach the agent and app uids 70000-71999
	for _, bad := range []string{"bob:016000200000:65536\n", "bob:0x70010000:65536\n", "bob:1:18446744073709551615\n", "bob:0:0\n",
		"bob:4294967295:2\n", "bob:4294967296:1\n", "70001:100000:65536\n", "+70001:100000:65536\n", "071999:100000:65536\n",
		"bob:70000:2000\n", "bob:70001:1\n", "bob:4000:66001\n", "bob:71999:1\n"} {
		if _, err := RenderSubids([]byte(bad), nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := RenderSubids([]byte("a:4000:66000\nb:72000:28000\n69999:100000:65536\n72000:100000:65536\nc:4294901760:65536\n"), nil); err != nil {
		t.Errorf("entries just outside the uid band, and one that ends at 2^32: %v", err)
	}
}

// #209: EnsureStore checks that the uid and gid 70000+N are free, or ag-<name>'s, before it chowns anything to them.
// uid 0 stands in for a taken uid: it is root on every box.
func TestEnsureStoreChecksIDsFirst(t *testing.T) {
	err := EnsureStore(Agent{N: -UIDBase, Name: "x", Active: true}, 0)
	if err == nil || err.Error() != "accounts: uid 0 belongs to root, not ag-x" {
		t.Fatalf("EnsureStore with a taken uid: %v", err)
	}
}

// #209: agent.add's diskBytes is kept with the ids row, so a later run of the add or reconcile gives 1/N that limit
// again; a rerun with another value replaces it, one with none keeps it. A new agent of the name starts with none.
func TestDiskBytes(t *testing.T) {
	db := openDB(t)
	now := time.Now()
	if a, err := Add(db, "a", 64<<20, now); err != nil || a.Disk != 64<<20 {
		t.Fatalf("add with a limit: %+v %v", a, err)
	}
	if a, err := Add(db, "a", 0, now); err != nil || a.N != 1 || a.Disk != 64<<20 {
		t.Fatalf("a rerun with no limit: %+v %v", a, err)
	}
	if a, err := Add(db, "a", 128<<20, now); err != nil || a.Disk != 128<<20 {
		t.Fatalf("a rerun with another limit: %+v %v", a, err)
	}
	if a, err := Lookup(db, "a"); err != nil || a.Disk != 128<<20 {
		t.Fatalf("lookup: %+v %v", a, err)
	}
	Add(db, "b", 0, now)
	Retire(db, "a", now, nil)
	if a, err := Add(db, "a", 0, now); err != nil || a.N != 3 || a.Disk != 0 {
		t.Fatalf("a new agent of a removed agent's name: %+v %v", a, err)
	}
	all, err := List(db)
	if err != nil || len(all) != 3 || all[0].Disk != 128<<20 || all[1].Disk != 0 || all[2].Disk != 0 {
		t.Fatalf("list: %+v %v", all, err)
	}
	if _, err := db.Exec(`INSERT INTO agent_disk(n, bytes) VALUES(2, 0)`); err == nil {
		t.Error("a 0-byte limit was stored")
	}
}

// #276: a stop that catches user@ in its ExecStartPre fails the unit, so the live teardown resets it after the stop.
func TestStopCmds(t *testing.T) {
	got := fmt.Sprint(Agent{N: 6, Name: "x"}.stopCmds())
	if want := "[[loginctl disable-linger ag-x] [loginctl terminate-user ag-x] [systemctl stop user@70006.service] " +
		"[systemctl reset-failed user@70006.service]]"; got != want {
		t.Errorf("teardown stops\n%s\nwant\n%s", got, want)
	}
}

func TestDropIns(t *testing.T) {
	a := Agent{N: 1, Name: "claude", Active: true}
	want := "Environment=XDG_CONFIG_HOME=/var/lib/agentbox/control/xdg/claude/config XDG_DATA_HOME=/var/lib/agentbox/control/xdg/claude/data\n"
	if d := a.UserDropIn(); !strings.Contains(d, want) || !strings.Contains(d, "ExecStartPre=+/var/lib/agentbox/current/bin/agentbox fwcheck\n") ||
		!strings.Contains(d, "\nEnvironment=CONTAINERS_STORAGE_CONF=/var/lib/agentbox/control/xdg/claude/config/containers/storage.conf\nUnsetEnvironment=CONTAINERS_STORAGE_CONF_OVERRIDE\n") ||
		a.userDropIn() != "/etc/systemd/system/user@70001.service.d/50-agentbox.conf" {
		t.Errorf("user@ drop-in:\n%s", d)
	}
	// #409: each explicit restart of the firewall, reconcile or rootd restarts the user manager through Requires=, so
	// systemd's default start limit (5 starts in 10 s) left it failed after the fifth rootd restart in a row
	if unit, _, _ := strings.Cut(a.UserDropIn(), "[Service]\n"); !strings.Contains(unit, "\n[Unit]\n") || !strings.Contains(unit, "\nStartLimitIntervalSec=0\n") {
		t.Errorf("user@ drop-in: no StartLimitIntervalSec=0 in [Unit]:\n%s", unit)
	}
	if c := a.StorageConf(); c != "[storage]\ndriver = \"overlay\"\ngraphroot = \"/var/lib/agentbox/data/agents/claude/storage\"\nrunroot = \"/run/user/70001/containers\"\n" {
		t.Errorf("storage.conf:\n%s", c)
	}
}

// #218 R222: each of n active agents' slices gets 1/n of 75% of RAM as MemoryMax= and no swap, so the agents together
// never hold more than 75% of RAM, however many there are. systemd reads a percentage of MemoryMax= as a share of
// physical RAM, with at most two decimals. No MemoryHigh=: with no swap it would throttle a task past it instead of
// letting the OOM killer end it.
func TestSliceDropIn(t *testing.T) {
	for _, tc := range []struct {
		n   int
		max string
	}{{1, "75.00%"}, {2, "37.50%"}, {3, "25.00%"}, {8, "9.37%"}, {MaxN, "0.07%"}} {
		want := "\n[Slice]\nCPUWeight=100\nMemoryMax=" + tc.max + "\nMemorySwapMax=0\nTasksMax=4096\nIOWeight=100\n"
		if d := SliceDropIn(tc.n); !strings.HasPrefix(d, "# Written by agentbox") || !strings.HasSuffix(d, want) || strings.Count(d, "\n") != 7 {
			t.Errorf("%d agents: slice drop-in\n%s\nwant a comment line, then%s", tc.n, d, want)
		}
	}
	pc := regexp.MustCompile(`(?m)^MemoryMax=([0-9]+)\.([0-9]{2})%$`)
	for n := 1; n <= MaxN; n++ {
		m := pc.FindStringSubmatch(SliceDropIn(n))
		if m == nil {
			t.Fatalf("%d agents: no MemoryMax= in percent with two decimals", n)
		}
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		if v := a*100 + b; v <= 0 || n*v > 7500 {
			t.Fatalf("%d agents: MemoryMax=%d‱ each, %d‱ together", n, v, n*v)
		}
	}
}
