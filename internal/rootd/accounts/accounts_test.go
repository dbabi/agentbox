package accounts

import (
	"database/sql"
	"fmt"
	"os"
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
	for _, schema := range []string{Schema, AppSchema} {
		if _, err := db.Exec(schema); err != nil {
			t.Fatal(err)
		}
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
	sub, err := RenderSubids(nil, all, nil)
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

// #757: a removed agent's podman store goes empty into its archive: the images, and what a load left that the removal
// ended. Nothing outside it goes with it, where a link leads or beside it, and a store already empty, or none, is no error.
func TestEmptyStore(t *testing.T) {
	agent := t.TempDir()
	store, home := filepath.Join(agent, "storage"), filepath.Join(agent, "session-home")
	for _, d := range []string{store + "/overlay/l", store + "/overlay/ab/diff/usr/bin", store + "/load", home} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{store + "/overlay/ab/diff/usr/bin/true", store + "/load/copy", store + "/storage.lock", home + "/history"} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, to := range map[string]string{store + "/home": home, store + "/overlay/l/AB": "../ab/diff", store + "/overlay/ab/diff/home": home} {
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := emptyStore(store); err != nil {
			t.Fatal(err)
		}
		if es, err := os.ReadDir(store); err != nil || len(es) != 0 {
			t.Fatalf("the store holds %v, %v", es, err)
		}
	}
	if b, err := os.ReadFile(home + "/history"); err != nil || string(b) != "x" {
		t.Errorf("session-home's file: %q, %v", b, err)
	}
	if err := emptyStore(filepath.Join(agent, "none")); err != nil {
		t.Errorf("no store: %v", err)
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
	// #746: app M's uid is in the confined set's app range, its sub-id block in the span, past every agent's
	var alo, ahi int
	fmt.Sscanf(fw.Confined[1], "%d-%d", &alo, &ahi)
	for _, m := range []int{1, MaxN} {
		a := App{M: m}
		if a.UID() != 71000+m || a.UID() < alo || a.UID() > ahi || a.SubID() != 0x74000000+m*65536 || a.SubID()+SubSize-1 > shi ||
			a.SubID()%SubSize != 0 || a.SubID() <= (Agent{N: MaxN}).SubID() || a.UID() >= UIDEnd {
			t.Errorf("M=%d: uid %d sub-ids %#x outside %v", m, a.UID(), a.SubID(), fw.Confined)
		}
	}
	if SubBase != slo || SubEnd != shi+1 {
		t.Errorf("sub-id span %#x-%#x, fw.Confined %v", SubBase, SubEnd, fw.Confined)
	}
}

func TestRenderSubids(t *testing.T) {
	cur := "# kept\nboxadmin:100000:65536\nag-old:1879113728:65536\n\n"
	got, err := RenderSubids([]byte(cur), []Agent{{N: 2, Name: "x", Active: true}}, nil)
	if err != nil || string(got) != "# kept\nboxadmin:100000:65536\nag-x:1879179264:65536\n" {
		t.Fatalf("%q %v", got, err)
	}
	// #746: every app-<M> line comes from the live apps, by M, after the agents'; a retired app's goes, and so does any
	// other app-<digits> line, whatever its range; a user named app-<word> is any other entry
	cur = "boxadmin:100000:65536\napp-3:1946353664:65536\napp-007:1879048192:65536\napp-web:200000:65536\nag-x:1879179264:65536\n"
	apps := []App{{M: 1, State: "running"}, {M: 2, State: "retired"}, {M: 999, State: "building"}}
	got, err = RenderSubids([]byte(cur), []Agent{{N: 2, Name: "x", Active: true}}, apps)
	if want := "boxadmin:100000:65536\napp-web:200000:65536\nag-x:1879179264:65536\napp-1:1946222592:65536\napp-999:2011627520:65536\n"; err != nil || string(got) != want {
		t.Fatalf("apps: %q %v, want %q", got, err, want)
	}
	if _, err := RenderSubids([]byte("app-web:1946222592:65536\n"), nil, nil); err == nil {
		t.Error("a user named app-web with a range in the app sub-id blocks was kept")
	}
	for _, bad := range []string{"evil:1879048192:1\n", "evil:1879000000:100000\n", "evil:2013265919:1\n", "bad line\n", "x:1:y\n"} {
		if _, err := RenderSubids([]byte(bad), nil, nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := RenderSubids([]byte("ok:2013265920:65536\nok2:1878982656:65536\n"), nil, nil); err != nil {
		t.Errorf("entries just outside the span: %v", err)
	}
	// #209: lines shadow reads differently (it takes 0-prefixed numbers as octal and a numeric owner as a uid, and
	// count 0 or a wrapped count spans every id), and lines that reach the agent and app uids 70000-71999
	for _, bad := range []string{"bob:016000200000:65536\n", "bob:0x70010000:65536\n", "bob:1:18446744073709551615\n", "bob:0:0\n",
		"bob:4294967295:2\n", "bob:4294967296:1\n", "70001:100000:65536\n", "+70001:100000:65536\n", "071999:100000:65536\n",
		"bob:70000:2000\n", "bob:70001:1\n", "bob:4000:66001\n", "bob:71999:1\n"} {
		if _, err := RenderSubids([]byte(bad), nil, nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := RenderSubids([]byte("a:4000:66000\nb:72000:28000\n69999:100000:65536\n72000:100000:65536\nc:4294901760:65536\n"), nil, nil); err != nil {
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

// #861: an app's restart under way opens sessions of the user while the live teardown runs, so userdel refuses it as busy.
// The teardown starts over from the stop, and stops user@ once more after the delete; a user that stays busy ends it.
func TestEndUser(t *testing.T) {
	bin, left := t.TempDir(), filepath.Join(t.TempDir(), "left")
	calls := filepath.Join(filepath.Dir(left), "calls")
	for name, body := range map[string]string{"loginctl": "", "systemctl": "", "pkill": "", "pgrep": "exit 1",
		"userdel": `n=$(/bin/cat "$LEFT"); [ "$n" = 0 ] || { echo $((n - 1)) > "$LEFT"; echo "userdel: user $1 is currently used by process 7" >&2; exit 8; }`} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\necho \""+name+" $*\" >> \"$CALLS\"\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	t.Setenv("LEFT", left)
	t.Setenv("CALLS", calls)
	stop := "loginctl disable-linger app-6\nloginctl terminate-user app-6\nsystemctl stop user@71006.service\nsystemctl reset-failed user@71006.service\n"
	try := stop + "pkill -KILL -U 71006\npgrep -U 71006\nuserdel app-6\n"
	for _, c := range []struct {
		busy int
		want string
	}{{0, try + stop}, {2, try + try + try + stop}, {endTries, strings.Repeat(try, endTries)}} {
		os.Remove(calls)
		if err := os.WriteFile(left, []byte(strconv.Itoa(c.busy)), 0o644); err != nil {
			t.Fatal(err)
		}
		err := endUser("app-6", 71006)
		got, _ := os.ReadFile(calls)
		if (err != nil) != (c.busy == endTries) || string(got) != c.want {
			t.Errorf("busy %d times: %v, calls\n%swant\n%s", c.busy, err, got, c.want)
		}
	}
}

// #276: a stop that catches user@ in its ExecStartPre fails the unit, so the live teardown resets it after the stop.
func TestStopCmds(t *testing.T) {
	got := fmt.Sprint(Agent{N: 6, Name: "x"}.stopCmds())
	if want := "[[loginctl disable-linger ag-x] [loginctl terminate-user ag-x] [systemctl stop user@70006.service] " +
		"[systemctl reset-failed user@70006.service]]"; got != want {
		t.Errorf("teardown stops\n%s\nwant\n%s", got, want)
	}
	a := App{M: 6}
	if got, want := fmt.Sprint(stopCmds(a.User(), a.UID())), "[[loginctl disable-linger app-6] [loginctl terminate-user app-6] "+
		"[systemctl stop user@71006.service] [systemctl reset-failed user@71006.service]]"; got != want {
		t.Errorf("an app's teardown stops\n%s\nwant\n%s", got, want)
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
	// #898: PID 1 hangs on a start in a cgroup the quota fence froze, so systemd starts no user manager while it is up
	if unit, _, _ := strings.Cut(a.UserDropIn(), "[Service]\n"); !strings.Contains(unit, "\nAssertPathExists=!/run/agentbox-gate/quota-fence\n") {
		t.Errorf("user@ drop-in: a start passes the quota fence:\n%s", unit)
	}
	if c := a.StorageConf(); c != "[storage]\ndriver = \"overlay\"\ngraphroot = \"/var/lib/agentbox/data/agents/claude/storage\"\nrunroot = \"/run/user/70001/containers\"\n" {
		t.Errorf("storage.conf:\n%s", c)
	}
	// #746: an app's user@ drop-in is an agent's with its own XDG dirs, and Wants= and After= the proxy in [Unit]
	app := App{M: 7, Owner: "claude", OwnerN: 1, Name: "web", State: "stopped"}
	want = strings.ReplaceAll(a.UserDropIn(), "/xdg/claude/", "/xdg/app-7/")
	want = strings.Replace(want, "[Service]\n", "Wants=agentbox-proxy.service\nAfter=agentbox-proxy.service\n[Service]\n", 1)
	// Quadlet reads only the app's root-owned dir: never /run/user/<uid>/containers/systemd, which the app's uid writes,
	// nor /etc/containers/systemd/users
	want += "Environment=QUADLET_UNIT_DIRS=/var/lib/agentbox/control/xdg/app-7/config/containers/systemd\n"
	// #926: podman in the app's part of RAM asks for no huge pages, and collects its heap sooner; the pod's units may have
	// the box's own OOM score, 0
	want += "Environment=GLIBC_TUNABLES=glibc.malloc.hugetlb=0 GOGC=25\nOOMScoreAdjust=0\n"
	if d := app.UserDropIn(); d != want || app.userDropIn() != "/etc/systemd/system/user@71007.service.d/50-agentbox.conf" ||
		app.sliceDropIn() != "/etc/systemd/system/user-71007.slice.d/50-agentbox.conf" {
		t.Errorf("an app's user@ drop-in:\n%s\nwant\n%s", d, want)
	}
	if unit, _, _ := strings.Cut(app.UserDropIn(), "[Service]\n"); strings.Contains(unit, "Requires=agentbox-proxy") {
		t.Errorf("an app's user manager requires the proxy, so a proxy stop would stop its pod:\n%s", unit)
	}
	// PID 1 binds its ingress port on 127.0.0.1 alone, from its own instance's drop-in and wants link
	if d := app.IngressDropIn(); d != "# Written by agentbox from rootd's apps table (ARCHITECTURE.md §2.1): app-7's ingress port.\n[Socket]\nListenStream=127.0.0.1:45007\n" ||
		app.ingressDropIn() != "/etc/systemd/system/agentbox-ingress@7.socket.d/50-agentbox.conf" || app.ingressWants() != "/etc/systemd/system/sockets.target.wants/agentbox-ingress@7.socket" {
		t.Errorf("an app's ingress socket: %s, %s:\n%s", app.ingressDropIn(), app.ingressWants(), d)
	}
	if c := app.StorageConf(); c != "[storage]\ndriver = \"overlay\"\ngraphroot = \"/var/lib/agentbox/data/images/app-7/storage\"\nrunroot = \"/run/user/71007/containers\"\n" {
		t.Errorf("an app's storage.conf:\n%s", c)
	}
	// its paths name its M alone, never its name or owner: other agents can list them
	for _, p := range []string{app.Srv(), app.Images(), app.Storage(), app.Home(), app.XDG(), app.SrvArchive(), app.Archive(), app.User()} {
		if strings.Contains(p, "web") || strings.Contains(p, "claude") || !strings.Contains(p, "app-7") {
			t.Errorf("app path %s", p)
		}
	}
}

// #218 R222: each of n active agents' slices gets 1/n of 75% of RAM as MemoryMax= and no swap, so the agents together
// never hold more than 75% of RAM, however many there are. systemd reads a percentage of MemoryMax= as a share of
// physical RAM, with at most two decimals. No MemoryHigh=: with no swap it would throttle a task past it instead of
// letting the OOM killer end it. #746: while any app is live the agents share 60%, and the apps 15% in equal parts,
// with the agents' other limits, so agents and apps together still hold at most 75%.
func TestSliceDropIn(t *testing.T) {
	for _, tc := range []struct {
		d, max string
	}{{SliceDropIn(1, 0), "75.00%"}, {SliceDropIn(2, 0), "37.50%"}, {SliceDropIn(3, 0), "25.00%"}, {SliceDropIn(8, 0), "9.37%"},
		{SliceDropIn(MaxN, 0), "0.07%"}, {SliceDropIn(1, 1), "60.00%"}, {SliceDropIn(2, 5), "30.00%"}, {SliceDropIn(7, MaxN), "8.57%"},
		{SliceDropIn(MaxN, 1), "0.06%"}, {AppSliceDropIn(1), "15.00%"}, {AppSliceDropIn(2), "7.50%"}, {AppSliceDropIn(7), "2.14%"},
		{AppSliceDropIn(MaxN), "0.01%"}} {
		want := "\n[Slice]\nCPUWeight=100\nMemoryMax=" + tc.max + "\nMemorySwapMax=0\nTasksMax=4096\nIOWeight=100\n"
		if !strings.HasPrefix(tc.d, "# Written by agentbox") || !strings.HasSuffix(tc.d, want) || strings.Count(tc.d, "\n") != 7 {
			t.Errorf("slice drop-in\n%s\nwant a comment line, then%s", tc.d, want)
		}
	}
	if d := SliceDropIn(1, 0); !strings.Contains(d, "Active agents: 1, each with an equal part of 75% of RAM and no swap.") {
		t.Errorf("an agent's slice drop-in, no app:\n%s", d)
	}
	if d := SliceDropIn(2, 1); !strings.Contains(d, "Active agents: 2, each with an equal part of 60% (the live apps hold 15%) of RAM and no swap.") {
		t.Errorf("an agent's slice drop-in beside an app:\n%s", d)
	}
	if d := AppSliceDropIn(3); !strings.Contains(d, "Live apps: 3, each with an equal part of 15% of RAM and no swap.") {
		t.Errorf("an app's slice drop-in:\n%s", d)
	}
	pc := regexp.MustCompile(`(?m)^MemoryMax=([0-9]+)\.([0-9]{2})%$`)
	part := func(d string) int {
		m := pc.FindStringSubmatch(d)
		if m == nil {
			t.Fatalf("no MemoryMax= in percent with two decimals:\n%s", d)
		}
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		return a*100 + b
	}
	for n := 1; n <= MaxN; n++ {
		if v := part(SliceDropIn(n, 0)); v <= 0 || n*v > 7500 {
			t.Fatalf("%d agents: MemoryMax=%d‱ each, %d‱ together", n, v, n*v)
		}
		for _, m := range []int{1, 2, 3, 7, n, MaxN} {
			if v, w := part(SliceDropIn(n, m)), part(AppSliceDropIn(m)); v <= 0 || w <= 0 || n*v > 6000 || m*w > 1500 {
				t.Fatalf("%d agents and %d apps: %d‱ each agent, %d‱ each app", n, m, v, w)
			}
		}
	}
	// #926: MaxApps is the most apps whose parts, as the drop-in gives them, are at least MinAppPart: eight on a 4 GB VM,
	// seven on amd64 with UEFI, whose firmware keeps more of the RAM
	for _, c := range []struct {
		kib  uint64
		want int
	}{{256 << 10, 0}, {3978053, 8}, {3915928, 7}, {1 << 30, MaxN}, {512 << 10, 1}, {2 << 20, 4}, {16 << 20, 34}, {64 << 20, 136}} {
		n := MaxApps(c.kib << 10)
		app := func(n int) uint64 { return c.kib << 10 / 10000 * uint64(part(AppSliceDropIn(n))) }
		if n != c.want || n > 0 && app(n) < MinAppPart || n < MaxN && app(n+1) >= MinAppPart {
			t.Errorf("%d kB of RAM: at most %d apps, want %d", c.kib, n, c.want)
		}
	}
}
