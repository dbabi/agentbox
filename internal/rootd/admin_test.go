package rootd

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/ids"
	"agentbox/internal/llm"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/kernelfloor"
	"agentbox/internal/rootd/resolve"
	"agentbox/internal/taskenv"
	"agentbox/internal/taskrun"
)

// App. E: rootd.db is 0600 even when opened under umask 0022 (agentbox reconcile opens it first), and every table is
// STRICT.
func TestOpenDBModeAndStrict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rootd.db")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("rootd.db mode %v, %v: want 0600", fi.Mode().Perm(), err)
	}
	rows, err := db.Query(`SELECT name, sql FROM sqlite_master WHERE type='table'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var name, sql string
		if err := rows.Scan(&name, &sql); err != nil {
			t.Fatal(err)
		}
		n++
		if !strings.HasSuffix(strings.TrimSpace(sql), "STRICT") {
			t.Errorf("table %s is not STRICT", name)
		}
	}
	if err := rows.Err(); err != nil || n == 0 {
		t.Fatalf("%d tables, %v", n, err)
	}
}

// §9: an allowlist edit is INTENT, ACK, effect, RESULT. With auditd down the INTENT gets no ACK and the list stays.
func TestEgressEditIsAudited(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenDB(filepath.Join(dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e := resolve.Entry{Host: "evil.example", Port: 443}
	listed := func() bool {
		l, err := resolve.LoadLists(dir)
		return err == nil && l.AllowedAny("keys", e)
	}
	var recs []map[string]any
	down := true
	s := &server{cfg: Config{EgressDir: dir}, db: db, svc: &resolve.Service{DB: db, Dir: dir},
		audit: func(r map[string]any) error {
			if down {
				return errors.New("connect: no such file or directory")
			}
			r["listed"] = listed()
			recs = append(recs, r)
			return nil
		}}
	req := request{Op: "egress.allow", Svc: "keys", Entry: "evil.example:443"}
	if rep := s.admin(req, peer{}); rep["ok"] != false || listed() {
		t.Fatalf("auditd down: %v, listed %v", rep, listed())
	}
	down = false
	s.admin(req, peer{}) // the refill after it needs nft; the edit and its records are what count here
	if !listed() || len(recs) != 2 || recs[0]["type"] != "INTENT" || recs[0]["origin"] != "admin" || recs[0]["listed"] != false ||
		recs[1]["type"] != "RESULT" || recs[1]["opId"] != recs[0]["opId"] || recs[1]["status"] != "executed" || recs[1]["listed"] != true {
		t.Fatalf("records %v, listed %v", recs, listed())
	}
}

// agent.add and agent.remove are registry admin ops: INTENT, its ACK, the effect, RESULT. A nested subvolume refuses
// the removal before any INTENT and taints the workspace; a removed agent's uid is never handed out again.
func TestAgentOps(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var recs, gits []map[string]any
	var limits []uint64
	applied, nested := 0, map[string][]string{}
	s := &server{db: db, audit: func(r map[string]any) error { recs = append(recs, r); return nil },
		store:   func(a accounts.Agent, l uint64) error { limits = append(limits, l); return nil },
		nested:  func(p string) ([]string, error) { return nested[p], nil },
		applyOS: func() error { applied++; return nil },
		git: func(m map[string]any, _ time.Duration) (map[string]any, error) {
			gits = append(gits, m)
			return map[string]any{"ok": true}, nil
		}}
	call := func(op, args string) reply { return s.admin(request{Op: op, Args: json.RawMessage(args)}, peer{}) }
	if rep := call("agent.add", `{"name":"a","diskBytes":67108864}`); rep["ok"] != true || limits[0] != 64<<20 {
		t.Fatalf("add a: %v %v", rep, limits)
	}
	if len(recs) != 2 || recs[0]["type"] != "INTENT" || recs[0]["name"] != "agent.add" || recs[0]["origin"] != "admin" ||
		recs[1]["type"] != "RESULT" || recs[1]["status"] != "executed" || recs[1]["opId"] != recs[0]["opId"] || applied != 1 {
		t.Fatalf("records %v, applied %d", recs, applied)
	}
	// #330: common, service and app-* are the reserved egress list names, refused before any INTENT
	for _, bad := range []string{`{"name":"A"}`, `{"name":"a","diskBytes":1}`, `{"name":"a","extra":1}`, `{}`,
		`{"name":"common"}`, `{"name":"service"}`, `{"name":"app-x"}`} {
		if rep := call("agent.add", bad); rep["ok"] != false {
			t.Errorf("add %s: %v", bad, rep)
		}
	}
	if len(recs) != 2 {
		t.Fatalf("a refused agent.add was audited: %v", recs[2:])
	}
	call("agent.add", `{"name":"b"}`)
	b := accounts.Agent{N: 2, Name: "b"}
	nested[b.Storage()] = []string{"@var_lib_agentbox_data/agents/b/storage/x"}
	recs = nil
	rep := call("agent.remove", `{"name":"b"}`)
	if rep["ok"] != false || rep["code"] != "NESTED_SUBVOLUME" || rep["tainted"] != true || len(recs) != 1 ||
		recs[0]["type"] != "TAINT" || recs[0]["subject"] != "workspace:b#2" {
		t.Fatalf("nested: %v, records %v", rep, recs)
	}
	if a, err := accounts.Lookup(db, "b"); err != nil || a.N != 2 {
		t.Fatalf("a refused removal must leave b active: %v %v", a, err)
	}
	delete(nested, b.Storage())
	recs = nil
	if rep := call("agent.remove", `{"name":"nope"}`); rep["ok"] != false || len(recs) != 0 {
		t.Fatalf("removing an unknown agent: %v %v", rep, recs)
	}
	attach.BlockTask(db, "b", "task_x", time.Now()) // a block of the old b must not reach a new agent named b
	s.agentSeen("b").Add([]string{"old-b-token-AAAAAAAAAAAAAAAAAAAA"})
	if rep := call("agent.remove", `{"name":"b"}`); rep["ok"] != true || rep["agent"].(map[string]any)["active"] != false || applied != 3 ||
		len(gits) != 1 || gits[0]["call"] != "agent.retire" || gits[0]["agent"] != "b" || gits[0]["n"] != 2 {
		t.Fatalf("remove b: %v, applied %d, agentbox-git calls %v", rep, applied, gits)
	}
	if _, on, _ := attach.Blocked(db, "b"); on || func() bool { all, _ := s.agentSeen("b").All(); return len(all) != 0 }() {
		t.Fatal("removing b left its task block or token versions")
	}
	c := call("agent.add", `{"name":"c"}`)["agent"].(map[string]any)
	if c["n"] != 3 || c["uid"] != 70003 {
		t.Fatalf("after removing b (n 2), c got %v", c)
	}
	if rep := call("agent.list", ""); rep["ok"] != true || len(rep["agents"].([]agentRow)) != 3 {
		t.Fatalf("list: %v", rep)
	}
	recs = nil
	s.audit = func(map[string]any) error { return errors.New("down") }
	if rep := call("agent.add", `{"name":"d"}`); rep["ok"] != false {
		t.Fatalf("auditd down: %v", rep)
	}
	if _, err := accounts.Lookup(db, "d"); err != accounts.ErrNotFound {
		t.Fatalf("auditd down: d was allocated: %v", err)
	}
}

// #209: diskBytes is kept with the ids row. An add that fails after the row commits loses no limit: its rerun without
// diskBytes still gives 1/N the one asked for, and a rerun with another value replaces it.
func TestAgentDiskBytesKept(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var limits []uint64
	storeErr := errors.New("btrfs qgroup limit: no space left on device")
	s := &server{db: db, audit: func(map[string]any) error { return nil },
		store:   func(_ accounts.Agent, l uint64) error { limits = append(limits, l); return storeErr },
		applyOS: func() error { return nil }}
	call := func(args string) reply { return s.admin(request{Op: "agent.add", Args: json.RawMessage(args)}, peer{}) }
	if rep := call(`{"name":"a","diskBytes":67108864}`); rep["ok"] != false {
		t.Fatalf("an add whose store fails: %v", rep)
	}
	storeErr = nil
	if rep := call(`{"name":"a"}`); rep["ok"] != true || fmt.Sprint(limits) != "[67108864 67108864]" {
		t.Fatalf("the rerun: %v, store limits %v", rep, limits)
	}
	call(`{"name":"a","diskBytes":134217728}`)
	call(`{"name":"a"}`)
	if fmt.Sprint(limits[2:]) != "[134217728 134217728]" {
		t.Fatalf("a rerun with another limit, then one with none: store limits %v", limits)
	}
}

// #209: agent.remove retires the row before the OS half tears the account down, so a second remove finds no agent.
// A teardown that fails says what does redo it.
func TestAgentRemoveTeardownHint(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	osErr := error(nil)
	s := &server{db: db, audit: func(map[string]any) error { return nil },
		store:   func(accounts.Agent, uint64) error { return nil },
		nested:  func(string) ([]string, error) { return nil, nil },
		applyOS: func() error { return osErr },
		git:     func(map[string]any, time.Duration) (map[string]any, error) { return map[string]any{"ok": true}, nil }}
	call := func(op string) reply { return s.admin(request{Op: op, Args: json.RawMessage(`{"name":"a"}`)}, peer{}) }
	call("agent.add")
	osErr = errors.New("systemctl start agentbox-accounts.service: exit status 1")
	hint := "agent remove can't retry the teardown: systemctl start agentbox-accounts.service, any later agent add or remove, or a reboot redoes it"
	if rep := call("agent.remove"); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), hint) {
		t.Fatalf("a failed teardown: %v", rep)
	}
	if rep := call("agent.remove"); rep["ok"] != false || rep["error"] != accounts.ErrNotFound.Error() {
		t.Fatalf("a second remove: %v", rep)
	}
}

// #575: the INTENT of an admin op has an op's id. With a denial's, an admin who looks it up finds no DENY record.
func TestAdminIntentIDs(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := accounts.Add(db, "a", accounts.MinDisk, time.Now()); err != nil {
		t.Fatal(err)
	}
	task := ids.New(ids.Task)
	if _, err := db.Exec(`INSERT INTO task_registry(task, agent, uid, chain, origin, trace, deadline, asks_budget) VALUES(?,'a',70001,'[]','admin','t',0,3)`, task); err != nil {
		t.Fatal(err)
	}
	var got []string
	s := &server{db: db, nested: func(string) ([]string, error) { return nil, nil }, audit: func(rec map[string]any) error {
		got = append(got, fmt.Sprintf("%v %v: %v", rec["type"], rec["name"], ids.Is(ids.Op, rec["opId"].(string))))
		return errors.New("down") // with no ACK, each op ends here
	}}
	text, patterns, asks := "", "example.com/*", 5
	for _, r := range []request{{Op: "agent.add", Args: json.RawMessage(`{"name":"b"}`)}, {Op: "agent.remove", Args: json.RawMessage(`{"name":"a"}`)},
		{Op: "go.private.set", Agent: "a", Patterns: &patterns}, {Op: "cache.purge", Agent: "a"}, {Op: "budget.set", Budgets: &text},
		{Op: "budget.set", Task: task, Asks: &asks}, {Op: "policy.set", Policy: &text}} {
		if rep := s.admin(r, peer{}); rep["ok"] != false {
			t.Errorf("%s with no ACK: %v", r.Op, rep)
		}
	}
	s.audited("a", false, nil) // attach.rescan's
	want := "INTENT agent.add: true, INTENT agent.remove: true, INTENT go.private.set: true, INTENT cache.purge: true, INTENT budget.set: true, " +
		"INTENT budget.set: true, INTENT policy.set: true, INTENT attach.rescan: true"
	if s := strings.Join(got, ", "); s != want {
		t.Errorf("an op's id in\n%s\nwant\n%s", s, want)
	}
}

// go.private.set is audited like an egress edit; a bad pattern is refused before any INTENT.
func TestGoPrivateSet(t *testing.T) {
	dir := t.TempDir()
	var recs []map[string]any
	s := &server{cfg: Config{EgressDir: dir}, audit: func(r map[string]any) error { recs = append(recs, r); return nil }}
	p := "corp.example/*"
	if rep := s.admin(request{Op: "go.private.set", Agent: "ga", Patterns: &p}, peer{}); rep["ok"] != true || len(recs) != 2 || recs[0]["name"] != "go.private.set" {
		t.Fatalf("%v %v", rep, recs)
	}
	if gp, _ := taskenv.ReadGoPrivate(dir, "ga"); gp != p {
		t.Fatalf("patterns %q", gp)
	}
	bad := "a b"
	if rep := s.admin(request{Op: "go.private.set", Agent: "ga", Patterns: &bad}, peer{}); rep["ok"] != false || len(recs) != 2 {
		t.Fatalf("bad patterns: %v", rep)
	}
}

// #198: an error that names an agent-made path reaches the admin with each terminal control escaped, and the quotes the
// error already has kept.
func TestEscaped(t *testing.T) {
	in := "open \"a\x1b]52;c;eA==\a\u202eb\": é\u009b\xff"
	if got, want := escaped(in), `open "a\x1b]52;c;eA==\a\u202eb": é\u009b`+"\ufffd"; got != want {
		t.Fatalf("escaped(%q) = %q, want %q", in, got, want)
	}
}

// #222 R50: at stop rootd waits for the request lines in flight, holds new ones back, and gives up after its bound.
func TestDrain(t *testing.T) {
	var s server
	s.reqs.RLock() // a request in flight
	go func() { time.Sleep(100 * time.Millisecond); s.reqs.RUnlock() }()
	if !s.drain(5 * time.Second) {
		t.Fatal("drain gave up on a request that ended")
	}
	var s2 server
	s2.reqs.RLock() // one that outlives the bound
	t0 := time.Now()
	if s2.drain(200*time.Millisecond) || time.Since(t0) < 200*time.Millisecond {
		t.Fatal("drain did not wait out its bound")
	}
	held := make(chan struct{})
	go func() { s2.reqs.RLock(); close(held) }() // a new request line while rootd stops
	select {
	case <-held:
		t.Fatal("a new request ran during the drain")
	case <-time.After(200 * time.Millisecond):
	}
}

// countSeal is rootd's seal half that only counts its calls.
type countSeal struct{ n *int }

func (c countSeal) Create(uint64) error       { *c.n++; return nil }
func (c countSeal) Seal(uint64, string) error { *c.n++; return nil }

// #273: while rootd drains, it still answers. A new gate or admin request line gets the typed stopping refusal at once
// and runs nothing: a task op gets the BUSY denial agentboxd relays. The seal socket and the brokers' resolve sockets
// are served as before: they run no effect, and one in flight may need them, a RESULT its seal, an approved push the
// address of github.com (F2.13). A request in flight writes its reply before the drain ends, and a client that never
// reads holds the drain up only until the write deadline.
func TestDrainAnswers(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "service.list"), []byte("git github.com:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := OpenDB(filepath.Join(dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	seals := 0
	s := &server{db: db, seal: countSeal{&seals}, inconsistent: func() (bool, error) { close(entered); <-release; return false, nil },
		svc: &resolve.Service{DB: db, Dir: dir, Resolver: stubResolver{}, Route: func(netip.Addr) string { return "" },
			Own: func() ([]netip.Prefix, error) { return nil, nil }, Nft: stubNft{}, Flows: func(netip.Addr, uint16, uint32) (int, error) { return 0, nil },
			Now: time.Now, Clock: func() (string, int64) { return "boot", 0 }, Timeout: 10 * time.Minute}}
	// send writes line to name on a fresh connection and returns the client end; answer's error goes to done
	send := func(name, line string, done chan<- error) net.Conn {
		c, r := net.Pipe()
		go func() { err := s.answer(r, name, peer{}, []byte(line)); r.Close(); done <- err }()
		return c
	}
	read := func(c net.Conn) reply {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		line, err := bufio.NewReader(c).ReadBytes('\n')
		var rep reply
		if err != nil || json.Unmarshal(line, &rep) != nil {
			t.Fatalf("no reply: %v %q", err, line)
		}
		return rep
	}
	done1 := make(chan error, 1)
	c1 := send(sockAdmin, `{"op":"quota.check"}`, done1) // in flight: its handler waits for release
	<-entered
	drained := make(chan bool, 1)
	go func() { drained <- s.drain(10 * time.Second) }()
	for s.reqs.TryRLock() { // until the drain waits
		s.reqs.RUnlock()
		time.Sleep(time.Millisecond)
	}
	done := make(chan error, 4)
	if rep := read(send(sockAdmin, `{"op":"agent.list"}`, done)); rep["ok"] != false || rep["reason"] != "stopping" {
		t.Fatalf("admin request during the drain: %v", rep)
	}
	rep := read(send(sockGate, `{"op":"task.op","name":"file.write","task":"T1","agent":"claude"}`, done))
	if d, _ := rep["denial"].(map[string]any); rep["ok"] != false || d["code"] != "BUSY" || d["op"] != "file.write" {
		t.Fatalf("task op during the drain: %v", rep)
	}
	if rep := read(send("resolve-git", `{"op":"resolve","host":"github.com","port":443}`, done)); rep["ok"] != true || fmt.Sprint(rep["addrs"]) != "[93.184.215.14]" {
		t.Fatalf("resolve during the drain: %v", rep)
	}
	if rep := read(send(sockSeal, `{"call":"audit.seal","seg":1,"last_hash":"h"}`, done)); rep["ok"] != true || seals != 1 {
		t.Fatalf("seal during the drain: %v, %d seals", rep, seals)
	}
	close(release)
	select {
	case <-drained:
		t.Fatal("the drain ended before the reply in flight was read")
	case <-time.After(300 * time.Millisecond):
	}
	if rep := read(c1); rep["ok"] != true || rep["fenced"] != false {
		t.Fatalf("the reply in flight: %v", rep)
	}
	if !<-drained || <-done1 != nil {
		t.Fatal("the drain did not end once the reply in flight was written")
	}

	// a client that never reads its reply. Its handler says when it runs, so under the read lock: a probe that took the
	// write lock could make answer's TryRLock fail, and the request would get the stopping refusal instead (#520)
	defer func(d time.Duration) { replyTimeout = d }(replyTimeout)
	replyTimeout = 200 * time.Millisecond
	inFlight := make(chan struct{})
	s2 := &server{db: db, inconsistent: func() (bool, error) { close(inFlight); return false, nil }}
	c, r := net.Pipe()
	defer c.Close()
	go s2.answer(r, sockAdmin, peer{}, []byte(`{"op":"quota.check"}`))
	select {
	case <-inFlight:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never got in flight")
	}
	t0 := time.Now()
	if !s2.drain(5*time.Second) || time.Since(t0) > 2*time.Second {
		t.Fatalf("a client that never reads held the drain up for %v", time.Since(t0))
	}
}

// #273: a box set up wrong is a refusal, which systemd never restarts: rootd.db in another mode than WAL with
// synchronous=FULL and secure_delete, and no agentbox-audit user or group, or an id of theirs past an int32.
func TestStartRefusals(t *testing.T) {
	mem, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	if err := walFull(mem); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "journal_mode=memory") {
		t.Fatalf("an in-memory store: %v", err)
	}
	// #958: one that doesn't overwrite what it deletes keeps the text of a purged fact
	keeps, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "rootd.db")+"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=secure_delete(OFF)")
	if err != nil {
		t.Fatal(err)
	}
	defer keeps.Close()
	if err := walFull(keeps); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "secure_delete=0") {
		t.Fatalf("a store without secure_delete: %v", err)
	}
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	u, g := lookupUID, lookupGID
	for _, c := range []struct {
		uid, gid uint32
		ok       bool
	}{{990, 990, true}, {math.MaxInt32, math.MaxInt32, true}, {math.MaxInt32 + 1, 990, false}, {990, math.MaxInt32 + 1, false}, {math.MaxUint32, 990, false}} {
		lookupUID = func(string) (uint32, bool) { return c.uid, true }
		lookupGID = func(string) (uint32, bool) { return c.gid, true }
		if uid, gid, err := auditIDs(); c.ok && (err != nil || uid != c.uid || gid != c.gid) || !c.ok && !errors.Is(err, ErrRefused) {
			t.Errorf("agentbox-audit's uid %d and gid %d: %d, %d, %v", c.uid, c.gid, uid, gid, err)
		}
	}
	lookupUID, lookupGID = u, g
	if _, ok := lookupUID("agentbox-audit"); ok {
		t.Skip("skipped: this host has an agentbox-audit user")
	}
	if _, _, err := auditIDs(); !errors.Is(err, ErrRefused) {
		t.Fatalf("no agentbox-audit user: %v", err)
	}
}

// #219 R154: at start, a refill whose COMMIT failed after nft ran is an alert, not an exit: the kernel then holds a
// subset of rootd.db's rows, which fwcheck accepts, and the timer refill retries. Any other refill error stops rootd.
func TestStartRefill(t *testing.T) {
	var alerts []string
	alert := func(title, msg string) error {
		alerts = append(alerts, title+": "+msg)
		return errors.New("outbox full")
	}
	if err := startRefill(fmt.Errorf("refill: %w", resolve.ErrNotRecorded), alert); err != nil || len(alerts) != 1 ||
		!strings.HasPrefix(alerts[0], "agentbox: rootd.db: ") {
		t.Fatalf("a commit that failed after nft ran: %v, alerts %q", err, alerts)
	}
	for _, e := range []error{errors.New("nft: injected failure"),
		errors.Join(errors.New("service.list:1: bad line"), errors.New("database is locked"))} {
		if err := startRefill(e, alert); err != e || len(alerts) != 1 {
			t.Errorf("%v: %v, alerts %q", e, err, alerts)
		}
	}
	if err := startRefill(nil, alert); err != nil || len(alerts) != 1 {
		t.Fatalf("no error: %v, alerts %q", err, alerts)
	}
}

// exportOf is s's audit.export through c's far end, read whole: the reply line, then the rest.
func exportOf(s *server) (string, []byte) {
	cli, srv := net.Pipe()
	go func() { s.export(srv); srv.Close() }()
	b, _ := io.ReadAll(cli)
	line, rest, _ := bytes.Cut(b, []byte("\n"))
	return string(line), rest
}

// #133: audit.export answers {ok:true}, then the tar of the audit segments, ascending, each as its file holds it,
// which audit.ReadExport takes. An audit dir it can't read is the reply's error, with no tar after it.
func TestAuditExport(t *testing.T) {
	dir := t.TempDir()
	for n, b := range map[uint64]string{1: "one\n", 2: "two\n", 10: "ten\n"} {
		if err := os.WriteFile(filepath.Join(dir, audit.SegName(n)), []byte(b), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	s := &server{cfg: Config{AuditDir: dir}}
	line, tarb := exportOf(s)
	var got []string
	err := audit.ReadExport(bytes.NewReader(tarb), func(n uint64, data []byte) error {
		got = append(got, audit.SegName(n)+":"+string(data))
		return nil
	})
	if line != `{"ok":true}` || err != nil || strings.Join(got, "") != "seg-000001.jsonl:one\nseg-000002.jsonl:two\nseg-000010.jsonl:ten\n" {
		t.Errorf("audit.export: %s, %v, %q", line, err, got)
	}
	s.cfg.AuditDir = filepath.Join(dir, "gone")
	if line, rest := exportOf(s); !strings.HasPrefix(line, `{"error":"open `) || !strings.Contains(line, `"ok":false`) || len(rest) != 0 {
		t.Errorf("an audit dir it can't read: %s, then %q", line, rest)
	}
}

// #736: status on rootd-admin.sock replies {ok, release: {version, registryDigest}}, agentbox status's first section:
// the release this rootd runs and the digest of the registry it checked at start. #755 adds its onfailure section: the
// triage agent, none until onfailure.set names one. #31 adds decide's: its socket, here off. #29 adds the OS lock's. #757
// adds the task image's: here a test box's own. #122 adds the agent CLIs': their floors, and here no task ran one yet. #116
// adds the kernel's. #951 adds each agent's taint, once the box has an agent, and #963 its facts, if there is anything to say of them.
// #975 adds the agents near a cap on asks, here none. #983 adds to decide's what agentboxd, here not there to ask, knows of the box's speed. #1014 adds the removed agents that
// aren't cleaned up after yet, if there are any.
func TestStatusReply(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	wasB, wasC := booted, committedEntry
	t.Cleanup(func() { booted, committedEntry = wasB, wasC })
	booted = func() (string, string, error) { return "gen-3", genKernel, nil }
	committedEntry = func() (string, error) { return gens.Entry("gen-3", genKernel), nil }
	units := func(args ...string) ([]byte, error) { return []byte("ActiveState=inactive\n"), nil }
	sock := filepath.Join(t.TempDir(), "llama.sock")
	s := &server{cfg: Config{Version: "0.7.0", Model: filepath.Join(t.TempDir(), "none.gguf"), Systemctl: units, DecideSock: sock, Tasks: TaskConfig{Image: "stub"}}, db: db}
	rep := s.admin(request{Op: "status"}, peer{})
	b, _ := json.Marshal(rep)
	model := `{"bytes":675710816,"decide":"inactive","name":"Qwen2.5-0.5B-Instruct Q8_0","sha256":"` + llm.ModelSHA256 + `","state":"missing","task":"inactive","url":"` + llm.ModelURL + `"}`
	clis := `{"claude":{"floor":"` + taskrun.CLIFloors["claude"] + `","state":"not seen"},"codex":{"floor":"` + taskrun.CLIFloors["codex"] + `","state":"not seen"},"opencode":{"floor":"` + taskrun.CLIFloors["opencode"] + `","state":"not seen"}}`
	if want := `{"clis":` + clis + `,"decide":{"socket":"` + sock + `","speed":"unknown: agentboxd gave no answer: service not installed","state":"off","why":"its socket is missing"},"image":{"image":"stub","state":"test image"},"kernel":{"agents":"may start","floor":"` +
		kernelfloor.Minimum + `","lists":"none read","running":"` + genKernel + `"},"model":` + model + `,"ok":true,"onfailure":{"agent":"none"},"os":{"lock":"free"},"release":{"registryDigest":"` +
		ops.Digest() + `","version":"0.7.0"}}`; string(b) != want {
		t.Errorf("status: %s, want %s", b, want)
	}
	if _, err := accounts.Add(db, "claude", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	if rep := s.admin(request{Op: "status"}, peer{}); fmt.Sprint(rep["taint"], rep["memory"]) != "map[claude:unknown: auditd doesn't answer] map[claude:unknown: agentboxd doesn't answer]" ||
		rep["decide"] == nil || rep["asks"] != nil || rep["cleanup"] != nil {
		t.Errorf("status with an agent, and neither auditd nor agentboxd: %v", rep)
	}
	if _, err := accounts.Retire(db, "claude", time.UnixMilli(0), func(tx *sql.Tx) error { _, err := tx.Exec(queueCleanup, "claude"); return err }); err != nil {
		t.Fatal(err)
	}
	if rep := s.admin(request{Op: "status"}, peer{}); !strings.Contains(fmt.Sprint(rep["cleanup"]), "claude#1:removed 1970-01-01T00:00:00Z, but the git service") {
		t.Errorf("status with a clean-up that isn't done: %v", rep)
	}
}
