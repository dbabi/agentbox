package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/canary"
	"agentbox/internal/ids"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/resolve"
	"agentbox/internal/secrets"
	"agentbox/internal/wsfs"
)

// #104: a planted credential blocks the next task, naming the file and type; --ack-secrets with the count lets it
// start; a grant for the credential's host names it and makes the next task scan again; a fixed file unblocks.
func TestSecretGate(t *testing.T) {
	r := newRig(t)
	var hits []secrets.Hit
	var scanErr error
	scans := 0
	r.t.cfg.SecretScan = func(Account, []byte, []string) ([]secrets.Hit, int, error) { scans++; return hits, 0, scanErr }
	acct, _ := r.t.cfg.Accounts.Lookup("claude")
	start := func() reply {
		req, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
		return r.t.start(ids.New(ids.Task), "claude", "admin:"+req)
	}
	gh := secrets.Hit{Path: "notes/token.txt", Rule: "github-pat", Line: 3}
	hits = []secrets.Hit{gh}
	rep := start()
	if rep["ok"] != false || rep["reason"] != SecretsInWorkspace || !strings.Contains(rep["error"].(string), "notes/token.txt:3 (github-pat)") || len(r.launch) != 0 {
		t.Fatalf("planted token: %v, launches %d", rep, len(r.launch))
	}
	for _, ack := range []int{2, -1} { // #273: no count but the hit count passes, a negative one included
		if rep := r.t.secretGate(acct, ack); rep["reason"] != SecretsAckMismatch {
			t.Fatalf("--ack-secrets %d for 1 hit: %v", ack, rep)
		}
	}
	if rep := r.t.secretGate(acct, 1); rep != nil {
		t.Fatalf("--ack-secrets 1: %v", rep)
	}
	n := scans
	if rep := start(); rep["ok"] != true || scans != n {
		t.Fatalf("after the ack: %v, scans %d -> %d (want no new scan)", rep, n, scans)
	}
	found, failed, _ := r.t.grantScan([]string{"claude"}, "api.github.com")
	if len(failed) != 0 || len(found) != 1 || found[0]["type"] != "github-pat" || found[0]["path"] != gh.Path {
		t.Fatalf("grant scan: %v %v", found, failed)
	}
	// #222 R52: the ack came while github was not allowed, so a github grant drops it and the next task blocks, as the
	// grant's warning says, until a new --ack-secrets
	if err := r.t.dropAcks([]string{"claude"}, "api.github.com"); err != nil {
		t.Fatal(err)
	}
	if rep := start(); rep["reason"] != SecretsInWorkspace {
		t.Fatalf("a task after the grant, on the ack from before it: %v", rep)
	}
	if rep := r.t.secretGate(acct, 1); rep != nil {
		t.Fatalf("--ack-secrets 1 after the grant: %v", rep)
	}
	if found, _, _ := r.t.grantScan([]string{"claude"}, "pypi.org"); len(found) != 0 {
		t.Fatalf("a grant for another host named it: %v", found)
	}
	if err := r.t.dropAcks([]string{"claude"}, "pypi.org"); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := r.t.loadScan(accounts.WorkspaceSubject("claude", int(acct.UID))); !slices.Equal(st.acked, []secrets.Hit{gh}) {
		t.Fatalf("a grant for another host changed the acks: %v", st.acked)
	}
	hits = append(hits, secrets.Hit{Path: ".env", Rule: "aws-access-token", Line: 1})
	if rep := start(); rep["reason"] != SecretsInWorkspace || !strings.Contains(rep["error"].(string), ".env:1 (aws-access-token)") {
		t.Fatalf("a new unacknowledged hit: %v", rep)
	}
	hits = nil
	if rep := start(); rep["ok"] != true {
		t.Fatalf("fixed: %v", rep)
	}
	// #208: a scan that fails at a grant leaves the workspace unchecked, so the next task scans again, and a failed
	// scan blocks it
	scanErr = errors.New("boom")
	if _, failed, _ := r.t.grantScan([]string{"claude"}, "api.github.com"); !slices.Equal(failed, []string{"claude"}) {
		t.Fatalf("a failed grant scan: %v", failed)
	}
	n = scans
	if rep := start(); rep["reason"] != SecretScanFailed || scans != n+1 {
		t.Fatalf("after a failed grant scan: %v, scans %d -> %d (want a new scan)", rep, n, scans)
	}
	// a scan cut off at MaxHits read only part of the workspace: tasks stay blocked, and no --ack-secrets passes it
	hits, scanErr = []secrets.Hit{gh}, errTooManyHits
	for _, ack := range []int{0, 1} {
		if rep := r.t.secretGate(acct, ack); rep["reason"] != SecretsTooMany || !strings.Contains(rep["error"].(string), "stopped at") {
			t.Fatalf("a truncated scan, --ack-secrets %d: %v", ack, rep)
		}
	}
	if found, failed, _ := r.t.grantScan([]string{"claude"}, "api.github.com"); !slices.Equal(failed, []string{"claude"}) || len(found) != 1 {
		t.Fatalf("a truncated scan at a grant: %v %v", found, failed)
	}
	scanErr = nil
	if rep := r.t.secretGate(acct, 1); rep != nil {
		t.Fatalf("a whole scan again, acknowledged: %v", rep)
	}
}

// lookups is an Accounts whose Lookup fails with a read error, from call fail on (0: never).
type lookups struct {
	Accounts
	n, fail int
}

func (l *lookups) Lookup(a string) (Account, error) {
	if l.n++; l.fail > 0 && l.n >= l.fail {
		return Account{}, errors.New("disk I/O error")
	}
	return l.Accounts.Lookup(a)
}

// grantServer is a server on r's rootd.db and tasks with the egress lists in dir, whose audit.head names a fixed head:
// the one audit query a human-started P makes (#347).
func grantServer(t *testing.T, r *rig, dir string) *server {
	s := &server{db: r.db, tasks: r.t, cfg: Config{EgressDir: dir, Version: "0.6.0", UpdatePolicy: filepath.Join(dir, "update-policy")},
		svc: &resolve.Service{DB: r.db, Dir: dir}, audit: r.t.audit, auditQ: func(q map[string]any) (map[string]any, error) {
			if q["type"] != "audit.head" {
				return nil, errors.New("no auditd")
			}
			return map[string]any{"ok": true, "head": map[string]any{"segment": 1, "seq": 1, "hash": strings.Repeat("0", 64)}}, nil
		}}
	s.policy.Store(mustLoad(t, ""))
	return s
}

// #222: an egress grant that would let a task use a workspace credential against the new host is refused, with nothing
// sent to auditd, no P and the lists and acks as they were, until --ack-secrets gives the count. Then it is the P an
// approver signs (#359), which drops no ack either: its effect does (TestEgressAllowedUntilRemoval). A failed scan
// refuses any grant. #273: so do a negative count, a grant with no agent list and one whose agent lookup fails.
func TestEgressGrantRefused(t *testing.T) {
	r := newRig(t)
	if _, err := accounts.Add(r.db, "claude", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	gh := secrets.Hit{Path: "notes/token.txt", Rule: "github-pat", Line: 3}
	var scanErr error
	r.t.cfg.SecretScan = func(Account, []byte, []string) ([]secrets.Hit, int, error) { return []secrets.Hit{gh}, 0, scanErr }
	acct, _ := r.t.cfg.Accounts.Lookup("claude")
	if rep := r.t.secretGate(acct, 1); rep != nil {
		t.Fatal(rep)
	}
	dir := r.t.cfg.EgressDir
	os.MkdirAll(dir, 0o700)
	s := grantServer(t, r, dir)
	start := func() reply {
		req, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
		return r.t.start(ids.New(ids.Task), "claude", "admin:"+req)
	}
	listed := func(host string) bool {
		l, err := resolve.LoadLists(dir)
		return err == nil && l.AllowedAny("proxy", resolve.Entry{Host: host, Port: 443})
	}
	grant := func(host string, ack int) reply {
		return s.admin(request{Op: "egress.allow", Host: host, Port: 443, AckSecrets: ack}, peer{})
	}
	asks := func() (n int) { r.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&n); return n }
	r.reset()
	for ack, want := range map[int]string{0: SecretsInWorkspace, 2: SecretsAckMismatch, -1: SecretsAckMismatch} {
		rep := grant("api.github.com", ack)
		if rep["ok"] != false || rep["reason"] != want || listed("api.github.com") || len(r.recs()) != 0 || asks() != 0 {
			t.Fatalf("--ack-secrets %d: %v, listed %v, records %v", ack, rep, listed("api.github.com"), r.recs())
		}
		if ack == 0 && !strings.Contains(rep["error"].(string), "a github-pat in claude's workspace (notes/token.txt:3)") {
			t.Fatalf("the refusal does not name the token: %v", rep)
		}
	}
	if rep := start(); rep["ok"] != true {
		t.Fatalf("a refused grant dropped the ack: %v", rep)
	}
	r.reset()
	rep := grant("api.github.com", 1)
	if w, _ := rep["warning"].(string); rep["ok"] != true || !ids.Is(ids.Pending, fmt.Sprint(rep["pending"])) || listed("api.github.com") ||
		!strings.Contains(w, "a github-pat in claude's workspace (notes/token.txt:3)") || !strings.Contains(w, "Once the grant runs") || len(r.recs()) != 0 {
		t.Fatalf("--ack-secrets 1: %v, records %v", rep, r.recs())
	}
	if rep := start(); rep["ok"] != true {
		t.Fatalf("a task after the P, which runs nothing until an approver signs it: %v", rep)
	}
	scanErr = errors.New("boom")
	r.reset()
	if rep := grant("pypi.org", 1); rep["reason"] != SecretScanFailed || !slices.Equal(rep["secretScanFailed"].([]string), []string{"claude"}) ||
		listed("pypi.org") || len(r.recs()) != 0 {
		t.Fatalf("a grant whose scan failed: %v, records %v", rep, r.recs())
	}
	scanErr = nil
	acc := &lookups{Accounts: r.t.cfg.Accounts, fail: 1}
	r.t.cfg.Accounts = acc
	if rep := grant("pypi.org", 0); rep["reason"] != SecretScanFailed || !slices.Equal(rep["secretScanFailed"].([]string), []string{"claude"}) ||
		listed("pypi.org") || len(r.recs()) != 0 {
		t.Fatalf("a grant whose agent lookup failed: %v, records %v", rep, r.recs())
	}
	if err := r.t.dropAcks([]string{"claude"}, "pypi.org"); err == nil {
		t.Fatal("dropAcks went on past a failed lookup")
	}
	r.t.cfg.Accounts = acc.Accounts
	r.reset()
	if _, err := r.db.Exec(`ALTER TABLE ids RENAME TO ids_gone`); err != nil {
		t.Fatal(err)
	}
	if rep := grant("pypi.org", 0); rep["reason"] != SecretScanFailed || !strings.Contains(rep["error"].(string), "no agent list") ||
		listed("pypi.org") || len(r.recs()) != 0 {
		t.Fatalf("a grant with no agent list: %v, records %v", rep, r.recs())
	}
}

// #289: rootd keeps the SHA-256 of each task's canary by its workspace, past the task's end, and gives every later
// scan of that workspace the list. A copy the task left there is counted apart: the next grant names no credential and
// says how many canaries it counted, and the next task starts. A real-shaped key beside it still refuses both. The list
// is keyed by the workspace subject, so a new agent of the same name (another N) starts with none.
func TestSecretScanCanaries(t *testing.T) {
	r := newRig(t)
	if _, err := accounts.Add(r.db, "claude", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	var given []string
	// the scan unit's half, as agentbox secretscan --stdin runs it on the lines rootd sends
	r.t.cfg.SecretScan = func(_ Account, key []byte, canaries []string) ([]secrets.Hit, int, error) {
		given = canaries
		in, err := secrets.ReadInput(strings.NewReader(scanInput(key, canaries)))
		if err != nil {
			return nil, 0, err
		}
		rep, err := secrets.Scan(ws, in)
		return rep.Hits, rep.Canaries, err
	}
	start := func() reply {
		req, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
		return r.t.start(ids.New(ids.Task), "claude", "admin:"+req)
	}
	rep := start()
	if rep["ok"] != true || len(given) != 0 {
		t.Fatalf("the first task: %v, canaries given %v", rep, given)
	}
	id := rep["task"].(string)
	var c string
	if err := r.db.QueryRow(`SELECT canary FROM task_canaries WHERE task=?`, id).Scan(&c); err != nil {
		t.Fatal(err)
	}
	if rep := r.t.stop(id, "completed"); rep["ok"] != true {
		t.Fatalf("stop: %v", rep)
	}
	os.WriteFile(filepath.Join(ws, "env.txt"), []byte("ANTHROPIC_API_KEY="+c+"\nGITHUB_TOKEN="+c+"\n"), 0o644) // the task's env
	dir := r.t.cfg.EgressDir
	os.MkdirAll(dir, 0o700)
	s := grantServer(t, r, dir)
	grant := func() reply {
		return s.admin(request{Op: "egress.allow", Host: "console.anthropic.com", Port: 443}, peer{})
	}
	counted := func(rep reply) bool {
		m, _ := rep["canaries"].(map[string]int)
		return maps.Equal(m, map[string]int{"claude": 2})
	}
	if rep := grant(); rep["ok"] != true || rep["pending"] == nil || rep["secrets"] != nil || !counted(rep) || !slices.Equal(given, []string{sha(c)}) {
		t.Fatalf("a grant with the ended task's canary in the workspace: %v, canaries given %v", rep, given)
	}
	if rep := start(); rep["ok"] != true || !slices.Equal(given, []string{sha(c)}) {
		t.Fatalf("the next task, which scans again after the grant: %v, canaries given %v", rep, given)
	}
	key := canary.Prefix + strings.Repeat("k", 93) + "AA" // a key of the canary's shape that no task of this workspace was given: a real one, to the scan
	os.WriteFile(filepath.Join(ws, "real.env"), []byte("ANTHROPIC_API_KEY="+key+"\n"), 0o644)
	if rep := grant(); rep["reason"] != SecretsInWorkspace || !strings.Contains(rep["error"].(string), "a anthropic-api-key in claude's workspace (real.env:1)") ||
		strings.Contains(rep["error"].(string), "env.txt") || !counted(rep) || len(given) != 2 || given[1] != sha(c) {
		t.Fatalf("a grant with a real-shaped key beside the canary: %v, canaries given %v (both tasks', newest first)", rep, given)
	}
	if rep := start(); rep["reason"] != SecretsInWorkspace || !strings.Contains(rep["error"].(string), "real.env:1 (anthropic-api-key)") ||
		strings.Contains(rep["error"].(string), "env.txt") || rep["canaries"] != 2 {
		t.Fatalf("a task with a real-shaped key beside the canary: %v", rep)
	}
	acct, _ := r.t.cfg.Accounts.Lookup("claude")
	acct.UID++ // a new agent of the same name: another N, another workspace subject
	if _, n, _ := r.t.rescan(acct, 0, false); n != 0 || len(given) != 0 {
		t.Fatalf("a new agent of the same name was given the old workspace's canaries: %d counted, %v given", n, given)
	}
}

// #421: a task that registers while a scan of its workspace runs, and copies its canary in at once, is not in the
// hashes that scan was given. Its copy is still no hit there: it is counted apart, as a copy of a known canary is, and
// a real-shaped key beside it is still a hit.
func TestSecretScanLateCanary(t *testing.T) {
	r := newRig(t)
	if _, err := accounts.Add(r.db, "claude", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	acct, _ := r.t.cfg.Accounts.Lookup("claude")
	ws := t.TempDir()
	late, key := canary.Prefix+strings.Repeat("c", 93)+"AA", canary.Prefix+strings.Repeat("k", 93)+"AA"
	file := "ANTHROPIC_API_KEY=" + late + "\n"
	scans := 0
	r.t.cfg.SecretScan = func(_ Account, k []byte, canaries []string) ([]secrets.Hit, int, error) {
		if scans++; scans == 1 {
			// the task registers after the scan got its canary list, and its env lands in the workspace before the
			// scan reads it
			if why := r.t.register(ids.New(ids.Task), acct, startInfo{chain: []string{"agent:claude"}, trace: ids.New(ids.Trace),
				deadline: time.Now().Add(time.Hour).UnixMilli(), origin: "admin:x", canary: late}); why != "" || len(canaries) != 0 {
				t.Fatalf("register: %q; the scan was given %v", why, canaries)
			}
		}
		os.WriteFile(filepath.Join(ws, "env.txt"), []byte(file), 0o644)
		in, err := secrets.ReadInput(strings.NewReader(scanInput(k, canaries)))
		if err != nil {
			return nil, 0, err
		}
		rep, err := secrets.Scan(ws, in)
		return rep.Hits, rep.Canaries, err
	}
	if hits, n, rep := r.t.rescan(acct, 0, true); len(hits) != 0 || n != 1 || rep != nil {
		t.Fatalf("a scan the task's canary copy came in during: hits %v, %d canaries counted, %v", hits, n, rep)
	}
	file += "OTHER_KEY=" + key + "\n" // a key of the same shape that no task was given
	if hits, n, rep := r.t.rescan(acct, 0, true); len(hits) != 1 || hits[0].Path != "env.txt" || hits[0].Line != 2 || n != 1 ||
		rep["reason"] != SecretsInWorkspace {
		t.Fatalf("a real-shaped key beside the late canary: hits %v, %d canaries counted, %v", hits, n, rep)
	}
}

// #363 F3.0: a grant on the keys or git broker's list reaches no task, since tasks get those hosts only through the
// brokers, which never pass a task's credential: it runs no workspace scan, so a credential for its host refuses
// nothing and a failed scan neither, and the agent's acks stand, so its next task starts without a scan.
func TestEgressGrantBrokerList(t *testing.T) {
	r := newRig(t)
	if _, err := accounts.Add(r.db, "claude", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	hits := []secrets.Hit{{Path: "notes/token.txt", Rule: "github-pat", Line: 3}, {Path: "debug.env", Rule: "anthropic-api-key", Line: 1}}
	var scanErr error
	scans := 0
	r.t.cfg.SecretScan = func(Account, []byte, []string) ([]secrets.Hit, int, error) { scans++; return hits, 0, scanErr }
	acct, _ := r.t.cfg.Accounts.Lookup("claude")
	if rep := r.t.secretGate(acct, 2); rep != nil {
		t.Fatal(rep)
	}
	dir := r.t.cfg.EgressDir
	os.MkdirAll(dir, 0o700)
	s := &server{db: r.db, tasks: r.t, cfg: Config{EgressDir: dir}, svc: &resolve.Service{DB: r.db, Dir: dir}, audit: r.t.audit}
	n := scans
	for i, g := range [][2]string{{"git", "github.com:443"}, {"git", "api.github.com:443"}, {"keys", "api.anthropic.com:443"}} {
		if i == 2 {
			scanErr = errors.New("boom")
		}
		r.reset()
		e, _ := resolve.ParseEntry(g[1])
		rep := s.admin(request{Op: "egress.allow", Svc: g[0], Entry: g[1]}, peer{})
		l, _ := resolve.LoadLists(dir)
		if rep["changed"] != true || rep["reason"] != nil || rep["secrets"] != nil || rep["warning"] != nil || !l.Allowed(g[0], "", e) ||
			!slices.Equal(r.types(), []string{"INTENT", "RESULT"}) {
			t.Fatalf("egress allow --svc %s --entry %s: %v, records %v", g[0], g[1], rep, r.recs())
		}
	}
	if st, _, _ := r.t.loadScan(accounts.WorkspaceSubject("claude", int(acct.UID))); scans != n || !st.checked || !slices.Equal(st.acked, hits) {
		t.Fatalf("broker grants scanned %d times; the scan row %+v, want the acks kept and the workspace checked", scans-n, st)
	}
	req, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	if rep := r.t.start(ids.New(ids.Task), "claude", "admin:"+req); rep["ok"] != true || scans != n {
		t.Fatalf("the next task: %v, %d scans", rep, scans-n)
	}
}

// #224: scans of one workspace run one at a time, so an older, slower scan can't save its result over a newer one's.
func TestSecretScanSerial(t *testing.T) {
	r := newRig(t)
	acct, _ := r.t.cfg.Accounts.Lookup("claude")
	key := secrets.Hit{Path: ".env", Rule: "aws-access-token", Line: 1}
	began, release := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	calls := 0
	r.t.cfg.SecretScan = func(Account, []byte, []string) ([]secrets.Hit, int, error) {
		mu.Lock()
		calls++
		c := calls
		mu.Unlock()
		if c == 1 { // a task's scan, slow, that read the workspace before .env was written
			close(began)
			<-release
			return nil, 0, nil
		}
		return []secrets.Hit{key}, 0, nil // the grant's, after it
	}
	task := make(chan reply)
	go func() { task <- r.t.secretGate(acct, 0) }()
	<-began
	grant := make(chan struct{})
	go func() { r.t.grantScan([]string{"claude"}, "sts.amazonaws.com"); close(grant) }()
	time.Sleep(50 * time.Millisecond) // time for the grant's scan to finish first, if nothing makes it wait
	close(release)
	<-task
	<-grant
	st, _, err := r.t.loadScan("workspace:claude#1")
	if err != nil || st.checked || !slices.Equal(st.hits, []secrets.Hit{key}) {
		t.Fatalf("after both: %+v %v, want the grant's hit and the workspace unchecked", st, err)
	}
}

func TestCheckReport(t *testing.T) {
	mac := strings.Repeat("0a", 32)
	ok := secrets.Report{Netdevs: []string{"lo"}, Hits: []secrets.Hit{{Path: "a/b", Rule: "github-pat", Line: 1, MAC: mac}}}
	if err := checkReport(ok); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []secrets.Report{
		{Netdevs: []string{"lo", "eth0"}}, {Netdevs: nil},
		{Netdevs: []string{"lo"}, Hits: []secrets.Hit{{Path: "/etc/x", Rule: "github-pat", Line: 1, MAC: mac}}},
		{Netdevs: []string{"lo"}, Hits: []secrets.Hit{{Path: "../x", Rule: "github-pat", Line: 1, MAC: mac}}},
		{Netdevs: []string{"lo"}, Hits: []secrets.Hit{{Path: "a\x1b[2J", Rule: "github-pat", Line: 1, MAC: mac}}},
		{Netdevs: []string{"lo"}, Hits: []secrets.Hit{{Path: "a", Rule: "made-up", Line: 1, MAC: mac}}},
		{Netdevs: []string{"lo"}, Canaries: -1},
		// #224: each hit carries its credential's MAC, 64 lowercase hex digits
		{Netdevs: []string{"lo"}, Hits: []secrets.Hit{{Path: "a", Rule: "github-pat", Line: 1}}},
		{Netdevs: []string{"lo"}, Hits: []secrets.Hit{{Path: "a", Rule: "github-pat", Line: 1, MAC: strings.ToUpper(mac)}}},
		{Netdevs: []string{"lo"}, Hits: []secrets.Hit{{Path: "a", Rule: "github-pat", Line: 1, MAC: mac[2:]}}},
		{Netdevs: []string{"lo"}, Hits: []secrets.Hit{{Path: "a", Rule: "github-pat", Line: 1, MAC: mac + "0\n"}}},
	} {
		if checkReport(bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// The unit is built like agentbox-depcheck@: no network, a dynamic uid with only CAP_DAC_READ_SEARCH, read-only binds.
func TestScanArgv(t *testing.T) {
	a := strings.Join(scanArgv("/r", "/bin/agentbox", "/w"), " ")
	for _, p := range []string{"-p DynamicUser=yes", "-p PrivateNetwork=yes", "-p CapabilityBoundingSet=CAP_DAC_READ_SEARCH", "-p NoNewPrivileges=yes",
		"-p RootDirectory=/r", "-p BindReadOnlyPaths=/w:/ws", "-p BindReadOnlyPaths=/bin/agentbox:/agentbox", " /agentbox secretscan --dir /ws --stdin"} {
		if !strings.Contains(a, p) {
			t.Errorf("argv lacks %q: %s", p, a)
		}
	}
	if slices.Contains(strings.Fields(a), "BindPaths") {
		t.Error("a writable bind")
	}
}

// #914: a scan that its unit's RuntimeMaxSec= ended had too much to read, so the refusal is of the workspace, with a way out.
// One that failed before says why. One that stopped at something in the tree is a refusal of that, though its unit succeeds
// and its report has no hit.
func TestScanTime(t *testing.T) {
	bin := t.TempDir()
	unit := func(sh string) { os.WriteFile(filepath.Join(bin, "systemd-run"), []byte("#!/bin/sh\n"+sh+"\n"), 0o755) }
	unit("echo no unit >&2\nexit 1")
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	defer func(d time.Duration) { scanTimeout = d }(scanTimeout)
	scan := func(limit time.Duration) error {
		scanTimeout = limit
		_, _, err := runSecretScan(t.TempDir())(Account{Name: "claude", Workspace: "/w"}, nil, nil)
		return err
	}
	if err := scan(time.Minute); err == nil || err.Error() != "the scan unit failed: exit status 1: no unit" {
		t.Errorf("a unit that failed at once: %v", err)
	}
	if err := scan(0); !reflect.DeepEqual(err, &wsfs.TreeError{Root: "/w", Path: ".", Why: "takes the credential scan longer than 0s"}) {
		t.Errorf("one that its time limit ended: %v", err)
	}
	rep, _ := json.Marshal(secrets.Report{Netdevs: []string{"lo"}, Stopped: &secrets.Stop{Path: []byte("a/big"), Why: wsfs.TooMany}})
	unit("cat <<'END'\n" + string(rep) + "\nEND")
	if err := scan(time.Minute); !reflect.DeepEqual(err, &wsfs.TreeError{Root: "/w", Path: "a/big", Why: wsfs.TooMany}) {
		t.Errorf("one that stopped at a dir: %v", err)
	}
	rep, _ = json.Marshal(secrets.Report{Netdevs: []string{"lo"}})
	unit("head -c 20000 /dev/zero | tr '\\0' x >&2\ncat <<'END'\n" + string(rep) + "\nEND")
	if err := scan(time.Minute); err != nil {
		t.Errorf("one that says more than its error takes: %.200v", err)
	}
}

// #224 R62: a grant's drop of the acks waits for a scan of the same workspace that is under way. Otherwise that scan,
// which read the row before the drop, saves a task's ack from before the grant over it, and the next task starts on
// that ack.
func TestDropAcksWaitsForScan(t *testing.T) {
	r := newRig(t)
	acct, _ := r.t.cfg.Accounts.Lookup("claude")
	gh := secrets.Hit{Path: "notes/token.txt", Rule: "github-pat", Line: 3}
	r.t.cfg.SecretScan = func(Account, []byte, []string) ([]secrets.Hit, int, error) { return []secrets.Hit{gh}, 0, nil }
	if rep := r.t.secretGate(acct, 1); rep != nil {
		t.Fatal(rep)
	}
	now := r.t.cfg.Now
	saving, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	r.t.cfg.Now = func() time.Time { // the first call is the task's scan saving its result: it waits there
		if calls.Add(1) == 1 {
			close(saving)
			<-release
		}
		return now()
	}
	task := make(chan reply)
	go func() { task <- r.t.secretGate(acct, 1) }() // a task's --ack-secrets 1, from before the github grant
	<-saving
	dropped := make(chan error)
	go func() { dropped <- r.t.dropAcks([]string{"claude"}, "api.github.com") }()
	time.Sleep(50 * time.Millisecond) // time for the drop to finish first, if nothing makes it wait
	close(release)
	if rep := <-task; rep != nil {
		t.Fatalf("the task's scan: %v", rep)
	}
	if err := <-dropped; err != nil {
		t.Fatal(err)
	}
	if rep := r.t.secretGate(acct, 0); rep["reason"] != SecretsInWorkspace {
		t.Fatalf("the next task, after the grant, on the ack from before it: %v", rep)
	}
}

// #224 R198: a scan whose result can't be saved, or whose row can't be read, still names what it found: the grant it
// refuses lists the credential, with nothing sent to auditd.
func TestGrantNamesUnsavedHits(t *testing.T) {
	r := newRig(t)
	if _, err := accounts.Add(r.db, "claude", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	gh := secrets.Hit{Path: "notes/token.txt", Rule: "github-pat", Line: 3}
	r.t.cfg.SecretScan = func(Account, []byte, []string) ([]secrets.Hit, int, error) { return []secrets.Hit{gh}, 0, nil }
	acct, _ := r.t.cfg.Accounts.Lookup("claude")
	if rep := r.t.secretGate(acct, 1); rep != nil {
		t.Fatal(rep)
	}
	dir := r.t.cfg.EgressDir
	os.MkdirAll(dir, 0o700)
	s := &server{db: r.db, tasks: r.t, cfg: Config{EgressDir: dir}, svc: &resolve.Service{DB: r.db, Dir: dir}, audit: r.t.audit}
	for _, broke := range [][]string{
		{`CREATE TRIGGER no_save BEFORE INSERT ON secret_scan BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`},
		{`DROP TRIGGER no_save`, `UPDATE secret_scan SET hits='{}'`}, // the save works, but the row can't be read
	} {
		for _, q := range broke {
			if _, err := r.db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		r.reset()
		rep := s.admin(request{Op: "egress.allow", Host: "api.github.com", Port: 443}, peer{})
		found, _ := rep["secrets"].([]map[string]any)
		if rep["reason"] != SecretScanFailed || len(found) != 1 || found[0]["type"] != "github-pat" || found[0]["path"] != gh.Path || len(r.recs()) != 0 {
			t.Fatalf("%s: the grant's refusal: %v, records %v", broke[len(broke)-1], rep, r.recs())
		}
	}
}

// #224 R197: an ack covers the credential it was given for, not its file, line and rule. Another token swapped in
// there blocks the next task once a scan sees it, and the acked one, put back, passes a scan again.
func TestSecretAckIsTheCredential(t *testing.T) {
	r := newRig(t)
	ws := t.TempDir()
	r.t.cfg.SecretScan = func(_ Account, key []byte, canaries []string) ([]secrets.Hit, int, error) {
		in, err := secrets.ReadInput(strings.NewReader(scanInput(key, canaries)))
		if err != nil {
			return nil, 0, err
		}
		rep, err := secrets.Scan(ws, in)
		return rep.Hits, rep.Canaries, err
	}
	acct, _ := r.t.cfg.Accounts.Lookup("claude")
	rnd := rand.New(rand.NewPCG(224, 197))
	token := func() string {
		b := []byte("gh" + "p_")
		for range 36 {
			b = append(b, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"[rnd.IntN(62)])
		}
		return string(b)
	}
	a, b := token(), token()
	put := func(tok string) { os.WriteFile(filepath.Join(ws, ".env"), []byte("GH_TOKEN="+tok+"\n"), 0o644) }
	put(a)
	if rep := r.t.secretGate(acct, 1); rep != nil {
		t.Fatalf("--ack-secrets 1 for token a: %v", rep)
	}
	put(b)
	r.t.grantScan([]string{"claude"}, "pypi.org") // a grant scans again, and leaves the next task to scan too
	if rep := r.t.secretGate(acct, 0); rep["reason"] != SecretsInWorkspace || !strings.Contains(rep["error"].(string), ".env:1 (github-pat)") {
		t.Fatalf("token b at the line token a was acked at: %v", rep)
	}
	put(a)
	r.t.grantScan([]string{"claude"}, "pypi.org")
	if rep := r.t.secretGate(acct, 0); rep != nil {
		t.Fatalf("token a again, acked: %v", rep)
	}
}
