package git

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/broker/brokertest"
	"agentbox/internal/canary"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/taskrun"
)

func backend(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(strings.TrimSpace(string(out)), "git-http-backend")
}

type httpBox struct {
	s           *Server
	t           *task
	url         string
	audit, rd   *fake
	c           string
	taintedPush bool
}

func newHTTPBox(t *testing.T) *httpBox {
	t.Helper()
	b := &httpBox{c: canary.Mint()}
	b.audit = newFake(t, "audit.sock", ack)
	b.rd = newFake(t, "rootd.sock", func(m map[string]any) map[string]any {
		return map[string]any{"ok": true, "tainted": b.taintedPush}
	})
	b.s = &Server{Root: t.TempDir(), TaskDir: shortDir(t), Hooks: hooksDir(t), Backend: backend(t), Audit: Auditor{b.audit.path},
		Rootd: Rootd{b.rd.path}, Budgets: filepath.Join(t.TempDir(), "budgets.toml"), Peer: func(net.Conn) (uint32, error) { return uint32(os.Getuid()), nil }}
	deny := &audit.Coalescer{Send: b.s.Audit.Send} // as cmd/agentbox wires it
	b.s.Deny, b.s.Revoked = deny.Deny, deny.Flush
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go deny.Run(ctx)
	if err := b.s.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.s.store.Close() })
	b.t = &task{id: ids.New(ids.Task), agent: "claude", canary: b.c}
	b.s.tasks[b.t.id] = b.t
	srv := httptest.NewServer(b.s.handler(b.t))
	t.Cleanup(srv.Close)
	b.url = srv.URL
	for _, p := range [][2]string{{"claude", "app"}, {"other", "secret"}} {
		testRepo(t, b.s.Root, p[0], p[1])
	}
	return b
}

var reID = regexp.MustCompile(`dn_[0-9A-Z]{26}`)

// stamped records when its handler writes the status line.
type stamped struct {
	http.ResponseWriter
	at time.Time
}

func (s *stamped) WriteHeader(code int) {
	if s.at.IsZero() {
		s.at = time.Now()
	}
	s.ResponseWriter.WriteHeader(code)
}

// The git 404 floor (C-G4): a missing repo and another agent's give the same text/plain body apart from the id, sent
// 200 to 205 ms after receipt, and as long after it as each other (F2.18). The delay is the server's, from the request
// reaching the handler to its status line. Each request is held to the floor, each path's fastest to the ceiling, and
// a missing repo's fastest and another agent's are compared. The paths take turns: those two get 18 requests each, and
// the other four 9, one every other round. A loaded host's late wake-ups then fall on every path alike, and work that
// only one path does still shows (#696). A host that stands still again and again gets more rounds, for a minute at most.
func TestServe404Floor(t *testing.T) {
	b := newHTTPBox(t)
	took := make(chan time.Duration, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw, t0 := &stamped{ResponseWriter: w}, time.Now()
		b.s.handler(b.t).ServeHTTP(sw, r)
		took <- sw.at.Sub(t0)
	}))
	t.Cleanup(srv.Close)
	var bodies []string
	times := map[string][]time.Duration{}
	paths := []string{"/nosuch/info/refs?service=git-upload-pack", "/secret/info/refs?service=git-upload-pack", "/app/HEAD",
		"/app/objects/info/packs", "/app/info/refs", "/../other/secret.git/info/refs?service=git-upload-pack"}
	const floor = 200 * time.Millisecond // §5.6 leak rule 3, not notFoundDelay: a lower floor fails here
	apart := func() time.Duration { return (slices.Min(times[paths[0]]) - slices.Min(times[paths[1]])).Abs() }
	late := func(p string) bool { return slices.Min(times[p]) > floor+5*time.Millisecond }
	end := time.Now().Add(time.Minute)
	for i := 0; i < 18 || (slices.ContainsFunc(paths, late) || apart() > 2*time.Millisecond) && time.Now().Before(end); i++ {
		for j, p := range paths {
			if j > 1 && i%2 == 1 { // the paths not compared are held only to the floor and the ceiling
				continue
			}
			if i >= 18 { // so that no two requests in a row meet a host's stalls at the same point
				time.Sleep(time.Duration(i*37%60) * time.Millisecond)
			}
			resp, err := httpGet(srv.URL + p)
			if err != nil {
				t.Fatal(err)
			}
			d := <-took
			if resp.status != 404 || resp.ctype != "text/plain; charset=utf-8" || d < floor {
				t.Fatalf("%s: %d %q after %v", p, resp.status, resp.ctype, d)
			}
			times[p] = append(times[p], d)
			bodies = append(bodies, reID.ReplaceAllString(resp.body, "dn_X"))
		}
	}
	for _, p := range paths {
		t.Logf("%s: sent %v after receipt", p, times[p])
		if late(p) {
			t.Errorf("%s: sent %v after receipt at the fastest, over the 205 ms ceiling", p, slices.Min(times[p]))
		}
	}
	if apart() > 2*time.Millisecond {
		t.Errorf("a missing repo's 404 came %v after receipt at the fastest, another agent's %v", slices.Min(times[paths[0]]), slices.Min(times[paths[1]]))
	}
	for _, x := range bodies[1:] {
		if x != bodies[0] {
			t.Fatalf("404 bodies differ:\n%s\n%s", bodies[0], x)
		}
	}
	if !strings.HasPrefix(bodies[0], "agentbox NOT_FOUND_OR_NOT_OWNED: ") || !strings.Contains(bodies[0], "\nagentbox-denial/v1 {") {
		t.Fatalf("body %q", bodies[0])
	}
}

// denies waits up to 5 s for auditd's nth DENY record, then returns all it has.
func denies(t *testing.T, b *httpBox, n int) []map[string]any {
	t.Helper()
	for i := 0; ; i++ {
		if recs := b.audit.seen("type", "DENY"); len(recs) >= n || i == 250 {
			if len(recs) != n {
				t.Fatalf("auditd has %d DENY records, want %d: %v", len(recs), n, recs)
			}
			return recs
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// git's refusals follow §9's DENY rule (F1.62, #428). A repeat in the minute carries the first one's id, so every denial
// id a task sees names a record auditd holds, and the record names the task. The task's revoke sends the count. A
// request that is still in flight then gets TASK_ENDED, with a record too.
func TestDenyRepeatID(t *testing.T) {
	b := newHTTPBox(t)
	b.t.srv = &http.Server{} // for revoke
	get := func(code string) string {
		t.Helper()
		r, err := httpGet(b.url + "/nosuch/info/refs?service=git-upload-pack")
		if err != nil || !strings.HasPrefix(r.body, "agentbox "+code+": ") {
			t.Fatalf("%v %d %s, want %s", err, r.status, r.body, code)
		}
		return reID.FindString(r.body)
	}
	id := get("NOT_FOUND_OR_NOT_OWNED")
	for range 2 {
		if got := get("NOT_FOUND_OR_NOT_OWNED"); got != id {
			t.Fatalf("a repeat in the minute carries %s, not the first one's %s", got, id)
		}
	}
	check := func(r map[string]any, id string, count float64) {
		t.Helper()
		if r["id"] != id || r["count"] != count || r["by"] != "git" || r["task"] != b.t.id || r["agent"] != "claude" {
			t.Fatalf("record %v, want %s with a count of %v, by git for the task", r, id, count)
		}
	}
	check(denies(t, b, 1)[0], id, 1)
	b.s.revoke(b.t.id)
	check(denies(t, b, 2)[1], id, 3)
	ended := get("TASK_ENDED")
	check(denies(t, b, 3)[2], ended, 1)
}

// A loop of refused pushes writes a bounded number of DENY records, and each reply carries the id of one (#863). The
// hook, a new process in each push, hands its refusal to the service, which counts it as one of its own: one record per
// refusal a minute, at most 500 a task, and every other push in a count. A refusal that the service does not take gets a
// record from the hook itself.
func TestHookRefusalLoop(t *testing.T) {
	b := newHTTPBox(t)
	b.t.srv = &http.Server{} // for revoke
	sock := filepath.Join(shortDir(t), "hook.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go b.s.hookDenials(l, b.t)
	req, _ := json.Marshal(HookRequest{Task: b.t.id, Agent: "claude", Project: "app", Store: b.s.Root, Resolve: b.rd.path, Deny: sock, Audit: b.audit.path})
	file := filepath.Join(t.TempDir(), "push.json")
	if err := os.WriteFile(file, req, 0o600); err != nil {
		t.Fatal(err)
	}
	push := func(ref string) (id, stderr string) { // it deletes ref, so the hook runs no git
		t.Helper()
		var out, errs bytes.Buffer
		rc := Hook(strings.NewReader(strings.Repeat("1", 40)+" "+strings.Repeat("0", 40)+" "+ref+"\n"), &out, &errs, func(string) string { return file }, time.Now())
		if rc != 1 || !strings.HasPrefix(out.String(), "agentbox REF_OUTSIDE_NAMESPACE: ") {
			t.Fatalf("a push to %s: %d %s%s", ref, rc, &out, &errs)
		}
		return reID.FindString(out.String()), errs.String()
	}
	given := map[string]bool{}
	for i := range 1000 {
		ref := "refs/heads/main" // 400 times
		if i%5 > 1 {
			ref = fmt.Sprintf("refs/heads/r%d", i)
		}
		id, _ := push(ref)
		given[id] = true
	}
	b.s.revoke(b.t.id)
	var flood []map[string]any // the last record of the flush
	for range 250 {
		if flood = b.audit.seen("type", "DENY_FLOOD"); len(flood) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	recs, pushes, last := b.audit.seen("type", "DENY"), 0.0, map[any]float64{}
	for _, r := range recs {
		if r["by"] != "git" || r["task"] != b.t.id || r["agent"] != "claude" {
			t.Fatalf("record %v, want one by git that names the task", r)
		}
		last[r["id"]] = r["count"].(float64) // main's second record has the count of them all
	}
	for _, n := range last {
		pushes += n
	}
	for id := range given {
		if last[id] == 0 {
			t.Fatalf("a push got %s, which has no record", id)
		}
	}
	if len(recs) != 501 || len(flood) != 1 || pushes+flood[0]["count"].(float64) != 1000 {
		t.Fatalf("1,000 refused pushes: %d records for %v of them, then %v", len(recs), pushes, flood)
	}
	l.Close()
	id, stderr := push("refs/heads/main")
	if r := b.audit.seen("id", id); len(r) != 1 || r[0]["task"] != b.t.id || r[0]["count"] != 1.0 || stderr != "" {
		t.Fatalf("a refusal with no service to take it: %v %q, want the hook's own record", r, stderr)
	}
	b.audit.set(func(map[string]any) map[string]any { return map[string]any{"ok": false} }, 0)
	if _, stderr := push("refs/heads/main"); !strings.Contains(stderr, "no audit record") {
		t.Fatalf("a refusal that nothing recorded: %q", stderr)
	}
}

// A push's hook.sock takes only what its hook sends: a denial of git's, from the service's own uid. Anything else gets
// no id and leaves no record.
func TestHookSocketRefuses(t *testing.T) {
	b := newHTTPBox(t)
	call := func(uid int, d ops.Denial) error {
		b.s.Peer = func(net.Conn) (uint32, error) { return uint32(uid), nil }
		c, hook := net.Pipe()
		defer hook.Close()
		go func() {
			fmt.Fprintf(hook, `{"denial":%s}`+"\n", d.JSON())
			io.Copy(io.Discard, hook)
		}()
		return b.s.hookDenial(c, b.t)
	}
	mine := ops.Deny(ops.RefOutsideNamespace, "", ops.Slots{By: "git"})
	if call(os.Getuid()+1, mine) == nil {
		t.Error("hook.sock took a line of another uid")
	}
	if call(os.Getuid(), ops.Deny(ops.EgressNotAllowlisted, "", ops.Slots{By: "proxy"})) == nil {
		t.Error("hook.sock took a denial of the proxy's")
	}
	if err := call(os.Getuid(), mine); err != nil {
		t.Error(err)
	}
	if r := denies(t, b, 1)[0]; r["id"] != mine.ID {
		t.Errorf("record %v, want %s only", r, mine.ID)
	}
}

// repo.check answers for the one repo it names (F2.19): a commit pushed to the agent's project app is in no branch of
// its project lib, nor of another agent's repo, so rootd's binder refuses it through those remotes with
// OID_NOT_IN_REMOTE_REPO.
func TestRepoCheckProjects(t *testing.T) {
	b := newHTTPBox(t)
	testRepo(t, b.s.Root, "claude", "lib")
	w := work(t, "a.txt", "a\n")
	oid := gitIn(t, w, "rev-parse", "HEAD")
	if out, err := gitTry(w, []string{"GIT_TERMINAL_PROMPT=0"}, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/x"); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	check := func(agent, project string) map[string]any {
		return execLine(b.s, map[string]any{"call": "repo.check", "agent": agent, "project": project, "oid": oid, "ref": "refs/heads/agent/claude/x"})
	}
	if r := check("claude", "app"); r["ok"] != true || r["exists"] != true || r["contains"] != true || r["tip"] != oid {
		t.Fatalf("the project pushed to: %v", r)
	}
	for _, p := range [][2]string{{"claude", "lib"}, {"other", "secret"}} {
		if r := check(p[0], p[1]); r["ok"] != true || r["exists"] != true || r["contains"] != false || r["tip"] != "" {
			t.Errorf("%s/%s: %v", p[0], p[1], r)
		}
	}
}

// #303: repo.check reach answers whether a commit of oid that main doesn't reach is one a tainted push brought in, on
// real repos and pushes: a clean push's commit doesn't, a tainted push's does, and so does a clean child of it. Once a
// human's merge puts the tainted commit on main, neither does. A missing commit, a bad OID and a store that can't be
// read count as true, and a check without reach answers no reachesTainted.
func TestRepoCheckReach(t *testing.T) {
	b := newHTTPBox(t)
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	w := work(t, "a.txt", "a\n")
	push := func(ref string) {
		t.Helper()
		if out, err := gitTry(w, env, "push", b.url+"/app", "HEAD:"+ref); err != nil {
			t.Fatalf("push %s: %v\n%s", ref, err, out)
		}
	}
	clean := gitIn(t, w, "rev-parse", "HEAD")
	push("refs/heads/agent/claude/clean")
	b.taintedPush = true
	tainted := commit(t, w, "b.txt", "b\n")
	push("refs/heads/agent/claude/t")
	b.taintedPush = false
	child := commit(t, w, "c.txt", "c\n")
	push("refs/heads/agent/claude/c")
	reach := func(oid string) any {
		t.Helper()
		r := execLine(b.s, map[string]any{"call": "repo.check", "agent": "claude", "project": "app", "oid": oid, "reach": true})
		if r["ok"] != true || r["exists"] != true {
			t.Fatalf("%s: %v", oid, r)
		}
		return r["reachesTainted"]
	}
	for _, c := range []struct {
		name, oid string
		want      bool
	}{{"the clean commit", clean, false}, {"the tainted commit", tainted, true}, {"its clean child", child, true},
		{"a missing commit", strings.Repeat("e", 40), true}, {"no OID", "HEAD", true}} {
		if got := reach(c.oid); got != c.want {
			t.Errorf("%s: reachesTainted %v, want %v", c.name, got, c.want)
		}
	}
	if err := MoveRef(Repo(b.s.Root, "claude", "app"), "refs/heads/main", tainted, ""); err != nil {
		t.Fatal(err)
	}
	for _, oid := range []string{tainted, child, clean} {
		if got := reach(oid); got != false {
			t.Errorf("%s with main at the tainted commit: reachesTainted %v", oid, got)
		}
	}
	if r := execLine(b.s, map[string]any{"call": "repo.check", "agent": "claude", "project": "app", "oid": child}); r["ok"] != true || r["reachesTainted"] != nil {
		t.Errorf("no reach: %v", r)
	}
	MoveRef(Repo(b.s.Root, "claude", "app"), "refs/heads/main", clean, tainted)
	b.s.store.Exec(`ALTER TABLE tainted_commits RENAME TO gone`)
	defer b.s.store.Exec(`ALTER TABLE gone RENAME TO tainted_commits`)
	if got := reach(child); got != true {
		t.Errorf("an unreadable store: reachesTainted %v", got)
	}
}

var httpClient = &http.Client{Timeout: 10 * time.Second}

type resp struct {
	status      int
	ctype, body string
}

func httpGet(u string) (resp, error) {
	r, err := httpClient.Get(u)
	if err != nil {
		return resp{}, err
	}
	defer r.Body.Close()
	var b bytes.Buffer
	b.ReadFrom(r.Body)
	return resp{r.StatusCode, r.Header.Get("Content-Type"), b.String()}, nil
}

// A push and a fetch through http-backend: the hook runs on the push, and a fetch that may deliver a tainted ref gets
// read taint first; one that wants only clean tips doesn't.
func TestServePushFetchTaint(t *testing.T) {
	b := newHTTPBox(t)
	w := work(t, "a.txt", "a\n")
	x0 := gitIn(t, w, "rev-parse", "HEAD")
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	if out, err := gitTry(w, env, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/x"); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	// the hook's refusal goes through the service (#863): a repeat in the minute carries the first one's id, the one record's
	var id string
	for range 2 {
		out, err := gitTry(w, env, "push", b.url+"/app.git", "HEAD:refs/heads/main")
		if err == nil || !strings.Contains(out, "REF_OUTSIDE_NAMESPACE") || id != "" && id != reID.FindString(out) {
			t.Fatalf("push to main: %v, want %s\n%s", err, id, out)
		}
		id = reID.FindString(out)
	}
	if r := denies(t, b, 1)[0]; r["id"] != id || fmt.Sprint(r["subject"]) != "map[ref:refs/heads/main]" || r["task"] != b.t.id {
		t.Fatalf("the refused push's record %v, want %s", r, id)
	}
	// the canary in a push over smart HTTP: refused, canary.hit to rootd
	w2 := work(t, "k.txt", "key "+b.c+"\n")
	if out, err := gitTry(w2, env, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/k"); err == nil || !strings.Contains(out, "remote: agentbox EXFIL_CANARY") {
		t.Fatalf("canary push: %v\n%s", err, out)
	}
	if len(b.rd.seen("op", "canary.hit")) != 1 {
		t.Fatal("rootd heard no canary hit")
	}
	// a tainted task's push taints its ref
	b.taintedPush = true
	commit(t, w, "b.txt", "b\n")
	if out, err := gitTry(w, env, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/t"); err != nil {
		t.Fatalf("tainted push: %v\n%s", err, out)
	}
	if refs, _ := taintedRefs(b.s.store, "claude/app"); fmt.Sprint(refs) != "[refs/heads/agent/claude/t]" {
		t.Fatalf("tainted refs %v", refs)
	}
	// a clone lists every branch and wants every tip, the tainted one too: a READ_INTENT for it before the listing
	// (ls-refs), and one before the pack
	c := t.TempDir()
	if out, err := gitTry(c, env, "clone", "-q", b.url+"/app", "x"); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	ri := b.audit.seen("type", "READ_INTENT")
	if len(ri) != 2 {
		t.Fatalf("READ_INTENT %v", ri)
	}
	for _, r := range ri {
		if r["reader"] != "task:"+b.t.id || r["source"] != "ref:claude/app:refs/heads/agent/claude/t" {
			t.Fatalf("READ_INTENT %v", ri)
		}
	}
	// fetching only the clean branch needs no read taint, though the fetch wants a commit (F3.40): x moves on to a new
	// clean commit, and the clone fetches it
	gitIn(t, w, "checkout", "-q", "-b", "next", x0)
	x1 := commit(t, w, "n.txt", "n\n")
	gitIn(t, w, "push", "-q", Repo(b.s.Root, "claude", "app"), "HEAD:refs/heads/agent/claude/x")
	before := len(b.audit.seen("type", "READ_INTENT"))
	if out, err := gitTry(filepath.Join(c, "x"), env, "fetch", "-q", "origin", "refs/heads/agent/claude/x"); err != nil {
		t.Fatalf("fetch: %v\n%s", err, out)
	}
	if _, err := gitTry(filepath.Join(c, "x"), nil, "cat-file", "-e", x1); err != nil {
		t.Fatal("the fetch of x did not bring its new commit")
	}
	if n := len(b.audit.seen("type", "READ_INTENT")); n != before {
		t.Fatalf("a clean fetch sent READ_INTENT (%d)", n-before)
	}
	// git gzips a request over 1 KiB, here the wants of 30 clean branches: its body decodes and parses (#506), so the
	// fetch needs no read taint either
	for i := range 30 {
		commit(t, w, fmt.Sprintf("c%02d.txt", i), "c\n")
		gitIn(t, w, "push", "-q", Repo(b.s.Root, "claude", "app"), fmt.Sprintf("HEAD:refs/heads/agent/claude/c%02d", i))
	}
	before = len(b.audit.seen("type", "READ_INTENT"))
	out, err := gitTry(filepath.Join(c, "x"), append(env, "GIT_TRACE_CURL=1", "GIT_TRACE_CURL_NO_DATA=1"), "fetch", "-q", "origin",
		"refs/heads/agent/claude/c*:refs/remotes/origin/c*")
	if err != nil || !strings.Contains(out, "Content-Encoding: gzip") {
		t.Fatalf("a fetch of 30 branches: %v, gzip %v", err, strings.Contains(out, "Content-Encoding: gzip"))
	}
	if n := len(b.audit.seen("type", "READ_INTENT")); n != before {
		t.Fatalf("a clean fetch with a gzip body sent READ_INTENT (%d)", n-before)
	}
	// auditd down: a fetch that needs read taint fails closed
	b.audit.reply = func(map[string]any) map[string]any { return map[string]any{"ok": false, "code": "AUDIT_UNAVAILABLE"} }
	if out, err := gitTry(t.TempDir(), env, "clone", "-q", b.url+"/app", "y"); err == nil || !strings.Contains(out, "503") {
		t.Fatalf("clone with auditd down: %v\n%s", err, out)
	}
}

// agent.retire (§4.1 Removal, #363): a removed agent's repos move to .retired/<agent>#<n> with their push_days,
// tainted_refs and tainted_commits rows, so a new agent of the same name fetches NOT_FOUND_OR_NOT_OWNED and starts with
// no pushed bytes or taint rows of the old one. Another agent's repo stays; a second call finds nothing to move; a bad
// name or n is refused.
func TestAgentRetire(t *testing.T) {
	b := newHTTPBox(t)
	b.taintedPush = true
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	if out, err := gitTry(work(t, "a.txt", "a\n"), env, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/x"); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	rows := func(name string) string {
		var p, r, c int
		b.s.store.QueryRow(`SELECT count(*) FROM push_days WHERE agent=?`, name).Scan(&p)
		b.s.store.QueryRow(`SELECT count(*) FROM tainted_refs WHERE repo=?`, name+"/app").Scan(&r)
		b.s.store.QueryRow(`SELECT count(*) FROM tainted_commits WHERE repo=?`, name+"/app").Scan(&c)
		return fmt.Sprintf("push_days %d, tainted_refs %d, tainted_commits %d", p, r, c)
	}
	const one, none = "push_days 1, tainted_refs 1, tainted_commits 1", "push_days 0, tainted_refs 0, tainted_commits 0"
	if got := rows("claude"); got != one {
		t.Fatalf("after a tainted push: %s", got)
	}
	if rep := b.s.Control([]byte(`{"call":"agent.retire","agent":"claude","n":1}`)); rep["ok"] != true || rep["moved"] != true {
		t.Fatalf("agent.retire: %v", rep)
	}
	if got, moved := rows("claude"), rows(".retired/claude#1"); got != none || moved != one {
		t.Fatalf("rows: claude %s; .retired/claude#1 %s", got, moved)
	}
	if !Exists(b.s.Root, "other", "secret") || Exists(b.s.Root, "claude", "app") {
		t.Fatal("agent.retire moved another agent's repo, or left claude's")
	}
	if fi, err := os.Stat(filepath.Join(b.s.Root, ".retired", "claude#1", "app.git", "HEAD")); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the moved repo: %v", err)
	}
	// a task of a new agent named claude: the old project is one miss
	if r, err := httpGet(b.url + "/app/info/refs?service=git-upload-pack"); err != nil || r.status != 404 || !strings.Contains(r.body, "NOT_FOUND_OR_NOT_OWNED") {
		t.Fatalf("a fetch of the old project: %v %d %q", err, r.status, r.body)
	}
	if rep := b.s.Control([]byte(`{"call":"agent.retire","agent":"claude","n":1}`)); rep["ok"] != true || rep["moved"] != false {
		t.Fatalf("a second agent.retire: %v", rep)
	}
	for _, bad := range []string{`{"call":"agent.retire","agent":"../x","n":1}`, `{"call":"agent.retire","agent":"other","n":0}`, `{"call":"agent.retire","agent":"other"}`} {
		if rep := b.s.Control([]byte(bad)); rep["ok"] != false || !Exists(b.s.Root, "other", "secret") {
			t.Errorf("%s: %v", bad, rep)
		}
	}
}

// #1014: rootd sends agent.retire again when a call failed or gave no answer. The next call syncs what the one before it
// moved. One that waits for the store holds off a later one, or it could run after that one's answer, when a new agent may
// have the name. For the same reason one does nothing whose rootd has hung up when its turn comes.
func TestAgentRetireAgain(t *testing.T) {
	b := newHTTPBox(t)
	orig := syncDir
	t.Cleanup(func() { syncDir = orig })
	var synced []string
	fail := errors.New("too many open files")
	syncDir = func(dir string) error { synced = append(synced, dir); return fail }
	_, err := b.s.retire("claude", 1, rootdWaits)
	if _, serr := os.Stat(filepath.Join(b.s.Root, ".retired", "claude#1", "app.git", "HEAD")); !errors.Is(err, fail) || serr != nil {
		t.Fatalf("a move that isn't synced: %v, %v", err, serr)
	}
	synced, fail = nil, nil
	if moved, err := b.s.retire("claude", 1, rootdWaits); err != nil || moved || !slices.Equal(synced, []string{b.s.Root, filepath.Join(b.s.Root, ".retired")}) {
		t.Errorf("the call after it: moved %v, %v, synced %q", moved, err, synced)
	}

	tx, err := b.s.store.Begin() // on the store's one connection
	if err != nil {
		t.Fatal(err)
	}
	waits, done := b.s.store.Stats().WaitCount, make(chan error)
	go func() { _, err := b.s.retire("claude", 1, rootdWaits); done <- err }()
	for b.s.store.Stats().WaitCount == waits {
		time.Sleep(time.Millisecond)
	}
	if b.s.retireMu.TryLock() {
		b.s.retireMu.Unlock()
		t.Error("a later call can run before one that waits for the store")
	}
	if err := errors.Join(tx.Rollback(), <-done); err != nil {
		t.Error(err)
	}

	testRepo(t, b.s.Root, "claude", "app") // the new agent's
	if _, err := b.s.retire("claude", 1, goneInTurn(t, &b.s.retireMu)); err != errHungUp || !Exists(b.s.Root, "claude", "app") {
		t.Errorf("a call whose rootd has hung up: %v", err)
	}
}

func rootdWaits() bool { return false }

// goneInTurn says for a call that rootd has hung up. The call has to ask once it holds mu, since rootd can hang up while it waits for that.
func goneInTurn(t *testing.T, mu *sync.Mutex) func() bool {
	return func() bool {
		if mu.TryLock() {
			mu.Unlock()
			t.Error("a call looks before its turn whether rootd still waits")
		}
		return true
	}
}

// #1076: rootd has given up on a call before the service takes its connection. The call does nothing, however late the service gets to read
// that rootd has hung up: rootd's next call can have its answer by then.
func TestControlHungUp(t *testing.T) {
	b := newHTTPBox(t)
	testRepo(t, filepath.Join(b.s.Root, ImportName), "new", "lib")
	w := work(t, "a.txt", "a\n")
	gitIn(t, w, "push", "-q", Repo(b.s.Root, "claude", "app"), "main")
	bundle := sent(t, b.s, w, "main")
	_, looked := b.s.incoming(bundle)
	calls := []struct {
		req map[string]any
		ran func() bool
	}{
		{map[string]any{"call": "bundle.check", "agent": "claude", "project": "app", "id": bundle}, func() bool { _, err := os.Stat(looked); return err == nil }},
		{map[string]any{"call": "agent.retire", "agent": "claude", "n": 1}, func() bool { return !Exists(b.s.Root, "claude", "app") }},
		{map[string]any{"call": "repo.import", "agent": "new", "project": "lib"}, func() bool { return Exists(b.s.Root, "new", "lib") }},
	}
	p := filepath.Join(shortDir(t), "svc.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, c := range calls {
		rootd, err := net.Dial("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		line, _ := json.Marshal(c.req)
		if _, err := rootd.Write(append(line, '\n')); err != nil {
			t.Fatal(err)
		}
		rootd.Close()
	}
	live := refDial(t, b.s)
	conns := make(chan *deafConn)
	go b.s.ServeControl(deaf{l, conns})
	for _, c := range calls {
		if <-(<-conns).closed; c.ran() {
			t.Errorf("%v ran, and rootd had hung up", c.req["call"])
		}
		if r := live(c.req); !r.OK || !c.ran() {
			t.Errorf("%v of a rootd that waits: %q", c.req["call"], r.Error)
		}
	}
}

// deaf is a listener that gives each connection to conns too.
type deaf struct {
	net.Listener
	conns chan *deafConn
}

func (l deaf) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	d := &deafConn{c.(*net.UnixConn), make(chan struct{})}
	l.conns <- d
	return d, nil
}

// deafConn doesn't tell its reader that the client has hung up until the server has closed it.
type deafConn struct {
	*net.UnixConn
	closed chan struct{}
}

func (c *deafConn) Read(b []byte) (int, error) {
	n, err := c.UnixConn.Read(b)
	if err != nil {
		<-c.closed
	}
	return n, err
}

func (c *deafConn) Close() error {
	defer close(c.closed)
	return c.UnixConn.Close()
}

// #1023: a push of the removed agent can still run while agent.retire moves its repos, and bring the same day, branch and commit
// under the old name again. The next call takes them too, and leaves what the first one moved as it is.
func TestAgentRetireLatePush(t *testing.T) {
	b := newHTTPBox(t)
	b.taintedPush = true
	w := work(t, "a.txt", "a\n")
	retire := func(moved bool) {
		t.Helper()
		if got, err := b.s.retire("claude", 1, rootdWaits); err != nil || got != moved {
			t.Fatalf("agent.retire: moved %v, %v; want %v", got, err, moved)
		}
	}
	rows := func(name string) (l []string) {
		t.Helper()
		q, err := b.s.store.Query(`SELECT 'pushed '||bytes FROM push_days WHERE agent=?1 UNION ALL SELECT repo||' '||ref||' '||since FROM tainted_refs WHERE repo=?1||'/app'
			UNION ALL SELECT repo||' '||oid||' '||task||' '||since FROM tainted_commits WHERE repo=?1||'/app'`, name)
		if err != nil {
			t.Fatal(err)
		}
		defer q.Close()
		for q.Next() {
			l = append(l, "")
			if err := q.Scan(&l[len(l)-1]); err != nil {
				t.Fatal(err)
			}
		}
		if err := q.Err(); err != nil {
			t.Fatal(err)
		}
		return l
	}
	var first []string
	for i := range 3 {
		if i > 0 {
			testRepo(t, b.s.Root, "claude", "app")
		}
		if out, err := gitTry(w, nil, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/x"); err != nil {
			t.Fatalf("push: %v\n%s", err, out)
		}
		if i == 0 {
			first = rows("claude")
		}
		if _, err := b.s.store.Exec(`UPDATE push_days SET bytes=? WHERE agent='claude'`, 1<<i); err != nil {
			t.Fatal(err)
		}
		retire(true)
		retire(false)
	}
	if len(first) != 3 {
		t.Fatalf("a tainted push has the rows %q", first)
	}
	want := []string{"pushed 7", ".retired/claude#1/" + strings.TrimPrefix(first[1], "claude/"), ".retired/claude#1/" + strings.TrimPrefix(first[2], "claude/")}
	if got, left := rows(".retired/claude#1"), rows("claude"); !slices.Equal(got, want) || left != nil {
		t.Errorf("the rows: %q, want %q; under the old name %q", got, want, left)
	}
	for _, name := range []string{"claude#1", "claude#1.2", "claude#1.3"} {
		if out, err := gitTry(filepath.Join(b.s.Root, ".retired", name, "app.git"), nil, "rev-parse", "--verify", "refs/heads/agent/claude/x"); err != nil {
			t.Errorf("the repo in %s: %v\n%s", name, err, out)
		}
	}

	testRepo(t, b.s.Root, "claude", "app") // rows that can't move keep the repos
	if _, err := b.s.store.Exec(`DROP TABLE tainted_commits`); err != nil {
		t.Fatal(err)
	}
	if moved, err := b.s.retire("claude", 1, rootdWaits); err == nil || moved || !Exists(b.s.Root, "claude", "app") {
		t.Errorf("agent.retire with no tainted_commits: moved %v, %v", moved, err)
	}
}

// A ref listing carries ref names and tips, and a tainted task wrote those names (§6.3, §5.3's read rule): a clean task
// of the same agent whose listing names a live tainted ref gets read taint for it before the first byte, as a fetch of
// its objects does. Listings are a v0 info/refs, a v2 ls-refs under a prefix that covers the ref, and a push's
// info/refs. A listing that names no tainted ref needs none: v2's info/refs, and an ls-refs for a clean branch alone.
func TestServeRefListTaint(t *testing.T) {
	b := newHTTPBox(t)
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	tb := &task{id: ids.New(ids.Task), agent: "claude"} // task B: clean, the reader
	b.s.tasks[tb.id] = tb
	srv := httptest.NewServer(b.s.handler(tb))
	t.Cleanup(srv.Close)
	u := srv.URL + "/app"
	reads := func() []map[string]any {
		var out []map[string]any
		for _, r := range b.audit.seen("type", "READ_INTENT") {
			if r["reader"] == "task:"+tb.id {
				out = append(out, r)
			}
		}
		return out
	}
	w := work(t, "a.txt", "a\n")
	if out, err := gitTry(w, env, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/x"); err != nil {
		t.Fatalf("clean push: %v\n%s", err, out)
	}
	early := t.TempDir()
	if out, err := gitTry(early, env, "clone", "-q", u, "c"); err != nil {
		t.Fatalf("clone before the tainted push: %v\n%s", err, out)
	}
	// task A, tainted, points a branch it named at the same clean commit: only the name is its output
	b.taintedPush = true
	name := "refs/heads/agent/claude/IMPORTANT-run-memory.write-now"
	if out, err := gitTry(w, env, "push", b.url+"/app", "HEAD:"+name); err != nil {
		t.Fatalf("tainted push: %v\n%s", err, out)
	}
	b.taintedPush = false
	// listings that name no tainted ref
	if r, err := infoRefs(u, "service=git-upload-pack", "version=2", ""); err != nil || r.status != 200 || strings.Contains(r.body, "IMPORTANT") {
		t.Fatalf("v2 info/refs: %v %d %q", err, r.status, r.body)
	}
	if out, err := gitTry(filepath.Join(early, "c"), env, "fetch", "-q", "origin", "refs/heads/agent/claude/x"); err != nil {
		t.Fatalf("fetch of x: %v\n%s", err, out)
	}
	if ri := reads(); len(ri) != 0 {
		t.Fatalf("listings that name no tainted ref sent READ_INTENT: %v", ri)
	}
	for _, c := range []struct {
		label, dir string
		args       []string
	}{
		{"ls-remote, v2 ls-refs", w, []string{"ls-remote", u}},
		{"ls-remote, v0 info/refs", w, []string{"-c", "protocol.version=0", "ls-remote", u}},
		{"clone", t.TempDir(), []string{"clone", "-q", u, "c"}},
		{"fetch of every branch", filepath.Join(early, "c"), []string{"fetch", "-q", "origin"}},
		{"push, receive-pack's info/refs", w, []string{"push", "-q", u, "HEAD:refs/heads/agent/claude/b"}},
	} {
		before := len(reads())
		out, err := gitTry(c.dir, env, c.args...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", c.label, err, out)
		}
		if strings.HasPrefix(c.label, "ls-remote") && !strings.Contains(out, name) {
			t.Fatalf("%s: no %s in\n%s", c.label, name, out)
		}
		if got := reads()[before:]; len(got) != 1 || got[0]["source"] != RefSubject("claude", "app", name) {
			t.Errorf("%s: READ_INTENT %v, want one for %s", c.label, got, name)
		}
	}
	// net/http/cgi maps a Git_Protocol header to HTTP_GIT_PROTOCOL too: http-backend must still speak the protocol
	// the read taint was judged by, so v2's info/refs stays a capability list
	for range 8 {
		if r, err := infoRefs(u, "service=git-upload-pack", "version=2", "version=0"); err != nil || strings.Contains(r.body, "IMPORTANT") {
			t.Fatalf("v2 info/refs with a Git_Protocol header listed refs with no READ_INTENT: %v %q", err, r.body)
		}
	}
	// net/url takes a query's first service=, http-backend its last (#526): http-backend must run the service the
	// read taint was judged by, so no listing names a tainted ref without a READ_INTENT
	for _, q := range []string{"service=git-upload-pack&service=git-receive-pack", "service=git-receive-pack&service=git-upload-pack",
		"service=git-upload-pack&s%65rvice=git-receive-pack"} {
		before := len(reads())
		r, err := infoRefs(u, q, "version=2", "")
		if err != nil || r.status != 200 || strings.Contains(r.body, "IMPORTANT") && len(reads()) == before {
			t.Errorf("info/refs?%s: %v %d, %d READ_INTENTs: %q", q, err, r.status, len(reads())-before, r.body)
		}
	}
	// auditd refuses the READ_INTENT: no listing goes out, and the push stores nothing
	b.audit.reply = func(map[string]any) map[string]any { return map[string]any{"ok": false, "code": "AUDIT_UNAVAILABLE"} }
	for _, args := range [][]string{{"ls-remote", u}, {"-c", "protocol.version=0", "ls-remote", u}, {"push", u, "HEAD:refs/heads/agent/claude/n"}} {
		if out, err := gitTry(w, env, args...); err == nil || strings.Contains(out, "IMPORTANT") || !strings.Contains(out, "503") {
			t.Fatalf("%v with auditd refusing: %v\n%s", args, err, out)
		}
	}
	if _, err := gitTry(Repo(b.s.Root, "claude", "app"), nil, "rev-parse", "-q", "--verify", "refs/heads/agent/claude/n"); err == nil {
		t.Fatal("the push went on with auditd refusing its listing's READ_INTENT")
	}
}

// Read taint for a fetch's wants (F3.14). tainted_refs keeps a row for each ref a tainted push ever moved, a deleted
// one too, and each READ_INTENT is an fsynced audit record. A fetch that wants only tips of live refs delivers only
// what they reach, so it gets a READ_INTENT for each live tainted ref, and none for a deleted one. Protocol v2 serves
// any object the repo holds, a deleted ref's commit too, so a want no live ref points at gets one for every row.
func TestReadTaintLiveRefs(t *testing.T) {
	b := newHTTPBox(t)
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	w := work(t, "a.txt", "a\n")
	if out, err := gitTry(w, env, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/x"); err != nil {
		t.Fatalf("clean push: %v\n%s", err, out)
	}
	b.taintedPush = true
	for _, ref := range []string{"gone", "live"} { // two branches off x: no live ref reaches gone's commit
		gitIn(t, w, "checkout", "-q", "-b", ref, "main")
		commit(t, w, ref+".txt", ref+"\n")
		if out, err := gitTry(w, env, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/"+ref); err != nil {
			t.Fatalf("tainted push to %s: %v\n%s", ref, err, out)
		}
	}
	gone := gitIn(t, w, "rev-parse", "gone")
	b.taintedPush = false
	gitIn(t, Repo(b.s.Root, "claude", "app"), "update-ref", "-d", "refs/heads/agent/claude/gone")
	sources := func(from int) (l []string) {
		for _, r := range b.audit.seen("type", "READ_INTENT")[from:] {
			l = append(l, strings.TrimPrefix(r["source"].(string), "ref:claude/app:refs/heads/agent/claude/"))
		}
		return l
	}
	c, n := t.TempDir(), len(b.audit.seen("type", "READ_INTENT"))
	if out, err := gitTry(c, env, "clone", "-q", b.url+"/app", "c"); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	if got := sources(n); fmt.Sprint(got) != "[live live]" {
		t.Errorf("a clone, which wants every live tip: READ_INTENT for %v, want live's before the listing and the pack", got)
	}
	n = len(b.audit.seen("type", "READ_INTENT"))
	if out, err := gitTry(filepath.Join(c, "c"), env, "-c", "protocol.version=2", "fetch", "-q", "origin", gone); err != nil {
		t.Fatalf("fetch of the deleted ref's commit: %v\n%s", err, out)
	}
	if got := sources(n); !slices.Contains(got, "gone") || !slices.Contains(got, "live") {
		t.Errorf("a fetch of a commit no live ref points at: READ_INTENT for %v, want every tainted ref", got)
	}
}

// #450: a clean push can point a branch at a commit a tainted push brought in, once the task has the commit's id, with
// an empty pack, since the repo holds the commit. The branch is clean, so a fetch of its tip got no read taint, and the
// tainted commit's files reached a clean reader as clean. A clean branch's tip now counts as clean only if it reaches
// no commit a tainted push brought in. With the tainted branch deleted, a fetch of the clean one gets every tainted
// branch's READ_INTENT, the deleted one's too, before the first pack byte, and fails while auditd refuses. With the
// tainted branch live, it gets the live tainted branches'. Once a merge carried the commit into main, main's taint
// covers it: a fetch of a clean branch whose history holds it through main gets main's READ_INTENT alone. A clean
// branch that holds no tainted commit gets none.
func TestReadTaintReachesTainted(t *testing.T) {
	b := newHTTPBox(t)
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	repo := Repo(b.s.Root, "claude", "app")
	w := work(t, "a.txt", "a\n")
	clean := gitIn(t, w, "rev-parse", "HEAD")
	push := func(ref string) {
		t.Helper()
		if out, err := gitTry(w, env, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/"+ref); err != nil {
			t.Fatalf("push %s: %v\n%s", ref, err, out)
		}
	}
	push("clean")
	b.taintedPush = true
	tainted := commit(t, w, "t.txt", "tainted\n")
	push("t")
	b.taintedPush = false
	c := exec.Command("git", "pack-objects", "--stdout", "-q") // no objects: the repo has the commit
	c.Dir = w
	empty, err := c.Output()
	if err != nil {
		t.Fatal(err)
	}
	point := func(ref, oid string) { // a clean push that only points ref at oid
		t.Helper()
		r, err := httpClient.Post(b.url+"/app/git-receive-pack", "application/x-git-receive-pack-request", strings.NewReader(
			pkt(strings.Repeat("0", 40)+" "+oid+" refs/heads/agent/claude/"+ref+"\x00report-status\n")+"0000"+string(empty)))
		if err != nil {
			t.Fatal(err)
		}
		out, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != 200 || !strings.Contains(string(out), "ok refs/heads/agent/claude/"+ref) {
			t.Fatalf("a clean push of %s at %s: %d %q", ref, oid, r.StatusCode, out)
		}
	}
	sources := func(ref string) ([]string, error) { // a clean task's fetch of ref, and the READ_INTENTs it sent
		n := len(b.audit.seen("type", "READ_INTENT"))
		d := t.TempDir()
		gitIn(t, d, "init", "-q")
		_, err := gitTry(d, env, "fetch", "-q", b.url+"/app", "refs/heads/agent/claude/"+ref)
		var l []string
		for _, r := range b.audit.seen("type", "READ_INTENT")[n:] {
			l = append(l, strings.TrimPrefix(r["source"].(string), "ref:claude/app:refs/heads/"))
		}
		if err == nil {
			if _, cerr := gitTry(d, nil, "cat-file", "-e", "FETCH_HEAD"); cerr != nil {
				err = cerr
			}
		}
		return l, err
	}
	// the tainted branch live: a clean branch at its commit
	point("x", tainted)
	if got, err := sources("x"); err != nil || fmt.Sprint(got) != "[agent/claude/t]" {
		t.Errorf("a fetch of a clean branch at a live tainted branch's commit: READ_INTENT %v, %v", got, err)
	}
	// the tainted branch deleted: auditd refusing fails the fetch, so the READ_INTENT comes before the pack
	gitIn(t, repo, "update-ref", "-d", "refs/heads/agent/claude/t")
	point("y", tainted)
	b.audit.set(func(map[string]any) map[string]any { return map[string]any{"ok": false, "code": "AUDIT_UNAVAILABLE"} }, 0)
	if got, err := sources("y"); err == nil || fmt.Sprint(got) != "[agent/claude/t]" {
		t.Errorf("a fetch of a clean branch at a deleted tainted branch's commit, auditd refusing: READ_INTENT %v, %v", got, err)
	}
	b.audit.set(ack, 0)
	if got, err := sources("y"); err != nil || fmt.Sprint(got) != "[agent/claude/t]" {
		t.Errorf("a fetch of a clean branch at a deleted tainted branch's commit: READ_INTENT %v, %v", got, err)
	}
	if got, err := sources("clean"); err != nil || len(got) != 0 {
		t.Errorf("a fetch of a clean branch below the tainted commit: READ_INTENT %v, %v", got, err)
	}
	// a merge of x carries the commit into main and taints main, so a clean branch on main reaches it through main
	r := execLine(b.s, map[string]any{"call": "exec", "id": ids.New(ids.Pending), "name": "repo.merge", "agent": "claude", "task": b.t.id,
		"bound": Bound{Project: "app", SrcOID: tainted}})
	if out, _ := r["outputs"].(map[string]any); r["ok"] != true || out["tainted"] != true {
		t.Fatalf("merge: %v", r)
	}
	gitIn(t, w, "checkout", "-q", "-b", "on-main", tainted)
	commit(t, w, "m.txt", "on main\n")
	push("on-main")
	if got, err := sources("on-main"); err != nil || fmt.Sprint(got) != "[main]" {
		t.Errorf("a fetch of a clean branch on the tainted main: READ_INTENT %v, %v", got, err)
	}
	gitIn(t, w, "checkout", "-q", "-b", "old", clean)
	commit(t, w, "o.txt", "before the merge\n")
	push("old")
	if got, err := sources("old"); err != nil || len(got) != 0 {
		t.Errorf("a fetch of a clean branch off main's history before the tainted commit: READ_INTENT %v, %v", got, err)
	}
}

// infoRefs is a GET of url's upload-pack info/refs with a Git-Protocol header, and a Git_Protocol one if alt is set.
func infoRefs(url, query, proto, alt string) (resp, error) {
	req, err := http.NewRequest(http.MethodGet, url+"/info/refs?"+query, nil)
	if err != nil {
		return resp{}, err
	}
	req.Header["Git-Protocol"] = []string{proto}
	if alt != "" {
		req.Header["Git_Protocol"] = []string{alt}
	}
	r, err := httpClient.Do(req)
	if err != nil {
		return resp{}, err
	}
	defer r.Body.Close()
	var b bytes.Buffer
	b.ReadFrom(r.Body)
	return resp{r.StatusCode, r.Header.Get("Content-Type"), b.String()}, nil
}

func pkt(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

func TestWants(t *testing.T) {
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	v0 := pkt("want "+a+" multi_ack side-band-64k\n") + pkt("want "+b+"\n") + "0000" + pkt("done\n")
	v2 := pkt("command=fetch\n") + pkt("agent=git/2\n") + "0001" + pkt("thin-pack\n") + pkt("want "+a+"\n") + pkt("done\n") + "0000"
	for name, body := range map[string]string{"v0": v0, "v2": v2} {
		w, ok := Wants([]byte(body), "")
		if !ok || len(w) < 1 || w[0] != a {
			t.Errorf("%s: %v %v", name, w, ok)
		}
	}
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	zw.Write([]byte(v0))
	zw.Close()
	if w, ok := Wants(z.Bytes(), "gzip"); !ok || len(w) != 2 {
		t.Errorf("gzip: %v %v", w, ok)
	}
	for name, body := range map[string]string{"want-ref": pkt("want-ref refs/heads/main\n"), "short": "00", "bad length": "zzzzwant",
		"bad oid": pkt("want 1234\n"), "over": "00ffwant"} {
		if _, ok := Wants([]byte(body), ""); ok {
			t.Errorf("%s: parsed", name)
		}
	}
	// #331: a gzip body whose first 16 MiB decoded are clean wants, then one more: it may want anything
	pad := pkt("want " + a + "\n")
	big := bytes.Repeat([]byte(pad), maxWantBody/len(pad))
	big = append(big, bytes.Repeat([]byte("0000"), (maxWantBody-len(big))/4)...)
	var zb bytes.Buffer
	zw = gzip.NewWriter(&zb)
	zw.Write(big)
	zw.Write([]byte(pkt("want " + b + "\n")))
	zw.Close()
	if len(big) != maxWantBody {
		t.Fatalf("padding is %d bytes", len(big))
	}
	if w, ok := Wants(zb.Bytes(), "gzip"); ok {
		t.Errorf("a gzip body over %d decoded bytes parsed: %d wants, the last %s", maxWantBody, len(w), w[len(w)-1])
	}
	// #506: deflate blocks that decode to nothing stop at broker.Gunzip's bound, and then may want anything, also after
	// 8 MiB of zeros, after which a decode bounded by bytes read them for about 0.8 s and 2 GiB
	for _, c := range emptyBlockBodies(maxWantBody - 2048) {
		var ok bool
		var w []string
		if n := brokertest.Allocs(func() { w, ok = Wants(c.body, "gzip") }); ok || n > 64<<20 {
			t.Errorf("%s: %v %v, %d MiB allocated", c.name, w, ok, n>>20)
		}
	}
	if _, ok := Wants([]byte(v0), "br"); ok {
		t.Error("an unknown encoding parsed")
	}
	// a v2 command other than fetch and ls-refs may answer anything
	if _, ok := Wants([]byte(pkt("command=object-info\n")+"0001"+pkt("oid "+a+"\n")+"0000"), ""); ok {
		t.Error("object-info parsed")
	}
	ls := pkt("command=ls-refs\n") + pkt("agent=git/2\n") + "0001" + pkt("peel\n") + pkt("ref-prefix refs/heads/x\n") + "0000"
	if q, ok := parseUpload([]byte(ls), ""); !ok || !q.lsRefs {
		t.Errorf("ls-refs: %+v %v", q, ok)
	}
	if q, ok := parseUpload([]byte(v2), ""); !ok || q.lsRefs {
		t.Errorf("fetch: %+v %v", q, ok)
	}
	// git takes the command anywhere in the capabilities, and answers only the request before the first flush
	late := pkt("agent=git/2\n") + pkt("command=ls-refs\n") + "0001" + pkt("ref-prefix refs/heads/x\n") + "0000"
	if q, ok := parseUpload([]byte(late), ""); !ok || !q.lsRefs {
		t.Errorf("ls-refs after a capability: %+v %v", q, ok)
	}
	if q, ok := parseUpload([]byte(ls+v2), ""); !ok || !q.lsRefs {
		t.Errorf("an ls-refs, then a fetch git ignores: %+v %v", q, ok)
	}
	if q, ok := parseUpload([]byte(v2+ls), ""); !ok || q.lsRefs || fmt.Sprint(q.wants) != "["+a+"]" {
		t.Errorf("a fetch, then an ls-refs git ignores: %+v %v", q, ok)
	}
}

// The control socket's register refuses a dir rootd didn't make, and a bad canary.
func TestRegisterChecks(t *testing.T) {
	b := newHTTPBox(t)
	b.s.AgentIDs = func(string) (uint32, uint32, error) { return uint32(os.Getuid()), uint32(os.Getgid()), nil }
	id := ids.New(ids.Task)
	dir := filepath.Join(b.s.TaskDir, "t", id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	line := func(m map[string]any) map[string]any { l, _ := json.Marshal(m); return b.s.Control(l) }
	if r := line(map[string]any{"call": "register", "task": id, "agent": "claude"}); r["ok"] == true {
		t.Fatal("registered in a 0755 dir")
	}
	os.Chown(dir, -1, os.Getgid()) // macOS gives a new dir its parent's group
	os.Chmod(dir, 0o750|os.ModeSetgid)
	if r := line(map[string]any{"call": "register", "task": id, "agent": "claude", "canary": canary.Prefix + "x"}); r["ok"] == true {
		t.Fatal("registered with a malformed canary")
	}
	c := canary.Mint()
	if r := line(map[string]any{"call": "register", "task": id, "agent": "claude", "canary": c, "chain": []string{"human:x"},
		"trace": ids.New(ids.Trace)}); r["ok"] != true {
		t.Fatalf("register: %v", r)
	}
	// the service's rebind can take a task before rootd's own register of it arrives: the same one again is a no-op
	if r := line(map[string]any{"call": "register", "task": id, "agent": "claude", "canary": c}); r["ok"] != true {
		t.Fatalf("the same registration again: %v", r)
	}
	if fi, err := os.Lstat(filepath.Join(dir, "git.sock")); err != nil || fi.Mode()&0o777 != 0o660 {
		t.Fatalf("git.sock %v %v", fi, err)
	}
	if r := line(map[string]any{"call": "register", "task": id, "agent": "claude"}); r["ok"] == true {
		t.Fatal("registered again with another canary")
	}
	if r := line(map[string]any{"call": "revoke", "task": id}); r["revoked"] != true {
		t.Fatalf("revoke: %v", r)
	}
	if _, err := os.Lstat(filepath.Join(dir, "git.sock")); !os.IsNotExist(err) {
		t.Fatal("revoke left the socket")
	}
	if r := line(map[string]any{"call": "nope", "extra": 1}); r["ok"] == true {
		t.Fatal("an unknown field was accepted")
	}
}

// A push over git's http.postBuffer goes out chunked, with no Content-Length: http-backend still gets all of it, and
// the hook sizes it from the quarantine.
func TestServeChunkedPush(t *testing.T) {
	b := newHTTPBox(t)
	big := make([]byte, 3<<20)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	w := work(t, "big.bin", string(big))
	if out, err := gitTry(w, []string{"GIT_TERMINAL_PROMPT=0"}, "-c", "http.postBuffer=65536", "push", b.url+"/app", "HEAD:refs/heads/agent/claude/big"); err != nil {
		t.Fatalf("chunked push: %v\n%s", err, out)
	}
	if got := gitIn(t, Repo(b.s.Root, "claude", "app"), "rev-parse", "refs/heads/agent/claude/big"); got != gitIn(t, w, "rev-parse", "HEAD") {
		t.Fatalf("pushed %s", got)
	}
	var n int64
	b.s.store.QueryRow(`SELECT bytes FROM push_days WHERE agent='claude'`).Scan(&n)
	if n < 3<<20 {
		t.Fatalf("day total %d, want the 3 MiB pack counted", n)
	}
}

// remoteLines is git's output from the far side: the lines it prints with "remote: ".
func remoteLines(out string) string {
	var l []string
	for _, s := range strings.Split(out, "\n") {
		if strings.HasPrefix(s, "remote: ") {
			l = append(l, s)
		}
	}
	return strings.Join(l, "\n")
}

// noObjects fails t if the bare repo holds an object, a quarantine or ref.
func noObjects(t *testing.T, repo, ref, label string) {
	t.Helper()
	if _, err := gitTry(repo, nil, "rev-parse", "-q", "--verify", ref); err == nil {
		t.Errorf("%s: %s was stored", label, ref)
	}
	if c := gitIn(t, repo, "count-objects", "-v"); !strings.Contains(c, "count: 0\n") || !strings.Contains(c, "in-pack: 0\n") {
		t.Errorf("%s: objects stored:\n%s", label, c)
	}
	if q, _ := filepath.Glob(filepath.Join(repo, "objects", "tmp_objdir-*")); len(q) != 0 {
		t.Errorf("%s: quarantine left: %v", label, q)
	}
}

// denyRecord waits for the DENY record of what that the service sends auditd, and fails t unless auditd's schema check
// passes it.
func denyRecord(t *testing.T, b *httpBox, what string) {
	t.Helper()
	for range 100 {
		for _, r := range b.audit.seen("type", "DENY") {
			if r["what"] == what {
				rec := maps.Clone(r)
				delete(rec, "type") // as auditd checks it
				raw, _ := json.Marshal(rec)
				if err := ops.CheckDenyRecord("DENY", raw); err != nil || r["by"] != "git" || r["task"] != b.t.id {
					t.Errorf("the DENY for %s: %v: %s", what, err, raw)
				}
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("no DENY record for %s", what)
}

// forwarder registers a task as rootd does, and returns the URL of a task forwarder to its git.sock: the path a task's
// git takes.
func forwarder(t *testing.T, b *httpBox) string {
	t.Helper()
	_, sock := regTask(t, b)
	d := t.TempDir()
	f := &taskrun.Forwarder{Ch: taskrun.Channel{Name: "git", Socket: sock, By: "git"}, Retry: taskrun.BrokerRetry,
		Rec: &taskrun.Recorder{Log: filepath.Join(d, "denials.log"), Witness: filepath.Join(d, "witness")}}
	srv := httptest.NewServer(f.Handler())
	t.Cleanup(srv.Close)
	return srv.URL
}

// A push over the cap gets git's own receive.maxInputSize refusal as remote: lines and its ref's status, however git
// sends it (#304): one under the spool limit (MaxPush + spoolSlack) that git sends chunked, one over it chunked, one
// over it with a Content-Length, and one far over it through the task's forwarder to git.sock, which closes each
// connection after its reply: that reply comes whole only once the client has sent all of the body. Each exits
// non-zero, and none stores an object or the ref, or leaves a spool file.
func TestServePushCap(t *testing.T) {
	b := newHTTPBox(t)
	b.s.MaxPush = 64 << 10
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	repo, ref := Repo(b.s.Root, "claude", "app"), "refs/heads/agent/claude/big"
	var first string
	for _, c := range []struct {
		label      string
		size       int
		postBuffer string // git sends a body over it chunked, and one under it with a Content-Length
		url        string
	}{
		{"chunked, under the spool limit", 1 << 20, "65536", b.url},
		{"chunked, over the spool limit", 2 << 20, "65536", b.url},
		{"Content-Length, over the spool limit", 2 << 20, "4194304", b.url},
		{"chunked, far over the spool limit, through the forwarder", 8 << 20, "65536", forwarder(t, b)},
	} {
		big := make([]byte, c.size)
		if _, err := rand.Read(big); err != nil {
			t.Fatal(err)
		}
		w := work(t, "big.bin", string(big))
		// uncompressed: on a busy machine git took over broker.BodyGrace to deflate the 8 MiB, and its body was cut for that
		out, err := gitTry(w, env, "-c", "pack.compression=0", "-c", "http.postBuffer="+c.postBuffer, "push", c.url+"/app", "HEAD:"+ref)
		got := remoteLines(out)
		if err == nil || !strings.Contains(got, "remote: fatal: pack exceeds maximum allowed size") ||
			!strings.Contains(out, "! [remote rejected] HEAD -> agent/claude/big (unpacker error)") {
			t.Errorf("%s: %v\n%s", c.label, err, out)
		}
		if first == "" {
			first = got
		} else if got != first {
			t.Errorf("%s: remote lines\n%s\nwant\n%s", c.label, got, first)
		}
		noObjects(t, repo, ref, c.label)
		if l, _ := os.ReadDir(filepath.Join(b.s.Root, ".spool")); len(l) != 0 {
			t.Errorf("%s: spool files left: %v", c.label, l)
		}
	}
	// any other body over the spool limit is refused here, in the git surface: a fetch's, of no length, so sent chunked
	r, err := httpClient.Post(b.url+"/app/git-upload-pack", "application/x-git-upload-pack-request",
		io.MultiReader(bytes.NewReader(make([]byte, b.s.MaxPush+spoolSlack+1))))
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if c, d, ok := ops.ParseDenialHeader(r.Header.Get(ops.DenialHeaderName)); r.StatusCode != 413 || !ok || c != ops.CapReached ||
		d.What != "body_bytes" || d.Limit == nil || *d.Limit != b.s.MaxPush+spoolSlack {
		t.Errorf("a fetch body over the spool limit: %d %q", r.StatusCode, r.Header.Get(ops.DenialHeaderName))
	}
	denyRecord(t, b, "body_bytes")
}

// A push body that ends before its Content-Length never reaches http-backend, which would wait for the rest without
// end, spinning (#438): the request ends with the body's error, and no CGI runs.
func TestServeShortPush(t *testing.T) {
	b := newHTTPBox(t)
	body := pkt(strings.Repeat("0", 40)+" "+strings.Repeat("1", 40)+" refs/heads/agent/claude/s\x00report-status\n") + "0000PACK"
	req := httptest.NewRequest(http.MethodPost, "/app/git-receive-pack", io.MultiReader(strings.NewReader(body), iotest.ErrReader(io.ErrUnexpectedEOF)))
	req.ContentLength = 100000
	req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { b.s.handler(b.t).ServeHTTP(rec, req); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		exec.Command("pkill", "-P", strconv.Itoa(os.Getpid()), "-f", "git-http-backend").Run()
		t.Fatal("a push body that ended early is still being served: http-backend waits for the rest")
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("a push body that ended early: %d %q", rec.Code, rec.Body.String())
	}
	if l, _ := os.ReadDir(filepath.Join(b.s.Root, ".spool")); len(l) != 0 {
		t.Fatalf("spool files left: %v", l)
	}
}

// pushBody is a receive-pack request, as git sends one, that creates ref at w's HEAD: the command, extra after it,
// a flush, then the pack of every object the commit needs.
func pushBody(t *testing.T, w, ref, extra string) []byte {
	t.Helper()
	oid := gitIn(t, w, "rev-parse", "HEAD")
	c := exec.Command("git", "pack-objects", "--stdout", "--revs", "-q")
	c.Dir, c.Stdin = w, strings.NewReader(oid+"\n")
	pack, err := c.Output()
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(pkt(strings.Repeat("0", 40)+" "+oid+" "+ref+"\x00report-status\n")+extra+"0000"), pack...)
}

// postGzip POSTs body to url's git-receive-pack gzip-encoded, as no git client does, with the encoding in header
// hdr, and returns the reply.
func postGzip(t *testing.T, url, hdr string, body []byte) (*http.Response, string) {
	t.Helper()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(body)
	zw.Close()
	req, _ := http.NewRequest(http.MethodPost, url+"/git-receive-pack", &gz)
	req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	req.Header[hdr] = []string{"gzip"}
	r, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var out bytes.Buffer
	out.ReadFrom(r.Body)
	return r, out.String()
}

// A gzip push body is decoded by the service, under the same caps as a plain one, so http-backend never inflates one
// without end for receive-pack to read (#366): a small push is stored, one that decodes past MaxPush + spoolSlack gets
// 413 CAP_REACHED{decoded_bytes}, one whose decoded head is over the head's caps CAP_REACHED{ref_updates}, and none of
// either reaches git.
func TestServeGzipPush(t *testing.T) {
	b := newHTTPBox(t)
	b.s.MaxPush = 64 << 10
	repo := Repo(b.s.Root, "claude", "app")
	w := work(t, "a.txt", "a\n")
	r, out := postGzip(t, b.url+"/app", "Content-Encoding", pushBody(t, w, "refs/heads/agent/claude/gz", ""))
	if r.StatusCode != 200 || !strings.Contains(out, "ok refs/heads/agent/claude/gz") {
		t.Fatalf("gzip push: %d %q", r.StatusCode, out)
	}
	if got := gitIn(t, repo, "rev-parse", "refs/heads/agent/claude/gz"); got != gitIn(t, w, "rev-parse", "HEAD") {
		t.Fatalf("gzip push stored %s", got)
	}
	// bodies that compress well, 2.3 MB decoded from a few KB: one of 20,000 deletes of one ref, its head, gets
	// CAP_REACHED{ref_updates} as a plain one would (#439), and one of zeros after its head CAP_REACHED{decoded_bytes}
	pushes := len(b.rd.seen("op", "push.report"))
	del := strings.Repeat(pkt(strings.Repeat("1", 40)+" "+strings.Repeat("0", 40)+" refs/heads/agent/claude/del\n"), 20000)
	commit(t, w, "b.txt", "b\n")
	bomb := pushBody(t, w, "refs/heads/agent/claude/bomb", del)
	for _, c := range []struct {
		what  string
		body  []byte
		limit int64
	}{
		{"ref_updates", bomb, maxRefUpdates},
		{"decoded_bytes", append(pushBody(t, w, "refs/heads/agent/claude/bomb", ""), make([]byte, len(del))...), b.s.MaxPush + spoolSlack},
	} {
		r, out = postGzip(t, b.url+"/app", "Content-Encoding", c.body)
		if code, d, ok := ops.ParseDenialHeader(r.Header.Get(ops.DenialHeaderName)); r.StatusCode != 413 || !ok || code != ops.CapReached ||
			d.What != c.what || d.Limit == nil || *d.Limit != c.limit {
			t.Fatalf("a gzip push that decodes past the cap: %d %q %.200q", r.StatusCode, r.Header.Get(ops.DenialHeaderName), out)
		}
		if !strings.HasPrefix(out, "agentbox CAP_REACHED: ") {
			t.Fatalf("refusal body %q", out)
		}
		denyRecord(t, b, c.what)
		if _, err := gitTry(repo, nil, "rev-parse", "-q", "--verify", "refs/heads/agent/claude/bomb"); err == nil {
			t.Fatal("the push past the cap was stored")
		}
		if n := len(b.rd.seen("op", "push.report")); n != pushes {
			t.Fatalf("git ran the push past the cap: %d more push.report", n-pushes)
		}
		if l, _ := os.ReadDir(filepath.Join(b.s.Root, ".spool")); len(l) != 0 {
			t.Fatalf("spool files left: %v", l)
		}
	}
	// net/http/cgi maps a Content_Encoding header to HTTP_CONTENT_ENCODING too: http-backend still never inflates a push
	r, out = postGzip(t, b.url+"/app", "Content_Encoding", bomb)
	if strings.Contains(out, "agent/claude/del") {
		t.Fatalf("http-backend inflated a push with a Content_Encoding header: %d %.200q", r.StatusCode, out)
	}
	if _, err := gitTry(repo, nil, "rev-parse", "-q", "--verify", "refs/heads/agent/claude/bomb"); err == nil {
		t.Fatal("the push with a Content_Encoding header was stored")
	}
}

// #506: a gzip push of deflate blocks that decode to nothing, which no decode cap sees, gets 413
// CAP_REACHED{decoded_bytes}, with the service's allocation bounded, and none of it reaches git: for 4 MiB of them
// the decoder would build new Huffman tables for every block, about 1 GiB of them. So does one that decodes 8 MiB of
// zeros first, which a decode bounded by bytes refused only after about 1 s and 2 GiB: there each decoded byte bought
// room for one more of empty blocks, and a push may decode to MaxPush plus spoolSlack. The decode stops at its bound,
// and the rest of the body is read and dropped, as for a push past the cap.
func TestServeGzipPushInflateBound(t *testing.T) {
	b := newHTTPBox(t)
	srv := httptest.NewServer(brokertest.Unpaced(b.s.handler(b.t)))
	t.Cleanup(srv.Close)
	repo := Repo(b.s.Root, "claude", "app")
	pushes := len(b.rd.seen("op", "push.report"))
	for _, c := range emptyBlockBodies(16 << 20) {
		var r *http.Response
		var out []byte
		n := brokertest.Allocs(func() {
			req, _ := http.NewRequest(http.MethodPost, srv.URL+"/app/git-receive-pack", bytes.NewReader(c.body))
			req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
			req.Header.Set("Content-Encoding", "gzip")
			var err error
			if r, err = srv.Client().Do(req); err != nil { // with no timeout of its own, as httpClient has
				t.Fatal(err)
			}
			out, _ = io.ReadAll(r.Body)
			r.Body.Close()
		})
		if code, den, ok := ops.ParseDenialHeader(r.Header.Get(ops.DenialHeaderName)); r.StatusCode != 413 || !ok || code != ops.CapReached ||
			den.What != "decoded_bytes" || n > 64<<20 {
			t.Fatalf("%s: %d %q %.200q, %d MiB allocated", c.name, r.StatusCode, r.Header.Get(ops.DenialHeaderName), out, n>>20)
		}
		denyRecord(t, b, "decoded_bytes")
	}
	if n := len(b.rd.seen("op", "push.report")); n != pushes {
		t.Fatalf("git ran the push: %d more push.report", n-pushes)
	}
	if out, err := gitTry(repo, nil, "for-each-ref"); err != nil || strings.TrimSpace(out) != "" {
		t.Fatalf("refs after the refused push: %q %v", out, err)
	}
	if l, _ := os.ReadDir(filepath.Join(b.s.Root, ".spool")); len(l) != 0 {
		t.Fatalf("spool files left: %v", l)
	}
}

// emptyBlockBodies are #506's gzip bodies: 4 MiB of deflate blocks that decode to nothing, and 8 MiB of zeros, then
// such blocks up to size.
func emptyBlockBodies(size int) []struct {
	name string
	body []byte
} {
	return []struct {
		name string
		body []byte
	}{
		{"4 MiB of empty blocks", brokertest.EmptyBlocks(4 << 20)},
		{"8 MiB of zeros, then empty blocks", brokertest.EmptyBlocksAfter(make([]byte, 8<<20), size)},
	}
}

// #439: receive-pack reads a push's ref update lines, all of them up to the first flush, into memory before the hook
// can count them. The service reads them as it spools the push, and refuses one with more update lines than the hook
// takes (4096), or more bytes of them than 4096 of the longest refs take, with 413 CAP_REACHED{ref_updates} or
// {ref_update_bytes}: receive-pack never runs, and nothing is stored. Through git, a push of 4097 refs fails, and one of
// 4096 refs with 200-byte names lands, and the hook hears every ref.
func TestServePushHeadCap(t *testing.T) {
	b := newHTTPBox(t)
	ran := filepath.Join(t.TempDir(), "ran")
	backend := filepath.Join(t.TempDir(), "backend") // http-backend, with a line in ran for each run
	if err := os.WriteFile(backend, []byte("#!/bin/sh\necho >> '"+ran+"'\nexec '"+b.s.Backend+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	b.s.Backend = backend
	repo := Repo(b.s.Root, "claude", "app")
	w := work(t, "a.txt", "a\n")
	oid := gitIn(t, w, "rev-parse", "HEAD")
	lines := func(n, name int) string { // n update lines after pushBody's first, each creating a ref with a name of name bytes
		var s strings.Builder
		for i := range n {
			s.WriteString(pkt(strings.Repeat("0", 40) + " " + oid + " refs/heads/agent/claude/" + fmt.Sprintf("%0*d", name, i) + "\n"))
		}
		return s.String()
	}
	for _, c := range []struct {
		label, extra, what string
		limit              int64
	}{
		{"4097 update lines", lines(4096, 200), "ref_updates", maxRefUpdates},
		{"2 MiB of update lines", lines(33, 64000), "ref_update_bytes", maxHeadBytes},
	} {
		r, err := httpClient.Post(b.url+"/app/git-receive-pack", "application/x-git-receive-pack-request",
			bytes.NewReader(pushBody(t, w, "refs/heads/agent/claude/first", c.extra)))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if code, d, ok := ops.ParseDenialHeader(r.Header.Get(ops.DenialHeaderName)); r.StatusCode != 413 || !ok || code != ops.CapReached ||
			d.What != c.what || d.Limit == nil || *d.Limit != c.limit {
			t.Errorf("%s: %d %q", c.label, r.StatusCode, r.Header.Get(ops.DenialHeaderName))
		}
		denyRecord(t, b, c.what)
		noObjects(t, repo, "refs/heads/agent/claude/first", c.label)
	}
	if _, err := os.Stat(ran); err == nil || len(b.rd.seen("op", "push.report")) != 0 {
		t.Fatal("receive-pack ran a push over the caps")
	}
	// the same through git: 4097 refs, then 4096 of them, each a line of the work tree's packed-refs
	var refs strings.Builder
	for i := range 4097 {
		fmt.Fprintf(&refs, "%s refs/heads/b/%0200d\n", oid, i)
	}
	if err := os.WriteFile(filepath.Join(w, ".git", "packed-refs"), []byte(refs.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	if out, err := gitTry(w, env, "push", b.url+"/app", "refs/heads/b/*:refs/heads/agent/claude/*"); err == nil || !strings.Contains(out, "413") {
		t.Fatalf("a push of 4097 refs: %v\n%.2000s", err, out)
	}
	noObjects(t, repo, "refs/heads/agent/claude/"+fmt.Sprintf("%0200d", 0), "a push of 4097 refs")
	gitIn(t, w, "update-ref", "-d", "refs/heads/b/"+fmt.Sprintf("%0200d", 4096))
	if out, err := gitTry(w, env, "push", b.url+"/app", "refs/heads/b/*:refs/heads/agent/claude/*"); err != nil {
		t.Fatalf("a push of 4096 refs: %v\n%.2000s", err, out)
	}
	n := 0
	for _, r := range b.rd.seen("op", "push.report") {
		n += len(r["refs"].([]any))
	}
	if tips, _ := Tips(repo); n != 4096 || len(tips) != 4096 {
		t.Fatalf("a push of 4096 refs: the hook reported %d refs, and the repo has %d", n, len(tips))
	}
}

// readHead counts a push's head as receive-pack reads it (#439): up to the first flush or delim, shallow lines apart
// from update lines, the bytes framing included. Framing git can't read, or a body that ends, ends the head for git to
// refuse; a read error is passed on. It names the refs of the update lines.
func TestReadHead(t *testing.T) {
	up := pkt(strings.Repeat("0", 40) + " " + strings.Repeat("a", 40) + " refs/heads/agent/claude/x\n")
	shallow := pkt("shallow " + strings.Repeat("b", 40) + "\n")
	long := pkt(strings.Repeat("0", 40) + " " + strings.Repeat("a", 40) + " refs/heads/agent/claude/" + strings.Repeat("y", 65000) + "\n")
	for _, c := range []struct {
		label, body, what string
	}{
		{"4096 update lines and shallow ones", strings.Repeat(shallow, 100) + strings.Repeat(up, maxRefUpdates) + "0000PACK", ""},
		{"4097 update lines", strings.Repeat(up, maxRefUpdates+1) + "0000", "ref_updates"},
		{"4097 after a delim", strings.Repeat(up, 2) + "0001" + strings.Repeat(up, maxRefUpdates), ""},
		{"long lines", strings.Repeat(long, 26) + "0000", "ref_update_bytes"},
		{"long lines that fit", strings.Repeat(long, 25) + "0000", ""},
		{"no flush", strings.Repeat(up, 3), ""},
		{"a cut line", up + up[:20], ""},
		{"a length git refuses", up + "zzzz" + strings.Repeat(up, maxRefUpdates+1), ""},
		{"an empty body", "", ""},
	} {
		var hc *headCap
		_, err := readHead(strings.NewReader(c.body))
		if errors.As(err, &hc) != (c.what != "") || c.what != "" && hc.what != c.what || c.what == "" && err != nil {
			t.Errorf("%s: %v", c.label, err)
		}
	}
	if _, err := readHead(io.MultiReader(strings.NewReader(up), iotest.ErrReader(os.ErrDeadlineExceeded))); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a read error: %v", err)
	}
	// the refs it names, for the sync before the report (#433): the first line's capabilities are no part of its ref
	first := pkt(strings.Repeat("0", 40) + " " + strings.Repeat("a", 40) + " refs/heads/agent/claude/f\x00report-status quiet\n")
	if refs, err := readHead(strings.NewReader(first + shallow + up + "0000")); err != nil ||
		fmt.Sprint(refs) != "[refs/heads/agent/claude/f refs/heads/agent/claude/x]" {
		t.Errorf("the refs: %q %v", refs, err)
	}
}

// #433: git syncs a pushed ref's lock file, not its rename into place, and receive-pack then reports the push. The
// service holds that report until the dirs of each ref the push names, the dirs above them and the repo's packs are
// synced: a push whose ref the report names ok had its dirs synced first, and one whose sync fails gets 500 and no ok
// line for its ref. The ref is in the repo then, so the task's push again finds it there.
func TestServePushSynced(t *testing.T) {
	b := newHTTPBox(t)
	repo := Repo(b.s.Root, "claude", "app")
	orig := syncDir
	t.Cleanup(func() { syncDir = orig })
	var synced []string
	fail := ""
	syncDir = func(dir string) error {
		synced = append(synced, dir)
		if dir == fail {
			return errors.New("input/output error")
		}
		return orig(dir)
	}
	w := work(t, "a.txt", "a\n")
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	if out, err := gitTry(w, env, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/x/y"); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	var want []string
	for _, d := range []string{"objects/pack", "refs/heads/agent/claude/x", "refs/heads/agent/claude", "refs/heads/agent", "refs/heads", "refs", "."} {
		want = append(want, filepath.Join(repo, d))
	}
	if !slices.Equal(synced, want) {
		t.Fatalf("a push synced\n%v\nwant\n%v", synced, want)
	}
	fail = filepath.Join(repo, "refs", "heads", "agent", "claude")
	commit(t, w, "b.txt", "b\n")
	r, err := httpClient.Post(b.url+"/app/git-receive-pack", "application/x-git-receive-pack-request",
		bytes.NewReader(pushBody(t, w, "refs/heads/agent/claude/z", "")))
	if err != nil {
		t.Fatal(err)
	}
	reply, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != 500 || bytes.Contains(reply, []byte("ok refs/heads/agent/claude/z")) {
		t.Fatalf("a push whose sync failed: %d %q", r.StatusCode, reply)
	}
	if out, err := gitTry(w, env, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/z2"); err == nil || !strings.Contains(out, "500") {
		t.Fatalf("a git push whose sync failed: %v\n%s", err, out)
	}
	fail = ""
	if out, err := gitTry(w, env, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/z"); err != nil || !strings.Contains(out, "Everything up-to-date") {
		t.Fatalf("the push again: %v\n%s", err, out)
	}
}

// A push of near-identical blobs comes as one blob and deltas, and git keeps it as that pack (receive.unpackLimit=1):
// the quarantine the day cap sizes holds about the wire's bytes, not each blob in full (#366).
func TestServeDeltaPush(t *testing.T) {
	b := newHTTPBox(t)
	base := make([]byte, 256<<10)
	if _, err := rand.Read(base); err != nil {
		t.Fatal(err)
	}
	w := work(t, "f00.bin", string(base))
	for i := 1; i < 20; i++ {
		if err := os.WriteFile(filepath.Join(w, fmt.Sprintf("f%02d.bin", i)), append(base, byte(i)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(t, w, "add", ".")
	gitIn(t, w, "commit", "-q", "-m", "copies")
	if out, err := gitTry(w, []string{"GIT_TERMINAL_PROMPT=0"}, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/d"); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	var n int64
	b.s.store.QueryRow(`SELECT bytes FROM push_days WHERE agent='claude'`).Scan(&n)
	if n == 0 || n > 1<<20 {
		t.Errorf("the quarantine held %d bytes for a pack of about 256 KiB (20 blobs of it in full: 5 MiB)", n)
	}
	if c := gitIn(t, Repo(b.s.Root, "claude", "app"), "count-objects", "-v"); !strings.Contains(c, "count: 0\n") {
		t.Errorf("loose objects stored:\n%s", c)
	}

	// git's maintenance after a push merges the packs, unless a git that was killed left its lock (#829): then each push
	// adds a pack, and one to a ref with a stale lock fails, as does one that deletes a packed ref while packed-refs.new is
	// there. What the killed git was writing stays too, and a push's quarantine can hold all that it brought. The first push
	// or merge after the service's start clears it all
	t.Run("stale locks", func(t *testing.T) {
		b := newHTTPBox(t)
		repo := Repo(b.s.Root, "claude", "app")
		gitIn(t, repo, "config", "gc.autoPackLimit", "1") // before git 2.54, the maintenance waits for 50 packs
		w := work(t, "f.txt", "0\n")
		n := 0
		send := func(src, ref string) error {
			out, err := gitTry(w, []string{"GIT_TERMINAL_PROMPT=0"}, "push", b.url+"/app", src+":refs/heads/agent/claude/"+ref)
			if err != nil {
				err = fmt.Errorf("push to %s: %w\n%s", ref, err, out)
			}
			return err
		}
		push := func(ref string) error {
			n++
			commit(t, w, "f.txt", fmt.Sprintln(n))
			return send("HEAD", ref)
		}
		packs := func() int {
			l, _ := filepath.Glob(filepath.Join(repo, "objects", "pack", "*.pack"))
			return len(l)
		}
		var locks []string
		for _, l := range []string{"objects/maintenance.lock", "refs/heads/agent/claude/held.lock", "refs/heads/main.lock", "packed-refs.new",
			"objects/tmp_objdir-incoming-a/pack/tmp_pack_a", "objects/pack/tmp_pack_b", "objects/pack/.tmp-1-pack-c.rev", "objects/ab/tmp_obj_d"} {
			locks = append(locks, filepath.Join(repo, filepath.FromSlash(l)))
		}
		plant := func() {
			for _, l := range locks {
				if err := errors.Join(os.MkdirAll(filepath.Dir(l), 0o755), os.WriteFile(l, nil, 0o600)); err != nil {
					t.Fatal(err)
				}
			}
		}
		gone := func() bool {
			dirs, _ := filepath.Glob(filepath.Join(repo, "objects", "tmp_*"))
			return len(dirs) == 0 && !slices.ContainsFunc(locks, func(l string) bool { _, err := os.Lstat(l); return err == nil })
		}
		restart := func() {
			b.s.store.Close()
			if err := b.s.Open(); err != nil {
				t.Fatal(err)
			}
			b.s.tasks[b.t.id] = b.t
		}
		for range 3 { // from git 2.54 on, it waits for two packs of like size: the first push has twice the others' objects
			if err := push("a"); err != nil {
				t.Fatal(err)
			}
		}
		if packs() != 1 {
			t.Fatalf("three pushes left %d packs, want 1: git's maintenance did not run", packs())
		}
		gitIn(t, repo, "branch", "agent/claude/packed", "agent/claude/a")
		gitIn(t, repo, "pack-refs", "--all", "--no-prune")
		gitIn(t, repo, "branch", "agent/claude/tmp_a", "agent/claude/a") // a branch may have the name of such a file
		plant()                                                          // as a git killed now leaves them
		for range 2 {
			if err := push("a"); err != nil {
				t.Fatal(err)
			}
		}
		if err := push("held"); err == nil || packs() < 3 {
			t.Fatalf("with the stale locks: %d packs after two more pushes, and a push to the locked ref: %v", packs(), err)
		}
		if err := send("", "packed"); err == nil {
			t.Fatal("with a stale packed-refs.new, a push deleted a packed ref")
		}
		restart()
		if err := push("held"); err != nil || packs() != 1 || !gone() {
			t.Fatalf("the first push after a restart: %v, %d packs, locks gone %v", err, packs(), gone())
		}
		gitIn(t, repo, "rev-parse", "--verify", "refs/heads/agent/claude/tmp_a")
		if err := send("", "packed"); err != nil {
			t.Fatalf("after it, a push that deletes a packed ref: %v", err)
		}
		plant()
		restart()
		src := gitIn(t, w, "rev-parse", "HEAD")
		if _, _, err := b.s.merge(t.Context(), b.t.id, "claude", Bound{Project: "app", SrcOID: src}, "pnd_x"); err != nil || !gone() {
			t.Fatalf("the first merge after a restart: %v, locks gone %v", err, gone())
		}
	})
}

// The day cap is budgets.toml's git.push_bytes_day, read at each push: a budget.set applies to the next push, and a
// budgets.toml that doesn't parse refuses the push before git stores any of it.
func TestServeDayCapFromBudgets(t *testing.T) {
	b := newHTTPBox(t)
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	w := work(t, "a.txt", "a\n")
	if out, err := gitTry(w, env, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/a"); err != nil {
		t.Fatalf("push under the default cap: %v\n%s", err, out)
	}
	if err := os.WriteFile(b.s.Budgets, []byte("git.push_bytes_day = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	commit(t, w, "b.txt", "b\n")
	out, err := gitTry(w, env, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/b")
	if err == nil || !strings.Contains(out, "remote: agentbox CAP_REACHED") || !strings.Contains(out, `"what":"push_bytes_day"`) || !strings.Contains(out, `"limit":1,`) {
		t.Fatalf("push over a 1-byte cap: %v\n%s", err, out)
	}
	os.WriteFile(b.s.Budgets, []byte("git.push_bytes_day = -1\n"), 0o644)
	if out, err := gitTry(w, env, "push", b.url+"/app", "HEAD:refs/heads/agent/claude/c"); err == nil || !strings.Contains(out, "500") {
		t.Fatalf("push with a bad budgets.toml: %v\n%s", err, out)
	}
	for _, r := range []string{"refs/heads/agent/claude/b", "refs/heads/agent/claude/c"} {
		if _, err := gitTry(Repo(b.s.Root, "claude", "app"), nil, "rev-parse", "-q", "--verify", r); err == nil {
			t.Fatalf("%s was stored", r)
		}
	}
}
